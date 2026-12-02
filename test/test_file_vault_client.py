"""Contract tests with a local HTTP server; no dev writes or real credentials."""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src import file_vault as vault

FILE_ID = "a" * 32
DESCRIPTOR = {"name": "zones", "filename": "Зоны.geojson", "mime_type": "application/geo+json", "source_service": "genplanner", "role": "result"}
GEOJSON = {"type": "FeatureCollection", "features": []}


@pytest.fixture
def server(monkeypatch):
    import os
    for key in list(os.environ):
        if key.startswith("FILE_VAULT_"):
            monkeypatch.delenv(key)
    state = {"requests": [], "fail_upload": False, "ready": False, "deny_identity": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self):
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            state["requests"].append((self.command, self.path, dict(self.headers), data))
            status = 200
            if self.path == "/userinfo":
                body = {"sub": "owner-42"}
                if state["deny_identity"]:
                    status, body = 401, {"error": "private-keycloak-details"}
            elif self.path == "/token":
                body = {"access_token": "service-token", "expires_in": 300}
            elif self.path == "/v1/tasks":
                body = {"id": "b" * 32, "token": "c" * 64}
            elif self.path.endswith("/finish"):
                body = {}
            elif self.command == "GET" and self.path.endswith("/content"):
                body = GEOJSON
            elif self.command == "PUT":
                body = {"id": FILE_ID, "state": "ready"}
                if state["fail_upload"]:
                    status, body = 503, {"error": "private-upstream-secret"}
            else:
                body = {"id": FILE_ID, "state": "ready" if state["ready"] else "pending"}
            encoded = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        do_POST = do_PUT = do_GET = respond

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    state["base"] = f"http://127.0.0.1:{httpd.server_port}"
    monkeypatch.setenv("FILE_VAULT_URL", state["base"])
    token = vault._context.set(vault.VaultContext(authorization="Bearer user-token"))
    try:
        yield state
    finally:
        vault._context.reset(token)
        httpd.shutdown()
        httpd.server_close()
        thread.join()


def test_metadata_then_raw_content_and_no_credentials_in_reference(server):
    vault.set_context(chat_id="chat-42", context_type="scenario", context_id=17)
    result = vault.publish_json(GEOJSON, DESCRIPTOR, key="run/zones")
    create, upload = server["requests"]
    assert create[:2] == ("POST", "/v1/files")
    metadata = json.loads(create[3])
    assert metadata["placement"] == "in_chat"
    assert metadata["chat_id"] == "chat-42"
    assert metadata["context"] == {"type": "scenario", "id": "17"}
    assert metadata["retention"] == "permanent"
    assert "namespace" not in metadata
    assert upload[:2] == ("PUT", f"/v1/files/{FILE_ID}/content")
    assert json.loads(upload[3]) == GEOJSON
    assert upload[2]["Authorization"] == "Bearer user-token"
    assert result["file_id"] == FILE_ID
    assert result["url"] == f"/file-vault/v1/files/{FILE_ID}/content"
    assert result["metadata_url"] == f"/file-vault/v1/files/{FILE_ID}"
    assert "user-token" not in json.dumps(result)


def test_failed_upload_never_publishes_or_caches_a_descriptor(server):
    server["fail_upload"] = True
    with pytest.raises(vault.FileVaultError, match="HTTP 503") as error:
        vault.publish_bytes(b"content", DESCRIPTOR, key="result")
    assert "private-upstream-secret" not in str(error.value)
    assert not vault._context.get().files


def test_same_content_is_cached_but_changed_content_gets_another_key(server):
    first = vault.publish_bytes(b"one", DESCRIPTOR, key="same")
    assert vault.publish_bytes(b"one", DESCRIPTOR, key="same") == first
    assert len(server["requests"]) == 2
    vault.publish_bytes(b"two", DESCRIPTOR, key="same")
    assert server["requests"][0][2]["Idempotency-Key"] != server["requests"][2][2]["Idempotency-Key"]


def test_ready_idempotent_record_is_not_uploaded_again(server):
    server["ready"] = True
    assert vault.publish_bytes(b"one", DESCRIPTOR, key="same")["file_id"] == FILE_ID
    assert len(server["requests"]) == 1


def test_temporary_retention_and_external_gateway(server, monkeypatch):
    monkeypatch.setenv("FILE_VAULT_RETENTION", "temporary")
    monkeypatch.setenv("FILE_VAULT_TTL_SECONDS", "3600")
    monkeypatch.setenv("FILE_VAULT_PUBLIC_URL", "https://gateway.example/file-vault")
    result = vault.publish_bytes(b"one", DESCRIPTOR, key="same")
    assert json.loads(server["requests"][0][3])["ttl_seconds"] == 3600
    assert result["url"].startswith("https://gateway.example/file-vault/")


@pytest.mark.parametrize("retention,ttl", [("runtime", "3600"), ("temporary", "0"), ("temporary", "2592001"), ("temporary", "invalid")])
def test_invalid_retention_is_rejected_before_any_upload(server, monkeypatch, retention, ttl):
    monkeypatch.setenv("FILE_VAULT_RETENTION", retention)
    monkeypatch.setenv("FILE_VAULT_TTL_SECONDS", ttl)
    with pytest.raises(vault.FileVaultError):
        vault.publish_bytes(b"one", DESCRIPTOR, key="same")
    assert not server["requests"]


def test_delegation_validates_user_before_using_service_credentials(server, monkeypatch):
    monkeypatch.setenv("FILE_VAULT_AUTH_MODE", "delegate")
    for name, value in {"USERINFO_URL": server["base"] + "/userinfo", "TOKEN_URL": server["base"] + "/token", "CLIENT_ID": "backend", "CLIENT_SECRET": "private"}.items():
        monkeypatch.setenv("FILE_VAULT_" + name, value)
    result = vault.publish_bytes(b"file", DESCRIPTOR, key="run")
    assert [item[1] for item in server["requests"]][:2] == ["/userinfo", "/token"]
    assert server["requests"][2][2]["X-User-Id"] == "owner-42"
    assert server["requests"][2][2]["Authorization"] == "Bearer service-token"
    assert "private" not in json.dumps(result)


def test_invalid_user_cannot_trigger_delegation(server, monkeypatch):
    monkeypatch.setenv("FILE_VAULT_AUTH_MODE", "delegate")
    for name, value in {"USERINFO_URL": server["base"] + "/userinfo", "TOKEN_URL": server["base"] + "/token", "CLIENT_ID": "backend", "CLIENT_SECRET": "private"}.items():
        monkeypatch.setenv("FILE_VAULT_" + name, value)
    server["deny_identity"] = True
    with pytest.raises(vault.FileVaultError):
        vault.publish_bytes(b"file", DESCRIPTOR, key="run")
    assert len(server["requests"]) == 1


def test_delegated_header_and_task_header_are_mutually_exclusive(server):
    vault._context.get().user_id = "owner"
    vault._context.get().task_token = "secret"
    with pytest.raises(vault.FileVaultError, match="mutually exclusive"):
        vault.publish_bytes(b"file", DESCRIPTOR, key="run")
    assert not server["requests"]


def test_worker_grant_uses_own_token_inherits_destination_and_is_revoked(server, monkeypatch):
    monkeypatch.setenv("FILE_VAULT_WORKER_CLIENT_ID", "pzz-worker")
    monkeypatch.setenv("FILE_VAULT_WORKER_CLIENT_SECRET", "worker-secret")
    monkeypatch.setenv("FILE_VAULT_WORKER_TOKEN_URL", server["base"] + "/token")
    vault.set_context(chat_id="chat-42")
    grant = vault.create_task_grant()
    assert "user-token" not in json.dumps(grant)
    assert json.loads(server["requests"][0][3])["outputs"] == {"placement": "in_chat", "chat_id": "chat-42"}
    with vault.worker_context(grant):
        vault.publish_bytes(b"file", DESCRIPTOR, key="run")
    create = server["requests"][2]
    assert create[2]["X-Task-Token"] == "c" * 64
    assert create[2]["Authorization"] == "Bearer service-token"
    assert "placement" not in json.loads(create[3])
    assert "chat_id" not in json.loads(create[3])
    assert server["requests"][-1][1].endswith("/finish")
    assert vault._context.get().authorization == "Bearer user-token"


@pytest.mark.asyncio
async def test_middleware_isolates_concurrent_users_and_resets_context(server):
    seen = []
    async def app(scope, receive, send):
        await asyncio.sleep(0)
        seen.append(vault._context.get().authorization)
    middleware = vault.FileVaultContextMiddleware(app)
    parent = vault._context.get()
    await asyncio.gather(*[middleware({"type": "http", "headers": [(b"authorization", f"Bearer {i}".encode())]}, None, None) for i in range(10)])
    assert sorted(seen) == [f"Bearer {i}" for i in range(10)]
    assert vault._context.get() is parent


@pytest.mark.asyncio
async def test_stream_omits_inline_geojson_and_binds_created_chat(server):
    @vault.vault_stream
    async def events():
        yield {"type": "chat_created", "chat_id": "new-chat"}
        yield {"type": "result", "content": GEOJSON}
        yield {"type": "file", **await asyncio.to_thread(vault.publish_json, GEOJSON, DESCRIPTOR, key="run")}
        yield {"type": "done"}
    result = [event async for event in events()]
    assert [event["type"] for event in result] == ["chat_created", "file", "done"]
    assert json.loads(server["requests"][0][3])["chat_id"] == "new-chat"


@pytest.mark.asyncio
async def test_rest_upload_then_pipeline_materialization(server):
    @vault.vault_response("genplanner")
    async def generate(scenario_id: int):
        return {"zones": GEOJSON, "summary": {"count": 0}}
    response = await generate(17)
    result = json.loads(response.body)
    assert result["zones"]["file_id"] == FILE_ID
    assert "features" not in result["zones"]
    assert await vault.resolve_result(result) == {"zones": GEOJSON, "summary": {"count": 0}}


def test_read_requires_credentials_even_if_file_id_is_known(server):
    vault._context.get().authorization = ""
    with pytest.raises(vault.FileVaultError, match="authentication"):
        vault.read_content(FILE_ID)
    assert not server["requests"]


@pytest.mark.parametrize("status", [401, 403])
def test_rejected_credentials_keep_their_status(monkeypatch, status):
    from urllib.error import HTTPError

    class Opener:
        def open(self, request, timeout):
            raise HTTPError(request.full_url, status, "private", {}, None)

    monkeypatch.setattr(vault, "build_opener", lambda *_: Opener())
    with pytest.raises(vault.FileVaultError) as error:
        vault._request("POST", "http://vault/v1/files", {"Authorization": "Bearer stale"})
    assert error.value.status_code == status
    # A rejected service client is a deployment fault, not the caller's.
    with pytest.raises(vault.FileVaultError) as error:
        vault._request("POST", "http://keycloak/token", {})
    assert error.value.status_code == 502


def test_refreshed_token_keeps_the_idempotency_key(server):
    vault.publish_bytes(b"one", DESCRIPTOR, key="run")
    vault.use_bearer_token("refreshed")
    vault.publish_bytes(b"one", DESCRIPTOR, key="run")
    first, second = [item for item in server["requests"] if item[0] == "POST"]
    assert second[2]["Authorization"] == "Bearer refreshed"
    assert first[2]["Idempotency-Key"] == second[2]["Idempotency-Key"]


def test_uncaught_error_is_answered_with_its_status(server):
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    app = fastapi.FastAPI()
    vault.add_error_handler(app)

    @app.get("/")
    def denied():
        raise vault.FileVaultError("no access", 403)

    response = TestClient(app).get("/")
    assert (response.status_code, response.json()) == (403, {"detail": "no access"})
