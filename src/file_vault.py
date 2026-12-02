"""File Vault client. Vendored into each independently built service.

Only a ready upload is published. Authorization is always checked by File Vault;
namespace is selected there by the client's Keycloak role, never by request JSON.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler


class FileVaultError(RuntimeError):
    """``status_code`` is what the service answers: 401/403/404 belong to the caller."""

    def __init__(self, message, status_code=502):
        super().__init__(message)
        self.status_code = status_code


@dataclass
class VaultContext:
    authorization: str = ""
    user_id: str = ""
    task_token: str = ""
    chat_id: str | None = None
    context: dict[str, str] | None = None
    token_kind: str = ""
    token_expires_at: float = 0
    files: dict[str, dict[str, Any]] = field(default_factory=dict)


_context: ContextVar[VaultContext | None] = ContextVar("file_vault_context", default=None)


def enabled() -> bool:
    return bool(os.environ.get("FILE_VAULT_URL", "").strip())


def set_context(*, chat_id=None, context_type=None, context_id=None):
    current = _context.get()
    if current is None:
        return
    if chat_id:
        current.chat_id = str(chat_id)
    if context_type and context_id is not None:
        current.context = {"type": str(context_type), "id": str(context_id)}


def set_bearer_token(token):
    """For browser WebSockets, whose API cannot set Authorization headers."""
    current = _context.get()
    if current is not None and token:
        if current.user_id or current.task_token:
            raise FileVaultError("Cannot replace delegated or task credentials")
        current.authorization = "Bearer " + token


def use_bearer_token(token):
    """Bind an already verified user token to the current task.

    In-process MCP sessions may outlive the request that opened them, so the
    context inherited from the middleware can belong to an older token.
    """
    if enabled() and token:
        _context.set(VaultContext(authorization="Bearer " + token))


def add_error_handler(app):
    """Answer an uncaught FileVaultError with its status instead of a bare 500."""
    from fastapi.responses import JSONResponse

    @app.exception_handler(FileVaultError)
    async def handle(_request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=exc.status_code)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _request(method, url, headers, data=None):
    try:
        with build_opener(_NoRedirect).open(
            Request(url, data=data, headers=headers, method=method),
            timeout=float(os.environ.get("FILE_VAULT_TIMEOUT", "60")),
        ) as response:
            body = response.read()
            return json.loads(body) if body else {}
    except HTTPError as exc:
        # Never include upstream response bodies, URLs or credentials in errors.
        rejected = exc.code in (401, 403) and "Authorization" in headers
        raise FileVaultError(f"File Vault {method} failed (HTTP {exc.code})",
                             exc.code if rejected else 502) from None
    except (URLError, OSError, ValueError):
        raise FileVaultError("File Vault unavailable or returned an invalid response") from None


def _credentials(current):
    mode = os.environ.get("FILE_VAULT_AUTH_MODE", "forward")
    if mode not in ("forward", "delegate"):
        raise FileVaultError("FILE_VAULT_AUTH_MODE must be forward or delegate")
    if mode == "delegate" and not current.user_id and not current.task_token:
        # Validate the user's access token with Keycloak before converting it
        # into privileged delegation. Decoding an unverified sub is insufficient.
        userinfo_url = os.environ.get("FILE_VAULT_USERINFO_URL", "")
        token_url = os.environ.get("FILE_VAULT_TOKEN_URL", "")
        client = os.environ.get("FILE_VAULT_CLIENT_ID", "")
        secret = os.environ.get("FILE_VAULT_CLIENT_SECRET", "")
        if not all((userinfo_url, token_url, client, secret)):
            raise FileVaultError("File Vault delegation settings are incomplete")
        user = _request("GET", userinfo_url, {"Authorization": current.authorization})
        subject = user.get("sub")
        if not isinstance(subject, str) or not subject:
            raise FileVaultError("Keycloak did not validate the user identity")
        service = _request("POST", token_url, {"Content-Type": "application/x-www-form-urlencoded"},
                           urlencode({"grant_type": "client_credentials", "client_id": client, "client_secret": secret}).encode())
        if not service.get("access_token"):
            raise FileVaultError("Keycloak did not return a service token")
        current.authorization = "Bearer " + service["access_token"]
        current.user_id = subject
        current.token_kind = "delegate"
        current.token_expires_at = time.monotonic() + max(0, int(service.get("expires_in", 60)) - 30)
    if current.token_kind and time.monotonic() >= current.token_expires_at:
        prefix = "FILE_VAULT_WORKER" if current.token_kind == "worker" else "FILE_VAULT"
        token = _request("POST", os.environ[prefix + "_TOKEN_URL"],
                         {"Content-Type": "application/x-www-form-urlencoded"},
                         urlencode({"grant_type": "client_credentials", "client_id": os.environ[prefix + "_CLIENT_ID"],
                                    "client_secret": os.environ[prefix + "_CLIENT_SECRET"]}).encode())
        if not token.get("access_token"):
            raise FileVaultError("Keycloak did not return a service token")
        current.authorization = "Bearer " + token["access_token"]
        current.token_expires_at = time.monotonic() + max(0, int(token.get("expires_in", 60)) - 30)
    headers = {"Authorization": current.authorization}
    if current.user_id:
        headers["X-User-Id"] = current.user_id
    if current.task_token:
        headers["X-Task-Token"] = current.task_token
    return headers


def publish_bytes(data: bytes, descriptor: dict[str, Any], *, key: str) -> dict[str, Any]:
    """Create metadata, PUT raw bytes, then return a durable authenticated reference.

    Caller runs this synchronous client in a worker thread. Same request/key/content
    is cached; deterministic Idempotency-Key also survives reconnects and restarts.
    No credentials or temporary capability URLs are included in the descriptor.
    """
    current = _context.get()
    if current is None or not current.authorization:
        raise FileVaultError("File Vault requires an authenticated request or task context", 401)
    if current.user_id and current.task_token:
        raise FileVaultError("X-User-Id and X-Task-Token are mutually exclusive")
    auth_headers = _credentials(current)
    base = os.environ.get("FILE_VAULT_URL", "").strip().rstrip("/")
    parts = urlsplit(base)
    if parts.scheme not in ("https", "http") or not parts.netloc or parts.username or parts.query or parts.fragment:
        raise FileVaultError("Invalid FILE_VAULT_URL")
    if len(data) > 100_000_000:
        raise FileVaultError("File exceeds the File Vault upload limit (100000000 bytes)")
    retention = os.environ.get("FILE_VAULT_RETENTION", "permanent")
    if retention not in ("permanent", "temporary"):
        raise FileVaultError("FILE_VAULT_RETENTION must be permanent or temporary")
    service = descriptor.get("source_service") or "service"
    metadata = {
        "name": descriptor.get("filename") or "result.bin",
        "media_type": descriptor.get("mime_type") or "application/octet-stream",
        "retention": retention,
        "folder": service,
        "tags": [service, str(descriptor.get("role") or "result")],
    }
    if retention == "temporary":
        try:
            metadata["ttl_seconds"] = int(os.environ.get("FILE_VAULT_TTL_SECONDS", "86400"))
        except ValueError:
            raise FileVaultError("Invalid FILE_VAULT_TTL_SECONDS") from None
        if not 1 <= metadata["ttl_seconds"] <= 2592000:
            raise FileVaultError("FILE_VAULT_TTL_SECONDS must be between 1 and 2592000")
    if not current.task_token:
        metadata["placement"] = "in_chat" if current.chat_id else "out_chat"
        if current.chat_id:
            metadata["chat_id"] = current.chat_id
        if current.context:
            metadata["context"] = current.context
    # Placement, content and retention select the artefact. The Vault itself scopes
    # keys by owner and creator, so the (rotating) user JWT must not be part of it.
    identity = current.user_id or current.task_token
    material = json.dumps([service, key, identity, current.task_token, metadata], sort_keys=True).encode()
    idem = hashlib.sha256(material + hashlib.sha256(data).digest()).hexdigest()
    if idem in current.files:
        return {**descriptor, **current.files[idem]}
    headers = {**auth_headers, "Content-Type": "application/json", "Idempotency-Key": idem}
    record = _request("POST", f"{base}/v1/files", headers, json.dumps(metadata, ensure_ascii=False).encode())
    file_id = record.get("id")
    if not isinstance(file_id, str) or not re.fullmatch(r"[0-9a-f]{32}", file_id):
        raise FileVaultError("File Vault returned an invalid file id")
    if record.get("state") != "ready":
        uploaded = _request("PUT", f"{base}/v1/files/{file_id}/content",
                            {**headers, "Content-Type": metadata["media_type"]}, data)
        if uploaded.get("state") != "ready":
            raise FileVaultError("File Vault upload is not ready")
    result = file_reference(file_id, descriptor, size_bytes=len(data), retention=retention)
    current.files[idem] = {k: v for k, v in result.items() if k not in descriptor or descriptor[k] != v}
    return result


def file_reference(file_id, descriptor, **metadata):
    public_base = os.environ.get("FILE_VAULT_PUBLIC_URL", "/file-vault").rstrip("/")
    url = f"{public_base}/v1/files/{file_id}"
    result = {
        "file_id": file_id, "storage_service": "idu-file-vault",
        "url": f"{url}/content", "download_url": f"{url}/content",
        "metadata_url": url, **metadata,
    }
    return {**descriptor, **result}


def publish_json(payload, descriptor, *, key):
    return publish_bytes(json.dumps(payload, ensure_ascii=False).encode(), descriptor, key=key)


def create_task_grant():
    """Issue a scoped output grant before queueing; never queue the user JWT."""
    current = _context.get()
    client = os.environ.get("FILE_VAULT_WORKER_CLIENT_ID", "")
    if current is None or not current.authorization or not client or current.task_token:
        raise FileVaultError("File Vault task requires owner credentials and FILE_VAULT_WORKER_CLIENT_ID")
    outputs = {"placement": "in_chat" if current.chat_id else "out_chat"}
    if current.chat_id:
        outputs["chat_id"] = current.chat_id
    if current.context:
        outputs["context"] = current.context
    headers = {**_credentials(current), "Content-Type": "application/json"}
    return _request("POST", os.environ["FILE_VAULT_URL"].rstrip("/") + "/v1/tasks", headers,
                    json.dumps({"client_id": client, "inputs": [], "outputs": outputs}).encode())


def attach_to_chat(file_id, chat_id):
    current = _context.get()
    if current is None or not current.authorization:
        raise FileVaultError("File Vault attachment requires authentication", 401)
    return _request("POST", os.environ["FILE_VAULT_URL"].rstrip("/") + f"/v1/files/{file_id}/attachment",
                    {**_credentials(current), "Content-Type": "application/json"},
                    json.dumps({"chat_id": str(chat_id)}).encode())


@contextmanager
def worker_context(grant):
    """Use a worker service token plus the task capability, then revoke the grant."""
    if not enabled():
        yield
        return
    if not grant or not grant.get("id") or not grant.get("token"):
        raise FileVaultError("File Vault task grant is missing")
    token_url = os.environ.get("FILE_VAULT_WORKER_TOKEN_URL", "")
    client = os.environ.get("FILE_VAULT_WORKER_CLIENT_ID", "")
    secret = os.environ.get("FILE_VAULT_WORKER_CLIENT_SECRET", "")
    if not token_url or not client or not secret:
        raise FileVaultError("File Vault worker Keycloak credentials are incomplete")
    token = _request("POST", token_url, {"Content-Type": "application/x-www-form-urlencoded"},
                     urlencode({"grant_type": "client_credentials", "client_id": client, "client_secret": secret}).encode())
    if not token.get("access_token"):
        raise FileVaultError("Keycloak did not return a worker token")
    current = VaultContext(authorization="Bearer " + token["access_token"], task_token=grant["token"],
                           token_kind="worker", token_expires_at=time.monotonic() + max(0, int(token.get("expires_in", 60)) - 30))
    reset = _context.set(current)
    try:
        yield
    finally:
        try:
            _request("POST", os.environ["FILE_VAULT_URL"].rstrip("/") + f"/v1/tasks/{grant['id']}/finish",
                     _credentials(current))
        except FileVaultError:
            # Published files survive task expiry; a failed revocation is bounded
            # by the Vault's 24h grant expiry and must not discard a ready result.
            import logging
            logging.getLogger(__name__).warning("File Vault task revocation failed")
        finally:
            _context.reset(reset)


def read_content(file_id):
    """Read using the current caller's credentials, including on cache hits."""
    if not re.fullmatch(r"[0-9a-f]{32}", file_id):
        raise FileVaultError("Invalid File Vault file id")
    current = _context.get()
    if current is None or not current.authorization:
        raise FileVaultError("File Vault read requires authentication", 401)
    if current.user_id and current.task_token:
        raise FileVaultError("X-User-Id and X-Task-Token are mutually exclusive")
    headers = _credentials(current)
    url = os.environ["FILE_VAULT_URL"].rstrip("/") + f"/v1/files/{file_id}/content"
    try:
        with build_opener(_NoRedirect).open(Request(url, headers=headers),
                timeout=float(os.environ.get("FILE_VAULT_TIMEOUT", "60"))) as response:
            return response.read()
    except HTTPError as exc:
        raise FileVaultError("File Vault content is unavailable to this caller",
                             exc.code if exc.code in (401, 403, 404) else 502) from None
    except (URLError, OSError):
        raise FileVaultError("File Vault is unavailable") from None


class FileVaultContextMiddleware:
    """Pure ASGI: preserves streaming, disconnect handling and task-local identity.

    Forward incoming credentials unchanged. File Vault validates audience, role,
    owner delegation and task grants. Never derive a privileged X-User-Id from an
    unverified JWT or substitute service credentials for arbitrary caller input.
    """
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket") or not enabled():
            return await self.app(scope, receive, send)
        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        current = VaultContext(
            authorization=headers.get("authorization", ""),
            user_id=headers.get("x-user-id", ""), task_token=headers.get("x-task-token", ""),
        )
        match = re.search(r"/(scenarios|projects)/(\d+)(?:/|$)", scope.get("path", ""))
        if match:
            current.context = {"type": "scenario" if match[1] == "scenarios" else "project", "id": match[2]}
        token = _context.set(current)
        try:
            await self.app(scope, receive, send)
        finally:
            _context.reset(token)


def vault_stream(function):
    """Update placement when a stream creates a chat; suppress legacy inline files.

    Actual uploads happen in the producers before file descriptors are emitted and
    persisted. With Vault enabled no GeoJSON event is allowed as a storage fallback.
    """
    from functools import wraps
    import inspect

    @wraps(function)
    async def wrapped(*args, **kwargs):
        arguments = inspect.signature(function).bind(*args, **kwargs).arguments
        params = arguments.get("params") or arguments.get("turn")
        set_context(chat_id=arguments.get("chat_id") or getattr(params, "chat_id", None),
                    context_type="scenario", context_id=arguments.get("scenario_id"))
        pending_result = None
        expected_slots = set()
        result_files = {}
        async for event in function(*args, **kwargs):
            if enabled():
                set_context(chat_id=event.get("chat_id"))
                if event.get("type") == "chat_created":
                    set_context(chat_id=(event.get("content") or {}).get("chat_id"))
                if event.get("type") in ("zones", "roads", "result", "geojson"):
                    # BuildPlanner already emits a descriptor as content.
                    content = event.get("content")
                    if not isinstance(content, dict) or not content.get("file_id"):
                        if event.get("type") == "result":
                            expected_slots = {k for k, v in event.items() if isinstance(v, dict) and v.get("type") == "FeatureCollection"}
                            pending_result = {k: v for k, v in event.items() if k != "content" and k not in expected_slots}
                        continue
                if event.get("type") == "file" and pending_result:
                    descriptor = event.get("content") or event
                    name = descriptor.get("name")
                    if descriptor.get("file_id"):
                        if expected_slots and name in expected_slots:
                            result_files[name] = {k: v for k, v in descriptor.items() if k != "type"}
                        elif not expected_slots and name == "buildings":
                            result_files["content"] = {k: v for k, v in descriptor.items() if k != "type"}
                if pending_result and (result_files and (not expected_slots or expected_slots <= result_files.keys()) or event.get("type") == "done"):
                    if result_files:
                        yield {**pending_result, **result_files}
                    pending_result = None
                if event.get("type") == "done" and "territory" in event:
                    event = {**event, "territory": None}
            yield event
    return wrapped


def vault_response(service):
    """Store generated REST GeoJSON files and return authenticated references."""
    from functools import wraps
    import inspect

    def decorate(function):
        @wraps(function)
        async def wrapped(*args, **kwargs):
            result = await function(*args, **kwargs)
            if not enabled():
                return result
            from fastapi import HTTPException
            from fastapi.encoders import jsonable_encoder
            from fastapi.responses import JSONResponse
            arguments = inspect.signature(function).bind(*args, **kwargs).arguments
            params = arguments.get("params") or arguments.get("payload")
            scenario = arguments.get("scenario_id") or getattr(params, "scenario_id", None)
            project = arguments.get("project_id") or getattr(params, "project_id", None)
            set_context(context_type="scenario" if scenario is not None else "project",
                        context_id=scenario if scenario is not None else project)
            from uuid import uuid4
            result_id = uuid4().hex

            def convert(value, path="result"):
                if isinstance(value, dict):
                    if value.get("type") == "FeatureCollection":
                        return publish_json(value, {
                            "name": path, "filename": path.replace(".", "_") + ".geojson",
                            "mime_type": "application/geo+json", "source_service": service, "role": "result",
                        }, key=f"{result_id}/{path}")
                    return {k: convert(v, f"{path}.{k}") for k, v in value.items()}
                if isinstance(value, list):
                    return [convert(v, f"{path}.{i}") for i, v in enumerate(value)]
                return value
            try:
                payload = await asyncio.to_thread(convert, jsonable_encoder(result))
            except FileVaultError as exc:
                raise HTTPException(exc.status_code, str(exc)) from None
            return JSONResponse(payload)
        # FastAPI resolves annotations against the wrapper's module globals.
        wrapped.__signature__ = inspect.signature(function, eval_str=True)
        return wrapped
    return decorate


async def resolve_result(payload):
    """Materialise Vault references for the next computational pipeline stage."""
    def convert(value):
        if isinstance(value, dict):
            if value.get("storage_service") == "idu-file-vault" and value.get("file_id"):
                return json.loads(read_content(value["file_id"]))
            return {k: convert(v) for k, v in value.items()}
        if isinstance(value, list):
            return [convert(v) for v in value]
        return value
    return await asyncio.to_thread(convert, payload)
