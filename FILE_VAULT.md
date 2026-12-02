# File Vault

При заданном `FILE_VAULT_URL` все сгенерированные файлы (GeoJSON-слои, GLB, отчёты)
загружаются в [idu-file-vault](https://gitlab.actcognitive.org/idu/services/idu-file-vault),
а клиент получает ссылку. Пустой `FILE_VAULT_URL` — прежнее поведение.
Отказ File Vault не приводит к выдаче файла в ответе.

## Контракт для фронтенда

Вместо содержимого файла приходит объект:

```json
{
  "file_id": "32 hex",
  "storage_service": "idu-file-vault",
  "url": "/file-vault/v1/files/{file_id}/content",
  "download_url": "/file-vault/v1/files/{file_id}/content",
  "metadata_url": "/file-vault/v1/files/{file_id}",
  "filename": "zones.geojson",
  "mime_type": "application/geo+json",
  "size_bytes": 1234,
  "retention": "permanent"
}
```

- REST: ссылка стоит на месте каждого `FeatureCollection` (или всего тела, если телом была коллекция).
- SSE: слои приходят событиями `file`; `zones`, `roads`, `result` не содержат GeoJSON.
- `url` берётся от адреса Gateway, а не от `source_service`, и требует
  `Authorization: Bearer <token>`: прямой `<a href>` без заголовка вернёт 401.
- В историю ChatStorage попадают `file_id`, `storage_service`, `metadata_url`, `retention`.
- 401/403 — токен без аудитории или роли File Vault; 502 — сбой хранилища.
- WebSocket Facades-3D: токен передаётся полем `access_token` первого сообщения,
  вместо бинарных кадров приходят `{"type":"file",…}` и `{"type":"completed"}`.
- PZZ: `GET /files/{slot}/{external_id}` для результатов вместо байтов возвращает ссылку и требует токен.

## Переменные окружения

| Переменная | По умолчанию | Значение |
|---|---|---|
| `FILE_VAULT_URL` | пусто (выключено) | В кластере `http://idu-file-vault:8080` |
| `FILE_VAULT_PUBLIC_URL` | `/file-vault` | Префикс ссылок для браузера |
| `FILE_VAULT_AUTH_MODE` | `forward` | `forward` — токен пользователя; `delegate` — сервисный токен + `X-User-Id` |
| `FILE_VAULT_USERINFO_URL`, `FILE_VAULT_TOKEN_URL`, `FILE_VAULT_CLIENT_ID`, `FILE_VAULT_CLIENT_SECRET` | — | Обязательны для `delegate` |
| `FILE_VAULT_RETENTION` | `permanent` | `permanent` или `temporary` |
| `FILE_VAULT_TTL_SECONDS` | `86400` | Для `temporary`, до 2592000 |
| `FILE_VAULT_TIMEOUT` | `60` | Таймаут запроса, с |
| `FILE_VAULT_WORKER_TOKEN_URL`, `FILE_VAULT_WORKER_CLIENT_ID`, `FILE_VAULT_WORKER_CLIENT_SECRET` | — | Только PzzCompareAPI: Celery-воркер. `CLIENT_ID` нужен и API |

Секреты хранятся в Vault, не в репозитории.

## Keycloak

1. Клиент `idu-file-vault` (аудитория) с клиентскими ролями `user:urban`, `worker:urban`, `delegate-user:urban`.
2. Пользователям — роль `user:urban`.
3. Клиенту фронтенда — Audience mapper `idu-file-vault` и role scope mapping, чтобы в access token
   были `aud: idu-file-vault` и `resource_access.idu-file-vault.roles`.
4. `delegate`: отдельный confidential-клиент бэкенда с service account и ролью `delegate-user:urban`
   (и той же аудиторией). Роль позволяет действовать за любого пользователя — только доверенным бэкендам.
   Токен пользователя предварительно проверяется через userinfo.
5. PzzCompareAPI: confidential-клиент воркера с service account, ролью `worker:urban` и аудиторией;
   его `azp` обязан совпадать с `FILE_VAULT_WORKER_CLIENT_ID`. JWT пользователя в очередь не попадает,
   воркер получает ограниченный грант задачи (24 ч).

## Ограничения

- Максимум 100 000 000 байт на файл.
- BuildPlanner получает результаты GenPlanner и GenBuilder тоже через File Vault, поэтому промежуточные
  слои остаются отдельными файлами пользователя рядом с итоговыми.
- Задача PZZ, прождавшая в очереди больше 24 ч, завершится ошибкой: грант истёк.
- BuildPlanner, GenPlanner и genbuilder_api включаются одновременно: BuildPlanner без `FILE_VAULT_URL`
  не сможет прочитать ссылки соседей. PzzCompareAPI и Facades-3D включаются независимо.
