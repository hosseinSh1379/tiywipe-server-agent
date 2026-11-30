# Local API (v1)

An optional HTTPS API for the server owner's TidyWipe desktop (or any client you write). It is off by default
(`local_api.enabled: false`).

## Transport and authentication

- TLS 1.3 only, with mutual authentication. There is no CA. Each side pins the SHA-256 fingerprint of the other
  side's DER-encoded certificate, written as 64 lowercase hex characters and shown as `sha256:…`.
- **Server identity.** It is generated on first use: ECDSA P-256, self-signed, valid for 10 years, with SAN
  `127.0.0.1`, `::1` and `localhost`. It is stored in the state directory as `api-server.key` and `api-server.crt`
  (both 0600). Show it with `sudo tidywipe api fingerprint`.
- **Client identity.** The client generates its own key and self-signed certificate. Only its fingerprint is
  registered: `sudo tidywipe clients add --name NAME --fingerprint sha256:…`.
- The list of paired clients is `local_api.clients_file`, `/etc/tidywipe-agent/api-clients.json` by default.
  It is root-owned with mode 0640 (group `tidywipe-agent`). If the file is writable by group or others, every client
  is refused.
- A client certificate that is not paired, is expired or not yet valid, or is missing fails during the handshake.
  The pairing is checked again on every request, so `clients remove` takes effect at once.
- The listen address must be a literal IP. The default is `127.0.0.1:7443`. Non-loopback addresses need
  `allow_non_loopback: true`. The intended path is an SSH local forward:
  `ssh -L 17443:127.0.0.1:7443 user@server`.

## Conventions

- All responses are JSON and carry `Cache-Control: no-store`.
- Errors look like `{"error":"<code>"}` and use the HTTP status codes below.
- Request bodies are at most 4 KiB, are strict JSON (unknown fields are rejected), and an empty body means `{}`.
- Requests with an `Origin` header get `403 browser_requests_refused`. There is no CORS.
- Rate limit: 10 requests per second, with bursts up to 30, shared by all clients. Exceeding it gives
  `429 rate_limited`.
- Only one expensive analysis (`/v1/disk`, `/v1/logs`, `/v1/updates`) runs at a time. A second one gets `429 busy`.
- Versioning: the major version is in the path. Fields may be added within v1; they are never renamed or removed.

## Read-only endpoints

These run in the unprivileged service and change nothing.

| Method and path | Response |
|---|---|
| `GET /v1/info` | `api_version`, `agent_version`, `server_fingerprint`, `cleanup` (see `GET /v1/cleanup`) |
| `GET /v1/status` | `snapshot` (host, CPU, memory, filesystems, network, services), `health`, `findings[]`, `agent` (service status) |
| `GET /v1/metrics?limit=N` | `samples[]`, oldest first; N is 1–20160, default 1440 |
| `GET /v1/disk?path=/var&top=20` | largest directories and files under `path` (names and sizes only). `path` must be absolute and clean, and not under `/proc`, `/sys` or `/dev`. `top` is 1–200 |
| `GET /v1/logs` | log volume, rotation status and journal size (log contents are never read) |
| `GET /v1/updates` | pending package updates and whether a reboot is required (never installs anything) |
| `GET /v1/history?limit=N` | the newest cleanup runs from the local audit history; N is 1–200, default 20 |

The service runs as `tidywipe-agent`. Directories that user cannot read are not counted, which is expected.

## Cleanup endpoints

These go through the root helper, and they are disabled unless the server owner opted in. All of the following must
be true:

1. `local_api.enabled: true`
2. `remote_cleanup.enabled: true`, with `cleanup.enabled: true`
3. The categories are listed in `remote_cleanup.allowed_categories`. An empty list means scan-only.
4. The helper is installed with `sudo tidywipe agent install --enable-remote-cleanup`.

| Method and path | Body | Response |
|---|---|---|
| `GET /v1/cleanup` | | `{"enabled","helper_installed","allowed_categories","max_scan_age_minutes"}` |
| `POST /v1/cleanup/scan` | `{}` | `202 {"job_id"}` |
| `POST /v1/cleanup/run` | `{"scan_id":"<job id of a scan>","categories":["logs"],"confirm":"delete"}` | `202 {"job_id"}` |
| `GET /v1/jobs/{id}` | | `{"state":"running","progress":{…}}` or `{"state":"completed"/"failed"/"cancelled","result":{…}}` |
| `POST /v1/jobs/{id}/cancel` | `{}` | `202 {"job_id"}` |

- A scan result lists every candidate with its path, category, classification, reason, size and protection flags.
  A run deletes only the `SAFE_TO_CLEAN` items of that stored plan for the selected categories. It re-validates each
  file first.
- The plan must be fresher than `max_scan_age_minutes`, and it can be used once.
- Only one job runs at a time; a second gets `409 job_running`.
- Only jobs submitted by the running agent can be queried; any other id gets `404 unknown_job`.

| Error | Meaning |
|---|---|
| `403 cleanup_disabled` | `remote_cleanup.enabled` is false (the default) |
| `503 helper_not_installed` | the helper's spool is missing |
| `400 confirmation_required` | `confirm` is not `"delete"` |
| `403 category_not_allowed` | a category is not in `allowed_categories` |
| `400 invalid_request` | malformed scan id or category list |

The request contains no field for a path, a pattern or a command, and none can be added through the API.

## Example (curl through an SSH tunnel)

```sh
ssh -N -L 17443:127.0.0.1:7443 admin@server &
# server.pem: the agent's certificate, after you have compared its fingerprint with `sudo tidywipe api fingerprint`
curl --cacert server.pem --resolve localhost:17443:127.0.0.1 --cert desktop.crt --key desktop.key \
     https://localhost:17443/v1/info
```
