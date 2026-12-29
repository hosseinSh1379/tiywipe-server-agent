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
| `POST /v1/cleanup/run` (manual selection, 1.1.0) | `{"scan_id":"…","categories":["logs"],"confirm":"delete","items":["<candidate id>",…],"confirm_review":"delete-reviewed","confirm_high_risk":"delete-high-risk"}` | `202 {"job_id"}` |
| `POST /v1/cleanup/rotate-logs/preview` (1.1.0) | `{}` | `202 {"job_id"}`; the result has `"rotation"`: services, actions, risks, estimate, disk usage |
| `POST /v1/cleanup/rotate-logs` (1.1.0) | `{"preview_id":"<job id of a preview>","confirm":"rotate-logs"}` | `202 {"job_id"}`; the result has `"rotation_run"`: outcomes, reclaimed bytes, disk usage before and after, services still running |
| `GET /v1/jobs/{id}` | | `{"state":"running","progress":{…}}` or `{"state":"completed"/"failed"/"cancelled","result":{…}}` |
| `POST /v1/jobs/{id}/cancel` | `{}` | `202 {"job_id"}` |

- A scan result lists every candidate with its path, category, classification, reason, size and protection flags.
  A run deletes only the `SAFE_TO_CLEAN` items of that stored plan for the selected categories. It re-validates each
  file first.
- With `items` (needs `remote_cleanup.allow_manual_selection: true`), a run deletes exactly those candidates of the
  stored plan and nothing else. Each id is 12 lowercase hex characters, at most 200 per request. `SAFE_TO_CLEAN`
  items need nothing more. `REVIEW_REQUIRED` items marked `manually_selectable` in the scan need
  `confirm_review`. Items with `"risk":"high"` also need `confirm_high_risk`. Unknown ids and items of categories
  that aren't selected are skipped and listed in the outcome. Every file is re-verified like a safe item.
- The plan must be fresher than `max_scan_age_minutes`, and it can be used once.
- Only one job runs at a time; a second gets `409 job_running`.
- Only jobs submitted by the running agent can be queried; any other id gets `404 unknown_job`.

| Error | Meaning |
|---|---|
| `403 cleanup_disabled` | `remote_cleanup.enabled` is false (the default) |
| `503 helper_not_installed` | the helper's spool is missing |
| `400 confirmation_required` | `confirm` is not `"delete"` |
| `403 category_not_allowed` | a category is not in `allowed_categories` |
| `400 invalid_request` | malformed scan id, category list or item ids |
| `400 confirmation_required` (manual) | `confirm_review` or `confirm_high_risk` is not the exact word |
| `403 manual_selection_disabled` | `items` or a review confirmation was sent but `allow_manual_selection` is false |
| `403 log_rotation_disabled` | a rotate-logs request was sent but `remote_cleanup.allow_log_rotation` is false |

### Safely rotate and clean logs (1.1.0)

With `remote_cleanup.allow_log_rotation: true`, a client can reclaim space held by logs that running services keep
open. An open log is never deleted or truncated, and no service is stopped, suspended, killed or restarted:

- **journald** (needs `journal` in `allowed_categories`): `journalctl --rotate`, then `journalctl --vacuum-time/--vacuum-size`
  with `cleanup.journal`'s limits. journald archives its active files itself and removes archived files only.
- **nginx** (`cleanup.service_logs.nginx_directories`): an active `*.log` of at least `min_rotate_mb` is renamed in
  place, the master process from `/run/nginx.pid` (checked to be `nginx: master process`) gets `SIGUSR1` through a pidfd,
  and once a write lease proves nginx closed the renamed file it is gzipped (read back and verified) and the uncompressed
  copy removed. If nginx doesn't reopen within 15 seconds the file is renamed back.
- **PostgreSQL** (logging collector only, `cleanup.service_logs.postgresql_directories`): files that `current_logfiles`
  doesn't name and nobody has open are deleted when older than `retention_days`, compressed otherwise. The active log,
  the data directory and WAL are never touched. PostgreSQL isn't signalled; to rotate its active log, run
  `SELECT pg_rotate_logfile();` as the superuser. A stderr-only setup (no collector) and anything under a protected
  location (such as `/var/lib/postgresql`) are reported as unsupported.

The preview is read-only and stored by the helper (fresher than `max_scan_age_minutes`, used once). The rotation
re-plans from scratch and performs only the preview's actions that are still unchanged. Every step is written to the
history.

The request contains no field for a path, a pattern or a command, and none can be added through the API. Item ids
only refer to entries of the scan the helper itself stored.

## Example (curl through an SSH tunnel)

```sh
ssh -N -L 17443:127.0.0.1:7443 admin@server &
# server.pem: the agent's certificate, after you have compared its fingerprint with `sudo tidywipe api fingerprint`
curl --cacert server.pem --resolve localhost:17443:127.0.0.1 --cert desktop.crt --key desktop.key \
     https://localhost:17443/v1/info
```
