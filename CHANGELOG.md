# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [1.2.0] - 2026-12-28

Includes everything listed under 1.1.0, which was only ever built as a test build (2026-12-25) and never published.
The 1.1.0 test builds don't contain the changes below.

### Added
- "Safely rotate and clean logs" (off by default, `remote_cleanup.allow_log_rotation`): `POST /v1/cleanup/rotate-logs/preview`
  and `POST /v1/cleanup/rotate-logs` (helper operations `rotate_preview` and `rotate`). journald rotate and vacuum,
  nginx rename + `SIGUSR1` (through a pidfd) + gzip after nginx closed the file, and removal or compression of
  inactive PostgreSQL logging-collector files. Open logs are never deleted or truncated and no service is stopped or
  restarted. New `cleanup.service_logs` settings. Tested against real nginx, PostgreSQL 16 and journald in a
  disposable container (test/rotation/run.sh).

### Fixed
- `config get` and `config set` now list and change `remote_cleanup.allow_log_rotation` and the five
  `cleanup.service_logs` settings; `config set remote_cleanup.allow_log_rotation=true` was refused with "not a setting
  that can be changed". Turning it on regenerates the helper's sandbox (the approved service log directories become
  writable); an upgrade leaves it off.

## [1.1.0] (test builds only, never published; released as part of 1.2.0)

### Added
- `config get`, `config set`, `config restore` and `config backups`: safe management of the configuration by root,
  used by the TidyWipe desktop (over SSH with sudo) to show and change the agent's settings. Only the selected values
  change (comments and other settings stay); every change is locked, checked against the SHA-256 the caller read,
  validated, backed up, written atomically, followed by a restart and health check, and rolled back automatically on
  failure. Installed helper and timer units are regenerated when their sandbox depends on a changed setting. Never
  available through the local API. See docs/CLI.md.
- Manual selection of review items (off by default): with `remote_cleanup.allow_manual_selection: true`, a paired
  client may name individual candidate ids of a stored scan in `POST /v1/cleanup/run` (`"items"`, at most 200).
  - `SAFE_TO_CLEAN` items may be named without extra confirmation. `REVIEW_REQUIRED` files the scan marked
    `manually_selectable` also need `"confirm_review":"delete-reviewed"`. High-risk items (recent security logs) also
    need `"confirm_high_risk":"delete-high-risk"`.
  - The helper resolves ids against its own stored scan, checks its own configuration again and re-verifies every file
    exactly as for safe items (descriptor-based unlink, no symlinks, same inode, size and time, single link, write
    lease). Ids outside the scan or in categories that weren't selected are skipped and reported; paths are never
    accepted.
  - With manual selection on, scans also list recent rotated logs, recent temporary files and recent crash data as
    review items with a risk level (`caution` or `high`); they are never safe and never cleaned by category.
  - Scan results report `manually_selectable` and `risk` per candidate, and `GET /v1/cleanup` reports
    `manual_selection`.
- `agent install --enable-local-api` (and `install.sh --enable-local-api`) turns on the loopback-only local API in a
  newly written configuration. An existing configuration is never changed. This is used by the TidyWipe desktop when
  it installs the agent over SSH.
- `agent install --enable-local-api-in-config` (and `install.sh --enable-local-api-in-config`) turns the local API on
  in an existing configuration, for an update or repair of an agent whose local API is off.
  - Only the text of `local_api.enabled` changes. Comments, order and every other setting stay as they are; a missing
    `local_api` section is appended.
  - The result is parsed again and must equal the old configuration apart from that value. The previous file is kept
    next to it as `config.yaml.bak-<time>`, with the same mode and owner.
  - When the file can't be edited safely (invalid, flow-style YAML, an unusual spelling of `false`), the installer
    refuses before it changes anything.
- `packaging/build-release.sh` marks a build from uncommitted changes as `<commit>-dirty.src-<id>` in `tidywipe version`, where `<id>` is the git tree id of the agent's source as built (so two builds of different uncommitted code never look alike), with the build time as its date.

### Changed
- Release builds need Go 1.27.5 or newer: `packaging/build-release.sh` refuses an older toolchain. The binaries
  include Go's TLS, HTTP and x509 code, and an earlier 1.1.0 test build made with Go 1.25.14 carried ten known
  standard-library vulnerabilities that its code reaches (`govulncheck`), all fixed in current Go.

### Fixed
- The remote cleanup helper's sandbox is derived from `remote_cleanup.allowed_categories` at installation. A category
  allowed later stayed read-only (deletions failed with `read-only file system`), and a removed one stayed writable.
  The helper now refuses to run, with a message naming the fix, when its installed unit doesn't match the
  configuration, and reinstalling (including the desktop's Repair and Update) always regenerates an installed helper's
  units.
- `sudo tidywipe api fingerprint` run right after installation could race the starting service while both created the
  local API identity, and fail with `open …/api-server.key: file exists`. The pair is now written under temporary
  names and linked into place; whoever loses the race uses the winner's pair.
- `tidywipe clients add` for an already paired certificate reports `already paired as …` instead of a name clash, so a
  repair or update from the desktop no longer fails at pairing.
- Several remote jobs in quick succession hit systemd's default start limit for `tidywipe-helper.service`; later
  requests then stayed queued and their jobs reported `running` indefinitely. The helper unit allows 60 starts a
  minute, and a request the helper hasn't picked up within 2 minutes is withdrawn and its job reported `failed` (the
  helper claims a request by renaming it, so a withdrawn request can never run).

## [1.0.0] — 2026-11-30

First public release as a standalone open-source project.

### Removed
- Reporting to the TidyWipe backend (agent 0.x): `tidywipe connect` / `disconnect`, heartbeats, the report buffer,
  remote policy and remote job polling. **The agent makes no outbound connections.** The old configuration keys
  `api`, `reporting`, `agent.accept_remote_policy` and `remote_cleanup.poll_interval_seconds` are ignored and listed
  as deprecated by `tidywipe config show`.

### Added
- Optional local API (off by default) for the owner's TidyWipe desktop or other clients:
  - mutual TLS 1.3 with pinned self-signed certificates; no CA, passwords or tokens;
  - loopback only, reached through an SSH port forward;
  - pairing with `tidywipe api fingerprint` and `tidywipe clients add|list|remove`;
  - read-only monitoring, analysis and history endpoints;
  - remote scan and cleanup through the root helper, only with `remote_cleanup.enabled` and an explicit
    `"confirm":"delete"`.
- systemd confines the monitoring service to loopback (`IPAddressDeny=any`, `IPAddressAllow=localhost`).
- A network-isolation test that fails if outbound network code is added to the source.
- `examples/` with the commented configuration and every systemd unit, generated from the binary and checked in CI.
- Reproducible release archives: the build date is the commit date, and the archive has sorted entries with fixed
  times.
- Documentation: configuration reference, CLI reference and troubleshooting guide.
- GitHub Actions: tests on the minimum and current Go, race detector, staticcheck, govulncheck, gitleaks,
  shellcheck, container installs on Debian 12, Ubuntu 24.04 and AlmaLinux 9, and tagged releases with checksums.

### Changed
- Go module path is now `github.com/hosseinSh1379/tiywipe-server-agent`. Requires Go 1.25 or newer to build.
- `golang.org/x/sys` updated to v0.44.0 (fixes GO-2026-5024, a Windows-only issue that didn't affect this Linux-only
  agent).

### Unchanged
- Monitoring, the scan and its classification, local cleanup rules, the root helper's checks (descriptor-based
  deletion without following symlinks, same-filesystem check, inode/size/mtime re-verification, write-lease
  open-file check) and the optional cleanup timer.

### Tested
- `go test`, `go test -race`, `go vet`, staticcheck and govulncheck on Linux amd64.
- Installed as a systemd service on Ubuntu 24.04: service start and confinement, local API with mutual TLS
  (unpaired client, missing certificate, TLS 1.2, browser `Origin` and path traversal all refused), pairing and
  unpairing, real cleanup (expired rotated logs deleted; active log, open file and planted symlink kept), graceful
  stop, upgrade with the configuration kept, and `uninstall --purge`.
- Archive verification, installer, CLI and cleanup preview on Debian 12, Ubuntu 22.04, Ubuntu 24.04, AlmaLinux 9 and
  Fedora 41 (containers, amd64).
- **Not tested:** arm64 hardware (cross-compiled only).

## 0.x

Versions 0.1.0–0.2.1 were distributed with the TidyWipe service and reported to its backend. They are superseded
by 1.0.0; see "Updating" in the README.

[Unreleased]: https://github.com/hosseinSh1379/tiywipe-server-agent/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/hosseinSh1379/tiywipe-server-agent/releases/tag/v1.0.0
