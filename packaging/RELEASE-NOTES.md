# TidyWipe Server Agent @VERSION@

Built @DATE@ from commit @COMMIT@.

## What it is

An optional, self-hosted, open-source (Apache-2.0) agent: a single static binary (`tidywipe`, Linux amd64 and
arm64). It monitors a Linux server, finds safe cleanup candidates and, if you allow it, cleans predefined
categories. **It makes no outbound connections**: no telemetry, registration, license or update checks.

## Changes in 1.2

1.2 includes the 1.1 changes; 1.1 was only built as a test build and never published. Full list: CHANGELOG.md.

- **New (off by default):** safe log rotation, `remote_cleanup.allow_log_rotation` and the `cleanup.service_logs`
  settings: journald rotate and vacuum, nginx rename + `SIGUSR1` + gzip after nginx closed the file, and removal or
  compression of inactive PostgreSQL logging-collector files. Open logs are never deleted or truncated and no service
  is stopped or restarted.
- **New:** `tidywipe config get|set|restore|backups` (root only, never through the local API): changes only the
  selected values, validates, backs up, writes atomically, restarts with a health check and rolls back on failure.
  Used by the TidyWipe desktop's Agent settings over SSH with sudo.
- **New (off by default):** manual selection of review items, `remote_cleanup.allow_manual_selection`: a paired
  client may name candidate ids of a stored scan, with typed confirmations for review and high-risk items; every file
  is re-verified and paths are never accepted.
- **New:** `agent install --enable-local-api` and `--enable-local-api-in-config` (also in `install.sh`).
- **Changed:** release builds need Go 1.27.5 or newer.
- **Fixed:** the helper's sandbox now follows `allowed_categories` after a change; a race creating the local API
  identity right after installation; re-pairing an already paired client; remote jobs that stayed queued when systemd
  refused to start the helper.

## Install

```sh
tar xzf tidywipe-agent-@VERSION@-linux.tar.gz && cd @VERSION@
sha256sum -c SHA256SUMS
sudo ./install.sh --dry-run && sudo ./install.sh
tidywipe status
```

See README.md and docs/INSTALL.md in this archive.

## Status and limitations

- Tested with unit, integration and race-detector tests; `govulncheck` found no known vulnerabilities in the
  release binaries. Log rotation was tested against real nginx, PostgreSQL 16 and journald in a disposable container.
  An upgrade from a 1.1.0 test build kept the configuration byte for byte and left log rotation off (container). The
  installer dry run and the CLI are tested in containers (Debian 12, Ubuntu 24.04, AlmaLinux 9) by CI.
- This release has not yet been installed as a systemd service on a full virtual machine, and it is not tested on
  arm64 hardware (cross-compiled only).
- Without root, deletion is refused, because open files of other users' processes can't be checked.
- Release archives are not signed yet; verify the checksums and rebuild reproducibly (docs/BUILD.md).
