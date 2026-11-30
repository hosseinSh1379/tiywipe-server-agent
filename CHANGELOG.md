# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
