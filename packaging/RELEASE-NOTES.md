# TidyWipe Server Agent @VERSION@

Built @DATE@ from commit @COMMIT@.

## What it is

An optional, self-hosted, open-source (Apache-2.0) agent: a single static binary (`tidywipe`, Linux amd64 and
arm64). It monitors a Linux server, finds safe cleanup candidates and, if you allow it, cleans predefined
categories. **It makes no outbound connections**: no telemetry, registration, license or update checks.

## Changes in 1.0

- **Removed:** reporting to the TidyWipe backend (`tidywipe connect` / `disconnect`, heartbeats, the report buffer,
  remote policy, remote job polling). The old configuration keys `api`, `reporting`, `agent.accept_remote_policy`
  and `remote_cleanup.poll_interval_seconds` are ignored. An old `/var/lib/tidywipe-agent/credential` file is no
  longer read; delete it.
- **New (off by default):** the local API for the owner's TidyWipe desktop:
  - Mutual TLS 1.3 with pinned self-signed certificates.
  - Loopback only, reached through an SSH port forward.
  - Pairing with `tidywipe api fingerprint` and `tidywipe clients add|list|remove`.
  - Read-only monitoring, analysis and history endpoints.
  - Cleanup through the existing root helper, only with `remote_cleanup.enabled`.
- **New:** systemd confines the service to loopback (`IPAddressDeny=any`, `IPAddressAllow=localhost`).
- **New:** a network-isolation test fails the build if outbound network code or a TidyWipe host appears in the
  source.
- Unchanged: monitoring, the scan, local cleanup rules, the root helper's safety checks and the cleanup timer.

## Install

```sh
tar xzf tidywipe-agent-@VERSION@-linux.tar.gz && cd @VERSION@
sha256sum -c SHA256SUMS
sudo ./install.sh --dry-run && sudo ./install.sh
tidywipe status
```

See README.md and docs/INSTALL.md in this archive.

## Status and limitations

- Tested with unit, integration and race-detector tests; installed as a systemd service on Ubuntu 24.04 (local
  API with mutual TLS, pairing, cleanup, upgrade, purge); installer and CLI on Debian 12, Ubuntu 22.04,
  AlmaLinux 9 and Fedora 41 (containers, amd64). Not tested on arm64 hardware (cross-compiled only).
- Without root, deletion is refused, because open files of other users' processes can't be checked.
- Release archives are not signed yet; verify the checksums and rebuild reproducibly (docs/BUILD.md).
