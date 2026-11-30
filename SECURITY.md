# Security

## Reporting a vulnerability

Please report vulnerabilities privately, not in a public issue.

Use GitHub's private vulnerability reporting:
**[Report a vulnerability](https://github.com/hosseinSh1379/tiywipe-server-agent/security/advisories/new)**
(Security tab → *Report a vulnerability*). Only the maintainers can see the report.

Include the agent version (`tidywipe version`), the distribution, and steps to reproduce. We aim to acknowledge
reports within 3 working days and to agree on a disclosure date with you.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |
| 0.x | no (superseded; upgrade to 1.0) |

## Security model in one page

**Privilege separation.**
- The service (`tidywipe-agent.service`) runs as the unprivileged system user `tidywipe-agent`.
- It has no capabilities (`CapabilityBoundingSet=` is empty) and `NoNewPrivileges`.
- It runs under `ProtectSystem=strict`, and it can write only its state directory and the helper's request spool.
- Deletion as root happens only in two places:
  - `tidywipe cleanup` run by you or by the optional timer.
  - The optional root helper (`tidywipe-helper.service`), started by a path unit.
- Neither of them has network access (`PrivateNetwork=yes`). Both can write only the cleanup scopes you approved.

**Network.**
- The agent makes no outbound connections.
- The service is confined to loopback by systemd (`IPAddressDeny=any`, `IPAddressAllow=localhost`).
- The local API is off by default. When it is on, it listens on `127.0.0.1:7443` and is reached through an SSH port forward.
- Non-loopback addresses need an explicit `allow_non_loopback: true`. The agent never changes firewall rules.

**Local API authentication.**
- Mutual TLS 1.3, with self-signed certificates pinned by SHA-256 fingerprint on both sides.
- There is no CA and no passwords or tokens. Private keys never leave the machine that generated them.
- The list of paired desktops is a root-owned file the agent can read but not modify.
- An unpaired, expired or missing client certificate fails during the TLS handshake.
- A desktop that is unpaired while connected is refused on its next request.
- Requests that carry an `Origin` header (browsers) are refused. There is no CORS.

**Destructive operations through the API.**
- Off by default.
- They need all of the following:
  - `remote_cleanup.enabled: true` in the root-owned configuration.
  - Categories listed in `remote_cleanup.allowed_categories`.
  - The helper installed with `--enable-remote-cleanup`.
  - An explicit `"confirm":"delete"` in the request.
- A request can name only a category and a scan id. There is no field for a path, a pattern, a command or a script.
- The helper re-applies every rule:
  - It scans itself and stores the plan in root-only storage.
  - It executes only a fresh plan that it stored itself, at most once.
  - It refuses replayed job ids.
  - It re-validates every file before deleting it, without following symlinks and only on the same filesystem.
  - It refuses files that a process has open (proved with a write lease) or that are younger than the category's
    minimum age.

**Input handling.**
- Configuration is parsed strictly; unknown keys are errors, except the documented legacy keys.
- API bodies are capped at 4 KiB and decoded strictly.
- Paths are checked for absoluteness and cleanliness, and pseudo filesystems are refused.
- A global rate limit applies, and only one expensive analysis or cleanup job runs at a time.

**Files.**
- State files are 0600 inside a 0700 directory. They are written atomically, without following symlinks.
- The audit history refuses hard links.

## Limits (what this does not protect against)

- **Root on the server.** Root can read the agent's key, edit the pairing list, or replace the binary. The agent
  protects the server from mistakes and from a compromised desktop or network. It cannot protect the server from its
  own administrator.
- **A compromised paired desktop.** Such a desktop can do whatever the owner allowed: read monitoring data,
  directory names and sizes, and the paths of cleanup candidates. If cleanup is enabled, it can also clean the
  allowed categories within the configured safety rules. Unpair a lost device with `sudo tidywipe clients remove NAME`.
- **The `tidywipe-agent` user.** A process running as `tidywipe-agent` can queue helper requests, just as the agent can.
  The helper still enforces the root-owned configuration.
- **`allow_non_loopback: true`.** This exposes the TLS endpoint on that interface, and firewalling it is up to you.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full analysis.
