# Threat model

## Assets

1. **The server's data:** databases, application files, Docker volumes, VM disks, backups, user homes, keys and
   configuration. The agent's first duty is never to damage these.
2. **The server's availability:** the agent must not fill the disk, exhaust memory or CPU, or break services.
3. **Information about the server:** metrics, directory names and sizes, cleanup candidates, history.
4. **The local API's identity:** the server key, the client keys, and the pairing list.

## Actors and trust

| Actor | Trust |
|---|---|
| Server administrator (root) | Fully trusted. Owns the configuration and the pairing list, installs the helper. |
| The owner's paired desktop | Trusted for what the configuration allows: read-only data always; cleanup of allowed categories only if enabled. |
| Other local users | Untrusted. They can create files in `/tmp` and in their own directories. |
| Processes running as `tidywipe-agent` | Semi-trusted. They can read monitoring data and queue helper requests, nothing more. |
| The network, including other hosts on the LAN | Untrusted. |
| TidyWipe (the company and its servers) | Not involved. The agent never contacts it, so nothing about the server can leak there through the agent. |

## Threats and mitigations

| # | Threat | Mitigation |
|---|---|---|
| T1 | A bug or a malicious rule deletes important data | Deletion happens only in approved scopes. `ProtectedPrefixes` and protected names (keys, databases, archives) are refused. Unlinking goes through `openat` with `O_NOFOLLOW` on the same device. A write-lease check refuses files a process has open. Minimum ages apply. Dry run is the default. Run counts are capped. Every action goes to an append-only local audit history. |
| T2 | Symlink or race attacks by local users against root cleanup (for example in `/tmp`) | Every path component is opened relative to a directory fd with `O_NOFOLLOW`. The final entry is checked with `fstatat(AT_SYMLINK_NOFOLLOW)` against the device and inode recorded by the scan. A swapped entry is skipped. Hard-linked audit files are refused. |
| T3 | Network attacker reaches the API | Off by default and loopback-only; systemd `IPAddressDeny=any` blocks other traffic. Mutual TLS 1.3 with pinned fingerprints. No passwords or tokens to steal or brute-force. |
| T4 | Stolen or lost desktop | `sudo tidywipe clients remove NAME` refuses it on its next request, even on an open connection. A desktop can never widen what the configuration allows. |
| T5 | Compromised desktop issues destructive requests | Cleanup is off unless root enabled it. Allowed categories are set by root. Requests can name only a category and a scan id. The helper re-scans, plans and re-validates under the same rules as the local CLI. There is no API field for a path or a command. Explicit `confirm`. One job at a time. |
| T6 | Agent process compromised (for example through a parser bug) | It runs as an unprivileged user with no capabilities, `NoNewPrivileges` and `ProtectSystem=strict`, and it can write only its state directory and the spool. The pairing list and configuration are root-owned and read-only to it. The helper validates spool files strictly: owner uid, size cap, unknown fields rejected. It has no network to exfiltrate through, apart from loopback. |
| T7 | Replay of a cleanup request | Job ids are recorded in the helper's root-only ledger, and a replay is ignored. Plans are single-use and expire after `max_scan_age_minutes`. |
| T8 | Resource exhaustion (disk, memory, CPU, request floods) | Bounded metric history and audit history (rotation at 5 MiB). systemd `MemoryMax`, `CPUQuota` and `TasksMax`. Scans are capped by entries, depth and time. API body cap, rate limit, one heavy analysis at a time, server timeouts. |
| T9 | Malicious or broken configuration | Strict YAML parsing with unknown keys rejected (except the documented legacy keys). Validation of every range, scope and address. The helper refuses a configuration that group or others can write. |
| T10 | Supply chain | Two small dependencies, pinned by `go.sum`. Reproducible static builds (`-trimpath`, `-buildid=`). The release archive carries SHA256SUMS, and `install.sh` refuses an unverified binary. See BUILD.md for verification. |
| T11 | Data leakage to third parties | No outbound connections, enforced by systemd and by a source test. Nothing is sent except to the paired client that asked for it. |
| T12 | Browser-based attacks against a forwarded port (DNS rebinding, CSRF) | Requests with an `Origin` header are refused, and a client certificate is required, which browsers do not present by default. |

## Out of scope

- An attacker with root on the server (they can do everything the agent can, and more).
- Kernel or systemd vulnerabilities.
- The security of the SSH connection used for the port forward. That is protected by SSH host-key verification in
  the desktop.
- Physical access to the desktop while it is unlocked.

## Residual risks

- The paired desktop sees directory names and the paths of cleanup candidates. Names can be sensitive (for example
  customer names in paths). Only pair devices you control.
- With `allow_non_loopback: true` the TLS endpoint is reachable on that interface. Authentication still requires a
  pinned client certificate, but exposure is larger.
- A cleanup always deletes data. Even `SAFE_TO_CLEAN` items such as rotated logs may be wanted for an audit. Review
  scan results, and keep `allowed_categories` minimal.
