# Privacy

**Short version:** the agent keeps everything on your server. It sends nothing to TidyWipe or to anyone else.

## Network behaviour

| Direction | What | When |
|---|---|---|
| Outbound | **Nothing.** No telemetry, analytics, crash reports, registration, license checks, update checks or DNS lookups for remote services. | Never |
| Inbound | The local API on `127.0.0.1:7443`, answering only certificates you paired. | Only with `local_api.enabled: true` |

This is enforced in three ways:

1. The source contains no outbound network code. The `internal/isolation` test fails the build if any is added.
2. The systemd unit restricts the service to loopback (`IPAddressDeny=any`, `IPAddressAllow=localhost`).
3. The cleanup helper and the cleanup timer run with `PrivateNetwork=yes`.

You can check it yourself:
- `systemctl show tidywipe-agent -p IPAddressDeny -p IPAddressAllow` shows the filter.
- `ss -tnp | grep tidywipe` lists the agent's connections.

## Data stored on the server

| File | Content | Retention |
|---|---|---|
| `/var/lib/tidywipe-agent/metrics.jsonl` | CPU, memory, swap, root-disk and network counters | the last `agent.metric_history_size` samples (24 h by default) |
| `/var/lib/tidywipe-agent/history.jsonl` | cleanup runs: time, mode, categories, deleted, skipped and failed paths and sizes | rotated at 5 MiB, one previous file kept |
| `/var/lib/tidywipe-agent/status.json` | service status (versions, times, last error) | overwritten |
| `/var/lib/tidywipe-agent/api-server.{key,crt}` | the local API's server identity | until you delete it |
| `/etc/tidywipe-agent/api-clients.json` | names and certificate fingerprints of paired desktops (no keys) | until removed |
| `/var/lib/tidywipe-helper/` | queued requests, results (24 h), stored plans, job-id ledger (root-only) | results pruned after 24 h |

The agent never reads file contents. Log analysis looks at file names, sizes and ages only. It records no IP
addresses, user names of people logging in, or command lines of other processes.

## Data given to a paired desktop

Only what the desktop requests over the authenticated API:
- Metrics and service state.
- Directory names and sizes for the path it asks about.
- Cleanup candidates with their paths.
- Cleanup history.

The TidyWipe desktop keeps this on the computer it runs on and does not upload it (see the desktop's privacy
statement). Clients you write yourself are your responsibility.

## Removing all data

`sudo tidywipe agent uninstall --purge` removes the configuration, the state, the helper directory and the system
user.
