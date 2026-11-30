# Configuration reference

The agent reads one YAML file. The first of these that applies is used:

1. `--config FILE` on the command line;
2. the `TIDYWIPE_CONFIG` environment variable;
3. `/etc/tidywipe-agent/config.yaml`, if it exists;
4. the built-in defaults (identical to [`examples/config.yaml`](../examples/config.yaml)).

Parsing is strict. An unknown key is an error (`field … not found in type …`), so a typo can't silently leave a
setting at an unexpected value. Every value is range-checked, and every problem is listed at once:

```sh
tidywipe config validate [--config FILE]   # exit 0 if valid, 5 if not
tidywipe config show                       # the effective configuration, including defaults
```

The service reads the file at start-up: run `sudo systemctl restart tidywipe-agent` after editing it. The file holds
no secrets. It is `0640`, owned by root, and readable by the `tidywipe-agent` group, so the service can read it but
not change it.

## `agent`

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `enabled` | `true` | | `false` keeps the service idle |
| `name` | `""` | ≤ 100 characters | label for this server; empty means the host name |
| `monitoring_interval_seconds` | `60` | 10–3600 | time between samples |
| `scan_interval_hours` | `24` | 1–168 | time between the service's read-only cleanup scans |
| `metric_history_size` | `1440` | 60–20160 | samples kept locally (1440 × 60 s = 24 h) |
| `log_level` | `info` | `debug`, `info`, `warn`, `error` | service log level (logs go to the journal) |
| `state_dir` | `/var/lib/tidywipe-agent` | absolute path | history, metrics and the local API identity |

## `local_api`

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `enabled` | `false` | | serve the mutual-TLS API for paired clients |
| `listen` | `127.0.0.1:7443` | literal `IP:port` | loopback only unless `allow_non_loopback` is set; host names are refused |
| `clients_file` | `/etc/tidywipe-agent/api-clients.json` | clean absolute path | paired clients, managed with `tidywipe clients`; root-owned |
| `allow_non_loopback` | `false` | | accept a non-loopback `listen` address; the agent never changes firewall rules |

See the README's section on the SSH tunnel and [API.md](API.md).

## `disk` and `memory`

Health thresholds in percent. Each `warning_percent` must be lower than the matching `critical_percent`.

| Key | Default | Allowed |
|---|---|---|
| `disk.warning_percent` / `disk.critical_percent` | `80` / `90` | 1–99 / 2–100 |
| `disk.inode_warning_percent` / `disk.inode_critical_percent` | `80` / `90` | 1–99 / 2–100 |
| `memory.warning_percent` / `memory.critical_percent` | `90` / `97` | 1–99 / 2–100 |

## `services`

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `watch` | `[]` | ≤ 50 valid systemd unit names | units reported by `tidywipe services` and `health`, e.g. `[nginx.service]` |

Failed units are always reported, whether or not they are watched.

## `cleanup`

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `enabled` | `true` | | allow manual `tidywipe cleanup --safe` / `--interactive`; `false` allows only previews |
| `dry_run_by_default` | `true` | | `tidywipe cleanup` without a mode only reports; `false` makes the mode mandatory |
| `automatic` | `false` | | let the optional timer delete (also needs `agent install --enable-auto-cleanup`) |
| `automatic_categories` | `[]` | cleanable, enabled categories | what the timer may clean; must be non-empty when `automatic` is `true` |
| `max_duration_seconds` | `600` | 10–7200 | time limit per run |
| `max_deletions_per_run` | `5000` | 1–100000 | deletion limit per run |
| `protected_paths` | `[]` | clean absolute paths | extra paths that are never touched |

The cleanable categories are `logs`, `temporary_files`, `journal`, `package_cache`, `diagnostics` and
`application_caches`.

### Category settings

| Category | Keys (defaults) | Notes |
|---|---|---|
| `logs` | `enabled: true`, `directories: [/var/log]`, `retention_days: 30` | rotated logs only (`app.log.1`, `app.log.2.gz`, `syslog-20250101`); active logs never |
| `temporary_files` | `enabled: true`, `directories: []`, `minimum_age_days: 7` | no directory is approved by default |
| `journal` | `enabled: true`, `retention_days: 30` (1–3650), `max_size_mb: 500` (≥ 16) | through `journalctl --vacuum-time` / `--vacuum-size` |
| `package_cache` | `enabled: true` | through `apt-get clean` / `dnf clean packages` |
| `diagnostics` | `enabled: true`, `directories: [/var/crash, /var/lib/systemd/coredump]`, `retention_days: 30` | crash reports and core dumps |
| `application_caches` | `enabled: false`, `directories: []`, `minimum_age_days: 14` | caches you list explicitly |
| `docker_logs` | `enabled: true`, `root: /var/lib/docker/containers`, `warn_size_mb: 100` | **analysis only**: large container logs are reported, never deleted |

Ages are 1–3650 days. Each category accepts at most 20 directories.

### Rules for cleanup directories (scopes)

A directory listed under a category must be:

- absolute and already clean: no `..`, `.`, double or trailing slashes;
- free of glob characters (`* ? [ ] { }`);
- not too broad: `/`, `/var`, `/var/lib`, `/var/cache`, `/etc`, `/usr`, `/home`, `/opt`, `/srv`, `/var/www` and
  similar are refused;
- not inside a protected location: `/boot`, `/bin`, `/sbin`, `/lib*`, `/usr`, `/etc`, `/proc`, `/sys`, `/dev`,
  `/run`, `/root`, `/home`, `/srv`, `/opt`, `/media`, `/mnt`, `/snap`, `/var/backups`, `/var/www`, `/var/mail`,
  `/var/spool`, the PostgreSQL, MySQL, MongoDB and Redis data directories, Docker volumes and overlay2,
  containerd, `/var/log/audit`, and the agent's own state;
- a real directory: a scope that is itself a symlink is refused when scanned.

Files below a scope are still checked individually. Names that look like keys, secrets, databases, backups or
archives are `PROTECTED`, and so is anything below `protected_paths`.

## `analysis`

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `max_scan_entries` | `200000` | 1000–5000000 | upper bound on filesystem entries per scan |
| `max_depth` | `8` | 1–32 | directory depth for the largest-directory analysis |
| `large_file_mb` | `500` | ≥ 1 | size from which a file is reported as large |
| `large_file_scopes` | `[/var/log, /tmp, /var/tmp]` | clean absolute paths other than `/` | where large files are looked for |

## `remote_cleanup`

Scans and cleanups requested by a paired client through the local API. Off by default.

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `enabled` | `false` | | accept remote scan and cleanup requests (also needs `local_api.enabled` and `agent install --enable-remote-cleanup`) |
| `allowed_categories` | `[]` | cleanable, enabled categories | the only categories that may ever be cleaned remotely; empty with `enabled: true` means scan and preview only |
| `max_scan_age_minutes` | `30` | 5–120 | a cleanup must follow a scan at most this old |

A remote request can name only a scan id and categories. The root helper re-applies every rule of this file.

## Keys from 0.x

`api`, `reporting`, `agent.accept_remote_policy` and `remote_cleanup.poll_interval_seconds` are accepted, ignored,
and listed as deprecated by `tidywipe config show`. Remove them when convenient.
