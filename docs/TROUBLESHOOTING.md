# Troubleshooting

Start with:

```sh
tidywipe agent status                      # service state, last sample and scan
systemctl status tidywipe-agent
journalctl -u tidywipe-agent -e            # the service log (no keys or file contents are logged)
tidywipe config validate
```

For more detail, set `agent.log_level: debug` and restart the service. TLS handshake failures are logged only at
debug level, because they are expected whenever an unpaired client tries to connect.

## Installation

| Symptom | Cause and fix |
|---|---|
| `install.sh: checksum mismatch … do not install this file` | The archive is damaged or was modified. Download it again and verify the `.sha256` before extracting. |
| `install.sh: unsupported architecture` | Only `amd64` and `arm64` are built. |
| `uninstalling the agent needs root` (or installing) | Use `sudo`. |
| Service fails right after installation | Check `journalctl -u tidywipe-agent -e`. A configuration error is shown there with the key name. |
| systemd complains about `IPAddressDeny` | Very old systemd versions (before 235) or kernels without cgroup BPF can't enforce network confinement. Upgrade the system; don't remove the setting. |

## Configuration

| Symptom | Cause and fix |
|---|---|
| `field X not found in type config.Y` | Unknown key, usually a typo or a key from a newer version. |
| `invalid configuration:` followed by a list | Each line names the key and the allowed range. |
| `"/var" is too broad to be a cleanup scope` | List the specific subdirectory instead (for example `/var/tmp/myapp`). |
| `… is inside the protected location …` | That location can never be cleaned. This is deliberate. |
| `cleanup.automatic is true but cleanup.automatic_categories is empty` | List the categories the timer may clean. |
| `… is listed but the category is disabled` | Enable the category, or remove it from the list. |
| `config show` lists deprecated keys | Keys from 0.x; they are ignored. Remove them. |

## Cleanup

| Symptom | Cause and fix |
|---|---|
| `cleanup is disabled` | `cleanup.enabled: false`. Only previews are allowed. |
| `choose a mode: --dry-run, --safe or --interactive` | `cleanup.dry_run_by_default` is false, so the mode must be given. |
| `--safe needs confirmation` | No terminal. Add `--yes` only if you have reviewed the preview. |
| `another cleanup is already running` (exit 8) | Only one cleanup runs at a time (also across the timer and the helper). |
| Many items are `IN_USE` | A process has them open; they are skipped until it closes them. |
| Items are skipped as `file changed since it was scanned` | The file was modified, replaced or renamed between the scan and the deletion. Scan again. |
| `cannot verify that no process has the file open` | The open-file check needs root and `CAP_LEASE`, and a filesystem that supports leases (some network filesystems don't). The file is kept. |
| A rotated log is never offered | It is younger than `logs.retention_days`, is hard-linked, is a symlink, or matches a protected name. `tidywipe scan --all` shows the reason for each item. |
| Journal or package cache isn't reduced | These are cleaned only through `journalctl` and `apt-get` / `dnf`. Check that the tools exist. |

## Local API and desktop

| Symptom | Cause and fix |
|---|---|
| Nothing listens on 7443 | `local_api.enabled` is false, or the service wasn't restarted. Check `sudo ss -tlnp \| grep 7443`. To turn it on without editing the file by hand: `sudo ./install.sh --enable-local-api-in-config` from the release, or Update/Repair in the desktop with "Also turn the local API on in the existing configuration". |
| `--enable-local-api-in-config: … nothing was changed` | The configuration couldn't be edited safely (see the reason). Set `local_api.enabled: true` by hand, then `sudo systemctl restart tidywipe-agent`. |
| `… is not a loopback address` | Use `127.0.0.1` and an SSH port forward. `allow_non_loopback: true` exists for special setups only. |
| The client's connection is reset during the TLS handshake | The client isn't paired (`sudo tidywipe clients list`), its certificate expired, or it isn't using TLS 1.3. |
| `403` for every request | The request has an `Origin` header. Browsers are refused by design. |
| `cleanup_disabled` from `POST /v1/cleanup/run` | `remote_cleanup.enabled` is false, or the category isn't in `remote_cleanup.allowed_categories`. |
| `the remote_cleanup settings changed since the helper was installed` | The helper's sandbox was generated for another `remote_cleanup` section. Run `sudo tidywipe agent install --enable-remote-cleanup` (or Repair from the desktop), then `sudo systemctl restart tidywipe-agent`. |
| `helper_not_installed` | Install the helper: `sudo tidywipe agent install --enable-remote-cleanup`. |
| Cleanup job fails with `the scan is older than N minutes` | Run a new remote scan; a cleanup must follow a scan within `remote_cleanup.max_scan_age_minutes`. |
| The desktop reports a changed agent certificate | The agent's identity was recreated (for example after `uninstall --purge`). Compare `sudo tidywipe api fingerprint` before trusting the new certificate. |
| `rate_limited` / `busy` | Too many requests, or another analysis or cleanup job is running. Retry later. |

## Monitoring

| Symptom | Cause and fix |
|---|---|
| `updates check` exits 3 | The system has neither `apt` nor `dnf`. |
| A watched service is shown as unknown | Check the exact unit name with `systemctl list-units`. |
| Metric history is shorter than expected | `agent.metric_history_size` × `monitoring_interval_seconds` sets the window. Restarting doesn't clear it. |

## Files

| Path | Content |
|---|---|
| `/usr/local/bin/tidywipe` | the binary |
| `/etc/tidywipe-agent/config.yaml` | configuration |
| `/etc/tidywipe-agent/api-clients.json` | paired clients (root-owned) |
| `/var/lib/tidywipe-agent/` | metric history, cleanup history, status, the local API identity |
| `/var/lib/tidywipe-helper/` | the root helper's request spool and stored plans (only with `--enable-remote-cleanup`) |
| `/etc/systemd/system/tidywipe-*` | units |
