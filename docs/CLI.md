# `tidywipe` command reference

One binary is both the command-line tool and the service. Run `tidywipe help` for the list of commands and
`tidywipe <command> --help` for the options of one command.

## Global options

| Option | Meaning |
|---|---|
| `--config FILE` | configuration file (default: `$TIDYWIPE_CONFIG`, then `/etc/tidywipe-agent/config.yaml`, then the built-in defaults) |
| `--json` | machine-readable JSON output |
| `--timeout DUR` | overall time limit, e.g. `30s` or `5m` |

## Monitoring and analysis (read-only)

| Command | Options | Shows |
|---|---|---|
| `status` | | host, resources, health and the state of the agent service |
| `health` | | each health check with a recommendation |
| `services` | `--unit NAME …` | failed systemd units, watched services, and extra units |
| `disk analyze` | `--path DIR`, `--top N` | filesystem usage, growth, and the largest directories and files |
| `logs analyze` | | log volume, rotation status and journal size (contents are never read) |
| `updates check` | | pending package updates and whether a reboot is required (never installs anything) |
| `agent status` | | service state, last sample and last scan |

## Cleanup

| Command | Options | Does |
|---|---|---|
| `scan` | `--category NAME …`, `--all` | finds candidates and classifies them; read-only. Shows the 25 largest per category unless `--all` |
| `cleanup` | `--dry-run` | reports what would be deleted (the default when `cleanup.dry_run_by_default` is true) |
| | `--interactive` | asks for each `SAFE_TO_CLEAN` item |
| | `--safe [--yes]` | deletes every `SAFE_TO_CLEAN` item of the selected categories after one confirmation; without a terminal, `--yes` is required |
| | `--category NAME …` | limits the run to these categories (repeatable or comma-separated) |
| | `--automatic` | used by `tidywipe-cleanup.timer`; refused unless `cleanup.automatic` is true |
| `history` | `--limit N`, `--items` | the local audit trail: runs, or individual deleted files |

Deletion needs root. See the README's section "Cleanup preview and confirmation" for the safety checks.

## Local API and pairing

| Command | Does |
|---|---|
| `api fingerprint` | prints the agent's certificate fingerprint (creates the identity on first use) |
| `clients list` | lists paired clients |
| `clients add --name NAME --fingerprint sha256:…` | pairs a client by its certificate fingerprint |
| `clients remove NAME` | unpairs a client; takes effect on its next request |

## Configuration

| Command | Does |
|---|---|
| `config validate` | checks the configuration file; lists every problem |
| `config show` | prints the effective configuration, including defaults and ignored legacy keys |

## Service management

| Command | Does |
|---|---|
| `agent install [--dry-run] [--enable-auto-cleanup] [--enable-remote-cleanup]` | installs the binary, configuration and systemd units (root) |
| `agent uninstall [--purge] [--dry-run]` | removes the units and binary; `--purge` also removes configuration, state and the service user |
| `agent run` | runs the monitoring service in the foreground (used by `tidywipe-agent.service`) |
| `helper run` | processes queued remote requests (root; started by `tidywipe-helper.path`) |

`agent install` also accepts `--root DIR` to install below a directory without touching the system (packaging and
tests).

## Other

| Command | Does |
|---|---|
| `version` | version, commit, build date, Go version and platform |
| `completion bash\|zsh\|fish` | prints a shell completion script |
| `help [COMMAND]` | help |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | warning (for example a disk above its warning threshold) |
| 2 | critical |
| 3 | error |
| 4 | usage error |
| 5 | configuration error |
| 6 | permission denied |
| 7 | network error (local API) |
| 8 | another cleanup is already running |

`status` and `health` return 1 or 2 when the overall health is a warning or critical, so they can be used directly
as checks in monitoring systems. `logs analyze` returns 1 when it finds a log problem (for example a log without
rotation). `updates check` returns 3 on systems without `apt` or `dnf`.

`completion bash|zsh|fish` prints a completion script for that shell.
