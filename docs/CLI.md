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
| `config get` | lists the settings `config set` can change, with their current values; `--json` adds the file's SHA-256, the installed helper and timer units and the backups. Needs read access to the file |
| `config set [--expect-sha256 HEX] [--dry-run] KEY=VALUE...` | root: changes only the given settings (see below) |
| `config restore --backup NAME [--expect-sha256 HEX]` | root: replaces the configuration with one of its backups, through the same steps |
| `config backups` | lists `config.yaml.bak-<time>` backups, newest first |

`config set` and `config restore` always work on `/etc/tidywipe-agent/config.yaml` and never through the local API:
they need root (the TidyWipe desktop runs them with `sudo` over its SSH connection). Each change:

1. takes an exclusive lock (`busy` if another change is running) and refuses a configuration directory or file that
   is a symbolic link, not owned by root, writable by others or hard-linked;
2. refuses if `--expect-sha256` is given and the file changed since it was read (`conflict`);
3. changes only the text of the selected values (comments, order, formatting, unknown legacy keys and every other
   setting stay as they are; a missing key is added under its section), and checks that the decoded result differs
   from the current configuration in exactly those values. A file that doesn't parse is never rewritten;
4. validates the result (`invalid_result` with the list of problems; nothing written);
5. keeps the previous file as `config.yaml.bak-<UTC time>` (same mode and owner) and writes the new one atomically
   (temporary file, fsync, rename) with the same mode and owner;
6. regenerates the installed helper and automatic-cleanup units when their sandbox depends on a changed setting (never
   installs them), restarts a running agent and requires it to stay active;
7. restores the previous configuration and units automatically if anything after the write fails (`restart_failed`,
   `rolled_back: true`), or says how to restore it by hand if even that fails (`rollback_failed`).

Values: booleans `true`/`false`, numbers in decimal, lists as a JSON array
(`'remote_cleanup.allowed_categories=["logs","journal"]'`). Not changeable this way: `agent.state_dir`,
`local_api.listen`, `local_api.clients_file`, `local_api.allow_non_loopback` (shown read-only by `config get`).
With `--json`, refusals are printed on stdout as `{"ok":false,"code":"...","message":"..."}`.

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
