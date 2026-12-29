# TidyWipe Server Agent

[![CI](https://github.com/hosseinSh1379/tiywipe-server-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/hosseinSh1379/tiywipe-server-agent/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A small, self-hosted, open-source monitoring and **safe** cleanup agent for Linux servers. It is a single static
binary (`tidywipe`) with no runtime dependencies.

- **It never contacts anyone.** No telemetry, no registration, no license or update checks, no outbound connections
  of any kind. systemd enforces this for the service (`IPAddressDeny=any`, `IPAddressAllow=localhost`), and a test
  in this repository fails if outbound network code is added (`internal/isolation`).
- **It deletes nothing on its own.** Monitoring and scanning are read-only. Cleanup happens only when you run it, or
  when you opt in twice (in the configuration and at install time).
- **It works on its own.** Everything is available from the command line. The
  [TidyWipe desktop app](#7-desktop-integration) can optionally use it through an SSH tunnel.

---

## Contents

1. [What it does](#1-what-it-does)
2. [Supported systems](#2-supported-systems)
3. [Installation](#3-installation)
4. [Manual installation](#4-manual-installation)
5. [Configuration](#5-configuration)
6. [Secure SSH tunnel usage](#6-secure-ssh-tunnel-usage)
7. [Desktop integration](#7-desktop-integration)
8. [Monitoring](#8-monitoring)
9. [Cleanup preview and confirmation](#9-cleanup-preview-and-confirmation)
10. [Security model](#10-security-model)
11. [Updating](#11-updating)
12. [Uninstallation](#12-uninstallation)
13. [Troubleshooting](#13-troubleshooting)
14. [Building from source](#14-building-from-source)

---

## 1. What it does

| | |
|---|---|
| **Monitoring** (read-only) | CPU, load, memory and swap, filesystems and inodes, network counters, failed systemd units, watched services; a bounded local metric history |
| **Storage analysis** (read-only) | largest directories and files, filesystem growth, log volume and rotation (log contents are never read), journal size, large Docker container logs, pending package updates |
| **Cleanup scan** (read-only) | rotated logs past retention, old files in temporary directories you approve, the systemd journal, package caches, crash dumps; every item is classified |
| **Cleanup** (explicit) | `tidywipe cleanup --interactive` or `--safe`, run by you; optionally a daily timer or a paired desktop, both off by default |
| **Local API** (opt-in) | HTTPS with mutual TLS 1.3 for your own TidyWipe desktop, loopback only, reached through an SSH port forward |

Never touched: system directories (`/etc`, `/usr`, `/boot`, `/home`, `/root`, `/srv`, `/opt`, …), databases
(`/var/lib/postgresql`, `/var/lib/mysql`, …), Docker volumes and images, `/var/www`, `/var/backups`, SSH keys, active
log files, files a process has open, symlinks, hard-linked files, other filesystems, and anything outside the
directories you approve. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## 2. Supported systems

- **Linux with systemd** (the service and timers are systemd units; the CLI also runs without systemd).
- **Architectures:** `amd64` (x86-64) and `arm64` (aarch64), as static binaries.
- **Package-manager features** (pending updates, package-cache cleanup): `apt` and `dnf`. Other package managers
  are reported as unsupported; everything else still works.

Tested for this release (details in [CHANGELOG.md](CHANGELOG.md)):

| System | What was tested |
|---|---|
| Ubuntu 24.04 (amd64) | full install as a systemd service, local API with mutual TLS, pairing and unpairing, cleanup, upgrade, purge |
| Debian 12, Ubuntu 22.04, AlmaLinux 9, Fedora 41 (amd64) | archive verification, installer, CLI commands, cleanup preview (in containers) |
| Arch Linux (amd64) | unit, integration and race-detector tests; CLI |
| arm64 | cross-compiled only; **not yet tested on arm64 hardware** |

Other systemd distributions of similar age (RHEL, Rocky, openSUSE, …) are expected to work but are untested.

## 3. Installation

Download the archive and its checksum from the
[latest release](https://github.com/hosseinSh1379/tiywipe-server-agent/releases/latest), verify it, then run the
installer. Replace `1.0.0` with the version you download.

```sh
V=1.0.0
curl -fLO "https://github.com/hosseinSh1379/tiywipe-server-agent/releases/download/v$V/tidywipe-agent-$V-linux.tar.gz"
curl -fLO "https://github.com/hosseinSh1379/tiywipe-server-agent/releases/download/v$V/tidywipe-agent-$V-linux.tar.gz.sha256"
sha256sum -c "tidywipe-agent-$V-linux.tar.gz.sha256"

tar xzf "tidywipe-agent-$V-linux.tar.gz" && cd "$V"
sha256sum -c SHA256SUMS          # the installer checks the binary again and refuses a mismatch
sudo ./install.sh --dry-run      # shows every step without changing anything
sudo ./install.sh
```

The installer:

1. creates the system user `tidywipe-agent` (no login shell, no home directory);
2. installs `/usr/local/bin/tidywipe`;
3. writes `/etc/tidywipe-agent/config.yaml` (`0640`, readable by the service group); an existing file is kept;
4. creates `/var/lib/tidywipe-agent` (`0700`, owned by the service user);
5. installs and starts `tidywipe-agent.service`: unprivileged, no capabilities, loopback-only networking.

It opens no firewall port and makes no network request. Then try:

```sh
tidywipe status        # health overview
tidywipe scan          # what could be cleaned (read-only)
tidywipe cleanup       # preview only (dry run)
```

Two optional parts are off by default and need a flag **and** a configuration change:

| Installer flag | Installs | Also requires in `config.yaml` |
|---|---|---|
| `--enable-auto-cleanup` | a daily root timer running `tidywipe cleanup --automatic` | `cleanup.automatic: true` and `cleanup.automatic_categories` |
| `--enable-remote-cleanup` | the root helper (`tidywipe-helper.path` / `.service`) for cleanup requested by a paired desktop | `local_api.enabled`, `remote_cleanup.enabled` and `remote_cleanup.allowed_categories` |
| `--enable-local-api` | nothing extra; a **newly written** configuration gets `local_api.enabled: true` (an existing one is never changed) | — |
| `--enable-local-api-in-config` | nothing extra; sets `local_api.enabled: true` in an **existing** configuration (update, repair). Only that value changes, the previous file is kept as `config.yaml.bak-<time>`, and if the file can't be edited safely nothing is installed or changed | — |

More detail: [docs/INSTALL.md](docs/INSTALL.md).

## 4. Manual installation

If you prefer not to run `install.sh`, the binary can install itself:

```sh
sudo install -m 0755 tidywipe-linux-amd64 /usr/local/bin/tidywipe   # or tidywipe-linux-arm64
sudo tidywipe agent install --dry-run
sudo tidywipe agent install            # add --enable-auto-cleanup / --enable-remote-cleanup if wanted
```

Or place the files yourself (for configuration-management tools). The paths below are from a clone of this
repository; in the release archive the same files are `config.example.yaml` and `systemd/`.

```sh
sudo useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tidywipe-agent
sudo install -m 0755 tidywipe-linux-amd64 /usr/local/bin/tidywipe
sudo install -d -m 0755 /etc/tidywipe-agent
sudo install -m 0640 -o root -g tidywipe-agent examples/config.yaml /etc/tidywipe-agent/config.yaml
sudo install -m 0644 examples/systemd/tidywipe-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now tidywipe-agent
```

systemd creates `/var/lib/tidywipe-agent` (`StateDirectory=`). [`examples/systemd/`](examples/systemd/) contains
every unit exactly as `tidywipe agent install` writes it; CI checks that they match. The optional cleanup timer
and helper need more setup (directories, permissions), so install them with `tidywipe agent install` rather than by
hand.

## 5. Configuration

The configuration is `/etc/tidywipe-agent/config.yaml`. The commented example is
[`examples/config.yaml`](examples/config.yaml), and the full reference is
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

```sh
sudoedit /etc/tidywipe-agent/config.yaml
tidywipe config validate          # unknown keys and out-of-range values are errors
tidywipe config show              # the effective configuration
sudo systemctl restart tidywipe-agent
```

Common settings:

```yaml
agent:
  monitoring_interval_seconds: 60    # 10–3600
services:
  watch: [nginx.service, postgresql.service]
disk:
  warning_percent: 80
  critical_percent: 90
cleanup:
  protected_paths: [/data/important] # never touched, in addition to the built-in list
  logs:
    retention_days: 30               # rotated logs older than this are SAFE_TO_CLEAN
  temporary_files:
    directories: [/var/tmp/myapp]    # no directory is approved by default
    minimum_age_days: 7
local_api:
  enabled: false                     # see sections 6 and 7
```

The defaults are the secure choice: the local API and remote cleanup are off, the API listens only on loopback, and
`tidywipe cleanup` without a mode is a dry run.

## 6. Secure SSH tunnel usage

The local API is never meant to be exposed to a network. It listens on `127.0.0.1:7443`, and clients reach it
through an SSH port forward. SSH authenticates and encrypts the transport, and mutual TLS authenticates both ends
on top of that.

1. Enable the API on the server and restart:

   ```yaml
   local_api:
     enabled: true
     listen: 127.0.0.1:7443
   ```

   ```sh
   sudo tidywipe config validate && sudo systemctl restart tidywipe-agent
   ```

2. From your computer, forward a local port to the agent through SSH:

   ```sh
   ssh -N -L 127.0.0.1:7443:127.0.0.1:7443 you@your-server
   ```

   Bind the local side to `127.0.0.1` (as above) so other machines on your network can't use your tunnel.

3. The agent accepts a client only after it is **paired** by its certificate fingerprint, and the client should pin
   the agent's fingerprint:

   ```sh
   sudo tidywipe api fingerprint                       # the agent's certificate; compare it on the client
   sudo tidywipe clients add --name "laptop" --fingerprint sha256:<client fingerprint>
   sudo tidywipe clients list
   sudo tidywipe clients remove "laptop"               # takes effect on the client's next request
   ```

Unpaired clients fail during the TLS handshake. TLS versions below 1.3 are refused, and so are requests that carry
a browser `Origin` header. The API reference is [docs/API.md](docs/API.md).

Binding to a non-loopback address is refused unless you deliberately set `local_api.allow_non_loopback: true`.
Don't do that on an Internet-facing interface; use the SSH tunnel.

## 7. Desktop integration

The [TidyWipe](https://tidywipe.app) desktop app manages servers **directly over SSH/SFTP** from your computer.
No TidyWipe service sits in between, and server data never passes through TidyWipe infrastructure. **The agent is
optional:** without it the desktop still shows an overview, a storage report and a cleanup preview over SSH. With
it, the desktop also gets the agent's metric history and deeper analysis.

To connect the desktop to the agent:

1. Enable the local API (section 6, step 1).
2. In the desktop, open **Servers → your server**, connect over SSH, and choose **Connect to agent**. The desktop
   opens the SSH port forward itself.
3. The desktop shows the agent's certificate fingerprint. Compare it with `sudo tidywipe api fingerprint` and trust
   it only if they match. The desktop pins it from then on.
4. Pair the desktop with the command it shows (`sudo tidywipe clients add --name … --fingerprint sha256:…`), then
   choose **Connect to agent** again.

The desktop's private key never leaves your computer, and the agent's never leaves the server.

### Installing from the desktop

The desktop can also install, update, repair or remove the agent for you (**Servers → your server → Overview →
Server agent → Install agent**). It uses the SSH connection you opened, whose host key you verified:

1. You confirm that you own or administer the server; the desktop then runs a read-only system check (OS,
   architecture, systemd, sudo, free space, installed version).
2. It shows the package version and SHA-256, the files it will write, the rights it needs and the exact commands, in
   order. Steps that need root are marked, and you allow them separately. A sudo password, if one is needed, is sent
   only on the standard input of those commands, never stored and never shown in the log.
3. It uploads the release archive bundled with the desktop into a new private folder in your home directory,
   checks its SHA-256 on the server, checks `SHA256SUMS` inside it, runs `install.sh` (with `--enable-local-api`,
   and `--enable-remote-cleanup` if you chose it), pairs the desktop and removes the folder.
4. It reads the agent's certificate fingerprint over the same SSH connection, pins it and connects to the agent to
   verify the installation.

Nothing about the server, and no password or key, is sent to TidyWipe. The archive's authenticity rests on the
desktop installation it came with; the archives aren't signed separately.

### Manual selection (advanced, 1.1.0)

With `remote_cleanup.allow_manual_selection: true`, the desktop's **Advanced Manual Cleanup** switch lets you tick
individual review items (for example recent rotated logs) one by one. High-risk items need a warning and a separate
typed confirmation. The desktop sends only candidate ids; the helper checks them against its own scan and
configuration and re-verifies each file before deleting it. Deleted files can't be recovered on the server.

### Safely rotate and clean logs (advanced, 1.2.0)

With `remote_cleanup.allow_log_rotation: true`, the desktop's Agent Cleanup offers **Safely rotate and clean logs** for
logs that running services keep open: journald is rotated and vacuumed within its limits, nginx reopens its logs after
they are renamed (the old file is compressed once nginx has closed it), and inactive PostgreSQL logging-collector
files are compressed or deleted after their retention. No service is stopped or restarted, and an open log is never
deleted or truncated. The desktop shows the exact actions, risks, an estimate and the disk usage first, and the
result with the space actually reclaimed.

It is off by default, also after an upgrade. To turn it on (the helper must be installed with
`--enable-remote-cleanup`; journald also needs `journal` in `remote_cleanup.allowed_categories`):

```sh
sudo tidywipe config set remote_cleanup.allow_log_rotation=true
```

`config set` backs up the file, regenerates the helper's sandbox so it may write in the approved service log
directories, restarts the agent and checks its health (rolling back on failure). The desktop's Agent settings tab does
the same (**Allow safe log rotation**). Agents built before 1.2.0 (including the 1.1.0 test builds) don't have this
feature; update the agent first.

## 8. Monitoring

`tidywipe status` gives an overview, and each area has its own command. All of them are read-only and accept
`--json`.

| Command | Shows |
|---|---|
| `tidywipe status` | host, uptime, CPU and load, memory and swap, filesystems, failed units, agent state, overall health |
| `tidywipe health` | each check with a recommendation (disk and inode thresholds, memory, failed and watched services) |
| `tidywipe disk analyze` | filesystem usage and growth, largest directories and files |
| `tidywipe logs analyze` | log volume, rotation status and journal size (contents are never read) |
| `tidywipe services` | failed systemd units and the services listed in `services.watch` |
| `tidywipe updates check` | pending package updates and whether a reboot is required (never installs anything) |
| `tidywipe agent status` | service state, last sample and last scan |

The service takes a sample every `agent.monitoring_interval_seconds` (default 60 s) and keeps the last
`agent.metric_history_size` samples (default 1440, which is 24 h) in `/var/lib/tidywipe-agent`. A sample reads
`/proc`, `/sys`, `statfs(2)` and `systemctl`. It never walks the filesystem or reads file contents. The exit codes
make the CLI usable from scripts and monitoring systems: `0` ok, `1` warning, `2` critical (see
[docs/CLI.md](docs/CLI.md)).

## 9. Cleanup preview and confirmation

Cleanup always goes **scan → preview → explicit confirmation → re-verified deletion**.

```sh
tidywipe scan                                    # classify everything (read-only)
tidywipe cleanup                                 # preview: what would be deleted; nothing is deleted
sudo tidywipe cleanup --interactive              # confirm each item
sudo tidywipe cleanup --safe                     # delete all SAFE_TO_CLEAN items after one [y/N] confirmation
sudo tidywipe cleanup --safe --category logs     # limit to some categories
tidywipe history                                 # the local audit trail
```

Every candidate gets a classification:

| Classification | Meaning | Deleted by `--safe`? |
|---|---|---|
| `SAFE_TO_CLEAN` | matches a category rule, for example a rotated log past retention | yes |
| `REVIEW` | probably removable, but needs a human decision | no |
| `IN_USE` | a running process has it open | no |
| `PROTECTED` | protected path or name, symlink, hard link, other filesystem, … | never |

What protects your data:

- `--safe` asks for confirmation, and without a terminal it refuses to run unless you add `--yes`.
- Only files inside the configured scope directories are considered. Protected system paths can't be configured as
  scopes, and names that look like keys, secrets, databases, backups or archives are protected.
- Each file is re-checked immediately before deletion. Every directory on the path is opened relative to the
  previous one with `O_NOFOLLOW`, so a directory swapped for a symlink after the scan is refused. The file must
  still be on the same filesystem, be the same inode with the same size and modification time, and have one hard
  link.
- A write lease (`F_SETLEASE`) proves that no process has the file open at the moment of deletion.
- Only single files are unlinked. There is no recursive delete.
- The journal and package caches are cleaned only through their own tools (`journalctl --vacuum-*`,
  `apt-get clean`, `dnf clean packages`).
- One cleanup runs at a time, limited by `cleanup.max_duration_seconds` and `cleanup.max_deletions_per_run`.
- Every deletion, skip and failure is written to the local history.

Without root, deletion is refused, because files opened by other users' processes can't be checked.

## 10. Security model

The full model is in [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). In short:

- **No outbound network access.** systemd confines the service to loopback, and CI fails on outbound network code.
- **Least privilege.** The service runs as `tidywipe-agent` with no capabilities, `NoNewPrivileges`,
  `ProtectSystem=strict` and `ProtectHome`. Only three things run as root: `tidywipe cleanup` when you run it, the
  optional timer, and the optional helper. The helper has no network (`PrivateNetwork=yes`) and can write only the
  approved cleanup scopes.
- **No remote execution.** The API has no field for a command, path, pattern or script. A paired desktop can only
  request a scan, or a cleanup of named categories. That cleanup works only when all of these hold: `remote_cleanup`
  is enabled in the root-owned configuration, the categories are allowed there, the helper is installed, and the
  request contains `"confirm":"delete"`. The helper re-scans and re-verifies everything itself and executes each
  plan at most once.
- **Strong, simple authentication.** Mutual TLS 1.3 with pinned self-signed certificates. There's no CA, and there
  are no passwords or tokens to steal. The pairing list is root-owned and read-only for the service.
- **Strict input handling.** Strict YAML and JSON (unknown fields are errors), 4 KiB request bodies, path
  validation, rate limiting, and one expensive job at a time.
- **No secrets in logs.** Logs contain no keys and no file contents.

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## 11. Updating

Download the new release, verify it as in [section 3](#3-installation), and run the installer again:

```sh
sudo ./install.sh
tidywipe version
```

The configuration, history, pairing list and the agent's TLS identity are kept, so paired desktops keep working.
Read [CHANGELOG.md](CHANGELOG.md) before upgrading. The agent never updates itself.

**From 0.x:** versions 0.1–0.2 could report to a TidyWipe backend (`tidywipe connect`), and 1.0 removed that
completely. The old `api`, `reporting`, `agent.accept_remote_policy` and `remote_cleanup.poll_interval_seconds`
keys are ignored and listed by `tidywipe config show`. Delete any leftover `/var/lib/tidywipe-agent/credential`
file.

## 12. Uninstallation

```sh
sudo tidywipe agent uninstall            # removes the units and the binary; keeps configuration and history
sudo tidywipe agent uninstall --purge    # also removes /etc/tidywipe-agent, /var/lib/tidywipe-agent,
                                         # /var/lib/tidywipe-helper and the tidywipe-agent user
```

`uninstall.sh` in the release archive does the same. Uninstalling removes only the agent's own files.

## 13. Troubleshooting

| Problem | What to do |
|---|---|
| `field … not found in type …` | An unknown key: a typo, or a key from another version. Fix it and run `tidywipe config validate` (exit 5). |
| `invalid configuration: …` | A value is out of range or not allowed; the message names the key. |
| The service isn't running | `systemctl status tidywipe-agent` and `journalctl -u tidywipe-agent -e`. |
| `cleanup is disabled` | `cleanup.enabled` is `false` in the configuration. |
| `--safe needs confirmation` | Run it in a terminal, or add `--yes` if you really mean it. |
| `another cleanup is already running` (exit 8) | Wait for it to finish. |
| Items stay `IN_USE` or `REVIEW` | That is deliberate. Stop the program holding the file, or decide yourself. |
| Deletion refused without root | Run cleanup with `sudo`; files opened by other users can only be checked as root. |
| `… is not a loopback address` | The API listens on loopback only; use an SSH tunnel (section 6). |
| A client fails in the TLS handshake | It isn't paired (`sudo tidywipe clients list`), or its certificate changed or expired. |
| The desktop warns about a changed agent certificate | The agent's identity changed (for example after `--purge`). Compare `sudo tidywipe api fingerprint` before trusting the new one. |
| No pending-update data | Only `apt` and `dnf` are supported. |

More cases: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## 14. Building from source

Requirements: Linux, Go 1.25 or newer (release builds: Go 1.27.5 or newer, enforced by `packaging/build-release.sh`), and optionally `make`. No C compiler is needed.

```sh
git clone https://github.com/hosseinSh1379/tiywipe-server-agent.git
cd tiywipe-server-agent
make                       # go vet, tests, and builds ./tidywipe
make check                 # everything CI runs (needs staticcheck and govulncheck)
make release VERSION=1.0.0 # reproducible release archive in dist/
```

Without `make`: `go test ./... && CGO_ENABLED=0 go build -trimpath -o tidywipe ./cmd/tidywipe`.

Release builds are reproducible. The build date is the commit date, and paths and build ids are stripped, so
rebuilding a tag with the same Go version produces the same binaries. See [docs/BUILD.md](docs/BUILD.md).

## Contributing and license

Contributions are welcome; please read [CONTRIBUTING.md](CONTRIBUTING.md) first. The agent is licensed under the
[Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE) and
[docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).
