# Install, upgrade, uninstall

Supported: Linux with systemd, amd64 or arm64 (Debian/Ubuntu, RHEL/Alma/Rocky/Fedora and similar). One static binary.

## Install from a release archive

Download `tidywipe-agent-<version>-linux.tar.gz` and its `.sha256` from the
[releases page](https://github.com/hosseinSh1379/tiywipe-server-agent/releases), then:

```sh
sha256sum -c tidywipe-agent-1.0.0-linux.tar.gz.sha256
tar xzf tidywipe-agent-1.0.0-linux.tar.gz && cd 1.0.0
sha256sum -c SHA256SUMS                  # install.sh checks this too and refuses a mismatch
sudo ./install.sh --dry-run              # shows every step without changing anything
sudo ./install.sh
```

What the installer does:
1. Creates the system user `tidywipe-agent`, with no login shell and no home directory.
2. Installs `/usr/local/bin/tidywipe` (0755).
3. Writes `/etc/tidywipe-agent/config.yaml` (0640, root:tidywipe-agent). An existing file is kept.
4. Creates `/var/lib/tidywipe-agent` (0700, owned by the service user).
5. Writes and starts `tidywipe-agent.service`: unprivileged, no capabilities, loopback-only networking.

It opens no firewall port and makes no network request.

Optional parts (both off by default):

| Flag | Installs | Still requires in config.yaml |
|---|---|---|
| `--enable-auto-cleanup` | daily root timer running `tidywipe cleanup --automatic` | `cleanup.automatic: true` and `cleanup.automatic_categories` |
| `--enable-remote-cleanup` | root helper (`tidywipe-helper.path` and `.service`) for cleanup requested by a paired desktop | `local_api.enabled`, `remote_cleanup.enabled`, `remote_cleanup.allowed_categories` |

## Pair the TidyWipe desktop (optional)

1. In `/etc/tidywipe-agent/config.yaml`, set `local_api.enabled: true`. Leave `listen: 127.0.0.1:7443`.
2. Run `sudo systemctl restart tidywipe-agent`.
3. In the desktop, open **Servers → your server**, connect over SSH, and choose **Connect to agent** (Overview tab).
   On the first connection the desktop shows the certificate the agent presented. Compare it with:
   ```sh
   sudo tidywipe api fingerprint
   ```
   and trust it only if they match. The desktop pins it from then on and refuses a different certificate.
4. The agent refuses the desktop until you pair it. The desktop shows the exact command; it looks like:
   ```sh
   sudo tidywipe clients add --name "office laptop" --fingerprint sha256:<desktop fingerprint>
   ```
   The desktop's fingerprint is also listed in the server's **Settings** tab under **Server agent**. Then choose **Connect to agent** again.
5. The desktop connects through its SSH session. Port 7443 is never exposed.

To unpair, run `sudo tidywipe clients remove "office laptop"`. To list paired desktops, run
`sudo tidywipe clients list`.

## Upgrade

Run `sudo ./install.sh` from the new archive. The configuration, state, pairing list and server identity are kept.
Upgrading from 0.x removes reporting to the TidyWipe backend; see "Upgrading from 0.x" in the README.

## Uninstall

```sh
sudo tidywipe agent uninstall            # removes units and binary; keeps configuration and history
sudo tidywipe agent uninstall --purge    # also removes /etc/tidywipe-agent, /var/lib/tidywipe-agent,
                                         # /var/lib/tidywipe-helper and the system user
```

## Verify

```sh
tidywipe agent status
systemctl show tidywipe-agent -p IPAddressDeny -p IPAddressAllow -p User
sudo ss -tlnp | grep tidywipe            # only 127.0.0.1:7443, and only with the local API enabled
```
