# Dependencies and licenses

The agent is a single static Go binary (`CGO_ENABLED=0`). Everything below is compiled into it; nothing is
downloaded at run time.

## Runtime (compiled into the binary)

| Module | Version | License | Used for |
|---|---|---|---|
| Go standard library and runtime | toolchain used for the build (≥ 1.25) | BSD-3-Clause | everything, including TLS (crypto/tls) and X.509 |
| `golang.org/x/sys` | v0.44.0 | BSD-3-Clause | Linux system calls: `openat`/`unlinkat` without following symlinks, `statfs`, file leases |
| `gopkg.in/yaml.v3` | v3.0.1 | MIT (files ported from libyaml) and Apache-2.0 | strict parsing of `config.yaml` |

Checksums are pinned in `go.sum` and verified by the Go toolchain on every build. `go version -m tidywipe-linux-amd64`
prints the exact modules and hashes embedded in a release binary.

## Test-only

| Module | Version | License | Note |
|---|---|---|---|
| `gopkg.in/check.v1` | v0.0.0-20161208181325-20d25e280405 | BSD-2-Clause | required by yaml.v3's own tests; not linked into the agent |

## External programs the agent may run (never bundled)

Read-only, with fixed arguments, through `internal/sysexec` (no shell): `systemctl`, `journalctl --disk-usage`,
`apt list --upgradable` / `dnf check-update`. For cleanup, only by `tidywipe cleanup` or the root helper:
`journalctl --vacuum-time/--vacuum-size`, `apt-get clean`, `dnf clean packages`. The installer runs `useradd` and
`systemctl`. Programs are resolved only from fixed system directories with a fixed environment. Missing tools are
skipped.

## Updating dependencies

```sh
go get golang.org/x/sys@vX.Y.Z && go mod tidy
go test ./...                 # includes the network-isolation test
```

Review the changelog of every update. A new dependency needs a reason in the pull request, a compatible license
(Apache-2.0, MIT, BSD, ISC) and an entry in this file. Dependencies that make network calls are not accepted.
