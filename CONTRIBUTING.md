# Contributing

Thank you for helping. The agent runs as a service on other people's servers, so changes are judged first on
safety, then on usefulness.

## Ground rules

- **No outbound network code.** No telemetry, update checks, crash reporting or "phone home", not even opt-in.
  `go test ./internal/isolation` fails on outbound network APIs and remote URLs in non-test code.
- **No new ways to delete.** New cleanup categories need a design discussion first. Every deletion goes through
  `internal/safefs` (no symlink following, same filesystem, open-file check) and is recorded in the local history.
- **No arbitrary input reaches a shell.** External tools run through `internal/sysexec` with fixed argument lists.
- **Read-only stays read-only.** Monitoring and analysis code must not write outside the state directory.
- **The service stays unprivileged.** Anything that needs root belongs in the helper and must be expressible as a
  predefined operation with category names only.
- Keep dependencies minimal; see [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

## Development

```sh
make            # go vet, go test, build ./tidywipe
make race       # race detector on every package
make check      # everything CI runs: vet, staticcheck, tests, race, govulncheck, examples/ drift
make examples   # regenerate examples/ after changing the configuration template or the systemd units
```

Tests use temporary directories only. Never run destructive tests against a real server's system directories; the
cleanup tests build their own scopes under `t.TempDir()`.

## Pull requests

- One topic per pull request, with tests for the behaviour you change (and for the refusal paths, not only the
  happy path).
- Update the documentation in `docs/` and the CLI help when behaviour changes.
- By contributing you agree that your contribution is licensed under the Apache License 2.0.

## Reporting security issues

Not in public issues — see [SECURITY.md](SECURITY.md).
