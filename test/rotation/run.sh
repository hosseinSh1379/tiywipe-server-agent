#!/bin/bash
# Runs the log-rotation integration test against real nginx, PostgreSQL and journald in a disposable container
# (no network while testing, 2 GB memory). Builds the image once (needs the network for apt), then compiles the
# test binary offline with the host's Go module cache.
#   GOMOD=/path/to/go/pkg/mod test/rotation/run.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
AGENT=$(cd "$HERE/../.." && pwd)
IMG=tidywipe-rotation-test
WORK=$(mktemp -d)
trap 'docker run --rm -v "$WORK:/w" alpine:latest rm -rf /w/out /w/rot.test >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
docker image inspect "$IMG" >/dev/null 2>&1 || docker build -q -t "$IMG" "$HERE" >/dev/null
docker run --rm --network none --memory 2g -v "$AGENT:/src:ro" -v "${GOMOD:?}:/gomod:ro" -v "$WORK:/w" \
  -e GOMODCACHE=/gomod -e GOPROXY=off -e GOFLAGS=-mod=mod -e GOTOOLCHAIN=local -e CGO_ENABLED=0 -e GOCACHE=/tmp/gocache \
  -w /src golang:1.27 go test -c -tags rotation_integration -o /w/rot.test ./internal/cleanup
tr -d '\r' < "$HERE/inside.sh" > "$WORK/inside.sh"
docker run --rm --network none --cap-add LEASE --memory 2g --memory-swap 2g --cpus 2 --pids-limit 512 -v "$WORK:/w" "$IMG" bash /w/inside.sh
