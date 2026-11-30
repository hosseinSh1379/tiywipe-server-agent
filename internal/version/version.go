// Package version holds build information, set with -ldflags "-X github.com/hosseinSh1379/tiywipe-server-agent/internal/version.Version=...".
package version

import (
	"fmt"
	"runtime"
)

var (
	Version = "1.0.0-dev"
	Commit  = "unknown"
	Date    = "unknown"
)

func String() string {
	return fmt.Sprintf("tidywipe %s (commit %s, built %s, %s, %s/%s)", Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
