// Package sysexec resolves and runs system programs (systemctl, journalctl, apt-get, useradd, ...) from fixed system
// directories only. exec.Command resolves a bare name with the *caller's* PATH, so a root invocation from a shell
// whose PATH contains a user-writable directory could otherwise run a planted program as root.
package sysexec

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

// Dirs are the only directories searched, in order.
var Dirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// Env is the environment given to child processes.
var Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND=noninteractive",
	"SYSTEMD_PAGER=", "SYSTEMD_COLORS=0", "PAGER=cat"}

// ErrNotFound is returned when the program is not in any of Dirs.
var ErrNotFound = errors.New("not found in the system directories")

// LookPath returns the absolute path of a program found in Dirs. Names containing a slash are rejected.
func LookPath(name string) (string, error) {
	if name == "" || filepath.Base(name) != name {
		return "", &exec.Error{Name: name, Err: errors.New("program names must not contain a path")}
	}
	for _, dir := range Dirs {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", &exec.Error{Name: name, Err: ErrNotFound}
}

// CommandContext is exec.CommandContext with the program resolved by LookPath and a fixed environment.
func CommandContext(ctx context.Context, name string, args ...string) (*exec.Cmd, error) {
	p, err := LookPath(name)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, p, args...)
	cmd.Env = Env
	return cmd, nil
}
