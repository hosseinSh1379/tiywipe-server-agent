package sysexec

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCallerPathIsIgnored(t *testing.T) {
	// A planted "systemctl" first in PATH must not be used.
	dir := t.TempDir()
	planted := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(planted, []byte("#!/bin/sh\necho planted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	old := Dirs
	t.Cleanup(func() { Dirs = old })
	Dirs = []string{t.TempDir()} // no real systemctl either
	if p, err := LookPath("systemctl"); err == nil {
		t.Fatalf("resolved %s from the caller's PATH", p)
	}
	if _, err := CommandContext(context.Background(), "systemctl"); err == nil {
		t.Fatal("command created from the caller's PATH")
	}
}

func TestRejectsPathsAndFindsSystemPrograms(t *testing.T) {
	for _, n := range []string{"", "./sh", "/bin/sh", "../sh"} {
		if _, err := LookPath(n); err == nil {
			t.Fatalf("%q accepted", n)
		}
	}
	p, err := LookPath("sh")
	if err != nil || !filepath.IsAbs(p) {
		t.Fatalf("sh: %q %v", p, err)
	}
	cmd, err := CommandContext(context.Background(), "sh", "-c", "echo $PATH")
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.Output()
	if err != nil || string(out) != "/usr/sbin:/usr/bin:/sbin:/bin\n" {
		t.Fatalf("env: %q %v", out, err)
	}
}
