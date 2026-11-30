package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsAreValidAndSafe(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Cleanup.Automatic || len(c.Cleanup.AutomaticCategories) != 0 || !c.Cleanup.DryRunByDefault {
		t.Fatal("defaults must not enable automatic deletion")
	}
	if len(c.Cleanup.TemporaryFiles.Directories) != 0 || c.Cleanup.ApplicationCaches.Enabled {
		t.Fatal("no temp/cache scope may be approved by default")
	}
}

func TestEmptyAndPartialFiles(t *testing.T) {
	if _, err := Load(write(t, "")); err != nil {
		t.Fatalf("empty file: %v", err)
	}
	c, err := Load(write(t, "disk:\n  warning_percent: 70\n"))
	if err != nil || c.Disk.WarningPercent != 70 || c.Disk.CriticalPercent != 90 {
		t.Fatalf("partial: %v %+v", err, c.Disk)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestUnknownKeysRejected(t *testing.T) {
	_, err := Load(write(t, "cleanup:\n  automatc: true\n"))
	if err == nil || !strings.Contains(err.Error(), "automatc") {
		t.Fatalf("typo accepted: %v", err)
	}
}

func TestValidationProblems(t *testing.T) {
	cases := map[string]string{
		"cleanup:\n  logs:\n    directories: [/]\n":                      "too broad",
		"cleanup:\n  logs:\n    directories: [/etc/nginx]\n":             "protected",
		"cleanup:\n  temporary_files:\n    directories: [/tmp/*]\n":      "glob",
		"cleanup:\n  temporary_files:\n    directories: [/tmp/../etc]\n": "clean",
		"cleanup:\n  temporary_files:\n    directories: [tmp]\n":         "absolute",
		"cleanup:\n  automatic: true\n":                                  "automatic_categories is empty",
		"cleanup:\n  automatic_categories: [docker_logs]\n":              "not a cleanable",
		"cleanup:\n  automatic_categories: [application_caches]\n":       "disabled",
		"disk:\n  warning_percent: 95\n  critical_percent: 90\n":         "lower than",
		"local_api:\n  listen: 0.0.0.0:7443\n":                           "not a loopback",
		"local_api:\n  listen: localhost:7443\n":                         "literal IP",
		"local_api:\n  listen: 127.0.0.1:0\n":                            "invalid port",
		"local_api:\n  clients_file: clients.json\n":                     "clean absolute",
		"services:\n  watch: [\"--now\"]\n":                              "unit name",
		"agent:\n  monitoring_interval_seconds: 1\n":                     "between",
	}
	for yaml, want := range cases {
		_, err := Load(write(t, yaml))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", yaml, err, want)
		}
	}
	if _, err := Load(write(t, "local_api:\n  listen: \"[::1]:7443\"\n")); err != nil {
		t.Errorf("IPv6 loopback rejected: %v", err)
	}
	if _, err := Load(write(t, "local_api:\n  listen: 10.0.0.5:7443\n  allow_non_loopback: true\n")); err != nil {
		t.Errorf("explicit non-loopback rejected: %v", err)
	}
}

// A configuration written for an agent before 1.0 (which reported to a backend) still loads; the old keys are ignored.
func TestLegacyKeysAreAcceptedAndIgnored(t *testing.T) {
	c, err := Load(write(t, "agent:\n  accept_remote_policy: true\napi:\n  url: https://api.example.invalid\n  timeout_seconds: 15\n"+
		"reporting:\n  enabled: true\n  include_paths: true\nremote_cleanup:\n  poll_interval_seconds: 15\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Deprecated(), ","); got != "api,reporting,agent.accept_remote_policy,remote_cleanup.poll_interval_seconds" {
		t.Errorf("deprecated = %s", got)
	}
	if d := Defaults(); d.LocalAPI.Enabled || d.RemoteCleanup.Enabled || len(d.Deprecated()) != 0 {
		t.Error("defaults must have the local API and remote cleanup off")
	}
}

func TestUnitNames(t *testing.T) {
	for _, ok := range []string{"nginx.service", "postgresql@17-main.service", "docker.socket", "user-1000.slice"} {
		if !ValidUnitName(ok) {
			t.Errorf("%s rejected", ok)
		}
	}
	for _, bad := range []string{"-x", "a b", "a;b", "", "../x"} {
		if ValidUnitName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
