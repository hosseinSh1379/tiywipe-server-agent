package confedit

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/install"
)

// rotationKeys are the settings of "Safely rotate and clean logs". `tidywipe config get` must list them and
// `config set` must accept them: before this was fixed, `config set remote_cleanup.allow_log_rotation=true` was
// refused with "not a setting that can be changed", so the feature could only be turned on by editing the file.
var rotationKeys = []string{
	"remote_cleanup.allow_log_rotation",
	"cleanup.service_logs.enabled", "cleanup.service_logs.nginx_directories", "cleanup.service_logs.postgresql_directories",
	"cleanup.service_logs.retention_days", "cleanup.service_logs.min_rotate_mb",
}

// configFrom110 is a configuration written by an agent 1.1.0 test build (2026-12-25): it has neither
// remote_cleanup.allow_log_rotation nor cleanup.service_logs. Remote cleanup is on with the logs and journal categories.
func configFrom110(t *testing.T) string {
	t.Helper()
	s := install.ConfigTemplate
	i := strings.Index(s, "  service_logs:")
	j := strings.Index(s, "\nanalysis:")
	if i < 0 || j < i {
		t.Fatal("fixture: no service_logs block in the template")
	}
	s = s[:i] + s[j+1:]
	s = strings.Replace(s, "  allow_log_rotation: false         # true allows the desktop's \"Safely rotate and clean logs\" (cleanup.service_logs)\n", "", 1)
	s = strings.Replace(s, "  enabled: false                    # opt-in; also needs local_api", "  enabled: true                     # opt-in; also needs local_api", 1)
	s = strings.Replace(s, "  allowed_categories: []            #", "  allowed_categories: [logs, journal] #", 1)
	if strings.Contains(s, "allow_log_rotation") || strings.Contains(s, "service_logs") || !strings.Contains(s, "allowed_categories: [logs, journal]") {
		t.Fatalf("fixture:\n%s", s)
	}
	return s
}

func TestRotationSettingsAreListedAndAccepted(t *testing.T) {
	for _, k := range rotationKeys {
		if !slices.Contains(Editable, k) {
			t.Errorf("%s isn't editable with config set", k)
		}
		if _, err := KindOf(k); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
	for arg, want := range map[string]any{
		"remote_cleanup.allow_log_rotation=true":                      true,
		"remote_cleanup.allow_log_rotation=false":                     false,
		"cleanup.service_logs.enabled=false":                          false,
		`cleanup.service_logs.nginx_directories=["/srv/nginx-logs"]`:  []string{"/srv/nginx-logs"},
		`cleanup.service_logs.postgresql_directories=["/srv/pg/log"]`: []string{"/srv/pg/log"},
		"cleanup.service_logs.retention_days=14":                      14,
		"cleanup.service_logs.min_rotate_mb=200":                      200,
	} {
		e, err := ParseAssignment(arg)
		if err != nil {
			t.Errorf("%s: %v", arg, err)
			continue
		}
		if !reflect.DeepEqual(e.Value, want) {
			t.Errorf("%s -> %#v", arg, e.Value)
		}
	}
	// The old desktop instructions' form ("KEY VALUE" instead of KEY=VALUE) is still refused.
	if _, err := ParseAssignment("remote_cleanup.allow_log_rotation"); err == nil {
		t.Error("an assignment without a value was accepted")
	}
}

func TestUpgradedConfigurationKeepsLogRotationOff(t *testing.T) {
	old := configFrom110(t)
	cfg, err := config.Parse([]byte(old))
	must(t, err)
	if cfg.RemoteCleanup.AllowLogRotation {
		t.Fatal("a 1.1.0 configuration turned log rotation on")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a 1.1.0 configuration is invalid for this agent: %v", err)
	}
	// The helper unit generated for it gives no write access to service log directories.
	svc, _ := install.HelperUnits(cfg)
	if strings.Contains(svc, "-/var/log/nginx") || strings.Contains(svc, "-/var/lib/pgsql/data/log") {
		t.Fatalf("service log directories writable while rotation is off:\n%s", svc)
	}

	// config get on that file: the settings are listed with their effective (default) values, and reported as
	// not present in the file.
	s := newServer(t, old, true)
	snap, err := Read(s.env)
	must(t, err)
	if !snap.Valid || !snap.HelperSandboxCurrent {
		t.Fatalf("snapshot: valid %v sandbox current %v problems %v", snap.Valid, snap.HelperSandboxCurrent, snap.Problems)
	}
	for _, k := range rotationKeys {
		if !slices.Contains(snap.Editable, k) {
			t.Errorf("config get doesn't list %s as editable", k)
		}
		if _, ok := snap.Values[k]; !ok {
			t.Errorf("config get shows no value for %s", k)
		}
		if slices.Contains(snap.Present, k) {
			t.Errorf("%s reported as present in a 1.1.0 file", k)
		}
	}
	if snap.Values["remote_cleanup.allow_log_rotation"] != false || snap.Values["cleanup.service_logs.enabled"] != true {
		t.Fatalf("values %v %v", snap.Values["remote_cleanup.allow_log_rotation"], snap.Values["cleanup.service_logs.enabled"])
	}
}

func TestEnablingLogRotationOnAnUpgradedServerRegeneratesTheHelper(t *testing.T) {
	old := configFrom110(t)
	s := newServer(t, old, true)
	unitPath := filepath.Join(s.root, install.UnitDir, install.HelperService)
	unitBefore, _ := os.ReadFile(unitPath)

	e, err := ParseAssignment("remote_cleanup.allow_log_rotation=true")
	must(t, err)
	res, err := Set(s.env, shaOf(old), []Edit{e}, false)
	must(t, err)
	if !slices.Equal(res.Changed, []string{"remote_cleanup.allow_log_rotation"}) {
		t.Fatalf("changed %v", res.Changed)
	}
	if !slices.Equal(res.UnitsUpdated, []string{install.HelperService}) || s.sd.count("daemon-reload") != 1 || s.sd.restarts != 1 {
		t.Fatalf("units %v calls %v", res.UnitsUpdated, s.sd.calls)
	}
	text := s.config(t)
	// Inserted under remote_cleanup; everything else in the file is unchanged.
	if !strings.Contains(text, "  allow_manual_selection: false") || !strings.Contains(text, "\n  allow_log_rotation: true\n") {
		t.Fatalf("not inserted under remote_cleanup:\n%s", text)
	}
	// Exactly one line was added: without it the file is the original, byte for byte.
	if strings.Replace(text, "  allow_log_rotation: true\n", "", 1) != old {
		t.Fatalf("more than the new line changed:\n%s", text)
	}
	unit, _ := os.ReadFile(unitPath)
	for _, d := range []string{" -/var/log/nginx", " -/var/lib/pgsql/data/log"} {
		if !strings.Contains(string(unit), d) {
			t.Fatalf("%s not writable after enabling rotation:\n%s", d, unit)
		}
	}
	if !res.Snapshot.HelperSandboxCurrent || res.Snapshot.Values["remote_cleanup.allow_log_rotation"] != true {
		t.Fatalf("snapshot %+v", res.Snapshot)
	}

	// Another approved nginx directory: the sandbox follows.
	e, err = ParseAssignment(`cleanup.service_logs.nginx_directories=["/var/log/nginx", "/var/log/nginx-extra"]`)
	must(t, err)
	res, err = Set(s.env, "", []Edit{e}, false)
	must(t, err)
	unit, _ = os.ReadFile(unitPath)
	if !slices.Equal(res.UnitsUpdated, []string{install.HelperService}) || !strings.Contains(string(unit), " -/var/log/nginx-extra") {
		t.Fatalf("units %v:\n%s", res.UnitsUpdated, unit)
	}

	// A protected location is never accepted as a service log directory, so it can't become writable.
	_, err = Set(s.env, "", []Edit{{"cleanup.service_logs.nginx_directories", []string{"/srv/nginx-logs"}}}, false)
	if code(err) != "invalid_result" {
		t.Fatalf("protected scope: %v", err)
	}

	// Turning it off again removes the write access: back to the unit of a server without rotation.
	_, err = Set(s.env, "", []Edit{{"remote_cleanup.allow_log_rotation", false}}, false)
	must(t, err)
	unit, _ = os.ReadFile(unitPath)
	if string(unit) != string(unitBefore) {
		t.Fatalf("unit after turning rotation off differs from the original:\n%s", unit)
	}
}

func TestEnablingLogRotationIsRefusedWithoutAnyScope(t *testing.T) {
	// Rotation needs service_logs or the journal category; with neither, validation refuses and nothing changes.
	cfg := "remote_cleanup:\n  enabled: true\n  allowed_categories: [logs]\ncleanup:\n  service_logs:\n    enabled: false\n"
	s := newServer(t, cfg, true)
	before := snapshotFiles(t, s.root)
	_, err := Set(s.env, "", []Edit{{"remote_cleanup.allow_log_rotation", true}}, false)
	if code(err) != "invalid_result" {
		t.Fatalf("got %v", err)
	}
	if snapshotFiles(t, s.root) != before || s.sd.restarts != 0 {
		t.Fatal("a refused change modified the server")
	}
}
