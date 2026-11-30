package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

func TestTemplateMatchesDefaults(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte(ConfigTemplate), 0o644)
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	c.Path = ""
	d := config.Defaults()
	a, _ := yaml.Marshal(c) // nil and empty lists are equivalent
	b, _ := yaml.Marshal(d)
	if string(a) != string(b) {
		t.Fatalf("template differs from defaults:\n%+v\n%+v", c, d)
	}
}

func TestInstallIntoRootAndUninstall(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(t.TempDir(), "tidywipe")
	os.WriteFile(exe, []byte("#!/bin/true\n"), 0o755)
	ran := false
	o := Options{Root: root, Exe: exe, EnableAutoCleanup: true, Run: func(string, ...string) error { ran = true; return nil }}
	if _, err := Install(o); err != nil {
		t.Fatal(err)
	}
	if ran {
		t.Fatal("system commands ran for a non-/ root")
	}
	for _, f := range []string{BinPath, ConfigDir + "/config.yaml", UnitDir + "/" + ServiceName, UnitDir + "/" + CleanupService, UnitDir + "/" + CleanupTimer} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			t.Errorf("%s missing", f)
		}
	}
	if fi, _ := os.Stat(filepath.Join(root, config.DefaultStateDir)); fi == nil || fi.Mode().Perm() != 0o700 {
		t.Error("state dir mode")
	}
	unit, _ := os.ReadFile(filepath.Join(root, UnitDir, ServiceName))
	for _, want := range []string{"User=tidywipe-agent", "NoNewPrivileges=yes", "ProtectSystem=strict", "CapabilityBoundingSet=\n", "MemoryMax="} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("service unit lacks %q", want)
		}
	}
	svc, _ := os.ReadFile(filepath.Join(root, UnitDir, CleanupService))
	if !strings.Contains(string(svc), "PrivateNetwork=yes") || !strings.Contains(string(svc), "cleanup --automatic") {
		t.Error("cleanup unit")
	}
	// Existing configuration is preserved on reinstall.
	cfg := filepath.Join(root, ConfigDir, "config.yaml")
	os.WriteFile(cfg, []byte("disk:\n  warning_percent: 70\n"), 0o640)
	if _, err := Install(o); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cfg); !strings.Contains(string(b), "70") {
		t.Fatal("configuration overwritten")
	}
	// A file next to ours that we don't own must survive a purge.
	other := filepath.Join(root, "etc", "other.conf")
	os.WriteFile(other, []byte("x"), 0o644)
	if _, err := Uninstall(Options{Root: root}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg); err != nil {
		t.Fatal("uninstall without purge removed the configuration")
	}
	if _, err := os.Stat(filepath.Join(root, BinPath)); err == nil {
		t.Fatal("binary not removed")
	}
	if _, err := Uninstall(Options{Root: root}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ConfigDir)); err == nil {
		t.Fatal("purge kept configuration")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("uninstall removed a file it does not own")
	}
}

func TestCleanupUnitsWritableOnlyApprovedScopes(t *testing.T) {
	c := config.Defaults()
	c.Cleanup.TemporaryFiles.Directories = []string{"/var/tmp/app"}
	c.Cleanup.Automatic = true
	c.Cleanup.AutomaticCategories = []string{"temporary_files"}
	svc, _ := CleanupUnits(c)
	if !strings.Contains(svc, "ReadWritePaths=/var/lib/tidywipe-agent -/var/tmp/app\n") {
		t.Fatalf("ReadWritePaths: %s", svc)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	root := t.TempDir()
	p, err := Install(Options{Root: root, Exe: "/bin/true", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 || len(p.Steps) == 0 {
		t.Fatalf("dry run wrote %d entries", len(entries))
	}
}

func TestRemoteCleanupHelperInstall(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(t.TempDir(), "tidywipe")
	os.WriteFile(exe, []byte("#!/bin/true\n"), 0o755)
	if _, err := Install(Options{Root: root, Exe: exe, EnableRemoteCleanup: true, Run: func(string, ...string) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	for f, mode := range map[string]os.FileMode{"/var/lib/tidywipe-helper": 0o711, "/var/lib/tidywipe-helper/requests": 0o730,
		"/var/lib/tidywipe-helper/out": 0o750, "/var/lib/tidywipe-helper/private": 0o700} {
		fi, err := os.Lstat(filepath.Join(root, f))
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	svc, _ := os.ReadFile(filepath.Join(root, UnitDir, HelperService))
	for _, want := range []string{"helper run --config", "PrivateNetwork=yes", "ProtectSystem=strict", "Type=oneshot",
		"ReadWritePaths=/var/lib/tidywipe-agent /var/lib/tidywipe-helper\n"} {
		if !strings.Contains(string(svc), want) {
			t.Errorf("helper unit lacks %q:\n%s", want, svc)
		}
	}
	pth, _ := os.ReadFile(filepath.Join(root, UnitDir, HelperPath))
	if !strings.Contains(string(pth), "DirectoryNotEmpty=/var/lib/tidywipe-helper/requests") {
		t.Errorf("path unit: %s", pth)
	}
	agentUnit, _ := os.ReadFile(filepath.Join(root, UnitDir, ServiceName))
	if !strings.Contains(string(agentUnit), "ReadWritePaths=/var/lib/tidywipe-agent -/var/lib/tidywipe-helper/requests\n") ||
		!strings.Contains(string(agentUnit), "CapabilityBoundingSet=\n") || !strings.Contains(string(agentUnit), "User=tidywipe-agent") {
		t.Error("agent unit must stay unprivileged and may only add the request spool")
	}
	if _, err := Uninstall(Options{Root: root}, true); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{UnitDir + "/" + HelperService, UnitDir + "/" + HelperPath, "/var/lib/tidywipe-helper"} {
		if _, err := os.Lstat(filepath.Join(root, f)); err == nil {
			t.Errorf("%s left after purge", f)
		}
	}
}

func TestHelperUnitWritesOnlyAllowedScopes(t *testing.T) {
	c := config.Defaults()
	c.Cleanup.TemporaryFiles.Directories = []string{"/var/tmp/app"}
	c.RemoteCleanup.Enabled = true
	c.RemoteCleanup.AllowedCategories = []string{"logs"}
	svc, _ := HelperUnits(c)
	if !strings.Contains(svc, "ReadWritePaths=/var/lib/tidywipe-agent /var/lib/tidywipe-helper -/var/log\n") || strings.Contains(svc, "/var/tmp/app") {
		t.Fatalf("ReadWritePaths: %s", svc)
	}
}

// An upgrade must restart the running agent (enable --now leaves an active unit on the old binary), and the
// restart must come after the helper path unit is enabled.
func TestSystemctlStepsAlwaysRestartTheAgentLast(t *testing.T) {
	for _, o := range []Options{{}, {EnableRemoteCleanup: true}, {EnableAutoCleanup: true, EnableRemoteCleanup: true}} {
		steps := systemctlSteps(o)
		last := strings.Join(steps[len(steps)-1], " ")
		if last != "restart "+ServiceName {
			t.Fatalf("%+v: last step %q, want restart", o, last)
		}
		for _, s := range steps {
			if strings.Join(s, " ") == "enable --now "+ServiceName {
				t.Fatalf("%+v: enable --now on the agent doesn't restart an upgraded service", o)
			}
		}
		helper := false
		for _, s := range steps {
			helper = helper || strings.Join(s, " ") == "enable --now "+HelperPath
		}
		if helper != o.EnableRemoteCleanup {
			t.Fatalf("%+v: helper path enabled = %v", o, helper)
		}
	}
}

// Scan-only mode (remote_cleanup.enabled with no allowed categories): no cleanup scope is writable, so the kernel
// refuses any deletion, and CAP_FOWNER is dropped.
func TestScanOnlyHelperUnitCanWriteNoScope(t *testing.T) {
	c := config.Defaults()
	c.RemoteCleanup.Enabled = true
	c.RemoteCleanup.AllowedCategories = []string{}
	if err := c.Validate(); err != nil {
		t.Fatalf("scan-only config rejected: %v", err)
	}
	svc, _ := HelperUnits(c)
	if !strings.Contains(svc, "ReadWritePaths=/var/lib/tidywipe-agent /var/lib/tidywipe-helper\n") {
		t.Fatalf("ReadWritePaths: %s", svc)
	}
	if !strings.Contains(svc, "ProtectSystem=strict\n") || !strings.Contains(svc, "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_LEASE\n") {
		t.Fatalf("hardening: %s", svc)
	}
	for _, s := range []string{"/var/log", "/var/tmp", "/var/crash", "/var/cache", "CAP_FOWNER"} {
		if strings.Contains(svc, s) {
			t.Fatalf("scan-only unit contains %s", s)
		}
	}
}

func TestServiceUnitIsLoopbackOnly(t *testing.T) {
	u := ServiceUnit(nil, false)
	for _, want := range []string{"IPAddressDeny=any", "IPAddressAllow=localhost", "User=tidywipe-agent", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("service unit lacks %q", want)
		}
	}
	if strings.Contains(u, "network-online") {
		t.Error("the agent must not wait for outbound networking")
	}
	if strings.Contains(ServiceUnit(nil, true), "IPAddressDeny") {
		t.Error("allow_non_loopback keeps the loopback filter (the API would be unreachable)")
	}
}
