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

func TestEnableLocalAPIOnlyChangesANewConfiguration(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(t.TempDir(), "tidywipe")
	os.WriteFile(exe, []byte("#!/bin/true\n"), 0o755)
	o := Options{Root: root, Exe: exe, EnableLocalAPI: true, Run: func(string, ...string) error { return nil }}
	p, err := Install(o)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, ConfigDir, "config.yaml")
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !c.LocalAPI.Enabled || c.LocalAPI.Listen != "127.0.0.1:7443" || c.LocalAPI.AllowNonLoopback || c.RemoteCleanup.Enabled {
		t.Fatalf("local API config: %+v %+v", c.LocalAPI, c.RemoteCleanup)
	}
	if !strings.Contains(strings.Join(p.Steps, "\n"), "local API enabled on loopback") {
		t.Fatalf("plan: %v", p.Steps)
	}
	// Everything else is the default configuration.
	c.Path, c.LocalAPI.Enabled = "", false
	a, _ := yaml.Marshal(c)
	b, _ := yaml.Marshal(config.Defaults())
	if string(a) != string(b) {
		t.Fatal("--enable-local-api changed more than local_api.enabled")
	}
	// An existing configuration is kept byte for byte.
	custom := []byte("# mine\n")
	os.WriteFile(cfgPath, custom, 0o640)
	if p, err = Install(o); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != string(custom) {
		t.Fatal("existing configuration changed")
	}
	if !strings.Contains(strings.Join(p.Steps, "\n"), "local_api.enabled is left as it is") {
		t.Fatalf("plan: %v", p.Steps)
	}
	if _, err := withLocalAPIEnabled("no such line"); err == nil {
		t.Fatal("edited a template without the expected line")
	}
}

// A changed remote_cleanup section is applied by reinstalling: an installed helper's units are regenerated even
// without --enable-remote-cleanup (the desktop's Repair/Update), and HelperSandboxCurrent tells the helper whether
// its sandbox matches the configuration it is about to act on.
func TestReinstallRegeneratesAnInstalledHelperSandbox(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(t.TempDir(), "tidywipe")
	os.WriteFile(exe, []byte("#!/bin/true\n"), 0o755)
	noop := func(string, ...string) error { return nil }
	if _, err := Install(Options{Root: root, Exe: exe, EnableRemoteCleanup: true, Run: noop}); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, ConfigDir, "config.yaml")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := HelperSandboxCurrent(root, cfg); err != nil || !ok {
		t.Fatalf("fresh install: current=%v err=%v", ok, err)
	}
	// The administrator allows logs: the installed sandbox no longer matches.
	cfg.RemoteCleanup.Enabled = true
	cfg.RemoteCleanup.AllowedCategories = []string{"logs"}
	if ok, _ := HelperSandboxCurrent(root, cfg); ok {
		t.Fatal("a sandbox generated for another remote_cleanup section must not count as current")
	}
	raw, _ := os.ReadFile(cfgPath)
	if err := os.WriteFile(cfgPath, []byte(strings.Replace(string(raw), "allowed_categories: []", "allowed_categories: [logs]", 1)), 0o640); err != nil {
		t.Fatal(err)
	}
	p, err := Install(Options{Root: root, Exe: exe, Run: noop})
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := HelperSandboxCurrent(root, reloaded); err != nil || !ok {
		t.Fatalf("after reinstall: current=%v err=%v\nsteps: %v", ok, err, p.Steps)
	}
	svc, _ := os.ReadFile(filepath.Join(root, UnitDir, HelperService))
	if !strings.Contains(string(svc), " -/var/log\n") {
		t.Errorf("logs scope not writable after reinstall:\n%s", svc)
	}
	// No helper installed: a plain install still doesn't add one.
	root2 := t.TempDir()
	if _, err := Install(Options{Root: root2, Exe: exe, Run: noop}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root2, UnitDir, HelperService)); err == nil {
		t.Error("a plain install must not add the helper")
	}
}

// A desktop that scans and cleans in quick succession starts the helper several times within seconds; systemd's
// default start limit (5 in 10 s) left later requests unprocessed.
func TestHelperUnitAllowsFrequentStarts(t *testing.T) {
	c := config.Defaults()
	svc, _ := HelperUnits(c)
	unit := svc[:strings.Index(svc, "[Service]")]
	if !strings.Contains(unit, "StartLimitIntervalSec=60\n") || !strings.Contains(unit, "StartLimitBurst=60\n") {
		t.Fatalf("start limits missing from [Unit]:\n%s", unit)
	}
}
