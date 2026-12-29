package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

// A customised configuration as an owner would have it after editing the template.
func customConfig() string {
	s := strings.Replace(ConfigTemplate, "  warning_percent: 80\n", "  warning_percent: 71   # mine\n", 1)
	return strings.Replace(s, "  allowed_categories: []", "  allowed_categories: [logs]", 1)
}

func TestEnableLocalAPIInConfigChangesOnlyThatValue(t *testing.T) {
	in := customConfig()
	out, changed, err := EnableLocalAPIInConfig([]byte(in))
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	inLines, outLines := strings.Split(in, "\n"), strings.Split(string(out), "\n")
	if len(inLines) != len(outLines) {
		t.Fatal("line count changed")
	}
	diff := 0
	for i := range inLines {
		if inLines[i] != outLines[i] {
			diff++
			if strings.TrimSpace(strings.SplitN(outLines[i], "#", 2)[0]) != "enabled: true" ||
				strings.Index(outLines[i], "#") != strings.Index(inLines[i], "#") {
				t.Fatalf("unexpected change: %q -> %q", inLines[i], outLines[i])
			}
		}
	}
	if diff != 1 {
		t.Fatalf("%d lines changed", diff)
	}
	c, err := config.Parse(out)
	if err != nil || !c.LocalAPI.Enabled || c.Disk.WarningPercent != 71 || len(c.RemoteCleanup.AllowedCategories) != 1 {
		t.Fatalf("parsed: %v %+v", err, c)
	}
	// Already on: nothing to do.
	again, changed, err := EnableLocalAPIInConfig(out)
	if err != nil || changed || string(again) != string(out) {
		t.Fatal("an enabled API was changed again")
	}
}

func TestEnableLocalAPIInConfigAppendsAMissingSection(t *testing.T) {
	in := "disk:\n  warning_percent: 70\n" // no trailing comment, no local_api
	out, changed, err := EnableLocalAPIInConfig([]byte(in))
	if err != nil || !changed || !strings.HasPrefix(string(out), in) {
		t.Fatalf("%v %v %q", changed, err, out)
	}
	c, _ := config.Parse(out)
	if !c.LocalAPI.Enabled || c.Disk.WarningPercent != 70 || c.LocalAPI.Listen != "127.0.0.1:7443" {
		t.Fatalf("%+v", c.LocalAPI)
	}
	empty, changed, err := EnableLocalAPIInConfig(nil)
	if err != nil || !changed {
		t.Fatal(err)
	}
	if c, _ := config.Parse(empty); !c.LocalAPI.Enabled {
		t.Fatal("empty file")
	}
}

func TestEnableLocalAPIInConfigRefusesWhatItCantEditSafely(t *testing.T) {
	for name, in := range map[string]string{
		"invalid":        "disk: [\n",
		"unknown key":    "disk:\n  warning_percnt: 70\n",
		"flow root":      "{local_api: {enabled: false}}\n",
		"no enabled key": "local_api:\n  listen: 127.0.0.1:7443\n",
		"quoted":         "local_api:\n  enabled: \"false\"\n",
		"spelled False":  "local_api:\n  enabled: False\n",
		"not a mapping":  "local_api: []\n",
	} {
		if out, _, err := EnableLocalAPIInConfig([]byte(in)); err == nil {
			t.Errorf("%s: accepted, wrote %q", name, out)
		}
	}
}

func TestInstallEnablesTheLocalAPIInAnExistingConfiguration(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(t.TempDir(), "tidywipe")
	os.WriteFile(exe, []byte("#!/bin/true\n"), 0o755)
	cfgPath := filepath.Join(root, ConfigDir, "config.yaml")
	os.MkdirAll(filepath.Dir(cfgPath), 0o755)
	custom := customConfig()
	os.WriteFile(cfgPath, []byte(custom), 0o640)
	nop := func(string, ...string) error { return nil }

	// --enable-local-api alone never touches an existing configuration.
	if _, err := Install(Options{Root: root, Exe: exe, EnableLocalAPI: true, Run: nop}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != custom {
		t.Fatal("--enable-local-api changed an existing configuration")
	}
	// Dry run: planned, nothing written.
	p, err := Install(Options{Root: root, Exe: exe, EnableLocalAPIInConfig: true, DryRun: true, Run: nop})
	if err != nil || !strings.Contains(strings.Join(p.Steps, "\n"), "set local_api.enabled: true") {
		t.Fatalf("%v %v", err, p)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != custom {
		t.Fatal("dry run changed the configuration")
	}

	if _, err = Install(Options{Root: root, Exe: exe, EnableLocalAPIInConfig: true, Run: nop}); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgPath)
	if err != nil || !c.LocalAPI.Enabled || c.Disk.WarningPercent != 71 {
		t.Fatalf("%v %+v", err, c)
	}
	if fi, _ := os.Stat(cfgPath); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	backups, _ := filepath.Glob(cfgPath + ".bak-*")
	if len(backups) != 1 {
		t.Fatalf("backups: %v", backups)
	}
	if b, _ := os.ReadFile(backups[0]); string(b) != custom {
		t.Fatal("backup isn't the previous file")
	}
	if fi, _ := os.Stat(backups[0]); fi.Mode().Perm() != 0o640 {
		t.Fatal("backup mode")
	}
	// Running it again changes nothing and makes no second backup.
	after, _ := os.ReadFile(cfgPath)
	if p, err = Install(Options{Root: root, Exe: exe, EnableLocalAPIInConfig: true, Run: nop}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != string(after) {
		t.Fatal("changed again")
	}
	if b, _ := filepath.Glob(cfgPath + ".bak-*"); len(b) != 1 || !strings.Contains(strings.Join(p.Steps, "\n"), "already true") {
		t.Fatalf("second run: %v %v", b, p.Steps)
	}
}

func TestInstallRefusesAnUneditableConfigurationBeforeChangingAnything(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(t.TempDir(), "tidywipe")
	os.WriteFile(exe, []byte("#!/bin/true\n"), 0o755)
	cfgPath := filepath.Join(root, ConfigDir, "config.yaml")
	os.MkdirAll(filepath.Dir(cfgPath), 0o755)
	bad := "local_api:\n  enabled: \"false\"\n"
	os.WriteFile(cfgPath, []byte(bad), 0o640)
	_, err := Install(Options{Root: root, Exe: exe, EnableLocalAPIInConfig: true, Run: func(string, ...string) error { return nil }})
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, BinPath)); err == nil {
		t.Fatal("the binary was installed despite the refusal")
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != bad {
		t.Fatal("configuration changed")
	}
}

func TestInstallWithoutAConfigurationWritesOneWithTheLocalAPIOn(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(t.TempDir(), "tidywipe")
	os.WriteFile(exe, []byte("#!/bin/true\n"), 0o755)
	if _, err := Install(Options{Root: root, Exe: exe, EnableLocalAPIInConfig: true, Run: func(string, ...string) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(filepath.Join(root, ConfigDir, "config.yaml"))
	if err != nil || !c.LocalAPI.Enabled {
		t.Fatalf("%v", err)
	}
	if b, _ := filepath.Glob(filepath.Join(root, ConfigDir, "config.yaml.bak-*")); len(b) != 0 {
		t.Fatal("backup of a file that didn't exist")
	}
}
