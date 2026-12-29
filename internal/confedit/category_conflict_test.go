package confedit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
	"github.com/hosseinSh1379/tiywipe-server-agent/internal/install"
)

// The desktop's two corrections for a category listed in remote_cleanup.allowed_categories while the category is
// off (regression for 1.1.0-rc.2, where the desktop let users list a disabled category and the agent refused the
// result). These tests pin the agent behaviour the desktop relies on; they change nothing in the agent.

// conflicted is the default configuration hand-edited to list application_caches, which is off by default.
func conflicted(t *testing.T) string {
	t.Helper()
	const from = "  allowed_categories: []"
	if !strings.Contains(install.ConfigTemplate, from) {
		t.Fatalf("template has no %q line", from)
	}
	return strings.Replace(install.ConfigTemplate, from, "  allowed_categories: [logs, application_caches]   # hand-edited", 1)
}

func TestListingADisabledCategoryIsRefusedAndChangesNothing(t *testing.T) {
	s := newServer(t, install.ConfigTemplate, false)
	before := snapshotFiles(t, s.root)
	_, err := Set(s.env, "", []Edit{{"remote_cleanup.allowed_categories", []string{"logs", "application_caches"}}}, false)
	if code(err) != "invalid_result" {
		t.Fatalf("code %q (%v)", code(err), err)
	}
	if !strings.Contains(strings.Join(err.(*Error).Problems, "\n"), `"application_caches" is listed but the category is disabled`) {
		t.Fatalf("problems %v", err.(*Error).Problems)
	}
	if after := snapshotFiles(t, s.root); before != after || s.sd.count("restart") != 0 {
		t.Fatal("a refused change touched the server")
	}
}

func TestAnExistingConflictBlocksUnrelatedChangesUntilResolved(t *testing.T) {
	s := newServer(t, conflicted(t), false)
	before := snapshotFiles(t, s.root)
	if _, err := Set(s.env, "", []Edit{{"agent.log_level", "debug"}}, false); code(err) != "invalid_result" {
		t.Fatalf("code %q (%v)", code(err), err)
	}
	if snapshotFiles(t, s.root) != before {
		t.Fatal("files changed")
	}
}

func TestRemovingTheCategoryResolvesTheConflictAndKeepsEverythingElse(t *testing.T) {
	cfg := conflicted(t)
	s := newServer(t, cfg, false)
	res, err := Set(s.env, shaOf(cfg), []Edit{{"remote_cleanup.allowed_categories", []string{"logs"}}}, false)
	must(t, err)
	out := s.config(t)
	c, err := config.Parse([]byte(out))
	must(t, err)
	if got := c.RemoteCleanup.AllowedCategories; len(got) != 1 || got[0] != "logs" {
		t.Fatalf("allowed %v", got)
	}
	if c.Cleanup.ApplicationCaches.Enabled {
		t.Fatal("the category was switched on")
	}
	if !strings.Contains(out, "# hand-edited") || !strings.Contains(out, "# opt-in; pair a desktop") {
		t.Fatal("comments lost")
	}
	b, err := os.ReadFile(filepath.Join(s.root, install.ConfigDir, res.Backup))
	must(t, err)
	if string(b) != cfg {
		t.Fatal("backup is not the previous file")
	}
	if fi, _ := os.Stat(filepath.Join(s.root, config.DefaultPath)); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestSwitchingTheCategoryOnIsAnExplicitSeparateEdit(t *testing.T) {
	cfg := conflicted(t)
	s := newServer(t, cfg, false)
	res, err := Set(s.env, shaOf(cfg), []Edit{{"cleanup.application_caches.enabled", true}}, false)
	must(t, err)
	if len(res.Changed) != 1 || res.Changed[0] != "cleanup.application_caches.enabled" {
		t.Fatalf("changed %v", res.Changed)
	}
	c, err := config.Parse([]byte(s.config(t)))
	must(t, err)
	if !c.Cleanup.ApplicationCaches.Enabled || len(c.RemoteCleanup.AllowedCategories) != 2 {
		t.Fatalf("result %+v %v", c.Cleanup.ApplicationCaches, c.RemoteCleanup.AllowedCategories)
	}
}
