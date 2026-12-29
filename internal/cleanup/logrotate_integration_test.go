//go:build rotation_integration

package cleanup

// Run against real services in a disposable container (see test/rotation/run.sh): the real environment, nothing faked.
//   ROT_PG_DIRS=dir[,dir]   approved PostgreSQL log directories
//   ROT_JOURNAL=1           the journal category is allowed
//   ROT_OUT=/out/name       writes name-plan.json (and name-run.json with ROT_EXECUTE=1)

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/config"
)

func TestRotationOnRealServices(t *testing.T) {
	cfg := config.Defaults()
	cfg.Cleanup.ServiceLogs.NginxDirectories = []string{"/var/log/nginx"}
	cfg.Cleanup.ServiceLogs.PostgresqlDirectories = strings.Split(os.Getenv("ROT_PG_DIRS"), ",")
	cfg.Cleanup.ServiceLogs.MinRotateMB = 1
	cfg.Cleanup.ServiceLogs.RetentionDays = 30
	cfg.Cleanup.Journal.MaxSizeMB = 16
	cfg.RemoteCleanup.Enabled = true
	cfg.RemoteCleanup.AllowLogRotation = true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	env := NewRotationEnv(cfg, os.Getenv("ROT_JOURNAL") == "1")
	out := os.Getenv("ROT_OUT")
	p := PlanRotation(context.Background(), env, strings.Repeat("a", 32))
	save := func(name string, v any) {
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(out+"-"+name+".json", b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	save("plan", p)
	if os.Getenv("ROT_EXECUTE") != "1" {
		return
	}
	res, err := ExecuteRotation(context.Background(), env, &rotAudit{}, "/tmp/tidywipe-rotation.lock", p, strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	save("run", res)
}
