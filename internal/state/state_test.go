package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryRingsAndStatus(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(s.Dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode %o", fi.Mode().Perm())
	}
	for i := 0; i < 5; i++ {
		s.AppendHistory(map[string]any{"type": "run", "n": i})
		s.AppendHistory(map[string]any{"type": "item", "n": i})
	}
	runs, _ := s.History("run", 3)
	if len(runs) != 3 || string(runs[0]) != `{"n":4,"type":"run"}` {
		t.Fatalf("history: %s", runs)
	}

	for i := 0; i < 500; i++ {
		if err := s.AppendMetric(Sample{At: time.Unix(int64(i), 0), CPUPercent: float64(i)}, 100); err != nil {
			t.Fatal(err)
		}
	}
	m, _ := s.Metrics(0)
	if len(m) > 200 || m[len(m)-1].CPUPercent != 499 {
		t.Fatalf("metric ring unbounded or wrong: %d", len(m))
	}
	m, _ = s.Metrics(10)
	if len(m) != 10 || m[0].CPUPercent != 490 {
		t.Fatalf("metric limit: %+v", m[0])
	}

	if err := s.SaveStatus(Status{Version: "1.0.0", LocalAPI: "127.0.0.1:7443"}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(s.Dir, "status.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("status mode %o", fi.Mode().Perm())
	}
	if st, _ := s.LoadStatus(); st == nil || st.LocalAPI != "127.0.0.1:7443" {
		t.Fatalf("status: %+v", st)
	}
}

func TestRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	os.Mkdir(real, 0o700)
	link := filepath.Join(dir, "link")
	os.Symlink(real, link)
	if _, err := Open(link); err == nil {
		t.Fatal("symlinked state dir accepted")
	}
	s, _ := Open(real)
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	os.Symlink(victim, filepath.Join(real, "history.jsonl"))
	if err := s.AppendHistory(map[string]string{"type": "run"}); err == nil {
		t.Fatal("history written through a symlink")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatal("victim modified")
	}
}

func TestTornLineIsSkipped(t *testing.T) {
	s, _ := Open(t.TempDir())
	s.AppendMetric(Sample{CPUPercent: 1}, 10)
	f, _ := os.OpenFile(filepath.Join(s.Dir, "metrics.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"cpuPerc`)
	f.Close()
	m, err := s.Metrics(0)
	if err != nil || len(m) != 1 {
		t.Fatalf("%v %d", err, len(m))
	}
}

func TestHardLinkedHistoryIsRefused(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(dir, "history.jsonl")); err != nil {
		t.Skip("hard links not possible here:", err)
	}
	if err := s.AppendHistory(map[string]string{"type": "run"}); !errors.Is(err, ErrUnsafeStateFile) {
		t.Fatalf("want ErrUnsafeStateFile, got %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep\n" {
		t.Fatalf("victim written: %q", b)
	}
}
