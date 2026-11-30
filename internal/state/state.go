// Package state keeps the agent's local data in one directory (0700): cleanup history (append-only audit trail),
// bounded metric history, status and the local API's server identity. Nothing here is sent anywhere. Files are
// written without following symlinks, and replaced atomically.
package state

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const (
	historyFile = "history.jsonl"
	metricsFile = "metrics.jsonl"
	statusFile  = "status.json"
	lockFile    = "cleanup.lock"

	// ServiceUser owns the state directory when the agent runs as a systemd service.
	ServiceUser = "tidywipe-agent"

	maxHistoryBytes = 5 << 20
)

type Store struct{ Dir string }

// ResolveDir picks the state directory: the configured one, else the system directory when it exists and is
// accessible, else a per-user directory (so the CLI works for ordinary users).
func ResolveDir(configured, systemDefault string) string {
	if configured != "" {
		return configured
	}
	if unix.Access(systemDefault, unix.W_OK|unix.X_OK) == nil || os.Geteuid() == 0 {
		return systemDefault
	}
	if x := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(x) {
		return filepath.Join(x, "tidywipe-agent")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "state", "tidywipe-agent")
	}
	return filepath.Join(os.TempDir(), "tidywipe-agent-"+strconv.Itoa(os.Getuid()))
}

// Open creates the directory if needed (0700) and refuses a symlinked directory.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("state directory %s: %w", dir, err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("state directory %s is not a real directory", dir)
	}
	return &Store{Dir: dir}, nil
}

func (s *Store) path(name string) string { return filepath.Join(s.Dir, name) }

// LockPath is the cleanup lock file.
func (s *Store) LockPath() string { return s.path(lockFile) }

// ---- history (append-only audit trail) -------------------------------------------------------------------------

// AppendHistory appends one JSON line and syncs it. The file rotates once at 5 MiB (one previous file kept).
func (s *Store) AppendHistory(v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p := s.path(historyFile)
	if fi, err := os.Lstat(p); err == nil && fi.Size() > maxHistoryBytes {
		_ = os.Rename(p, p+".1")
	}
	f, err := openAppend(p)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	chownFD(f)
	return nil
}

// History returns the newest history lines of the given type (newest first), at most limit.
func (s *Store) History(typ string, limit int) ([]json.RawMessage, error) {
	var all []json.RawMessage
	for _, name := range []string{historyFile + ".1", historyFile} {
		lines, err := readLines(s.path(name), 0)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		for _, l := range lines {
			var head struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(l, &head) == nil && (typ == "" || head.Type == typ) {
				all = append(all, l)
			}
		}
	}
	out := make([]json.RawMessage, 0, min(limit, len(all)))
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, all[i])
	}
	return out, nil
}

// ---- bounded JSONL rings (metrics) ---------------------------------------------------------------

// Sample is one compact metric sample (local history; served to paired clients by the local API).
type Sample struct {
	At                time.Time `json:"at"`
	CPUPercent        float64   `json:"cpuPercent"`
	Load1             float64   `json:"load1"`
	MemUsedBytes      int64     `json:"memUsedBytes"`
	MemTotalBytes     int64     `json:"memTotalBytes"`
	SwapUsedBytes     int64     `json:"swapUsedBytes"`
	SwapTotalBytes    int64     `json:"swapTotalBytes"`
	DiskUsedBytes     int64     `json:"diskUsedBytes"`
	DiskTotalBytes    int64     `json:"diskTotalBytes"`
	InodesUsedPercent float64   `json:"inodesUsedPercent"`
	NetRxBytes        int64     `json:"netRxBytes"`
	NetTxBytes        int64     `json:"netTxBytes"`
}

// AppendMetric adds a sample to the local metric history, keeping at most max samples.
func (s *Store) AppendMetric(sample Sample, max int) error {
	return appendRing(s.path(metricsFile), sample, max)
}

// Metrics returns the local metric history (oldest first), at most limit newest samples.
func (s *Store) Metrics(limit int) ([]Sample, error) {
	return readRing[Sample](s.path(metricsFile), limit)
}

func appendRing(p string, v any, max int) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := openAppend(p)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(line, '\n'))
	fi, _ := f.Stat()
	f.Close()
	if werr != nil {
		return werr
	}
	// Compact lazily: only when the file is clearly over the bound (amortised O(1) per append).
	if fi != nil && fi.Size() > int64(max)*int64(len(line)+1)*2 {
		lines, err := readLines(p, 0)
		if err != nil {
			return err
		}
		if len(lines) > max {
			return writeAtomic(p, joinLines(lines[len(lines)-max:]), 0o600)
		}
	}
	return nil
}

func readRing[T any](p string, limit int) ([]T, error) {
	lines, err := readLines(p, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if limit > 0 && len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	out := make([]T, 0, len(lines))
	for _, l := range lines {
		var v T
		if json.Unmarshal(l, &v) == nil { // a torn last line after a crash is skipped
			out = append(out, v)
		}
	}
	return out, nil
}

func readLines(p string, _ int) ([]json.RawMessage, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []json.RawMessage
	r := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := r.ReadBytes('\n')
		line = bytes.TrimSpace(line)
		if len(line) > 0 && len(line) < 1<<20 {
			out = append(out, json.RawMessage(append([]byte(nil), line...)))
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

func joinLines(lines []json.RawMessage) []byte {
	var b bytes.Buffer
	for _, l := range lines {
		b.Write(l)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// writeAtomic writes a temp file in the same directory and renames it over the target.
func writeAtomic(p string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	chownFD(tmp) // before the rename, on the descriptor: never on a path the service user could swap
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, p)
}

// ---- status ----------------------------------------------------------------------------------------

// Status is written by the running agent and read by `tidywipe agent status`.
type Status struct {
	PID                 int       `json:"pid"`
	Version             string    `json:"version"`
	StartedAt           time.Time `json:"started_at"`
	UpdatedAt           time.Time `json:"updated_at"`
	LastSampleAt        time.Time `json:"last_sample_at,omitempty"`
	LastScanAt          time.Time `json:"last_scan_at,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
	LastScanRecoverable int64     `json:"last_scan_recoverable_bytes"`
	// LocalAPI is the address the local API listens on ("" = disabled).
	LocalAPI string `json:"local_api,omitempty"`
}

func (s *Store) SaveStatus(st Status) error   { return s.saveJSON(statusFile, st) }
func (s *Store) LoadStatus() (*Status, error) { return loadJSON[Status](s.path(statusFile)) }

func (s *Store) saveJSON(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	p := s.path(name)
	return writeAtomic(p, data, 0o600)
}

func loadJSON[T any](p string) (*T, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var v T
	if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&v); err != nil {
		return nil, err
	}
	return &v, nil
}

// ErrUnsafeStateFile is returned when a state file is not a plain, singly linked regular file.
var ErrUnsafeStateFile = errors.New("state file is not a regular file with a single link")

// openAppend opens a state file for appending. Symlinks are refused (O_NOFOLLOW), and so are hard links: the state
// directory is writable by the service user, and root (the cleanup timer, sudo tidywipe) appends to these files, so a
// hard link to another file must never be written through, even where fs.protected_hardlinks is off.
func openAppend(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		f.Close()
		return nil, fmt.Errorf("%s: %w", p, ErrUnsafeStateFile)
	}
	return f, nil
}

// chownFD hands a file written by root (e.g. `sudo tidywipe api fingerprint` or the cleanup timer) to the service user, so
// the unprivileged service can read it. It works on the open descriptor, so a name swapped in the state directory
// (which the service user can write) can't redirect the ownership change. No-op unless running as root.
func chownFD(f *os.File) {
	if os.Geteuid() != 0 {
		return
	}
	u, err := user.Lookup(ServiceUser)
	if err != nil {
		return
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	_ = f.Chown(uid, gid)
}
