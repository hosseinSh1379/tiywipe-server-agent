package safefs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func setup(t *testing.T) (root string, id FileID) {
	t.Helper()
	root, _ = filepath.EvalSymlinks(t.TempDir())
	st, err := Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	return root, FileID{Dev: uint64(st.Dev), Ino: st.Ino}
}

func expectOf(t *testing.T, path string) Expect {
	t.Helper()
	st, err := Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return Expect{ID: FileID{Dev: uint64(st.Dev), Ino: st.Ino}, Size: st.Size, MtimeNsec: st.Mtim.Nano()}
}

func TestRemoveDeletesExactFile(t *testing.T) {
	root, id := setup(t)
	p := filepath.Join(root, "a", "b.log")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("x"), 0o644)
	if err := Remove(root, id, "a/b.log", expectOf(t, p)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("not removed")
	}
}

func TestRemoveRefusals(t *testing.T) {
	root, id := setup(t)
	outside, _ := filepath.EvalSymlinks(t.TempDir())
	target := filepath.Join(outside, "t")
	os.WriteFile(target, []byte("keep"), 0o644)

	// Final component is a symlink.
	os.Symlink(target, filepath.Join(root, "link"))
	if err := Remove(root, id, "link", expectOf(t, filepath.Join(root, "link"))); !errors.Is(err, ErrSymlink) {
		t.Errorf("symlink: %v", err)
	}
	// Intermediate component is a symlink.
	os.Symlink(outside, filepath.Join(root, "dirlink"))
	if err := Remove(root, id, "dirlink/t", expectOf(t, target)); !errors.Is(err, ErrSymlink) {
		t.Errorf("dir symlink: %v", err)
	}
	// Hard link.
	h := filepath.Join(root, "hard")
	os.WriteFile(h, []byte("x"), 0o644)
	os.Link(h, filepath.Join(outside, "h2"))
	if err := Remove(root, id, "hard", expectOf(t, h)); !errors.Is(err, ErrHardLinked) {
		t.Errorf("hard link: %v", err)
	}
	// Directory.
	os.Mkdir(filepath.Join(root, "d"), 0o755)
	if err := Remove(root, id, "d", expectOf(t, filepath.Join(root, "d"))); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: %v", err)
	}
	// FIFO.
	unix.Mkfifo(filepath.Join(root, "fifo"), 0o644)
	if err := Remove(root, id, "fifo", expectOf(t, filepath.Join(root, "fifo"))); !errors.Is(err, ErrNotRegular) {
		t.Errorf("fifo: %v", err)
	}
	// Traversal.
	for _, rel := range []string{"../t", "a/../../t", "/etc/passwd", ""} {
		if err := Remove(root, id, rel, Expect{}); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("traversal %q: %v", rel, err)
		}
	}
	// Wrong scope identity (scope dir replaced).
	f := filepath.Join(root, "f")
	os.WriteFile(f, []byte("x"), 0o644)
	if err := Remove(root, FileID{Dev: id.Dev, Ino: id.Ino + 1}, "f", expectOf(t, f)); !errors.Is(err, ErrScopeChanged) {
		t.Errorf("scope changed: %v", err)
	}
	// Scope root itself is a symlink.
	sl := filepath.Join(outside, "scopelink")
	os.Symlink(root, sl)
	if err := Remove(sl, id, "f", expectOf(t, f)); !errors.Is(err, ErrSymlink) {
		t.Errorf("symlinked scope: %v", err)
	}
	// Size changed.
	e := expectOf(t, f)
	os.WriteFile(f, []byte("longer"), 0o644)
	if err := Remove(root, id, "f", e); !errors.Is(err, ErrChanged) {
		t.Errorf("changed: %v", err)
	}
	for _, p := range []string{target, h, f} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s removed", p)
		}
	}
}

func TestMountBoundary(t *testing.T) {
	// /dev/shm (tmpfs) or /proc is on a different device than the temp dir in most environments; the check is the
	// device comparison in Remove, exercised by giving a scope ID whose device differs.
	root, id := setup(t)
	f := filepath.Join(root, "f")
	os.WriteFile(f, []byte("x"), 0o644)
	e := expectOf(t, f)
	e.ID.Dev++
	if err := Remove(root, id, "f", e); !errors.Is(err, ErrChanged) {
		t.Errorf("device mismatch: %v", err)
	}
}

func TestOpenIndex(t *testing.T) {
	proc := t.TempDir()
	f := filepath.Join(t.TempDir(), "open")
	os.WriteFile(f, []byte("x"), 0o644)
	os.MkdirAll(filepath.Join(proc, "99", "fd"), 0o755)
	os.Symlink(f, filepath.Join(proc, "99", "fd", "4"))
	idx := ScanOpenFiles(proc, 100)
	st, _ := Lstat(f)
	if !idx.Complete || !idx.IsOpen(FileID{Dev: uint64(st.Dev), Ino: st.Ino}) {
		t.Fatalf("open file not detected: %+v", idx)
	}
	if idx := ScanOpenFiles(proc, 0); idx.Complete {
		t.Fatal("limit not reported as incomplete")
	}
	if idx := ScanOpenFiles(filepath.Join(proc, "missing"), 100); idx.Complete {
		t.Fatal("unreadable proc reported complete")
	}
}

func TestLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lock")
	a, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(p); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	a.Release()
	b, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	b.Release()
}

// A file another process has open must not be unlinked, even when /proc can't show it (write lease check).
func TestRemoveRefusesAFileAnotherProcessHasOpen(t *testing.T) {
	scope := t.TempDir()
	f := filepath.Join(scope, "held.log.1")
	if err := os.WriteFile(f, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, _ := Lstat(f)
	sst, _ := Lstat(scope)
	expect := Expect{ID: FileID{Dev: uint64(st.Dev), Ino: st.Ino}, Size: st.Size, MtimeNsec: st.Mtim.Nano()}
	h, _ := os.Open(f)
	cmd := exec.Command("sleep", "60")
	cmd.Stdin = h
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h.Close()
	err := Remove(scope, FileID{Dev: uint64(sst.Dev), Ino: sst.Ino}, "held.log.1", expect)
	if !errors.Is(err, ErrInUse) {
		t.Fatalf("open file: err = %v, want ErrInUse", err)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("open file was removed")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if err := Remove(scope, FileID{Dev: uint64(sst.Dev), Ino: sst.Ino}, "held.log.1", expect); err != nil {
		t.Fatalf("after the holder exited: %v", err)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatal("file not removed after the holder exited")
	}
}

// Writers and this process's own other descriptors count as well.
func TestRemoveRefusesAFileOpenForWriting(t *testing.T) {
	scope := t.TempDir()
	f := filepath.Join(scope, "w.log.1")
	os.WriteFile(f, []byte("data"), 0o644)
	st, _ := Lstat(f)
	sst, _ := Lstat(scope)
	w, err := os.OpenFile(f, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	err = Remove(scope, FileID{Dev: uint64(sst.Dev), Ino: sst.Ino}, "w.log.1", Expect{ID: FileID{Dev: uint64(st.Dev), Ino: st.Ino}, Size: st.Size, MtimeNsec: st.Mtim.Nano()})
	if !errors.Is(err, ErrInUse) {
		t.Fatalf("err = %v, want ErrInUse", err)
	}
}

// Listing /proc/<pid>/fd can succeed while following its links is refused: that must make the index incomplete.
func TestOpenIndexIncompleteWhenAnFdLinkCantBeFollowed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root follows every link")
	}
	proc := t.TempDir()
	locked := filepath.Join(t.TempDir(), "locked")
	os.MkdirAll(locked, 0o755)
	os.WriteFile(filepath.Join(locked, "f"), []byte("x"), 0o644)
	os.MkdirAll(filepath.Join(proc, "99", "fd"), 0o755)
	os.Symlink(filepath.Join(locked, "f"), filepath.Join(proc, "99", "fd", "3"))
	os.Symlink(filepath.Join(locked, "gone"), filepath.Join(proc, "99", "fd", "4")) // closed meanwhile: ENOENT
	os.Chmod(locked, 0o000)
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	if idx := ScanOpenFiles(proc, 100); idx.Complete {
		t.Fatal("an fd link that couldn't be followed left the index complete")
	}
	os.Chmod(locked, 0o755)
	if idx := ScanOpenFiles(proc, 100); !idx.Complete {
		t.Fatal("a closed fd (ENOENT) made the index incomplete")
	}
}
