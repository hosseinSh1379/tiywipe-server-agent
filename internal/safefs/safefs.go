// Package safefs removes single files without following symlinks, without leaving the scope's filesystem and only if
// the file is still exactly the one that was scanned. It never removes directories and has no recursive delete.
package safefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// FileID identifies an inode.
type FileID struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}

// Expect is what the file looked like when it was scanned. Remove refuses if anything differs.
type Expect struct {
	ID        FileID
	Size      int64
	MtimeNsec int64
}

var (
	ErrUnsafePath    = errors.New("unsafe relative path")
	ErrSymlink       = errors.New("path component is a symlink")
	ErrMountBoundary = errors.New("path crosses a filesystem boundary")
	ErrChanged       = errors.New("file changed since it was scanned")
	ErrNotRegular    = errors.New("not a regular file")
	ErrHardLinked    = errors.New("file has more than one hard link")
	ErrScopeChanged  = errors.New("scope directory is not the scanned directory")
	// ErrInUse: another process has the file open (read, write, mapped or executing); found with a write lease.
	ErrInUse = errors.New("file is open by a running process")
	// ErrOpenUnverifiable: the in-use check itself failed (e.g. leases unsupported on this filesystem, or missing
	// CAP_LEASE for a file owned by another user). The file is left alone.
	ErrOpenUnverifiable = errors.New("cannot verify that no process has the file open")
)

// CheckRel validates a path relative to a scope root: non-empty, relative, clean, no "..".
func CheckRel(rel string) error {
	if rel == "" || filepath.IsAbs(rel) || filepath.Clean(rel) != rel || rel == "." {
		return fmt.Errorf("%w: %q", ErrUnsafePath, rel)
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." || part == "." || part == "" {
			return fmt.Errorf("%w: %q", ErrUnsafePath, rel)
		}
	}
	return nil
}

// Remove deletes scopeRoot/rel. Every directory component is opened with O_NOFOLLOW|O_DIRECTORY relative to the
// previous one (no path re-resolution, so a component swapped for a symlink after the scan is refused), each must be
// on the scope root's device, and the final entry is checked with fstatat(AT_SYMLINK_NOFOLLOW) against expect
// immediately before unlinkat on the same directory handle.
func Remove(scopeRoot string, scopeID FileID, rel string, expect Expect) error {
	if err := CheckRel(rel); err != nil {
		return err
	}
	root, err := unix.Open(scopeRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) { // O_NOFOLLOW|O_DIRECTORY on a symlink
			return fmt.Errorf("%w: %s", ErrSymlink, scopeRoot)
		}
		return fmt.Errorf("open scope %s: %w", scopeRoot, err)
	}
	defer unix.Close(root)
	var st unix.Stat_t
	if err := unix.Fstat(root, &st); err != nil {
		return err
	}
	if uint64(st.Dev) != scopeID.Dev || st.Ino != scopeID.Ino {
		return fmt.Errorf("%w: %s", ErrScopeChanged, scopeRoot)
	}
	rootDev := uint64(st.Dev)

	parts := strings.Split(rel, "/")
	dir := root
	for _, part := range parts[:len(parts)-1] {
		fd, err := unix.Openat(dir, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if dir != root {
			unix.Close(dir)
		}
		if err != nil {
			if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
				return fmt.Errorf("%w: %s", ErrSymlink, part)
			}
			return fmt.Errorf("open %s: %w", part, err)
		}
		dir = fd
		if err := unix.Fstat(dir, &st); err != nil {
			unix.Close(dir)
			return err
		}
		if uint64(st.Dev) != rootDev {
			unix.Close(dir)
			return fmt.Errorf("%w: %s", ErrMountBoundary, part)
		}
	}
	if dir != root {
		defer unix.Close(dir)
	}
	name := parts[len(parts)-1]
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("stat %s: %w", rel, err)
	}
	if err := Verify(&st, expect); err != nil {
		return err
	}
	if uint64(st.Dev) != rootDev {
		return ErrMountBoundary
	}
	release, err := leaseNotOpen(dir, name, &st)
	if err != nil {
		return err
	}
	defer release()
	if err := unix.Unlinkat(dir, name, 0); err != nil {
		return fmt.Errorf("unlink %s: %w", rel, err)
	}
	return nil
}

// Verify compares a fresh stat with what was scanned.
func Verify(st *unix.Stat_t, expect Expect) error {
	switch {
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return ErrSymlink
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return ErrNotRegular
	case st.Nlink != 1:
		return ErrHardLinked
	case uint64(st.Dev) != expect.ID.Dev || st.Ino != expect.ID.Ino:
		return fmt.Errorf("%w (different inode)", ErrChanged)
	case st.Size != expect.Size || st.Mtim.Nano() != expect.MtimeNsec:
		return fmt.Errorf("%w (size or modification time)", ErrChanged)
	}
	return nil
}

// Lstat returns the raw stat of a path without following a final symlink.
func Lstat(path string) (*unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// leaseNotOpen proves that no other process has the file open, right before it is unlinked: a write lease
// (F_SETLEASE F_WRLCK) is granted only when the inode has no other open descriptor, which also covers memory
// mappings and running executables. Unlike /proc/<pid>/fd it needs no CAP_SYS_PTRACE, so it also sees processes
// with more privileges than the helper. While the lease is held, any process that opens the file is held back by
// the kernel until release is called (milliseconds later, after the unlink). The file is opened with O_NOFOLLOW
// relative to the verified directory and must still be the verified inode.
func leaseNotOpen(dir int, name string, want *unix.Stat_t) (release func(), err error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, ErrSymlink
		}
		if errors.Is(err, unix.ENOENT) {
			return nil, ErrChanged
		}
		return nil, fmt.Errorf("%w: open: %v", ErrOpenUnverifiable, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Dev != want.Dev || st.Ino != want.Ino || st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, ErrChanged
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EBUSY) {
			return nil, ErrInUse
		}
		return nil, fmt.Errorf("%w: lease: %v", ErrOpenUnverifiable, err)
	}
	return func() {
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_UNLCK)
		unix.Close(fd)
	}, nil
}

// ProbeInUse tells a scan whether another process has the file open right now, with the same write lease that
// guards each deletion, released at once (nothing is read, written or modified). It sees processes the helper
// can't inspect through /proc. nil: nobody has it open; ErrInUse: open; ErrChanged: it is no longer the scanned
// inode; ErrOpenUnverifiable: the check couldn't run. Advisory only: Remove checks again before unlinking.
func ProbeInUse(path string, want *unix.Stat_t) error {
	release, err := leaseNotOpen(unix.AT_FDCWD, path, want)
	if err != nil {
		return err
	}
	release()
	return nil
}

// OpenIndex is the set of inodes open by any process (through /proc/<pid>/fd). Complete is false when some
// processes' descriptors couldn't be inspected (not root, or a process with more capabilities than the caller), so
// absence proves nothing. Deletion doesn't rely on it: safefs.Remove checks each file with a write lease.
type OpenIndex struct {
	files    map[FileID]bool
	Complete bool
	Scanned  int
}

func (o *OpenIndex) IsOpen(id FileID) bool { return o != nil && o.files[id] }

// ScanOpenFiles builds the index. It is bounded (limit descriptors) and never reads file contents.
func ScanOpenFiles(procRoot string, limit int) *OpenIndex {
	idx := &OpenIndex{files: map[FileID]bool{}, Complete: true}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		idx.Complete = false
		return idx
	}
	self := strconv.Itoa(os.Getpid())
	for _, e := range entries {
		pid := e.Name()
		if pid == "" || pid[0] < '0' || pid[0] > '9' || pid == self {
			continue
		}
		fdDir := filepath.Join(procRoot, pid, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				idx.Complete = false
			}
			continue // the process may have exited
		}
		for _, fd := range fds {
			if idx.Scanned >= limit {
				idx.Complete = false
				return idx
			}
			idx.Scanned++
			var st unix.Stat_t
			if err := unix.Stat(filepath.Join(fdDir, fd.Name()), &st); err != nil {
				// Listing a process's fd directory can succeed while following its links is refused (a process with
				// more capabilities than the caller): the index is then not complete. ENOENT: the fd was closed.
				if !errors.Is(err, unix.ENOENT) {
					idx.Complete = false
				}
				continue
			}
			if st.Mode&unix.S_IFMT == unix.S_IFREG {
				idx.files[FileID{Dev: uint64(st.Dev), Ino: st.Ino}] = true
			}
		}
	}
	return idx
}

// Lock is an exclusive, non-blocking advisory lock on a file (concurrent cleanup protection).
type Lock struct{ f *os.File }

var ErrLocked = errors.New("another cleanup is already running")

func TryLock(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return &Lock{f: f}, nil
}

func (l *Lock) Release() {
	if l != nil && l.f != nil {
		unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
		l.f.Close()
	}
}
