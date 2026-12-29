package localapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// ServiceUser is the account the agent service runs as.
const ServiceUser = "tidywipe-agent"

var clientNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// Client is one paired desktop: a name for the owner and its certificate fingerprint. No key material.
type Client struct {
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	AddedAt     time.Time `json:"added_at"`
}

type clientsDoc struct {
	Version int      `json:"version"`
	Clients []Client `json:"clients"`
}

// Clients reads the paired-desktop list, re-reading the file when it changes. A missing file means no desktop is
// paired. A file writable by group or others, or a symlink, is refused (nobody is then accepted).
type Clients struct {
	Path string

	mu    sync.Mutex
	stamp string
	list  []Client
	err   error
}

func (c *Clients) load() ([]Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var st unix.Stat_t
	if err := unix.Lstat(c.Path, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			c.stamp, c.list, c.err = "", nil, nil
			return nil, nil
		}
		return nil, err
	}
	stamp := fmt.Sprintf("%d/%d/%d/%d", st.Ino, st.Size, st.Mtim.Sec, st.Mtim.Nsec)
	if stamp == c.stamp {
		return c.list, c.err
	}
	c.stamp = stamp
	c.list, c.err = ReadClients(c.Path)
	return c.list, c.err
}

// Lookup returns the paired desktop with this fingerprint.
func (c *Clients) Lookup(fp string) (*Client, error) {
	list, err := c.load()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Fingerprint == fp {
			return &list[i], nil
		}
	}
	return nil, nil
}

// ReadClients parses the list strictly.
func ReadClients(path string) ([]Client, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must be a regular file not writable by group or others", path)
	}
	dec := json.NewDecoder(io.LimitReader(f, 256<<10))
	dec.DisallowUnknownFields()
	var doc clientsDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("%s: unsupported version %d", path, doc.Version)
	}
	for _, cl := range doc.Clients {
		if _, err := NormalizeFingerprint(cl.Fingerprint); err != nil || !clientNameRe.MatchString(cl.Name) {
			return nil, fmt.Errorf("%s: invalid entry %q", path, cl.Name)
		}
	}
	return doc.Clients, nil
}

// AddClient pairs a desktop (fingerprint of the certificate the desktop generated). Names and fingerprints are unique.
func AddClient(path, name, fingerprint string, now time.Time) (*Client, error) {
	if !clientNameRe.MatchString(name) {
		return nil, errors.New("the name must be 1-64 letters, digits, spaces, dots, dashes or underscores")
	}
	fp, err := NormalizeFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}
	list, err := ReadClients(path)
	if err != nil {
		return nil, err
	}
	// The certificate first: re-pairing the same desktop (a repair or update from the desktop) must say so, not report
	// a name clash with its own entry.
	for _, c := range list {
		if c.Fingerprint == fp {
			return nil, fmt.Errorf("this certificate is already paired as %q", c.Name)
		}
	}
	for _, c := range list {
		if c.Name == name {
			return nil, fmt.Errorf("a desktop named %q is already paired", name)
		}
	}
	cl := Client{Name: name, Fingerprint: fp, AddedAt: now.UTC().Truncate(time.Second)}
	return &cl, writeClients(path, append(list, cl))
}

// RemoveClient unpairs a desktop by name or fingerprint. It reports whether one was removed.
func RemoveClient(path, nameOrFingerprint string) (bool, error) {
	list, err := ReadClients(path)
	if err != nil {
		return false, err
	}
	fp, _ := NormalizeFingerprint(nameOrFingerprint)
	out := list[:0:0]
	for _, c := range list {
		if c.Name != nameOrFingerprint && c.Fingerprint != fp {
			out = append(out, c)
		}
	}
	if len(out) == len(list) {
		return false, nil
	}
	return true, writeClients(path, out)
}

// writeClients replaces the file atomically. As root: owner root, group tidywipe-agent, mode 0640 (the agent can
// read but never change who may connect). Otherwise 0600 for the current user.
func writeClients(path string, list []Client) error {
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	data, err := json.MarshalIndent(clientsDoc{Version: 1, Clients: list}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	mode := os.FileMode(0o600)
	if os.Geteuid() == 0 {
		if gid, ok := serviceIDs(); ok {
			_ = tmp.Chown(0, gid[1])
			mode = 0o640
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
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
	return os.Rename(tmp.Name(), path)
}

func serviceIDs() ([2]int, bool) {
	u, err := user.Lookup(ServiceUser)
	if err != nil {
		return [2]int{}, false
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return [2]int{uid, gid}, true
}

// chownToService hands a file root created in the state directory to the service user (no-op unless root).
func chownToService(f *os.File) {
	if os.Geteuid() != 0 {
		return
	}
	if ids, ok := serviceIDs(); ok {
		_ = f.Chown(ids[0], ids[1])
	}
}
