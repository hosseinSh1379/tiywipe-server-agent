package helper

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// Client is the unprivileged side of the spool: it submits requests and reads results. Used by the agent's local
// API; it can only create request files (the spool is not listable or readable by the agent).
type Client struct {
	Dirs Dirs
	Now  func() time.Time
}

// NewJobID returns a random 32-hex-character job id.
func NewJobID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Installed reports whether the spool exists and this process may submit requests to it.
func (c *Client) Installed() bool {
	return unix.Access(c.Dirs.Requests(), unix.W_OK|unix.X_OK) == nil
}

// Submit validates and queues a request (written to a temporary name, synced, then renamed into place).
func (c *Client) Submit(req *Request) error {
	if err := req.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	dir := c.Dirs.Requests()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	tmp := filepath.Join(dir, ".w-"+hex.EncodeToString(b))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o640)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	f.Close()
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	if werr == nil {
		werr = os.Rename(tmp, filepath.Join(dir, fmt.Sprintf("req-%d-%s.json", now().UnixNano(), req.JobID)))
	}
	if werr != nil {
		_ = os.Remove(tmp)
	}
	return werr
}

// Cancel asks the helper to stop a job.
func (c *Client) Cancel(jobID string) error {
	if !jobIDRe.MatchString(jobID) {
		return errors.New("invalid job id")
	}
	f, err := os.OpenFile(filepath.Join(c.Dirs.Requests(), "cancel-"+jobID), os.O_CREATE|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o640)
	if err != nil {
		return err
	}
	return f.Close()
}

// Result returns the job's response (nil while it runs).
func (c *Client) Result(jobID string) (*Response, error) {
	if !jobIDRe.MatchString(jobID) {
		return nil, errors.New("invalid job id")
	}
	return readOut[Response](filepath.Join(c.Dirs.Out(), jobID+".json"))
}

// Progress returns the job's latest progress (nil when none was written yet).
func (c *Client) Progress(jobID string) (*Progress, error) {
	if !jobIDRe.MatchString(jobID) {
		return nil, errors.New("invalid job id")
	}
	return readOut[Progress](filepath.Join(c.Dirs.Out(), jobID+".progress.json"))
}

func readOut[T any](path string) (*T, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var v T
	if err := json.NewDecoder(io.LimitReader(f, 8<<20)).Decode(&v); err != nil {
		return nil, err
	}
	return &v, nil
}
