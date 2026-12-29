// Package localapi is the agent's optional HTTPS API for the server owner's TidyWipe desktop.
//
// Security model:
//   - Mutual TLS 1.3 with pinned self-signed certificates — no certificate authority, no TidyWipe involvement.
//     The agent generates its own server key on first use; the desktop generates its own client key. Each side pins
//     the other's SHA-256 certificate fingerprint. Private keys never leave the machine that generated them.
//   - The list of paired desktops is a root-owned file (/etc/tidywipe-agent/api-clients.json) the agent can read
//     but not change; it is edited with `sudo tidywipe clients add|remove`. A removed desktop is refused on its next
//     request, even on an open connection.
//   - Loopback only by default; the desktop connects through an SSH port forward. The agent never opens firewall ports.
//   - Read-only endpoints run in the unprivileged agent. Cleanup goes through the root helper's spool and needs
//     remote_cleanup.enabled in the root-owned configuration (off by default); requests carry only category names
//     and a scan id, never paths or commands.
//   - The agent makes no outbound connections: no telemetry, registration, update checks or license calls.
package localapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	serverKeyFile  = "api-server.key"
	serverCertFile = "api-server.crt"
)

// Fingerprint is the lowercase hex SHA-256 of a certificate's DER encoding.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// NormalizeFingerprint accepts "sha256:", "SHA256:" prefixes, colons and upper case; returns 64 lowercase hex chars.
func NormalizeFingerprint(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	s = strings.ToLower(strings.ReplaceAll(s, ":", ""))
	if len(s) != 64 {
		return "", errors.New("a fingerprint is 64 hexadecimal characters (SHA-256)")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", errors.New("a fingerprint is hexadecimal")
	}
	return s, nil
}

// LoadOrCreateIdentity returns the server certificate from dir, generating an ECDSA P-256 key and a self-signed
// certificate (10 years, CN tidywipe-agent, SAN 127.0.0.1/::1/localhost) on first use. Files are 0600.
//
// The agent service and `sudo tidywipe api fingerprint` can both get here on a fresh installation at the same moment.
// The pair is written under temporary names and linked into place key first; whoever links the key first wins, and
// everyone else waits for the winner's pair, so they all return the same identity.
func LoadOrCreateIdentity(dir string, now time.Time) (tls.Certificate, error) {
	deadline := time.Now().Add(identityWait)
	for {
		c, err := loadOrCreateOnce(dir, now)
		if !errors.Is(err, errIdentityBusy) {
			return c, err
		}
		if time.Now().After(deadline) {
			return tls.Certificate{}, fmt.Errorf("local API identity in %s is incomplete (a key without its certificate, or the reverse); "+
				"if no other tidywipe process is starting, remove %s and %s to generate a new one", dir, serverKeyFile, serverCertFile)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// identityWait is how long a process waits for another one's identity to appear.
var identityWait = 5 * time.Second

// errIdentityBusy: another process is creating the identity right now (or a previous creation was interrupted).
var errIdentityBusy = errors.New("local API identity is being created")

func loadOrCreateOnce(dir string, now time.Time) (tls.Certificate, error) {
	keyPath, certPath := filepath.Join(dir, serverKeyFile), filepath.Join(dir, serverCertFile)
	keyPEM, kerr := readPrivate(keyPath)
	certPEM, cerr := readPrivate(certPath)
	if kerr == nil && cerr == nil {
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("local API identity in %s is damaged: %w", dir, err)
		}
		c.Leaf, _ = x509.ParseCertificate(c.Certificate[0])
		return c, nil
	}
	for _, e := range []error{kerr, cerr} {
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return tls.Certificate{}, e
		}
	}
	if kerr == nil || cerr == nil {
		return tls.Certificate{}, errIdentityBusy // one file is there: wait for the other
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "tidywipe-agent"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	suffix := fmt.Sprintf(".tmp-%d-%x", os.Getpid(), serial.Bytes()[:4])
	tmpKey, tmpCert := keyPath+suffix, certPath+suffix
	defer os.Remove(tmpKey)
	defer os.Remove(tmpCert)
	if err := writePrivate(tmpKey, keyPEM); err != nil {
		return tls.Certificate{}, err
	}
	if err := writePrivate(tmpCert, certPEM); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.Link(tmpKey, keyPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return tls.Certificate{}, errIdentityBusy // another process won; use its pair
		}
		return tls.Certificate{}, err
	}
	if err := os.Link(tmpCert, certPath); err != nil {
		return tls.Certificate{}, err
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	c.Leaf, _ = x509.ParseCertificate(der)
	return c, nil
}

func readPrivate(p string) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be readable by other users (mode %o)", p, fi.Mode().Perm())
	}
	buf := make([]byte, 64<<10)
	n, err := f.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func writePrivate(p string, data []byte) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	chownToService(f)
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(p)
	}
	return werr
}
