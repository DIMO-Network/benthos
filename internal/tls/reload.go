package tls

import (
	"bytes"
	"crypto/tls"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redpanda-data/benthos/v4/internal/filepath/ifs"
)

// serverCertReloadInterval is how often, at most, a handshake rereads the
// server certificate files.
const serverCertReloadInterval = 30 * time.Second

// serverCertReloader serves the server certificates of a TLS config and picks
// up renewed ones from their files without a restart, so a certificate that a
// Kubernetes secret volume rotates is served by the running process.
//
// A handshake rereads the cert_file and key_file of each entry at most every
// serverCertReloadInterval and compares their bytes; there is no goroutine and
// no file watcher, so a symlink swap is seen like an in-place write. A new
// pair replaces the old only once it parses as a certificate with its matching
// key: a half-written file, or a certificate whose key has not been written
// yet, keeps the last good pair serving. Entries given inline (cert and key)
// never change.
type serverCertReloader struct {
	fs  ifs.FS
	now func() time.Time

	// nextCheck is the unix-nano time from which the next handshake rereads
	// the files.
	nextCheck atomic.Int64
	certs     atomic.Pointer[[]*tls.Certificate]

	// mu serializes rereads and guards entries.
	mu      sync.Mutex
	entries []serverCertEntry
}

type serverCertEntry struct {
	conf ClientCertConfig
	// certPEM and keyPEM are the file bytes of the pair being served; nil for
	// an inline entry.
	certPEM, keyPEM []byte
	cert            *tls.Certificate
}

// newServerCertReloader loads every entry, failing on any error: only a
// reread tolerates a bad file.
func newServerCertReloader(f ifs.FS, confs []ClientCertConfig, now func() time.Time) (*serverCertReloader, error) {
	if now == nil {
		now = time.Now
	}
	r := &serverCertReloader{fs: f, now: now}
	for _, conf := range confs {
		e := serverCertEntry{conf: conf}
		if conf.CertFile != "" && conf.KeyFile != "" {
			certPEM, keyPEM, cert, err := r.read(conf)
			if err != nil {
				return nil, err
			}
			e.certPEM, e.keyPEM, e.cert = certPEM, keyPEM, &cert
		} else {
			cert, err := conf.Load(f)
			if err != nil {
				return nil, err
			}
			e.cert = &cert
		}
		r.entries = append(r.entries, e)
	}
	r.publish()
	r.nextCheck.Store(now().Add(serverCertReloadInterval).UnixNano())
	return r, nil
}

func (r *serverCertReloader) read(conf ClientCertConfig) (certPEM, keyPEM []byte, cert tls.Certificate, err error) {
	if certPEM, err = ifs.ReadFile(r.fs, conf.CertFile); err != nil {
		return nil, nil, tls.Certificate{}, err
	}
	if keyPEM, err = ifs.ReadFile(r.fs, conf.KeyFile); err != nil {
		return nil, nil, tls.Certificate{}, err
	}
	if cert, err = loadKeyPair(certPEM, keyPEM, conf.Password); err != nil {
		return nil, nil, tls.Certificate{}, err
	}
	return certPEM, keyPEM, cert, nil
}

// publish stores the current certificates for handshakes to read. The caller
// holds mu, or is the constructor.
func (r *serverCertReloader) publish() {
	certs := make([]*tls.Certificate, len(r.entries))
	for i := range r.entries {
		certs[i] = r.entries[i].cert
	}
	r.certs.Store(&certs)
}

func (r *serverCertReloader) maybeReload() {
	now := r.now()
	if now.UnixNano() < r.nextCheck.Load() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.UnixNano() < r.nextCheck.Load() {
		return
	}
	r.nextCheck.Store(now.Add(serverCertReloadInterval).UnixNano())

	changed := false
	for i := range r.entries {
		e := &r.entries[i]
		if e.certPEM == nil {
			continue
		}
		certPEM, keyPEM, cert, err := r.read(e.conf)
		if err != nil {
			// Unreadable, half-written or mismatched: keep serving the last
			// good pair and look again after the interval.
			continue
		}
		if bytes.Equal(certPEM, e.certPEM) && bytes.Equal(keyPEM, e.keyPEM) {
			continue
		}
		e.certPEM, e.keyPEM, e.cert = certPEM, keyPEM, &cert
		changed = true
	}
	if changed {
		r.publish()
	}
}

// getCertificate is a tls.Config.GetCertificate callback. With several
// certificates it returns the first one the client supports, as crypto/tls
// does for Config.Certificates, and the first one if none match.
func (r *serverCertReloader) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.maybeReload()
	certs := *r.certs.Load()
	if len(certs) == 1 || hello == nil {
		return certs[0], nil
	}
	for _, cert := range certs {
		if hello.SupportsCertificate(cert) == nil {
			return cert, nil
		}
	}
	return certs[0], nil
}

// hasFileServerCert reports whether any server certificate is read from files,
// and so can change under a running process.
func hasFileServerCert(confs []ClientCertConfig) bool {
	for _, conf := range confs {
		if conf.CertFile != "" || conf.KeyFile != "" {
			return true
		}
	}
	return false
}
