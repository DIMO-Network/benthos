package tls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/redpanda-data/benthos/v4/internal/filepath/ifs"
)

type reloadFixture struct {
	certFile, keyFile string
	now               time.Time
	r                 *serverCertReloader
}

func certDER(t *testing.T, certPEM []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block)
	return block.Bytes
}

// newReloadFixture writes a first pair and starts a reloader on it. It returns
// the DER of the first certificate.
func newReloadFixture(t *testing.T) (*reloadFixture, []byte) {
	t.Helper()
	dir := t.TempDir()
	f := &reloadFixture{
		certFile: filepath.Join(dir, "tls.crt"),
		keyFile:  filepath.Join(dir, "tls.key"),
		now:      time.Unix(1_800_000_000, 0),
	}
	certPEM, keyPEM := createCertificates()
	require.NoError(t, os.WriteFile(f.certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(f.keyFile, keyPEM, 0o600))

	r, err := newServerCertReloader(ifs.OS(), []ClientCertConfig{{CertFile: f.certFile, KeyFile: f.keyFile}}, func() time.Time { return f.now })
	require.NoError(t, err)
	f.r = r
	return f, certDER(t, certPEM)
}

func (f *reloadFixture) served(t *testing.T) []byte {
	t.Helper()
	cert, err := f.r.getCertificate(nil)
	require.NoError(t, err)
	return cert.Certificate[0]
}

func (f *reloadFixture) advance() { f.now = f.now.Add(serverCertReloadInterval + time.Second) }

func TestServerCertReloadServesRenewedPair(t *testing.T) {
	f, first := newReloadFixture(t)

	certPEM, keyPEM := createCertificates()
	require.NoError(t, os.WriteFile(f.certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(f.keyFile, keyPEM, 0o600))

	// Inside the interval the files are not reread.
	require.Equal(t, first, f.served(t))

	f.advance()
	require.Equal(t, certDER(t, certPEM), f.served(t))
}

func TestServerCertReloadKeepsOldPairUntilKeyMatches(t *testing.T) {
	f, first := newReloadFixture(t)

	// The certificate lands first; its key has not been written yet.
	certPEM, keyPEM := createCertificates()
	require.NoError(t, os.WriteFile(f.certFile, certPEM, 0o600))
	f.advance()
	require.Equal(t, first, f.served(t))

	require.NoError(t, os.WriteFile(f.keyFile, keyPEM, 0o600))
	f.advance()
	require.Equal(t, certDER(t, certPEM), f.served(t))
}

func TestServerCertReloadKeepsOldPairOnBadOrMissingFile(t *testing.T) {
	f, first := newReloadFixture(t)

	require.NoError(t, os.WriteFile(f.certFile, []byte("-----BEGIN CERTIFICATE-----\nhalf"), 0o600))
	f.advance()
	require.Equal(t, first, f.served(t))

	require.NoError(t, os.Remove(f.certFile))
	f.advance()
	require.Equal(t, first, f.served(t))
}

// A Kubernetes secret volume updates by swapping the ..data symlink.
func TestServerCertReloadFollowsSymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	write := func(sub string) []byte {
		certPEM, keyPEM := createCertificates()
		require.NoError(t, os.Mkdir(filepath.Join(dir, sub), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, sub, "tls.crt"), certPEM, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, sub, "tls.key"), keyPEM, 0o600))
		return certDER(t, certPEM)
	}
	first := write("v1")
	data := filepath.Join(dir, "..data")
	require.NoError(t, os.Symlink("v1", data))

	now := time.Unix(1_800_000_000, 0)
	r, err := newServerCertReloader(ifs.OS(), []ClientCertConfig{{
		CertFile: filepath.Join(data, "tls.crt"),
		KeyFile:  filepath.Join(data, "tls.key"),
	}}, func() time.Time { return now })
	require.NoError(t, err)
	cert, err := r.getCertificate(nil)
	require.NoError(t, err)
	require.Equal(t, first, cert.Certificate[0])

	second := write("v2")
	tmp := filepath.Join(dir, "..data_tmp")
	require.NoError(t, os.Symlink("v2", tmp))
	require.NoError(t, os.Rename(tmp, data))

	now = now.Add(serverCertReloadInterval + time.Second)
	cert, err = r.getCertificate(nil)
	require.NoError(t, err)
	require.Equal(t, second, cert.Certificate[0])
}

func TestServerCertReloadFailsAtStartOnBadFile(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certFile, []byte("nope"), 0o600))
	require.NoError(t, os.WriteFile(keyFile, []byte("nope"), 0o600))

	c := Config{Enabled: true, ServerCertificates: []ClientCertConfig{{CertFile: certFile, KeyFile: keyFile}}}
	_, err := c.Get(ifs.OS())
	require.Error(t, err)
}

func TestInlineServerCertStaysInCertificates(t *testing.T) {
	certPEM, keyPEM := createCertificates()
	c := Config{Enabled: true, ServerCertificates: []ClientCertConfig{{Cert: string(certPEM), Key: string(keyPEM)}}}
	conf, err := c.Get(ifs.OS())
	require.NoError(t, err)
	require.Len(t, conf.Certificates, 1)
	require.Nil(t, conf.GetCertificate)
}

// A real handshake through Config.Get: a file-based certificate is served through
// GetCertificate, with Certificates left empty.
func TestFileServerCertHandshake(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	certPEM, keyPEM := createCertificates()
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))

	c := Config{Enabled: true, ServerCertificates: []ClientCertConfig{{CertFile: certFile, KeyFile: keyFile}}}
	conf, err := c.Get(ifs.OS())
	require.NoError(t, err)
	require.Empty(t, conf.Certificates)
	require.NotNil(t, conf.GetCertificate)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(conn)
		}
	}()

	peer := func() *x509.Certificate {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		require.NoError(t, err)
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0]
	}
	require.Equal(t, certDER(t, certPEM), peer().Raw)
}
