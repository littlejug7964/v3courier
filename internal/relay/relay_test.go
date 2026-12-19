package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/littlejug7964/v3courier/pkg/sslv3"
)

// backend is a loopback TCP server that records the PROXY header (if any)
// and echoes upper-cased data.
type backend struct {
	ln      net.Listener
	wg      sync.WaitGroup
	mu      sync.Mutex
	headers []string
}

func startBackend(t *testing.T, expectHeader bool) *backend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &backend{ln: ln}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.wg.Add(1)
			go func() {
				defer b.wg.Done()
				defer c.Close()
				r := bufio.NewReader(c)
				if expectHeader {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					b.mu.Lock()
					b.headers = append(b.headers, line)
					b.mu.Unlock()
				}
				buf := make([]byte, 1024)
				for {
					n, err := r.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(bytes.ToUpper(buf[:n])); err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		// Closing stops Accept; per-connection handlers end when the relay
		// closes its side.
		_ = ln.Close()
		b.wg.Wait()
	})
	return b
}

type relayFixture struct {
	addr string
	key  *rsa.PrivateKey
	stop func() error
}

func startRelay(t *testing.T, cfg Config) relayFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, &sslv3.Config{Certificates: [][]byte{[]byte("cert")}, PrivateKey: key},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var (
		wg      sync.WaitGroup
		serveEr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		serveEr = srv.Serve(ctx, ln)
	}()
	stopped := false
	stop := func() error {
		if !stopped {
			stopped = true
			cancel()
			wg.Wait()
		}
		return serveEr
	}
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return relayFixture{addr: ln.Addr().String(), key: key, stop: stop}
}

func dial(t *testing.T, addr string, key *rsa.PublicKey) *sslv3.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c := sslv3.Client(raw, &sslv3.ClientConfig{PublicKey: func([][]byte) (*rsa.PublicKey, error) { return key, nil }})
	t.Cleanup(func() {
		// May already be closed by the test.
		_ = c.Close()
	})
	return c
}

func TestRelay(t *testing.T) {
	tests := []struct {
		name  string
		proxy bool
	}{
		{"plain", false},
		{"with PROXY header", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := startBackend(t, tt.proxy)
			captures := t.TempDir()
			r := startRelay(t, Config{Backend: be.ln.Addr().String(), ProxyProtocol: tt.proxy, CaptureDir: captures})

			c := dial(t, r.addr, &r.key.PublicKey)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := c.Handshake(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write([]byte("yssd login")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, err := io.ReadAtLeast(c, buf, len("YSSD LOGIN"))
			if err != nil {
				t.Fatal(err)
			}
			if got := string(buf[:n]); got != "YSSD LOGIN" {
				t.Errorf("got %q", got)
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			if err := r.stop(); err != nil {
				t.Fatal(err)
			}

			if tt.proxy {
				be.mu.Lock()
				headers := be.headers
				be.mu.Unlock()
				if len(headers) != 1 || !strings.HasPrefix(headers[0], "PROXY TCP4 127.0.0.1 127.0.0.1 ") {
					t.Errorf("headers %q", headers)
				}
			}
			files, err := filepath.Glob(filepath.Join(captures, "*_ds.bin"))
			if err != nil || len(files) != 1 {
				t.Fatalf("captures %v %v", files, err)
			}
			got, err := os.ReadFile(files[0])
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "yssd login" {
				t.Errorf("capture %q", got)
			}
		})
	}
}

func TestRelayWrongKeyIsRejected(t *testing.T) {
	be := startBackend(t, false)
	r := startRelay(t, Config{Backend: be.ln.Addr().String()})
	wrong, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, r.addr, &wrong.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Handshake(ctx); err == nil {
		t.Fatal("handshake with the wrong key succeeded")
	}
}

func TestRelayShutdownClosesIdleSessions(t *testing.T) {
	be := startBackend(t, false)
	r := startRelay(t, Config{Backend: be.ln.Addr().String(), ShutdownGrace: 100 * time.Millisecond})
	c := dial(t, r.addr, &r.key.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after shutdown grace")
	}
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("session still open after shutdown")
	}
}

func TestNewValidates(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := New(Config{}, &sslv3.Config{}, log); err == nil {
		t.Error("empty backend accepted")
	}
	if _, err := New(Config{Backend: "x:1"}, &sslv3.Config{}, log); err == nil {
		t.Error("empty SSL config accepted")
	}
}
