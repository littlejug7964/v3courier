package sslv3

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestClientServer(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		suites    []uint16
		key       *rsa.PublicKey
		wantSuite uint16
		serverErr error
	}{
		{"RC4-MD5", nil, &testKey.PublicKey, SuiteRC4MD5, nil},
		{"RC4-SHA", []uint16{SuiteRC4SHA}, &testKey.PublicKey, SuiteRC4SHA, nil},
		{"client picks the wrong key", nil, &other.PublicKey, 0, ErrKeysDiffer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cliRaw, srvRaw := net.Pipe()
			srv := Server(srvRaw, testConfig())
			cli := Client(cliRaw, &ClientConfig{
				CipherSuites: tt.suites,
				PublicKey:    func([][]byte) (*rsa.PublicKey, error) { return tt.key, nil },
			})
			t.Cleanup(func() {
				// Either side may already be closed.
				_ = cli.Close()
				_ = srv.Close()
			})

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var (
				wg   sync.WaitGroup
				sErr error
			)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if sErr = srv.Handshake(ctx); sErr != nil {
					return
				}
				buf := make([]byte, 64)
				n, err := srv.Read(buf)
				if err != nil {
					sErr = err
					return
				}
				_, sErr = srv.Write(bytes.ToUpper(buf[:n]))
			}()

			cErr := cli.Handshake(ctx)
			if tt.serverErr != nil {
				wg.Wait()
				if !errors.Is(sErr, tt.serverErr) {
					t.Errorf("server error %v, want %v", sErr, tt.serverErr)
				}
				if cErr == nil {
					t.Error("client handshake succeeded")
				}
				return
			}
			if cErr != nil {
				t.Fatalf("client handshake: %v", cErr)
			}
			if got := cli.CipherSuite(); got != tt.wantSuite {
				t.Errorf("suite %s, want %s", SuiteName(got), SuiteName(tt.wantSuite))
			}
			if chain := cli.PeerCertificates(); len(chain) != 2 || string(chain[0]) != "leaf-der-bytes" {
				t.Errorf("peer chain %q", chain)
			}
			if _, err := cli.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			n, err := io.ReadAtLeast(cli, buf, 5)
			if err != nil {
				t.Fatal(err)
			}
			if string(buf[:n]) != "HELLO" {
				t.Errorf("got %q", buf[:n])
			}
			wg.Wait()
			if sErr != nil {
				t.Errorf("server: %v", sErr)
			}
		})
	}
}

func TestParseCertificateList(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want int
		ok   bool
	}{
		{"two", []byte{0, 0, 8, 0, 0, 1, 'a', 0, 0, 1, 'b'}, 2, true},
		{"empty list", []byte{0, 0, 0}, 0, false},
		{"length mismatch", []byte{0, 0, 9, 0, 0, 1, 'a'}, 0, false},
		{"truncated cert", []byte{0, 0, 4, 0, 0, 5, 'a'}, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain, err := parseCertificateList(tt.in)
			if (err == nil) != tt.ok || len(chain) != tt.want {
				t.Errorf("got %d certs, err %v", len(chain), err)
			}
		})
	}
}
