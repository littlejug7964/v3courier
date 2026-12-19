package sslv3

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func pemBlock(typ string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
}

func TestParseCertificates(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want int
		ok   bool
	}{
		{"DER passed through unparsed", []byte{0x30, 0x03, 0x01, 0x02, 0x03}, 1, true},
		{"PEM chain", append(pemBlock("CERTIFICATE", []byte("leaf")), pemBlock("CERTIFICATE", []byte("inter"))...), 2, true},
		{"other PEM blocks skipped", append(pemBlock("RSA PRIVATE KEY", []byte("k")), pemBlock("CERTIFICATE", []byte("c"))...), 1, true},
		{"PEM without certificates", pemBlock("RSA PRIVATE KEY", []byte("k")), 0, false},
		{"empty", nil, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseCertificates(tt.in)
			if (err == nil) != tt.ok || len(got) != tt.want {
				t.Errorf("got %d certs, err %v", len(got), err)
			}
		})
	}
}

func TestParsePrivateKey(t *testing.T) {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(testKey)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		in   []byte
		ok   bool
	}{
		{"PKCS#1 PEM", pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(testKey)), true},
		{"PKCS#8 PEM", pemBlock("PRIVATE KEY", pkcs8), true},
		{"PKCS#1 DER", x509.MarshalPKCS1PrivateKey(testKey), true},
		{"EC key", pemBlock("PRIVATE KEY", ecDER), false},
		{"garbage", []byte("nope"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := ParsePrivateKey(tt.in)
			if (err == nil) != tt.ok {
				t.Fatalf("err %v", err)
			}
			if tt.ok && !k.Equal(testKey) {
				t.Error("wrong key")
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	leaf := write("leaf.der", []byte{0x30, 0x00})
	inter := write("inter.pem", pemBlock("CERTIFICATE", []byte("inter")))
	key := write("key.pem", pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(testKey)))

	cfg, err := LoadConfig([]string{leaf, inter}, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Certificates) != 2 || string(cfg.Certificates[1]) != "inter" || !cfg.PrivateKey.Equal(testKey) {
		t.Errorf("config %+v", cfg)
	}

	tests := []struct {
		name  string
		certs []string
		key   string
	}{
		{"missing certificate file", []string{filepath.Join(dir, "nope")}, key},
		{"missing key file", []string{leaf}, filepath.Join(dir, "nope")},
		{"no certificates", nil, key},
		{"key file holds a certificate", []string{leaf}, inter},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := LoadConfig(tt.certs, tt.key); err == nil {
				t.Error("no error")
			}
		})
	}
}
