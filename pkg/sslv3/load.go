package sslv3

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// ParseCertificates returns the DER certificates in data: every CERTIFICATE
// block of a PEM file, or data itself if it isn't PEM. The DER isn't parsed,
// so malformed certificates (which some DS titles need) load fine.
func ParseCertificates(data []byte) ([][]byte, error) {
	if !bytes.Contains(data, []byte("-----BEGIN")) {
		if len(data) == 0 {
			return nil, errors.New("sslv3: empty certificate file")
		}
		return [][]byte{data}, nil
	}
	var certs [][]byte
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			certs = append(certs, block.Bytes)
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("sslv3: no CERTIFICATE blocks in PEM data")
	}
	return certs, nil
}

// ParsePrivateKey reads an RSA key from PEM (PKCS#1 or PKCS#8) or DER.
func ParsePrivateKey(data []byte) (*rsa.PrivateKey, error) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("sslv3: not a PKCS#1 or PKCS#8 private key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("sslv3: private key is not RSA")
	}
	return rk, nil
}

// LoadConfig reads a certificate chain (files in order, leaf first; each PEM
// or DER) and an RSA key, and returns a validated server configuration with
// the default suites.
func LoadConfig(certFiles []string, keyFile string) (*Config, error) {
	var chain [][]byte
	for _, f := range certFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("sslv3: read certificate: %w", err)
		}
		certs, err := ParseCertificates(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		chain = append(chain, certs...)
	}
	keyData, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("sslv3: read key: %w", err)
	}
	key, err := ParsePrivateKey(keyData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyFile, err)
	}
	cfg := &Config{Certificates: chain, PrivateKey: key}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}
