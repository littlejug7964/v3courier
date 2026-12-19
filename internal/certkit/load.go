package certkit

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
)

// EncodePrivateKey returns key as PEM (PKCS#1, "RSA PRIVATE KEY").
func EncodePrivateKey(key *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}
