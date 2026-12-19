package cps

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
)

// CAFromCertificate builds a trust anchor from a root certificate: its
// subject as the DS formats names, and its RSA key.
func CAFromCertificate(der []byte) (CA, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return CA{}, fmt.Errorf("cps: parse CA certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return CA{}, errors.New("cps: CA key is not RSA")
	}
	dn, err := SubjectDN(der)
	if err != nil {
		return CA{}, fmt.Errorf("cps: CA subject: %w", err)
	}
	return CA{DN: dn, Modulus: pub.N.Bytes(), Exponent: big.NewInt(int64(pub.E)).Bytes()}, nil
}

// PublicKey returns the key-exchange key of a result as an RSA key.
func (r Result) PublicKey() (*rsa.PublicKey, error) {
	if len(r.Modulus) == 0 || len(r.Exponent) == 0 || len(r.Exponent) > 4 {
		return nil, errors.New("cps: no usable key")
	}
	e := new(big.Int).SetBytes(r.Exponent)
	return &rsa.PublicKey{N: new(big.Int).SetBytes(r.Modulus), E: int(e.Int64())}, nil
}
