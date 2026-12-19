// Package certkit builds certificates for Nintendo DS titles that pin their
// own CA.
//
// The DS keeps the last public key it sees in a certificate, but checks the
// signature only over the first element (the signed TBS part). Appending a
// SubjectPublicKeyInfo after the signature of a genuine, CA-signed
// certificate therefore leaves the signature valid while the DS encrypts the
// session to the appended key. See package cps for the model this relies on.
package certkit

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
)

// ErrNotSequence means the input isn't a DER SEQUENCE with a definite length.
var ErrNotSequence = errors.New("certkit: certificate is not a DER SEQUENCE")

// AppendKey returns cert with pub appended, as a SubjectPublicKeyInfo, to the
// end of its outer SEQUENCE.
func AppendKey(cert []byte, pub *rsa.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("certkit: marshal public key: %w", err)
	}
	return AppendElement(cert, spki)
}

// AppendElement returns cert with elem (one complete DER element) appended
// to the contents of its outer SEQUENCE. Nothing before elem changes, so the
// signed part and signature stay byte-identical.
func AppendElement(cert, elem []byte) ([]byte, error) {
	body, err := sequenceBody(cert)
	if err != nil {
		return nil, err
	}
	contents := make([]byte, 0, len(body)+len(elem))
	contents = append(contents, body...)
	contents = append(contents, elem...)
	out := append([]byte{0x30}, derLength(len(contents))...)
	return append(out, contents...), nil
}

// sequenceBody returns the contents of the outer SEQUENCE.
func sequenceBody(der []byte) ([]byte, error) {
	if len(der) < 2 || der[0] != 0x30 {
		return nil, ErrNotSequence
	}
	n, p := int(der[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(der) < 2+k {
			return nil, ErrNotSequence
		}
		n = 0
		for _, b := range der[2 : 2+k] {
			n = n<<8 | int(b)
		}
		p = 2 + k
	}
	if p+n != len(der) {
		return nil, fmt.Errorf("%w: length %d, have %d bytes", ErrNotSequence, n, len(der)-p)
	}
	return der[p:], nil
}

func derLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	default:
		return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
}
