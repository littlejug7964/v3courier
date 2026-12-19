package sslv3

import (
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"hash"
)

// Cipher suites the Nintendo DS SSL library offers.
const (
	SuiteRC4MD5 uint16 = 0x0004 // SSL_RSA_WITH_RC4_128_MD5
	SuiteRC4SHA uint16 = 0x0005 // SSL_RSA_WITH_RC4_128_SHA
)

// suiteParams describes the MAC side of a suite. Both suites use RC4-128 and
// RSA key exchange.
type suiteParams struct {
	newHash func() hash.Hash
	macLen  int
	padLen  int // SSLv3 MAC pad length: 48 for MD5, 40 for SHA-1
}

func paramsFor(suite uint16) (suiteParams, bool) {
	switch suite {
	case SuiteRC4MD5:
		return suiteParams{newHash: md5.New, macLen: md5.Size, padLen: 48}, true
	case SuiteRC4SHA:
		return suiteParams{newHash: sha1.New, macLen: sha1.Size, padLen: 40}, true
	}
	return suiteParams{}, false
}

// SuiteName returns a readable name for a suite.
func SuiteName(suite uint16) string {
	switch suite {
	case SuiteRC4MD5:
		return "RC4-MD5"
	case SuiteRC4SHA:
		return "RC4-SHA"
	}
	return fmt.Sprintf("0x%04x", suite)
}

// expand is the SSLv3 key derivation: MD5(secret + SHA1(label + secret + seed))
// for labels "A", "BB", "CCC", ...
func expand(secret, seed []byte, n int) []byte {
	out := make([]byte, 0, n+md5.Size)
	for i := 0; len(out) < n; i++ {
		label := make([]byte, i+1)
		for j := range label {
			label[j] = byte('A' + i)
		}
		s := sha1.New()
		s.Write(label)
		s.Write(secret)
		s.Write(seed)
		m := md5.New()
		m.Write(secret)
		m.Write(s.Sum(nil))
		out = m.Sum(out)
	}
	return out[:n]
}

// masterSecret derives the 48-byte master secret.
func masterSecret(preMaster, clientRandom, serverRandom []byte) []byte {
	seed := append(append([]byte{}, clientRandom...), serverRandom...)
	return expand(preMaster, seed, 48)
}

// keys holds the RC4 keys and MAC secrets for both directions.
type keys struct {
	clientMAC, serverMAC []byte
	clientKey, serverKey []byte
}

func deriveKeys(master, clientRandom, serverRandom []byte, p suiteParams) keys {
	seed := append(append([]byte{}, serverRandom...), clientRandom...)
	kb := expand(master, seed, 2*p.macLen+32)
	return keys{
		clientMAC: kb[:p.macLen],
		serverMAC: kb[p.macLen : 2*p.macLen],
		clientKey: kb[2*p.macLen : 2*p.macLen+16],
		serverKey: kb[2*p.macLen+16 : 2*p.macLen+32],
	}
}

// recordMAC computes the SSLv3 record MAC:
// hash(secret + pad2 + hash(secret + pad1 + seq + type + length + data)).
func recordMAC(p suiteParams, secret []byte, seq uint64, ctype byte, data []byte) []byte {
	var hdr [11]byte
	binary.BigEndian.PutUint64(hdr[0:8], seq)
	hdr[8] = ctype
	binary.BigEndian.PutUint16(hdr[9:11], uint16(len(data)))

	inner := p.newHash()
	inner.Write(secret)
	inner.Write(pad(0x36, p.padLen))
	inner.Write(hdr[:])
	inner.Write(data)

	outer := p.newHash()
	outer.Write(secret)
	outer.Write(pad(0x5c, p.padLen))
	outer.Write(inner.Sum(nil))
	return outer.Sum(nil)
}

func pad(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// Finished senders.
var (
	senderClient = []byte("CLNT")
	senderServer = []byte("SRVR")
)

// finishedHash computes the 36-byte SSLv3 Finished value over the handshake
// transcript.
func finishedHash(master, transcript, sender []byte) []byte {
	part := func(h func() hash.Hash, padLen int) []byte {
		inner := h()
		inner.Write(transcript)
		inner.Write(sender)
		inner.Write(master)
		inner.Write(pad(0x36, padLen))
		outer := h()
		outer.Write(master)
		outer.Write(pad(0x5c, padLen))
		outer.Write(inner.Sum(nil))
		return outer.Sum(nil)
	}
	return append(part(md5.New, 48), part(sha1.New, 40)...)
}

// direction is one side of the record layer once ChangeCipherSpec has been
// processed.
type direction struct {
	params    suiteParams
	cipher    *rc4.Cipher
	macSecret []byte
	seq       uint64
}

func newDirection(p suiteParams, key, macSecret []byte) (*direction, error) {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("rc4 key: %w", err)
	}
	return &direction{params: p, cipher: c, macSecret: macSecret}, nil
}

// seal encrypts data+MAC for a record of type ctype.
func (d *direction) seal(ctype byte, data []byte) []byte {
	mac := recordMAC(d.params, d.macSecret, d.seq, ctype, data)
	d.seq++
	out := make([]byte, len(data)+len(mac))
	d.cipher.XORKeyStream(out, append(append([]byte{}, data...), mac...))
	return out
}

// open decrypts a record and checks its MAC in constant time.
func (d *direction) open(ctype byte, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < d.params.macLen {
		return nil, errBadMAC
	}
	plain := make([]byte, len(ciphertext))
	d.cipher.XORKeyStream(plain, ciphertext)
	data, mac := plain[:len(plain)-d.params.macLen], plain[len(plain)-d.params.macLen:]
	want := recordMAC(d.params, d.macSecret, d.seq, ctype, data)
	d.seq++
	if subtle.ConstantTimeCompare(mac, want) != 1 {
		return nil, errBadMAC
	}
	return data, nil
}
