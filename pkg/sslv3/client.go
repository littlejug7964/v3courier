package sslv3

import (
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"
)

// ClientConfig configures a client connection, used to probe servers the way
// a DS would.
type ClientConfig struct {
	// CipherSuites to offer. Empty means RC4-MD5, RC4-SHA (what the DS offers).
	CipherSuites []uint16
	// PublicKey picks the key to encrypt the pre-master secret to, given the
	// server's chain (leaf first). Nil uses the leaf's key as Go's x509
	// parser reads it. Certificate checking, if any, belongs here too.
	PublicKey func(chain [][]byte) (*rsa.PublicKey, error)
	// HandshakeTimeout bounds an implicit handshake. Zero means 30 seconds.
	HandshakeTimeout time.Duration
	// Rand is the source of randomness. Nil means crypto/rand.
	Rand io.Reader
}

// Client returns a client-side connection over conn.
func Client(conn net.Conn, cfg *ClientConfig) *Conn {
	return &Conn{
		conn:   conn,
		client: cfg,
		cfg:    &Config{Rand: cfg.Rand, HandshakeTimeout: cfg.HandshakeTimeout},
	}
}

// PeerCertificates returns the chain the server sent, once a client
// handshake has run.
func (c *Conn) PeerCertificates() [][]byte {
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
	return c.peerChain
}

func leafKey(chain [][]byte) (*rsa.PublicKey, error) {
	cert, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("parse leaf: %w", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("leaf key is not RSA")
	}
	return pub, nil
}

func (c *Conn) clientHandshake() error {
	cfg := c.client
	rng := c.cfg.rand()
	suites := cfg.CipherSuites
	if len(suites) == 0 {
		suites = []uint16{SuiteRC4MD5, SuiteRC4SHA}
	}

	clientRandom := make([]byte, 32)
	if _, err := io.ReadFull(rng, clientRandom); err != nil {
		return fmt.Errorf("sslv3: random: %w", err)
	}
	body := append([]byte{3, 0}, clientRandom...)
	body = append(body, 0) // no session id
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(suites)))
	for _, s := range suites {
		body = binary.BigEndian.AppendUint16(body, s)
	}
	body = append(body, 1, 0) // null compression
	hello := handshakeMsg(msgClientHello, body)
	c.transcript.Write(hello)
	if err := c.writeRecordLocked(recordHandshake, hello); err != nil {
		return err
	}

	msg, err := c.readHandshakeMsg(msgServerHello)
	if err != nil {
		return err
	}
	c.transcript.Write(msg)
	b := msg[4:]
	if len(b) < 2+32+1 || b[0] != 3 || b[1] != 0 {
		return c.fatal(alertHandshakeFailure, errors.New("sslv3: server hello is not SSL 3.0"))
	}
	serverRandom := append([]byte(nil), b[2:34]...)
	p := 35 + int(b[34])
	if p+3 > len(b) {
		return c.fatal(alertIllegalParameter, errors.New("sslv3: short server hello"))
	}
	suite := binary.BigEndian.Uint16(b[p : p+2])
	params, ok := paramsFor(suite)
	if !ok || !slices.Contains(suites, suite) || b[p+2] != 0 {
		return c.fatal(alertHandshakeFailure, fmt.Errorf("sslv3: server chose suite 0x%04x / compression %d", suite, b[p+2]))
	}

	msg, err = c.readHandshakeMsg(msgCertificate)
	if err != nil {
		return err
	}
	c.transcript.Write(msg)
	chain, err := parseCertificateList(msg[4:])
	if err != nil {
		return c.fatal(alertIllegalParameter, err)
	}
	c.peerChain = chain

	msg, err = c.readHandshakeMsg(msgServerHelloDone)
	if err != nil {
		return err
	}
	c.transcript.Write(msg)

	pick := cfg.PublicKey
	if pick == nil {
		pick = leafKey
	}
	pub, err := pick(chain)
	if err != nil {
		return c.fatal(alertHandshakeFailure, fmt.Errorf("sslv3: server certificate: %w", err))
	}

	preMaster := make([]byte, 48)
	preMaster[0], preMaster[1] = 3, 0
	if _, err := io.ReadFull(rng, preMaster[2:]); err != nil {
		return fmt.Errorf("sslv3: random: %w", err)
	}
	enc, err := rsa.EncryptPKCS1v15(rng, pub, preMaster)
	if err != nil {
		return fmt.Errorf("sslv3: encrypt pre-master: %w", err)
	}
	cke := handshakeMsg(msgClientKeyExchange, enc)
	c.transcript.Write(cke)
	if err := c.writeRecordLocked(recordHandshake, cke); err != nil {
		return err
	}

	master := masterSecret(preMaster, clientRandom, serverRandom)
	k := deriveKeys(master, clientRandom, serverRandom, params)
	if err := c.writeRecordLocked(recordChangeCipherSpec, []byte{1}); err != nil {
		return err
	}
	out, err := newDirection(params, k.clientKey, k.clientMAC)
	if err != nil {
		return err
	}
	fin := handshakeMsg(msgFinished, finishedHash(master, c.transcript.Bytes(), senderClient))
	c.transcript.Write(fin)
	c.outMu.Lock()
	c.out = out
	err = c.writeRecordLocked(recordHandshake, fin)
	c.outMu.Unlock()
	if err != nil {
		return err
	}

	ctype, data, err := c.readRecordLocked()
	if err != nil {
		return err
	}
	if ctype != recordChangeCipherSpec || len(data) != 1 || data[0] != 1 {
		return c.fatal(alertUnexpectedMessage, errors.New("sslv3: expected ChangeCipherSpec"))
	}
	if c.in, err = newDirection(params, k.serverKey, k.serverMAC); err != nil {
		return err
	}
	want := finishedHash(master, c.transcript.Bytes(), senderServer)
	msg, err = c.readHandshakeMsg(msgFinished)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(msg[4:], want) != 1 {
		return c.fatal(alertHandshakeFailure, errors.New("sslv3: server Finished does not verify"))
	}
	c.suite = suite
	c.transcript.Reset()
	return nil
}

func parseCertificateList(b []byte) ([][]byte, error) {
	if len(b) < 3 {
		return nil, errors.New("sslv3: short certificate message")
	}
	n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	b = b[3:]
	if n != len(b) {
		return nil, errors.New("sslv3: bad certificate list length")
	}
	var chain [][]byte
	for len(b) > 0 {
		if len(b) < 3 {
			return nil, errors.New("sslv3: truncated certificate list")
		}
		m := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		if 3+m > len(b) {
			return nil, errors.New("sslv3: truncated certificate")
		}
		chain = append(chain, append([]byte(nil), b[3:3+m]...))
		b = b[3+m:]
	}
	if len(chain) == 0 {
		return nil, errors.New("sslv3: empty certificate list")
	}
	return chain, nil
}
