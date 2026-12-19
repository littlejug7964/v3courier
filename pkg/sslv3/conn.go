// Package sslv3 is a server-only SSL 3.0 implementation for Nintendo DS
// clients, which offer nothing newer. It supports RSA key exchange with
// RC4-128-MD5 and RC4-128-SHA, and sends the configured certificate chain
// byte for byte, so certificates that other TLS stacks refuse to load (such
// as the malformed ones some DS titles need) can be served.
//
// SSL 3.0 and RC4 are broken. Use this only for the game ports that need it.
package sslv3

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Record content types.
const (
	recordChangeCipherSpec byte = 20
	recordAlert            byte = 21
	recordHandshake        byte = 22
	recordApplicationData  byte = 23
)

// Handshake message types.
const (
	msgClientHello       byte = 1
	msgServerHello       byte = 2
	msgCertificate       byte = 11
	msgServerHelloDone   byte = 14
	msgClientKeyExchange byte = 16
	msgFinished          byte = 20
)

// Alert descriptions used here.
const (
	alertCloseNotify       byte = 0
	alertUnexpectedMessage byte = 10
	alertBadRecordMAC      byte = 20
	alertHandshakeFailure  byte = 40
	alertIllegalParameter  byte = 47
)

const (
	maxPlaintext     = 1 << 14
	maxCiphertext    = maxPlaintext + 2048
	maxHandshakeSize = 1 << 16
	versionSSL30     = 0x0300
)

var (
	// ErrKeysDiffer means the client's Finished message didn't verify: it
	// derived different keys, usually because it encrypted the pre-master
	// to another key (it rejected the certificate, or the key doesn't match).
	ErrKeysDiffer = errors.New("sslv3: client Finished does not verify")
	// ErrNoSharedSuite means the client offered none of the configured suites.
	ErrNoSharedSuite = errors.New("sslv3: no shared cipher suite")
	// ErrClosed is returned by Close on a closed connection.
	ErrClosed = errors.New("sslv3: use of closed connection")

	errBadMAC      = errors.New("bad record mac")
	errNoHandshake = errors.New("sslv3: handshake not complete")
)

// AlertError is a fatal alert sent by the peer.
type AlertError struct {
	Level, Description byte
}

func (e AlertError) Error() string {
	return fmt.Sprintf("sslv3: peer sent alert level %d description %d", e.Level, e.Description)
}

// Config configures a server connection.
type Config struct {
	// Certificates is the chain to send, leaf first, as raw DER. The bytes
	// are sent exactly as given and are never parsed.
	Certificates [][]byte
	// PrivateKey decrypts the client's pre-master secret. It does not have to
	// match the public key in Certificates[0]; see the package comment.
	PrivateKey *rsa.PrivateKey
	// CipherSuites lists the suites to accept, most preferred first. Empty
	// means RC4-MD5, then RC4-SHA.
	CipherSuites []uint16
	// HandshakeTimeout bounds a handshake started implicitly by Read or
	// Write. Zero means 30 seconds.
	HandshakeTimeout time.Duration
	// Rand is the source of randomness. Nil means crypto/rand.
	Rand io.Reader
}

func (c *Config) rand() io.Reader {
	if c.Rand != nil {
		return c.Rand
	}
	return rand.Reader
}

func (c *Config) suites() []uint16 {
	if len(c.CipherSuites) > 0 {
		return c.CipherSuites
	}
	return []uint16{SuiteRC4MD5, SuiteRC4SHA}
}

func (c *Config) handshakeTimeout() time.Duration {
	if c.HandshakeTimeout > 0 {
		return c.HandshakeTimeout
	}
	return 30 * time.Second
}

// Validate reports whether the configuration can serve handshakes.
func (c *Config) Validate() error {
	if len(c.Certificates) == 0 {
		return errors.New("sslv3: no certificates")
	}
	if c.PrivateKey == nil {
		return errors.New("sslv3: no private key")
	}
	for _, s := range c.suites() {
		if _, ok := paramsFor(s); !ok {
			return fmt.Errorf("sslv3: unsupported cipher suite 0x%04x", s)
		}
	}
	return nil
}

// Conn is an SSLv3 connection. Server connections come from Server or a
// Listener; Client connections exist for probing servers.
type Conn struct {
	conn      net.Conn
	cfg       *Config
	client    *ClientConfig // nil for server connections
	peerChain [][]byte      // client side: the server's certificates

	handshakeMu  sync.Mutex
	handshakeErr error
	handshaked   bool
	suite        uint16

	inMu    sync.Mutex
	in      *direction
	rawIn   []byte // bytes read from conn, not yet a full record
	appData []byte // decrypted application data not yet returned
	readErr error

	outMu   sync.Mutex
	out     *direction
	closeMu sync.Mutex
	closed  bool

	// handshake state, used only while handshakeMu is held
	hsBuf      []byte
	transcript bytes.Buffer
}

// Server returns a server-side connection over conn. The handshake runs on
// the first Read or Write, or when Handshake is called.
func Server(conn net.Conn, cfg *Config) *Conn {
	return &Conn{conn: conn, cfg: cfg}
}

// NetConn returns the underlying connection.
func (c *Conn) NetConn() net.Conn { return c.conn }

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr { return c.conn.LocalAddr() }

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// SetDeadline sets the read and write deadlines on the underlying connection.
func (c *Conn) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// CipherSuite returns the negotiated suite, or 0 before the handshake.
func (c *Conn) CipherSuite() uint16 {
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
	return c.suite
}

// Handshake runs the server handshake if it hasn't run yet. Cancelling ctx
// aborts it.
func (c *Conn) Handshake(ctx context.Context) error {
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
	if c.handshaked || c.handshakeErr != nil {
		return c.handshakeErr
	}

	if deadline, ok := ctx.Deadline(); ok {
		if err := c.conn.SetDeadline(deadline); err != nil {
			return fmt.Errorf("sslv3: set deadline: %w", err)
		}
	}
	stop := context.AfterFunc(ctx, func() {
		// Unblock any read or write in progress; the error is reported by
		// the blocked call, so the SetDeadline error here adds nothing.
		_ = c.conn.SetDeadline(time.Unix(1, 0))
	})

	var err error
	if c.client != nil {
		err = c.clientHandshake()
	} else {
		err = c.serverHandshake()
	}

	if !stop() || ctx.Err() != nil {
		err = errors.Join(err, ctx.Err())
	}
	if derr := c.conn.SetDeadline(time.Time{}); derr != nil && err == nil {
		err = fmt.Errorf("sslv3: clear deadline: %w", derr)
	}

	if err != nil {
		c.handshakeErr = err
		return err
	}
	c.handshaked = true
	return nil
}

func (c *Conn) implicitHandshake() error {
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.handshakeTimeout())
	defer cancel()
	return c.Handshake(ctx)
}

// Read reads application data.
func (c *Conn) Read(b []byte) (int, error) {
	if err := c.implicitHandshake(); err != nil {
		return 0, err
	}
	if len(b) == 0 {
		return 0, nil
	}
	c.inMu.Lock()
	defer c.inMu.Unlock()
	for len(c.appData) == 0 {
		if c.readErr != nil {
			return 0, c.readErr
		}
		ctype, data, err := c.readRecordLocked()
		if err != nil {
			c.readErr = err
			return 0, err
		}
		switch ctype {
		case recordApplicationData:
			c.appData = data
		case recordHandshake:
			// No renegotiation.
			c.readErr = c.fatal(alertUnexpectedMessage, errors.New("sslv3: unexpected handshake message after handshake"))
		default:
			c.readErr = c.fatal(alertUnexpectedMessage, fmt.Errorf("sslv3: unexpected record type %d", ctype))
		}
	}
	n := copy(b, c.appData)
	c.appData = c.appData[n:]
	return n, nil
}

// Write writes application data.
func (c *Conn) Write(b []byte) (int, error) {
	if err := c.implicitHandshake(); err != nil {
		return 0, err
	}
	c.outMu.Lock()
	defer c.outMu.Unlock()
	if c.out == nil {
		return 0, errNoHandshake
	}
	written := 0
	for len(b) > 0 {
		n := min(len(b), maxPlaintext)
		if err := c.writeRecordLocked(recordApplicationData, b[:n]); err != nil {
			return written, err
		}
		written += n
		b = b[n:]
	}
	return written, nil
}

// Close sends close_notify if the handshake completed, then closes the
// underlying connection.
func (c *Conn) Close() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return ErrClosed
	}
	c.closed = true
	c.closeMu.Unlock()

	var alertErr error
	if c.outMu.TryLock() {
		if c.out != nil {
			_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
			alertErr = c.writeRecordLocked(recordAlert, []byte{1, alertCloseNotify})
		}
		c.outMu.Unlock()
	}
	if err := c.conn.Close(); err != nil {
		return err
	}
	// The peer may already be gone; a failed close_notify is not an error
	// worth reporting once the socket is closed.
	_ = alertErr
	return nil
}

// fatal sends a fatal alert (best effort) and returns err.
func (c *Conn) fatal(desc byte, err error) error {
	c.outMu.Lock()
	defer c.outMu.Unlock()
	// The connection is failing anyway; the original error matters more
	// than whether the alert got out.
	_ = c.writeRecordLocked(recordAlert, []byte{2, desc})
	return err
}

// readRecordLocked reads one record, decrypting it once a cipher is active.
// Alerts are turned into errors. c.inMu or c.handshakeMu must be held.
func (c *Conn) readRecordLocked() (byte, []byte, error) {
	if err := c.fill(5); err != nil {
		return 0, nil, err
	}
	ctype := c.rawIn[0]
	vers := binary.BigEndian.Uint16(c.rawIn[1:3])
	n := int(binary.BigEndian.Uint16(c.rawIn[3:5]))
	if vers>>8 != 3 {
		return 0, nil, c.fatal(alertIllegalParameter, fmt.Errorf("sslv3: record version 0x%04x", vers))
	}
	if n > maxCiphertext {
		return 0, nil, c.fatal(alertIllegalParameter, fmt.Errorf("sslv3: record too long (%d)", n))
	}
	if err := c.fill(5 + n); err != nil {
		return 0, nil, err
	}
	data := append([]byte(nil), c.rawIn[5:5+n]...)
	c.rawIn = c.rawIn[5+n:]

	if c.in != nil {
		var err error
		if data, err = c.in.open(ctype, data); err != nil {
			return 0, nil, c.fatal(alertBadRecordMAC, fmt.Errorf("sslv3: %w", err))
		}
	}
	if ctype == recordAlert {
		if len(data) != 2 {
			return 0, nil, c.fatal(alertIllegalParameter, errors.New("sslv3: malformed alert"))
		}
		if data[1] == alertCloseNotify {
			return 0, nil, io.EOF
		}
		return 0, nil, AlertError{Level: data[0], Description: data[1]}
	}
	return ctype, data, nil
}

// fill reads until rawIn holds at least n bytes.
func (c *Conn) fill(n int) error {
	buf := make([]byte, 4096)
	for len(c.rawIn) < n {
		m, err := c.conn.Read(buf)
		c.rawIn = append(c.rawIn, buf[:m]...)
		if err != nil {
			if len(c.rawIn) >= n {
				return nil
			}
			if errors.Is(err, io.EOF) && len(c.rawIn) > 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// writeRecordLocked writes one record. c.outMu or c.handshakeMu must be held
// in a way that excludes other writers.
func (c *Conn) writeRecordLocked(ctype byte, data []byte) error {
	if c.out != nil {
		data = c.out.seal(ctype, data)
	}
	rec := make([]byte, 5+len(data))
	rec[0] = ctype
	binary.BigEndian.PutUint16(rec[1:3], versionSSL30)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(data)))
	copy(rec[5:], data)
	if _, err := c.conn.Write(rec); err != nil {
		return fmt.Errorf("sslv3: write: %w", err)
	}
	return nil
}

// readHandshakeMsg returns the next handshake message (header included),
// reassembling it across records.
func (c *Conn) readHandshakeMsg(want byte) ([]byte, error) {
	for len(c.hsBuf) < 4 || len(c.hsBuf) < 4+int(uint32(c.hsBuf[1])<<16|uint32(c.hsBuf[2])<<8|uint32(c.hsBuf[3])) {
		if len(c.hsBuf) >= 4 {
			if size := int(uint32(c.hsBuf[1])<<16 | uint32(c.hsBuf[2])<<8 | uint32(c.hsBuf[3])); size > maxHandshakeSize {
				return nil, c.fatal(alertIllegalParameter, fmt.Errorf("sslv3: handshake message too long (%d)", size))
			}
		}
		ctype, data, err := c.readRecordLocked()
		if err != nil {
			return nil, err
		}
		if ctype != recordHandshake {
			return nil, c.fatal(alertUnexpectedMessage, fmt.Errorf("sslv3: expected handshake record, got type %d", ctype))
		}
		c.hsBuf = append(c.hsBuf, data...)
	}
	size := int(uint32(c.hsBuf[1])<<16 | uint32(c.hsBuf[2])<<8 | uint32(c.hsBuf[3]))
	msg := append([]byte(nil), c.hsBuf[:4+size]...)
	c.hsBuf = c.hsBuf[4+size:]
	if msg[0] != want {
		return nil, c.fatal(alertUnexpectedMessage, fmt.Errorf("sslv3: expected handshake message %d, got %d", want, msg[0]))
	}
	return msg, nil
}

func handshakeMsg(mtype byte, body []byte) []byte {
	msg := make([]byte, 4+len(body))
	msg[0] = mtype
	msg[1], msg[2], msg[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(msg[4:], body)
	return msg
}

// clientHello holds the parts of a ClientHello the server uses.
type clientHello struct {
	random []byte
	suites []uint16
}

func parseClientHello(msg []byte) (clientHello, error) {
	b := msg[4:]
	var ch clientHello
	if len(b) < 2+32+1 {
		return ch, errors.New("short client hello")
	}
	if b[0] != 3 {
		return ch, fmt.Errorf("client version %d.%d", b[0], b[1])
	}
	ch.random = append([]byte(nil), b[2:34]...)
	p := 34
	sidLen := int(b[p])
	p++
	if sidLen > 32 || p+sidLen+2 > len(b) {
		return ch, errors.New("bad session id")
	}
	p += sidLen
	n := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	if n%2 != 0 || p+n+1 > len(b) {
		return ch, errors.New("bad cipher suite list")
	}
	for i := 0; i < n; i += 2 {
		ch.suites = append(ch.suites, binary.BigEndian.Uint16(b[p+i:p+i+2]))
	}
	p += n
	m := int(b[p])
	p++
	if p+m > len(b) || bytes.IndexByte(b[p:p+m], 0) < 0 {
		return ch, errors.New("null compression not offered")
	}
	// Anything after the compression methods (extensions) is ignored.
	return ch, nil
}

func (c *Conn) serverHandshake() error {
	if err := c.cfg.Validate(); err != nil {
		return err
	}
	rng := c.cfg.rand()

	msg, err := c.readHandshakeMsg(msgClientHello)
	if err != nil {
		return err
	}
	c.transcript.Write(msg)
	ch, err := parseClientHello(msg)
	if err != nil {
		return c.fatal(alertHandshakeFailure, fmt.Errorf("sslv3: %w", err))
	}
	suite, ok := chooseSuite(c.cfg.suites(), ch.suites)
	if !ok {
		return c.fatal(alertHandshakeFailure, fmt.Errorf("%w (client offered %04x)", ErrNoSharedSuite, ch.suites))
	}
	params, _ := paramsFor(suite) // chooseSuite only returns supported suites

	serverRandom := make([]byte, 32)
	binary.BigEndian.PutUint32(serverRandom, uint32(time.Now().Unix()))
	if _, err := io.ReadFull(rng, serverRandom[4:]); err != nil {
		return fmt.Errorf("sslv3: random: %w", err)
	}
	sessionID := make([]byte, 32)
	if _, err := io.ReadFull(rng, sessionID); err != nil {
		return fmt.Errorf("sslv3: random: %w", err)
	}

	hello := []byte{3, 0}
	hello = append(hello, serverRandom...)
	hello = append(hello, byte(len(sessionID)))
	hello = append(hello, sessionID...)
	hello = binary.BigEndian.AppendUint16(hello, suite)
	hello = append(hello, 0) // null compression

	var chain []byte
	for _, cert := range c.cfg.Certificates {
		chain = append(chain, byte(len(cert)>>16), byte(len(cert)>>8), byte(len(cert)))
		chain = append(chain, cert...)
	}
	certBody := append([]byte{byte(len(chain) >> 16), byte(len(chain) >> 8), byte(len(chain))}, chain...)

	var flight []byte
	flight = append(flight, handshakeMsg(msgServerHello, hello)...)
	flight = append(flight, handshakeMsg(msgCertificate, certBody)...)
	flight = append(flight, handshakeMsg(msgServerHelloDone, nil)...)
	c.transcript.Write(flight)
	for off := 0; off < len(flight); off += maxPlaintext {
		if err := c.writeRecordLocked(recordHandshake, flight[off:min(off+maxPlaintext, len(flight))]); err != nil {
			return err
		}
	}

	msg, err = c.readHandshakeMsg(msgClientKeyExchange)
	if err != nil {
		return err
	}
	c.transcript.Write(msg)
	preMaster, err := c.decryptPreMaster(msg[4:], rng)
	if err != nil {
		return c.fatal(alertHandshakeFailure, err)
	}

	master := masterSecret(preMaster, ch.random, serverRandom)
	k := deriveKeys(master, ch.random, serverRandom, params)

	ctype, data, err := c.readRecordLocked()
	if err != nil {
		return err
	}
	if ctype != recordChangeCipherSpec || len(data) != 1 || data[0] != 1 {
		return c.fatal(alertUnexpectedMessage, errors.New("sslv3: expected ChangeCipherSpec"))
	}
	if len(c.hsBuf) != 0 {
		return c.fatal(alertUnexpectedMessage, errors.New("sslv3: handshake data before ChangeCipherSpec"))
	}
	if c.in, err = newDirection(params, k.clientKey, k.clientMAC); err != nil {
		return err
	}

	wantFinished := finishedHash(master, c.transcript.Bytes(), senderClient)
	msg, err = c.readHandshakeMsg(msgFinished)
	if errors.Is(err, errBadMAC) {
		// The first encrypted record: the client derived different keys,
		// usually because it encrypted the pre-master to another key.
		return fmt.Errorf("%w (client keys differ): %w", ErrKeysDiffer, err)
	}
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(msg[4:], wantFinished) != 1 {
		// A wrong key (for example a cert the client refused, or one whose
		// key doesn't match ours) shows up here.
		return c.fatal(alertHandshakeFailure, ErrKeysDiffer)
	}
	c.transcript.Write(msg)

	if err := c.writeRecordLocked(recordChangeCipherSpec, []byte{1}); err != nil {
		return err
	}
	out, err := newDirection(params, k.serverKey, k.serverMAC)
	if err != nil {
		return err
	}
	fin := handshakeMsg(msgFinished, finishedHash(master, c.transcript.Bytes(), senderServer))
	c.outMu.Lock()
	c.out = out
	err = c.writeRecordLocked(recordHandshake, fin)
	c.outMu.Unlock()
	if err != nil {
		return err
	}

	if len(c.hsBuf) != 0 {
		return c.fatal(alertUnexpectedMessage, errors.New("sslv3: extra handshake data"))
	}
	c.suite = suite
	c.transcript.Reset()
	return nil
}

func chooseSuite(ours, theirs []uint16) (uint16, bool) {
	for _, s := range ours {
		for _, t := range theirs {
			if s == t {
				if _, ok := paramsFor(s); ok {
					return s, true
				}
			}
		}
	}
	return 0, false
}

// decryptPreMaster decrypts the ClientKeyExchange. SSLv3 sends the RSA
// block bare; some clients add a TLS-style length prefix, which is accepted.
// On any decryption failure a random pre-master is used instead, so a bad
// block only shows up as a Finished mismatch (no padding oracle).
func (c *Conn) decryptPreMaster(body []byte, rng io.Reader) ([]byte, error) {
	k := c.cfg.PrivateKey.Size()
	if len(body) == k+2 && int(binary.BigEndian.Uint16(body)) == k {
		body = body[2:]
	}
	if len(body) != k {
		return nil, fmt.Errorf("sslv3: client key exchange is %d bytes, want %d", len(body), k)
	}
	preMaster := make([]byte, 48)
	if _, err := io.ReadFull(rng, preMaster); err != nil {
		return nil, fmt.Errorf("sslv3: random: %w", err)
	}
	if err := rsa.DecryptPKCS1v15SessionKey(rng, c.cfg.PrivateKey, body, preMaster); err != nil {
		return nil, fmt.Errorf("sslv3: decrypt pre-master: %w", err)
	}
	return preMaster, nil
}
