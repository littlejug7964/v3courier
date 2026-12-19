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
	"os"
	"sync"
	"testing"
	"time"
)

// testKey is shared by the tests; RSA-1024 like the DS-era certificates.
// TestMain generates it.
var testKey *rsa.PrivateKey

func TestMain(m *testing.M) {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		fmt.Fprintln(os.Stderr, "generate test key:", err)
		os.Exit(1)
	}
	testKey = k
	os.Exit(m.Run())
}

// testClient is a minimal SSLv3 client for exercising the server.
type testClient struct {
	conn    net.Conn
	in, out *direction
	buf     []byte
}

type clientOpts struct {
	suites         []uint16
	encryptTo      *rsa.PublicKey // key used for the pre-master (default testKey)
	prefixCKE      bool           // TLS-style length prefix on ClientKeyExchange
	splitHello     bool           // send ClientHello in two records
	corruptFinish  bool
	gotSuite       *uint16
	gotCertificate *[][]byte
}

func (c *testClient) writeRecord(ctype byte, data []byte) error {
	if c.out != nil {
		data = c.out.seal(ctype, data)
	}
	rec := append([]byte{ctype, 3, 0, byte(len(data) >> 8), byte(len(data))}, data...)
	_, err := c.conn.Write(rec)
	return err
}

func (c *testClient) readRecord() (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c.conn, hdr); err != nil {
		return 0, nil, err
	}
	data := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
	if _, err := io.ReadFull(c.conn, data); err != nil {
		return 0, nil, err
	}
	if c.in != nil {
		var err error
		if data, err = c.in.open(hdr[0], data); err != nil {
			return 0, nil, err
		}
	}
	if hdr[0] == recordAlert {
		return 0, nil, AlertError{Level: data[0], Description: data[1]}
	}
	return hdr[0], data, nil
}

func (c *testClient) readHandshake() ([]byte, error) {
	for len(c.buf) < 4 || len(c.buf) < 4+int(uint32(c.buf[1])<<16|uint32(c.buf[2])<<8|uint32(c.buf[3])) {
		ctype, data, err := c.readRecord()
		if err != nil {
			return nil, err
		}
		if ctype != recordHandshake {
			return nil, fmt.Errorf("client: unexpected record %d", ctype)
		}
		c.buf = append(c.buf, data...)
	}
	n := 4 + int(uint32(c.buf[1])<<16|uint32(c.buf[2])<<8|uint32(c.buf[3]))
	msg := c.buf[:n]
	c.buf = c.buf[n:]
	return msg, nil
}

func clientHandshake(conn net.Conn, o clientOpts) (*testClient, error) {
	c := &testClient{conn: conn}
	if o.suites == nil {
		o.suites = []uint16{SuiteRC4MD5, SuiteRC4SHA}
	}
	if o.encryptTo == nil {
		o.encryptTo = &testKey.PublicKey
	}
	var transcript bytes.Buffer

	clientRandom := make([]byte, 32)
	if _, err := rand.Read(clientRandom); err != nil {
		return nil, err
	}
	body := append([]byte{3, 0}, clientRandom...)
	body = append(body, 0) // no session id
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(o.suites)))
	for _, s := range o.suites {
		body = binary.BigEndian.AppendUint16(body, s)
	}
	body = append(body, 1, 0)
	hello := handshakeMsg(msgClientHello, body)
	transcript.Write(hello)
	if o.splitHello {
		if err := c.writeRecord(recordHandshake, hello[:7]); err != nil {
			return nil, err
		}
		if err := c.writeRecord(recordHandshake, hello[7:]); err != nil {
			return nil, err
		}
	} else if err := c.writeRecord(recordHandshake, hello); err != nil {
		return nil, err
	}

	sh, err := c.readHandshake()
	if err != nil {
		return nil, fmt.Errorf("server hello: %w", err)
	}
	transcript.Write(sh)
	serverRandom := append([]byte(nil), sh[6:38]...)
	sidLen := int(sh[38])
	suite := binary.BigEndian.Uint16(sh[39+sidLen:])
	if o.gotSuite != nil {
		*o.gotSuite = suite
	}
	cert, err := c.readHandshake()
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	transcript.Write(cert)
	if o.gotCertificate != nil {
		var chain [][]byte
		b := cert[7:]
		for len(b) >= 3 {
			n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
			chain = append(chain, b[3:3+n])
			b = b[3+n:]
		}
		*o.gotCertificate = chain
	}
	done, err := c.readHandshake()
	if err != nil {
		return nil, fmt.Errorf("server hello done: %w", err)
	}
	transcript.Write(done)

	preMaster := append([]byte{3, 0}, make([]byte, 46)...)
	if _, err := rand.Read(preMaster[2:]); err != nil {
		return nil, err
	}
	enc, err := rsa.EncryptPKCS1v15(rand.Reader, o.encryptTo, preMaster)
	if err != nil {
		return nil, err
	}
	if o.prefixCKE {
		enc = append([]byte{byte(len(enc) >> 8), byte(len(enc))}, enc...)
	}
	cke := handshakeMsg(msgClientKeyExchange, enc)
	transcript.Write(cke)
	if err := c.writeRecord(recordHandshake, cke); err != nil {
		return nil, err
	}

	params, _ := paramsFor(suite)
	master := masterSecret(preMaster, clientRandom, serverRandom)
	k := deriveKeys(master, clientRandom, serverRandom, params)
	if err := c.writeRecord(recordChangeCipherSpec, []byte{1}); err != nil {
		return nil, err
	}
	if c.out, err = newDirection(params, k.clientKey, k.clientMAC); err != nil {
		return nil, err
	}
	finished := finishedHash(master, transcript.Bytes(), senderClient)
	if o.corruptFinish {
		finished[0] ^= 0xff
	}
	fin := handshakeMsg(msgFinished, finished)
	transcript.Write(fin)
	if err := c.writeRecord(recordHandshake, fin); err != nil {
		return nil, err
	}

	ctype, data, err := c.readRecord()
	if err != nil {
		return nil, fmt.Errorf("server ccs: %w", err)
	}
	if ctype != recordChangeCipherSpec || !bytes.Equal(data, []byte{1}) {
		return nil, errors.New("client: expected ChangeCipherSpec")
	}
	if c.in, err = newDirection(params, k.serverKey, k.serverMAC); err != nil {
		return nil, err
	}
	sfin, err := c.readHandshake()
	if err != nil {
		return nil, fmt.Errorf("server finished: %w", err)
	}
	if subtle.ConstantTimeCompare(sfin[4:], finishedHash(master, transcript.Bytes(), senderServer)) != 1 {
		return nil, errors.New("client: server Finished does not verify")
	}
	return c, nil
}

func (c *testClient) readApp() ([]byte, error) {
	ctype, data, err := c.readRecord()
	if err != nil {
		return nil, err
	}
	if ctype != recordApplicationData {
		return nil, fmt.Errorf("client: record type %d", ctype)
	}
	return data, nil
}

// serve runs fn on the server side of a pipe and returns its error through
// the returned function, which waits for fn to finish.
func serve(t *testing.T, cfg *Config, fn func(*Conn) error) (net.Conn, func() error) {
	t.Helper()
	cli, srv := net.Pipe()
	t.Cleanup(func() {
		// Already-closed pipes return an error here; nothing to report.
		_ = cli.Close()
		_ = srv.Close()
	})
	var (
		wg  sync.WaitGroup
		err error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		err = fn(Server(srv, cfg))
	}()
	return cli, func() error { wg.Wait(); return err }
}

func testConfig(suites ...uint16) *Config {
	return &Config{
		Certificates: [][]byte{[]byte("leaf-der-bytes"), []byte("intermediate")},
		PrivateKey:   testKey,
		CipherSuites: suites,
	}
}

func echoServer(c *Conn) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Handshake(ctx); err != nil {
		return err
	}
	buf := make([]byte, 1<<15)
	for {
		n, err := c.Read(buf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if _, err := c.Write(append([]byte("echo:"), buf[:n]...)); err != nil {
			return err
		}
	}
}

func TestHandshakeAndEcho(t *testing.T) {
	tests := []struct {
		name        string
		serverPrefs []uint16
		opts        clientOpts
		wantSuite   uint16
	}{
		{"RC4-MD5 default", nil, clientOpts{}, SuiteRC4MD5},
		{"RC4-SHA only offered", nil, clientOpts{suites: []uint16{0x00ff, SuiteRC4SHA}}, SuiteRC4SHA},
		{"server prefers SHA", []uint16{SuiteRC4SHA, SuiteRC4MD5}, clientOpts{}, SuiteRC4SHA},
		{"TLS-style CKE prefix", nil, clientOpts{prefixCKE: true}, SuiteRC4MD5},
		{"ClientHello split across records", nil, clientOpts{splitHello: true}, SuiteRC4MD5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(tt.serverPrefs...)
			cli, wait := serve(t, cfg, echoServer)
			var suite uint16
			var chain [][]byte
			tt.opts.gotSuite, tt.opts.gotCertificate = &suite, &chain
			c, err := clientHandshake(cli, tt.opts)
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			if suite != tt.wantSuite {
				t.Errorf("suite %s, want %s", SuiteName(suite), SuiteName(tt.wantSuite))
			}
			if len(chain) != 2 || !bytes.Equal(chain[0], cfg.Certificates[0]) || !bytes.Equal(chain[1], cfg.Certificates[1]) {
				t.Errorf("certificate chain not sent verbatim: %q", chain)
			}
			if err := c.writeRecord(recordApplicationData, []byte("ping")); err != nil {
				t.Fatal(err)
			}
			got, err := c.readApp()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "echo:ping" {
				t.Errorf("got %q", got)
			}
			if err := c.writeRecord(recordAlert, []byte{1, alertCloseNotify}); err != nil {
				t.Fatal(err)
			}
			if err := wait(); err != nil {
				t.Errorf("server: %v", err)
			}
		})
	}
}

func TestHandshakeFailures(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		opts      clientOpts
		alert     byte
		serverErr error
	}{
		{"pre-master for another key", clientOpts{encryptTo: &other.PublicKey}, alertBadRecordMAC, ErrKeysDiffer},
		{"corrupt client Finished", clientOpts{corruptFinish: true}, alertHandshakeFailure, ErrKeysDiffer},
		{"no shared suite", clientOpts{suites: []uint16{0x002f}}, alertHandshakeFailure, ErrNoSharedSuite},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cli, wait := serve(t, testConfig(), func(c *Conn) error {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				return c.Handshake(ctx)
			})
			_, cerr := clientHandshake(cli, tt.opts)
			var alert AlertError
			if !errors.As(cerr, &alert) || alert.Description != tt.alert {
				t.Errorf("client error %v, want alert %d", cerr, tt.alert)
			}
			if serr := wait(); !errors.Is(serr, tt.serverErr) {
				t.Errorf("server error %v, want %v", serr, tt.serverErr)
			}
		})
	}
}

func TestTamperedRecordAfterHandshake(t *testing.T) {
	cli, wait := serve(t, testConfig(), echoServer)
	c, err := clientHandshake(cli, clientOpts{})
	if err != nil {
		t.Fatal(err)
	}
	sealed := c.out.seal(recordApplicationData, []byte("x"))
	sealed[0] ^= 1
	if _, err := cli.Write(append([]byte{recordApplicationData, 3, 0, 0, byte(len(sealed))}, sealed...)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.readRecord(); err == nil {
		t.Error("client got no alert")
	}
	if err := wait(); !errors.Is(err, errBadMAC) {
		t.Errorf("server error %v, want bad record mac", err)
	}
}

func TestLargeWriteIsFragmented(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 2500) // 40000 bytes
	cli, wait := serve(t, testConfig(), func(c *Conn) error {
		if _, err := c.Write(payload); err != nil {
			return err
		}
		return c.Close()
	})
	c, err := clientHandshake(cli, clientOpts{})
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	records := 0
	for len(got) < len(payload) {
		data, err := c.readApp()
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > maxPlaintext {
			t.Fatalf("record of %d bytes", len(data))
		}
		got = append(got, data...)
		records++
	}
	if !bytes.Equal(got, payload) || records != 3 {
		t.Errorf("got %d bytes in %d records", len(got), records)
	}
	if _, _, err := c.readRecord(); !errors.As(err, new(AlertError)) {
		t.Errorf("want close_notify alert, got %v", err)
	}
	if err := wait(); err != nil {
		t.Errorf("server: %v", err)
	}
}

func TestHandshakeContextCancel(t *testing.T) {
	cli, wait := serve(t, testConfig(), func(c *Conn) error {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		return c.Handshake(ctx)
	})
	defer cli.Close()
	// The client never speaks, so only the cancellation can end the handshake.
	if err := wait(); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"ok", *testConfig(), true},
		{"no certificates", Config{PrivateKey: testKey}, false},
		{"no key", Config{Certificates: [][]byte{{1}}}, false},
		{"unsupported suite", Config{Certificates: [][]byte{{1}}, PrivateKey: testKey, CipherSuites: []uint16{0x002f}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err == nil) != tt.ok {
				t.Errorf("Validate() = %v", err)
			}
		})
	}
}
