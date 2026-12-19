package main

import (
	"context"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/littlejug7964/v3courier/pkg/sslv3"
)

func runProbe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("probe", stderr)
	addr := fs.String("addr", "", "server host:port (required)")
	sendHex := fs.String("send-hex", "", "hex bytes to send after the handshake")
	wait := fs.Duration("wait", 5*time.Second, "how long to wait for a reply to -send-hex")
	timeout := fs.Duration("timeout", 10*time.Second, "connect and handshake time limit")
	vf := addVerifierFlags(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *addr == "" {
		fs.Usage()
		return errUsage
	}
	payload, err := hex.DecodeString(*sendHex)
	if err != nil {
		return fmt.Errorf("send-hex: %w", err)
	}

	var pick func([][]byte) (*rsa.PublicKey, error) // nil: the leaf's key as Go reads it
	if *vf.ca != "" {
		v, err := vf.verifier()
		if err != nil {
			return err
		}
		pick = func(chain [][]byte) (*rsa.PublicKey, error) {
			res, err := v.Verify(chain)
			if err != nil {
				return nil, err
			}
			writeReport(stdout, v, res)
			if !res.Accepted {
				return nil, errors.New("a DS would reject this chain")
			}
			return res.PublicKey()
		}
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", *addr)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	c := sslv3.Client(raw, &sslv3.ClientConfig{PublicKey: pick})
	defer func() {
		// The probe is done either way; a failed close_notify changes nothing.
		_ = c.Close()
	}()
	if err := c.Handshake(ctx); err != nil {
		fmt.Fprintf(stdout, "handshake FAILED: %v\n", err)
		return errRejected
	}
	fmt.Fprintf(stdout, "handshake OK: SSL 3.0, %s, %d certificate(s)\n", sslv3.SuiteName(c.CipherSuite()), len(c.PeerCertificates()))

	if len(payload) == 0 {
		return nil
	}
	if _, err := c.Write(payload); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	if err := c.SetReadDeadline(time.Now().Add(*wait)); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}
	buf := make([]byte, 64*1024)
	n, err := c.Read(buf)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("read reply: %w", err)
	}
	if n == 0 {
		fmt.Fprintf(stdout, "no reply within %s\n", *wait)
		return nil
	}
	fmt.Fprintf(stdout, "reply (%d bytes):\n%s", n, hex.Dump(buf[:n]))
	return nil
}
