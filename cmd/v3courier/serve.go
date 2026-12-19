package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/littlejug7964/v3courier/internal/relay"
	"github.com/littlejug7964/v3courier/pkg/sslv3"
)

func runServe(ctx context.Context, args []string, stderr io.Writer) error {
	fs := newFlagSet("serve", stderr)
	listen := fs.String("listen", ":54927,:1004", "comma-separated listen addresses")
	backend := fs.String("backend", "", "plaintext backend host:port (required)")
	certFiles := fs.String("cert", "", "certificate chain, leaf first: comma-separated PEM or DER files (required)")
	keyFile := fs.String("key", "", "RSA private key, PEM or DER (required)")
	suites := fs.String("suites", "rc4-md5,rc4-sha", "cipher suites in order of preference")
	proxyProto := fs.Bool("proxy-protocol", false, "send a PROXY v1 header to the backend")
	handshakeTimeout := fs.Duration("handshake-timeout", 30*time.Second, "handshake time limit")
	idleTimeout := fs.Duration("idle-timeout", 0, "close sessions idle this long in both directions (0: never)")
	shutdownGrace := fs.Duration("shutdown-grace", 5*time.Second, "time open sessions get to finish on shutdown")
	captureDir := fs.String("capture-dir", "", "write each session's plaintext here (off when empty)")
	logLevel := fs.String("log-level", "info", "debug, info, warn or error")
	logFormat := fs.String("log-format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *backend == "" || *certFiles == "" || *keyFile == "" {
		fs.Usage()
		return errUsage
	}

	log, err := newLogger(stderr, *logLevel, *logFormat)
	if err != nil {
		return err
	}
	tlsCfg, err := loadServerConfig(splitList(*certFiles), *keyFile, *suites, *handshakeTimeout)
	if err != nil {
		return err
	}
	srv, err := relay.New(relay.Config{
		Backend:          *backend,
		ProxyProtocol:    *proxyProto,
		HandshakeTimeout: *handshakeTimeout,
		IdleTimeout:      *idleTimeout,
		ShutdownGrace:    *shutdownGrace,
		CaptureDir:       *captureDir,
	}, tlsCfg, log)
	if err != nil {
		return err
	}

	var lc net.ListenConfig
	var listeners []net.Listener
	for _, addr := range splitList(*listen) {
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			closeAll(listeners)
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		listeners = append(listeners, ln)
	}
	if len(listeners) == 0 {
		return errors.New("no listen addresses")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, ln := range listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(ctx, ln); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
				cancel() // one listener failing stops the others
			}
		}()
	}
	wg.Wait()
	log.InfoContext(ctx, "stopped")
	return errors.Join(errs...)
}

func closeAll(lns []net.Listener) {
	for _, ln := range lns {
		// Startup is failing anyway; the listen error is what's reported.
		_ = ln.Close()
	}
}

func loadServerConfig(certFiles []string, keyFile, suites string, handshakeTimeout time.Duration) (*sslv3.Config, error) {
	cfg, err := sslv3.LoadConfig(certFiles, keyFile)
	if err != nil {
		return nil, err
	}
	if cfg.CipherSuites, err = parseSuites(suites); err != nil {
		return nil, err
	}
	cfg.HandshakeTimeout = handshakeTimeout
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseSuites(s string) ([]uint16, error) {
	var ids []uint16
	for _, name := range splitList(s) {
		switch strings.ToLower(name) {
		case "rc4-md5":
			ids = append(ids, sslv3.SuiteRC4MD5)
		case "rc4-sha":
			ids = append(ids, sslv3.SuiteRC4SHA)
		default:
			return nil, fmt.Errorf("unknown cipher suite %q (want rc4-md5 or rc4-sha)", name)
		}
	}
	return ids, nil
}
