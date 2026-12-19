// Package relay terminates SSLv3 from DS clients and relays the plaintext to
// a backend over TCP.
package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/littlejug7964/v3courier/internal/proxyproto"
	"github.com/littlejug7964/v3courier/pkg/sslv3"
)

// Config configures a relay.
type Config struct {
	Backend          string        // host:port of the plaintext service
	ProxyProtocol    bool          // send a PROXY v1 header to the backend
	HandshakeTimeout time.Duration // zero: 30s
	DialTimeout      time.Duration // zero: 10s
	IdleTimeout      time.Duration // zero: no limit; closes a session idle in both directions
	ShutdownGrace    time.Duration // how long open sessions may run after shutdown starts; zero: 5s
	CaptureDir       string        // if set, plaintext of each session is written here
}

// Server relays connections.
type Server struct {
	cfg    Config
	tls    *sslv3.Config
	log    *slog.Logger
	dialer net.Dialer
	nextID atomic.Uint64
}

// New returns a relay. The SSLv3 configuration is validated here.
func New(cfg Config, tlsCfg *sslv3.Config, log *slog.Logger) (*Server, error) {
	if cfg.Backend == "" {
		return nil, errors.New("relay: no backend address")
	}
	if err := tlsCfg.Validate(); err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 30 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.ShutdownGrace <= 0 {
		cfg.ShutdownGrace = 5 * time.Second
	}
	if cfg.CaptureDir != "" {
		if err := os.MkdirAll(cfg.CaptureDir, 0o750); err != nil {
			return nil, fmt.Errorf("relay: capture dir: %w", err)
		}
	}
	return &Server{cfg: cfg, tls: tlsCfg, log: log, dialer: net.Dialer{Timeout: cfg.DialTimeout}}, nil
}

// Serve accepts connections on ln until ctx is cancelled, then stops
// accepting, gives open sessions ShutdownGrace to finish, closes the rest
// and returns once every session has ended. It closes ln.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	sessionCtx, cancelSessions := context.WithCancel(context.Background())
	defer cancelSessions()

	var wg sync.WaitGroup
	stopAccept := context.AfterFunc(ctx, func() {
		// Closing the listener is how Accept is interrupted; its error
		// is reported by Accept.
		_ = ln.Close()
	})
	defer stopAccept()

	s.log.InfoContext(ctx, "listening", slog.String("addr", ln.Addr().String()), slog.String("backend", s.cfg.Backend))
	var acceptErr error
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				acceptErr = fmt.Errorf("relay: accept: %w", err)
			}
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.session(sessionCtx, conn)
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(s.cfg.ShutdownGrace):
		s.log.WarnContext(ctx, "closing sessions still open after shutdown grace", slog.String("addr", ln.Addr().String()))
		cancelSessions()
		<-done
	}
	return acceptErr
}

// session handles one DS connection.
func (s *Server) session(ctx context.Context, raw net.Conn) {
	id := s.nextID.Add(1)
	log := s.log.With(slog.Uint64("session", id), slog.String("peer", raw.RemoteAddr().String()), slog.String("listener", raw.LocalAddr().String()))
	start := time.Now()

	ds := sslv3.Server(raw, s.tls)
	defer func() {
		// The DS often disconnects first; a failed close changes nothing.
		_ = ds.Close()
	}()

	hsCtx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
	err := ds.Handshake(hsCtx)
	cancel()
	if err != nil {
		log.WarnContext(ctx, "handshake failed", slog.Any("err", err), slog.String("hint", handshakeHint(err)))
		return
	}
	log.InfoContext(ctx, "handshake complete", slog.String("suite", sslv3.SuiteName(ds.CipherSuite())))

	back, err := s.dialer.DialContext(ctx, "tcp", s.cfg.Backend)
	if err != nil {
		log.ErrorContext(ctx, "backend dial failed", slog.Any("err", err))
		return
	}
	defer func() {
		// Closed again by the copy loop on most paths.
		_ = back.Close()
	}()
	if s.cfg.ProxyProtocol {
		if _, err := back.Write(proxyproto.HeaderV1(raw.RemoteAddr(), raw.LocalAddr())); err != nil {
			log.ErrorContext(ctx, "write proxy header", slog.Any("err", err))
			return
		}
	}

	up, down := io.Writer(back), io.Writer(ds)
	var capUp, capDown *os.File
	if s.cfg.CaptureDir != "" {
		capUp, capDown, err = s.openCaptures(raw.RemoteAddr(), id, start)
		if err != nil {
			log.ErrorContext(ctx, "open capture files", slog.Any("err", err))
		} else {
			defer closeLogged(ctx, log, capUp)
			defer closeLogged(ctx, log, capDown)
			up, down = io.MultiWriter(back, capUp), io.MultiWriter(ds, capDown)
		}
	}

	upN, downN, err := s.pump(ctx, ds, back, up, down)
	attrs := []any{slog.Int64("ds_bytes", upN), slog.Int64("server_bytes", downN), slog.Duration("duration", time.Since(start))}
	if err != nil {
		log.WarnContext(ctx, "session ended with error", append(attrs, slog.Any("err", err))...)
		return
	}
	log.InfoContext(ctx, "session closed", attrs...)
}

// pump copies in both directions until either side ends or ctx is
// cancelled, then closes both connections.
func (s *Server) pump(ctx context.Context, ds *sslv3.Conn, back net.Conn, up, down io.Writer) (int64, int64, error) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			// Closing is how the other direction's copy is stopped; its
			// error is the one reported.
			_ = ds.Close()
			_ = back.Close()
		})
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()

	var (
		wg          sync.WaitGroup
		upN, downN  int64
		upErr, dErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		upN, upErr = s.copy(up, ds, back)
		closeBoth()
	}()
	go func() {
		defer wg.Done()
		downN, dErr = s.copy(down, back, ds)
		closeBoth()
	}()
	wg.Wait()
	return upN, downN, errors.Join(quiet(upErr), quiet(dErr))
}

// copy is io.Copy with the idle timeout applied. Data in either direction
// extends the deadline of both connections.
func (s *Server) copy(dst io.Writer, src, other net.Conn) (int64, error) {
	if s.cfg.IdleTimeout <= 0 {
		return io.Copy(dst, src)
	}
	buf := make([]byte, 32*1024)
	var n int64
	for {
		deadline := time.Now().Add(s.cfg.IdleTimeout)
		if err := src.SetReadDeadline(deadline); err != nil {
			return n, err
		}
		m, err := src.Read(buf)
		if m > 0 {
			if _, werr := dst.Write(buf[:m]); werr != nil {
				return n, werr
			}
			n += int64(m)
			if derr := other.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout)); derr != nil {
				return n, derr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return n, nil
			}
			return n, err
		}
	}
}

// quiet drops errors that only mean a side closed or went idle.
func quiet(err error) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, sslv3.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
		return nil
	}
	return err
}

func (s *Server) openCaptures(peer net.Addr, id uint64, start time.Time) (*os.File, *os.File, error) {
	host := strings.NewReplacer(":", "-", ".", "-", "[", "", "]", "").Replace(peer.String())
	base := filepath.Join(s.cfg.CaptureDir, fmt.Sprintf("%s_%s_%d", start.Format("20060102_150405"), host, id))
	up, err := os.OpenFile(base+"_ds.bin", os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
	if err != nil {
		return nil, nil, err
	}
	down, err := os.OpenFile(base+"_srv.bin", os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
	if err != nil {
		return nil, nil, errors.Join(err, up.Close())
	}
	return up, down, nil
}

func closeLogged(ctx context.Context, log *slog.Logger, f *os.File) {
	if err := f.Close(); err != nil {
		log.WarnContext(ctx, "close capture file", slog.String("file", f.Name()), slog.Any("err", err))
	}
}

// handshakeHint explains the failures seen in practice with DS clients.
func handshakeHint(err error) string {
	switch {
	case errors.Is(err, sslv3.ErrKeysDiffer):
		return "the DS encrypted to a different key: it probably rejected the certificate, or the key doesn't match the one in it (check with: v3courier cert verify)"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the DS closed the connection during the handshake, which usually means it rejected the certificate"
	case errors.Is(err, sslv3.ErrNoSharedSuite):
		return "the client offered no RC4 suite; probably not a DS"
	}
	return ""
}
