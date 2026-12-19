package sslv3

import (
	"fmt"
	"net"
)

// Listener accepts connections and wraps each one with Server.
type Listener struct {
	net.Listener
	cfg *Config
}

// NewListener wraps inner. The configuration is checked once here.
func NewListener(inner net.Listener, cfg *Config) (*Listener, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("sslv3 listener: %w", err)
	}
	return &Listener{Listener: inner, cfg: cfg}, nil
}

// Accept returns the next connection as a *Conn. The handshake has not run
// yet.
func (l *Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Server(c, l.cfg), nil
}
