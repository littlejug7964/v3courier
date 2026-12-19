package proxyproto

import (
	"net"
	"testing"
)

func TestHeaderV1(t *testing.T) {
	tcp := func(ip string, port int) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: port} }
	tests := []struct {
		name     string
		src, dst net.Addr
		want     string
	}{
		{"IPv4", tcp("192.168.100.2", 51838), tcp("10.0.0.5", 54927), "PROXY TCP4 192.168.100.2 10.0.0.5 51838 54927\r\n"},
		{"IPv6", tcp("2001:db8::1", 1000), tcp("2001:db8::2", 1004), "PROXY TCP6 2001:db8::1 2001:db8::2 1000 1004\r\n"},
		{"mixed", tcp("192.168.1.2", 1), tcp("2001:db8::2", 2), "PROXY TCP6 ::ffff:192.168.1.2 2001:db8::2 1 2\r\n"},
		{"not TCP", &net.UnixAddr{Name: "x"}, tcp("10.0.0.1", 1), "PROXY UNKNOWN\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(HeaderV1(tt.src, tt.dst)); got != tt.want {
				t.Errorf("got %q want %q", got, tt.want)
			}
		})
	}
}
