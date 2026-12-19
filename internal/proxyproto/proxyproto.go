// Package proxyproto writes PROXY protocol v1 headers, so a backend behind
// v3courier sees the DS's real address.
package proxyproto

import (
	"fmt"
	"net"
)

// HeaderV1 returns the v1 header for a connection from src to dst. Addresses
// that aren't TCP give "PROXY UNKNOWN".
func HeaderV1(src, dst net.Addr) []byte {
	s, ok1 := src.(*net.TCPAddr)
	d, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return []byte("PROXY UNKNOWN\r\n")
	}
	s4, d4 := s.IP.To4(), d.IP.To4()
	switch {
	case s4 != nil && d4 != nil:
		return []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", s4, d4, s.Port, d.Port))
	case s4 == nil && d4 == nil:
		return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", s.IP, d.IP, s.Port, d.Port))
	default:
		// Mixed families: write both as IPv6.
		return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", ipv6String(s.IP), ipv6String(d.IP), s.Port, d.Port))
	}
}

// ipv6String writes IPv4 addresses in IPv4-mapped IPv6 form; net.IP's
// String would print them dotted.
func ipv6String(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return "::ffff:" + v4.String()
	}
	return ip.String()
}
