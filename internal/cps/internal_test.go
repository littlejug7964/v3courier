package cps

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"math/big"
	"testing"
)

func TestNameMismatch(t *testing.T) {
	tests := []struct {
		name, cn string
		mismatch bool
	}{
		{"technet-001", "technet-001", false},
		{"technet-001", "technet-002", true},
		{"technet-001", "technet-00", true},
		{"technet-00", "technet-001", true},
		{"", "", false},
		{"wf001.wifi.square-enix.com", "*.wifi.square-enix.com", false},
		{"wf001.wifi.square-enix.com", "wf*.wifi.square-enix.com", false},
		{"wf001.wifi.square-enix.com", "*1.wifi.square-enix.com", false},
		{"wf001.wifi.square-enix.com", "*2.wifi.square-enix.com", true},
		{"wf001.wifi.square-enix.com", "*.square-enix.com", true},
		{"a.b", "abcdef*.b", true}, // the CN label is longer than the name's
	}
	for _, tt := range tests {
		t.Run(tt.name+"~"+tt.cn, func(t *testing.T) {
			if got := nameMismatch(tt.name, tt.cn); got != tt.mismatch {
				t.Errorf("nameMismatch(%q, %q) = %v", tt.name, tt.cn, got)
			}
		})
	}
}

func TestRSACheckLoosePadding(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha1.Sum([]byte("tbs"))
	size := k.Size()
	rawSign := func(m []byte) []byte {
		return new(big.Int).Exp(new(big.Int).SetBytes(m), k.D, k.N).FillBytes(make([]byte, size))
	}
	block := func(ffs int, fill byte) []byte {
		m := make([]byte, size)
		m[1] = 1
		for i := 0; i < ffs; i++ {
			m[2+i] = 0xff
		}
		m[2+ffs], m[3+ffs] = 0, 0x30
		for i := 4 + ffs; i < size-len(hash); i++ {
			m[i] = fill
		}
		copy(m[size-len(hash):], hash[:])
		return m
	}
	mod, exp := k.N.Bytes(), big.NewInt(int64(k.E)).Bytes()

	tests := []struct {
		name string
		m    []byte
		want uint32
	}{
		{"proper-length padding", block(size-40, 0), 0},
		{"no FF bytes, garbage DigestInfo (DS accepts)", block(0, 0x5a), 0},
		{"wrong hash", func() []byte { m := block(8, 0); m[size-1] ^= 1; return m }(), ErrBadSignature},
		{"wrong block type", func() []byte { m := block(8, 0); m[1] = 2; return m }(), ErrBadSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rsaCheck(rawSign(tt.m), hash[:], mod, exp); got != tt.want {
				t.Errorf("got %d want %d", got, tt.want)
			}
		})
	}
}
