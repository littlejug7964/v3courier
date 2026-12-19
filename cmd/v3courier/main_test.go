package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/littlejug7964/v3courier/internal/cps"
	"github.com/littlejug7964/v3courier/pkg/sslv3"
)

func TestRunUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want error
	}{
		{"no command", nil, errUsage},
		{"unknown command", []string{"frobnicate"}, errUsage},
		{"cert without subcommand", []string{"cert"}, errUsage},
		{"serve missing flags", []string{"serve"}, errUsage},
		{"cert verify missing flags", []string{"cert", "verify"}, errUsage},
		{"bad flag", []string{"probe", "-nope"}, errUsage},
		{"help", []string{"help"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if err := run(context.Background(), tt.args, &out, &errOut); !errors.Is(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseSuites(t *testing.T) {
	tests := []struct {
		in   string
		want []uint16
		ok   bool
	}{
		{"rc4-md5,rc4-sha", []uint16{sslv3.SuiteRC4MD5, sslv3.SuiteRC4SHA}, true},
		{" RC4-SHA ", []uint16{sslv3.SuiteRC4SHA}, true},
		{"aes128-sha", nil, false},
	}
	for _, tt := range tests {
		got, err := parseSuites(tt.in)
		if (err == nil) != tt.ok || !slices.Equal(got, tt.want) {
			t.Errorf("parseSuites(%q) = %v, %v", tt.in, got, err)
		}
	}
}

func TestDescribeErr(t *testing.T) {
	tests := []struct {
		in   uint32
		want string
	}{
		{0, "none"},
		{cps.ErrNoRootCA, "issuer not trusted"},
		{cps.ErrBadSignature | cps.ErrBadServerName, "bad signature, name mismatch"},
		{cps.ErrOutOfDate, "out of date (try -clear-expired or -date)"},
	}
	for _, tt := range tests {
		if got := describeErr(tt.in); got != tt.want {
			t.Errorf("describeErr(%#x) = %q", tt.in, got)
		}
	}
}
