// Command v3courier serves SSLv3 to Nintendo DS clients in front of a
// plaintext game server, and builds and checks the certificates DS titles
// will accept.
//
//	v3courier serve       -backend host:port -cert cert.der -key key.pem [-listen :54927,:1004]
//	v3courier cert build  -genuine leaf.der -key key.pem -out cert.der [-generate-key]
//	v3courier cert verify -cert cert.der -ca root.pem [-name host] [-key key.pem]
//	v3courier probe       -addr host:port -ca root.pem [-name host] [-send-hex ...]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const usage = `usage: v3courier <command> [flags]

commands:
  serve        terminate SSLv3 from DS clients and relay plaintext to a backend
  cert build   append a key to a genuine CA-signed certificate (pinned-CA titles)
  cert verify  check a chain the way the DS SSL library does
  probe        connect to a server the way a DS would

run "v3courier <command> -h" for flags
`

// errUsage marks errors already explained by usage text.
var errUsage = errors.New("usage")

// errRejected means a check ran and failed (exit status 1, no extra message).
var errRejected = errors.New("rejected")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	switch {
	case err == nil:
	case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp):
		os.Exit(2)
	case errors.Is(err, errRejected):
		os.Exit(1)
	default:
		slog.ErrorContext(ctx, "v3courier failed", slog.Any("err", err))
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errUsage
	}
	switch args[0] {
	case "serve":
		return runServe(ctx, args[1:], stderr)
	case "probe":
		return runProbe(ctx, args[1:], stdout, stderr)
	case "cert":
		if len(args) < 2 {
			fmt.Fprint(stderr, usage)
			return errUsage
		}
		switch args[1] {
		case "build":
			return runCertBuild(ctx, args[2:], stdout, stderr)
		case "verify":
			return runCertVerify(ctx, args[2:], stdout, stderr)
		}
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return nil
	}
	fmt.Fprint(stderr, usage)
	return errUsage
}

// newLogger builds the process logger from flags.
func newLogger(w io.Writer, level, format string) (*slog.Logger, error) {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log level %q: %w", level, err)
	}
	opts := &slog.HandlerOptions{Level: lv}
	switch format {
	case "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	}
	return nil, fmt.Errorf("log format %q: want text or json", format)
}

// splitList splits a comma-separated flag value, dropping empty items.
func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}
