package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/littlejug7964/v3courier/internal/certkit"
	"github.com/littlejug7964/v3courier/internal/cps"
	"github.com/littlejug7964/v3courier/pkg/sslv3"
)

func runCertBuild(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("cert build", stderr)
	genuine := fs.String("genuine", "", "genuine certificate signed by the title's pinned CA, PEM or DER (required)")
	keyFile := fs.String("key", "", "RSA private key to append, PEM (required)")
	generate := fs.Bool("generate-key", false, "create -key if it doesn't exist")
	bits := fs.Int("bits", 1024, "key size for -generate-key")
	out := fs.String("out", "", "output certificate, DER (required)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *genuine == "" || *keyFile == "" || *out == "" {
		fs.Usage()
		return errUsage
	}

	data, err := os.ReadFile(*genuine)
	if err != nil {
		return fmt.Errorf("read genuine certificate: %w", err)
	}
	certs, err := sslv3.ParseCertificates(data)
	if err != nil {
		return err
	}
	key, created, err := loadOrCreateKey(*keyFile, *generate, *bits)
	if err != nil {
		return err
	}
	built, err := certkit.AppendKey(certs[0], &key.PublicKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, built, 0o644); err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}
	if created {
		fmt.Fprintf(stdout, "generated %d-bit key %s\n", key.N.BitLen(), *keyFile)
	}
	fmt.Fprintf(stdout, "wrote %s (%d bytes, sha256 %x)\n", *out, len(built), sha256.Sum256(built))
	fmt.Fprintf(stdout, "check it with: v3courier cert verify -cert %s -key %s -ca <pinned root> -name <expected CN>\n", *out, *keyFile)
	return nil
}

func loadOrCreateKey(path string, generate bool, bits int) (*rsa.PrivateKey, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		key, err := sslv3.ParsePrivateKey(data)
		return key, false, err
	}
	if !errors.Is(err, fs.ErrNotExist) || !generate {
		return nil, false, fmt.Errorf("read key: %w", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, false, fmt.Errorf("generate key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("create key file: %w", err)
	}
	if _, err := f.Write(certkit.EncodePrivateKey(key)); err != nil {
		return nil, false, errors.Join(fmt.Errorf("write key: %w", err), f.Close())
	}
	if err := f.Close(); err != nil {
		return nil, false, fmt.Errorf("write key: %w", err)
	}
	return key, true, nil
}

// verifierFlags are shared by cert verify and probe.
type verifierFlags struct {
	ca, name, date *string
	clearExpired   *bool
}

func addVerifierFlags(fs *flag.FlagSet) verifierFlags {
	return verifierFlags{
		ca:           fs.String("ca", "", "trusted root certificates, comma-separated PEM or DER files"),
		name:         fs.String("name", "", "server name the title checks against the leaf CN (empty: no check)"),
		date:         fs.String("date", "", "DS date YYYY-MM-DD (default: today)"),
		clearExpired: fs.Bool("clear-expired", false, "ignore validity dates, as Final Fantasy III's callback does"),
	}
}

func (f verifierFlags) verifier() (*cps.Verifier, error) {
	v := &cps.Verifier{ServerName: *f.name}
	for _, path := range splitList(*f.ca) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read CA: %w", err)
		}
		certs, err := sslv3.ParseCertificates(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, der := range certs {
			ca, err := cps.CAFromCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			v.CAs = append(v.CAs, ca)
		}
	}
	day := time.Now()
	if *f.date != "" {
		var err error
		if day, err = time.Parse(time.DateOnly, *f.date); err != nil {
			return nil, fmt.Errorf("date: %w", err)
		}
	}
	v.Now = cps.NewDate(day.Year(), int(day.Month()), day.Day())
	if *f.clearExpired {
		v.Callback = func(errBits uint32, _ int) uint32 { return errBits &^ cps.ErrOutOfDate }
	}
	return v, nil
}

func runCertVerify(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("cert verify", stderr)
	certFiles := fs.String("cert", "", "chain to check, leaf first: comma-separated PEM or DER files (required)")
	keyFile := fs.String("key", "", "if set, also check the DS would encrypt to this private key's public key")
	vf := addVerifierFlags(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *certFiles == "" || *vf.ca == "" {
		fs.Usage()
		return errUsage
	}
	v, err := vf.verifier()
	if err != nil {
		return err
	}
	var chain [][]byte
	for _, path := range splitList(*certFiles) {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read certificate: %w", err)
		}
		certs, err := sslv3.ParseCertificates(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		chain = append(chain, certs...)
	}
	res, err := v.Verify(chain)
	if err != nil {
		fmt.Fprintf(stdout, "REJECTED: %v\n", err)
		return errRejected
	}
	writeReport(stdout, v, res)

	ok := res.Accepted
	if *keyFile != "" {
		data, err := os.ReadFile(*keyFile)
		if err != nil {
			return fmt.Errorf("read key: %w", err)
		}
		key, err := sslv3.ParsePrivateKey(data)
		if err != nil {
			return err
		}
		match := string(res.Modulus) == string(key.N.Bytes())
		fmt.Fprintf(stdout, "key exchange uses %s: %v\n", *keyFile, match)
		ok = ok && match
	}
	if !ok {
		return errRejected
	}
	return nil
}

func writeReport(w io.Writer, v *cps.Verifier, res cps.Result) {
	for _, s := range res.Steps {
		fmt.Fprintf(w, "depth %d: CN %q\n  issuer  %q\n  anchored %v, errors %s\n", s.Depth, s.CN, s.Issuer, s.Anchored, describeErr(s.Err))
	}
	verdict := "REJECTED"
	if res.Accepted {
		verdict = "ACCEPTED"
	}
	fmt.Fprintf(w, "%s (%d trusted CA(s), name check %q)\n", verdict, len(v.CAs), v.ServerName)
	if len(res.Modulus) > 0 {
		fmt.Fprintf(w, "key exchange: %d-bit key, modulus sha256 %x\n", len(res.Modulus)*8, sha256.Sum256(res.Modulus))
	}
}

func describeErr(e uint32) string {
	if e == 0 {
		return "none"
	}
	var parts []string
	switch e & 0xff {
	case 0:
	case cps.ErrNoRootCA:
		parts = append(parts, "issuer not trusted")
	case cps.ErrBadSignature:
		parts = append(parts, "bad signature")
	case cps.ErrUnknownSigAlg:
		parts = append(parts, "unknown signature algorithm")
	case cps.ErrUnknownKeyAlg:
		parts = append(parts, "no RSA key")
	default:
		parts = append(parts, fmt.Sprintf("code %d", e&0xff))
	}
	if e&cps.ErrBadServerName != 0 {
		parts = append(parts, "name mismatch")
	}
	if e&cps.ErrOutOfDate != 0 {
		parts = append(parts, "out of date (try -clear-expired or -date)")
	}
	return strings.Join(parts, ", ")
}
