package cps_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/littlejug7964/v3courier/internal/certkit"
	"github.com/littlejug7964/v3courier/internal/cps"
)

// pki is a small CA hierarchy shaped like the DS-era ones: RSA-1024,
// sha1WithRSA, PrintableString names.
type pki struct {
	rootKey, interKey, leafKey, otherKey *rsa.PrivateKey
	root, inter                          *x509.Certificate
	rootDER, interDER, leafDER           []byte // leaf signed by root
	leafByInterDER                       []byte // leaf signed by inter (CA:FALSE)
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func name(cn string) pkix.Name {
	return pkix.Name{Country: []string{"JP"}, Province: []string{"Tokyo"}, Locality: []string{"Shinjyuku"}, Organization: []string{"SQEX"}, CommonName: cn}
}

func sign(t *testing.T, tpl, parent *x509.Certificate, pub *rsa.PublicKey, priv *rsa.PrivateKey) ([]byte, *x509.Certificate) {
	t.Helper()
	tpl.SignatureAlgorithm = x509.SHA1WithRSA
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, c
}

var (
	validFrom = time.Date(2006, 4, 10, 0, 0, 0, 0, time.UTC)
	validTo   = time.Date(2016, 4, 7, 0, 0, 0, 0, time.UTC)
	during    = cps.NewDate(2010, 1, 1)
	afterward = cps.NewDate(2026, 12, 19)
)

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{rootKey: newKey(t), interKey: newKey(t), leafKey: newKey(t), otherKey: newKey(t)}
	rootTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: name("Root CA"), NotBefore: validFrom, NotAfter: validTo,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	p.rootDER, p.root = sign(t, rootTpl, rootTpl, &p.rootKey.PublicKey, p.rootKey)

	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: name("technet-001"), NotBefore: validFrom, NotAfter: validTo,
		DNSNames: []string{"technet-001", "localhost"}}
	p.leafDER, _ = sign(t, leafTpl, p.root, &p.leafKey.PublicKey, p.rootKey)

	// An end-entity certificate (CA:FALSE) used to sign another: the
	// nds-constraint case.
	interTpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: name("Prod 1"), NotBefore: validFrom, NotAfter: validTo,
		BasicConstraintsValid: true, IsCA: false}
	p.interDER, p.inter = sign(t, interTpl, p.root, &p.interKey.PublicKey, p.rootKey)
	leaf2Tpl := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: name("technet-001"), NotBefore: validFrom, NotAfter: validTo}
	p.leafByInterDER, _ = sign(t, leaf2Tpl, p.inter, &p.leafKey.PublicKey, p.interKey)
	return p
}

func (p *pki) ca(t *testing.T) cps.CA {
	t.Helper()
	dn, err := cps.SubjectDN(p.rootDER)
	if err != nil {
		t.Fatal(err)
	}
	return cps.CA{DN: dn, Modulus: p.rootKey.N.Bytes(), Exponent: big.NewInt(int64(p.rootKey.E)).Bytes()}
}

// clearOutOfDate is Final Fantasy III's callback (0x2146490).
func clearOutOfDate(errBits uint32, _ int) uint32 { return errBits &^ cps.ErrOutOfDate }

func TestSubjectDN(t *testing.T) {
	p := newPKI(t)
	dn, err := cps.SubjectDN(p.rootDER)
	if err != nil {
		t.Fatal(err)
	}
	if want := "JP, Tokyo, Shinjyuku, SQEX, Root CA"; dn != want {
		t.Errorf("got %q want %q", dn, want)
	}
}

func TestVerify(t *testing.T) {
	p := newPKI(t)
	appended, err := certkit.AppendKey(p.leafDER, &p.otherKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(p.leafDER)
	i := bytes.Index(tampered, []byte("technet-001"))
	tampered[i] = 'T'

	tests := []struct {
		name     string
		chain    [][]byte
		cas      []cps.CA
		server   string
		now      cps.Date
		callback func(uint32, int) uint32
		accepted bool
		wantErr  uint32 // final error bits when rejected
		wantKey  *rsa.PrivateKey
	}{
		{name: "genuine leaf", chain: [][]byte{p.leafDER}, server: "technet-001", now: during,
			accepted: true, wantKey: p.leafKey},
		{name: "genuine leaf, expired, FF3 callback", chain: [][]byte{p.leafDER}, server: "technet-001", now: afterward,
			callback: clearOutOfDate, accepted: true, wantKey: p.leafKey},
		{name: "genuine leaf, expired, no callback", chain: [][]byte{p.leafDER}, server: "technet-001", now: afterward,
			wantErr: cps.ErrOutOfDate},
		{name: "appended key replaces the signed one", chain: [][]byte{appended}, server: "technet-001", now: afterward,
			callback: clearOutOfDate, accepted: true, wantKey: p.otherKey},
		{name: "wrong server name", chain: [][]byte{p.leafDER}, server: "wf001.wifi.square-enix.com", now: during,
			wantErr: cps.ErrBadServerName},
		{name: "no name check", chain: [][]byte{p.leafDER}, now: during, accepted: true, wantKey: p.leafKey},
		{name: "tampered signed part", chain: [][]byte{tampered}, now: during, wantErr: cps.ErrBadSignature},
		{name: "CA:FALSE issuer accepted (no basicConstraints check)", chain: [][]byte{p.leafByInterDER, p.interDER},
			server: "technet-001", now: during, accepted: true, wantKey: p.leafKey},
		{name: "issuer not trusted", chain: [][]byte{p.leafDER}, cas: []cps.CA{}, now: during, wantErr: cps.ErrNoRootCA},
		{name: "self-signed leaf, callback clears everything", chain: [][]byte{p.leafDER}, cas: []cps.CA{}, now: during,
			callback: func(uint32, int) uint32 { return 0 }, accepted: true, wantKey: p.leafKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cas := tt.cas
			if cas == nil {
				cas = []cps.CA{p.ca(t)}
			}
			v := cps.Verifier{CAs: cas, ServerName: tt.server, Now: tt.now, Callback: tt.callback}
			res, err := v.Verify(tt.chain)
			if err != nil {
				t.Fatal(err)
			}
			if res.Accepted != tt.accepted {
				t.Fatalf("accepted=%v, want %v (steps %+v)", res.Accepted, tt.accepted, res.Steps)
			}
			if !tt.accepted {
				last := res.Steps[len(res.Steps)-1]
				if last.Err != tt.wantErr {
					t.Errorf("error bits 0x%x, want 0x%x", last.Err, tt.wantErr)
				}
				return
			}
			if !bytes.Equal(res.Modulus, tt.wantKey.N.Bytes()) {
				t.Error("key-exchange modulus is not the expected key")
			}
		})
	}
}

func TestVerifyMalformed(t *testing.T) {
	p := newPKI(t)
	tests := []struct {
		name string
		cert []byte
	}{
		{"truncated", p.leafDER[:len(p.leafDER)/2]},
		{"empty", nil},
		{"huge length", []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}},
		{"overlong element", append([]byte{0x30, 0x82, 0x08, 0x00}, make([]byte, 0x800)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := cps.Verifier{CAs: []cps.CA{p.ca(t)}, Now: during}
			if _, err := v.Verify([][]byte{tt.cert}); !errors.Is(err, cps.ErrMalformed) {
				t.Errorf("got %v, want ErrMalformed", err)
			}
		})
	}
}
