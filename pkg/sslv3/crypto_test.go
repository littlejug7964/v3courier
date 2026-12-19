package sslv3

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Vectors from an SSLv3 implementation that interoperates with tlslite-ng and
// with real DS hardware.
func TestKnownAnswers(t *testing.T) {
	seq := func(from, n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(from + i)
		}
		return b
	}
	preMaster := append([]byte{3, 0}, seq(0, 46)...)
	clientRandom, serverRandom := seq(32, 32), seq(64, 32)
	master := masterSecret(preMaster, clientRandom, serverRandom)
	md5Params, _ := paramsFor(SuiteRC4MD5)
	shaParams, _ := paramsFor(SuiteRC4SHA)
	k := deriveKeys(master, clientRandom, serverRandom, md5Params)
	keyBlock := bytes.Join([][]byte{k.clientMAC, k.serverMAC, k.clientKey, k.serverKey}, nil)

	tests := []struct {
		name string
		got  []byte
		want string
	}{
		{"master secret", master, "cd688e4a9a327775287ffd5f17319b03cb9d8f1d195f9f99c429728076213e38353b56b876fd92a83b7345d68ea435c4"},
		{"key block RC4-MD5", keyBlock, "2801d773aae111c26f894db5c82d7e783e69e8b976470d899be259273539d2a13e36adaad823095bce4cd2322e9f119711d65ba11e77b3d2f9df78253bc85c9c"},
		{"record MAC MD5", recordMAC(md5Params, seq(0, 16), 7, recordApplicationData, []byte("hello")), "bf2b3ea6b27e02d1f016210f0580d268"},
		{"record MAC SHA-1", recordMAC(shaParams, seq(0, 20), 7, recordApplicationData, []byte("hello")), "f8c03b961651d7f90a9bcb81a4457f093993fb66"},
		{"client Finished", finishedHash(master, []byte("transcript"), senderClient), "c919ad6f4de28ceb52b3413fb107f686a8b3f4b8839b0903dc3ee4ebda5a75d9c8f917f0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hex.EncodeToString(tt.got); got != tt.want {
				t.Errorf("got %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestDirectionRoundTrip(t *testing.T) {
	p, _ := paramsFor(SuiteRC4SHA)
	key, secret := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 20)
	tx, err := newDirection(p, key, secret)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := newDirection(p, key, secret)
	if err != nil {
		t.Fatal(err)
	}

	for i, msg := range [][]byte{[]byte("one"), {}, bytes.Repeat([]byte{9}, 300)} {
		sealed := tx.seal(recordApplicationData, msg)
		got, err := rx.open(recordApplicationData, sealed)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("record %d: got %x want %x", i, got, msg)
		}
	}

	sealed := tx.seal(recordApplicationData, []byte("tamper"))
	sealed[0] ^= 1
	if _, err := rx.open(recordApplicationData, sealed); err == nil {
		t.Fatal("tampered record accepted")
	}
}
