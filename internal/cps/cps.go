// Package cps models how the Nintendo DS SSL library (CPS) checks a server's
// certificate chain, so certificates can be tested before they go near a DS.
//
// The model follows Final Fantasy III's copy of the library (overlay 6 of
// the US ROM; addresses in comments) instruction by instruction, quirks
// included:
//
//   - The DER walker records fields by position and flag, not by structure.
//     The signed region is the first child of the outer SEQUENCE, the
//     signature is the last BIT STRING found directly inside it, and the
//     public key is the last pair of INTEGERs seen after an rsaEncryption
//     OID, so a key appended after the signature replaces the signed one.
//   - Only the low five bits of a tag pick its handler (0xA3 is treated as a
//     BIT STRING), and child lengths aren't checked against the parent.
//   - Issuer and subject names are the string values before and after the
//     validity dates, joined with ", ".
//   - basicConstraints is never checked, so any certificate can sign another.
//   - PKCS#1 signature padding is checked loosely: 00 01, any number of FF,
//     00 30, then only the hash at the end of the block is compared.
//
// Other titles may link a different version of the library.
package cps

import (
	"crypto/md5"
	"crypto/sha1"
	"errors"
	"fmt"
	"math/big"
)

// Error bits and low-byte codes, as kept by the DS for each certificate.
const (
	ErrNoRootCA       uint32 = 1      // issuer not in the CA list
	ErrBadSignature   uint32 = 2      // signature check failed
	ErrUnknownSigAlg  uint32 = 3      // neither md5WithRSA nor sha1WithRSA
	ErrUnknownKeyAlg  uint32 = 4      // no rsaEncryption key seen
	ErrBadServerName  uint32 = 0x4000 // CN doesn't match the expected name
	ErrOutOfDate      uint32 = 0x8000 // outside its validity period
	errLowByteMask    uint32 = 0xff
	maxElementLength         = 0x7d0 // 0x20d9384
	maxDepth                 = 64
	maxNameLen               = 0xff
	maxCNLen                 = 0x4f
	maxModulusLen            = 0x100
	maxExponentLen           = 8
	minModulusLen            = 0x33 // 0x20d8e94
	pubkeyAlgUnset           = -1
	sigAlgMD5WithRSA         = 3
	sigAlgSHA1WithRSA        = 4
	oidIndexCN               = 5
)

// OID prefixes compared by the walker (table at 0x214c4f8). Matching is a
// prefix compare of the OID's bytes, as the DS does with memcmp.
var oidTable = [][]byte{
	{0xff, 0xff, 0xff}, // never matches real certificates
	{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}, // rsaEncryption
	{0x55, 0x08, 0x01, 0x01},                               // X.500 RSA
	{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04}, // md5WithRSAEncryption
	{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05}, // sha1WithRSAEncryption
	{0x55, 0x04, 0x03},                                     // commonName
}

// CA is a trust anchor as the DS stores it: a name string and an RSA key.
type CA struct {
	DN       string
	Modulus  []byte
	Exponent []byte
}

// Date is a calendar date packed the way the DS compares dates:
// year<<16 | month<<8 | day.
type Date uint32

// NewDate packs a date.
func NewDate(year, month, day int) Date {
	return Date(uint32(year)<<16 | uint32(month)<<8 | uint32(day))
}

// Verifier holds what a title configures for a connection.
type Verifier struct {
	CAs        []CA
	ServerName string // empty: no name check
	Now        Date
	// Callback is the title's auth callback; it may clear error bits. Nil
	// leaves them unchanged. Final Fantasy III clears ErrOutOfDate only.
	Callback func(errBits uint32, depth int) uint32
}

// Step describes one certificate's check.
type Step struct {
	Depth    int
	Issuer   string
	Subject  string
	CN       string
	Anchored bool   // the anchor check passed (low byte 0)
	Err      uint32 // error bits after the callback
}

// Result is the outcome of a chain check.
type Result struct {
	Accepted bool
	Steps    []Step
	// Modulus and Exponent are the key the DS will encrypt the pre-master
	// secret to: the last one the walker stored from the leaf.
	Modulus  []byte
	Exponent []byte
}

// ErrMalformed means the walker ran off the end of a certificate or hit a
// length it rejects; the DS fails the handshake.
var ErrMalformed = errors.New("cps: malformed certificate")

// parseMode is the third argument of the walker (0x20d9344).
type parseMode int

const (
	modeLeaf parseMode = 0 // first certificate: stores the public key
	modeRest parseMode = 1 // later certificates
	modePeek parseMode = 2 // next certificate's key, for checking the current signature
)

// state mirrors the connection fields the walker writes.
type state struct {
	inPubkey   bool   // +0x5ad
	afterDates bool   // +0x5ac
	valid      bool   // +0x5af
	nextIsCN   bool   // +0x5ae
	pubkeyAlg  int    // +0x45c
	sigAlg     int    // +0x458
	tbsStart   int    // +0x460
	tbsEnd     int    // +0x464
	sig        []byte // +0x5a4/+0x5a8
	issuer     []byte // +0x5b0
	subject    []byte // +0x6b0
	cn         []byte // +0x7b0
	mod, exp   []byte // +0x494/+0x594, +0x598/+0x5a0 (leaf only)
	peekMod    []byte // +0x488/+0x484
	peekExp    []byte // +0x490/+0x48c
	now        Date
}

type walker struct {
	buf  []byte
	st   *state
	mode parseMode
}

func (w *walker) byteAt(p int) (byte, error) {
	if p < 0 || p >= len(w.buf) {
		return 0, ErrMalformed
	}
	return w.buf[p], nil
}

func (w *walker) slice(p, n int) ([]byte, error) {
	if p < 0 || n < 0 || p+n > len(w.buf) {
		return nil, ErrMalformed
	}
	return w.buf[p : p+n], nil
}

// readLen decodes a DER length (0x20d9984). Long forms that would overflow
// 24 bits are rejected.
func (w *walker) readLen(p int) (int, int, error) {
	b, err := w.byteAt(p)
	if err != nil {
		return 0, 0, err
	}
	p++
	if b&0x80 == 0 {
		return int(b), p, nil
	}
	v := 0
	for range int(b & 0x7f) {
		if v&0xff000000 != 0 {
			return 0, 0, ErrMalformed
		}
		c, err := w.byteAt(p)
		if err != nil {
			return 0, 0, err
		}
		v = v<<8 | int(c)
		p++
	}
	return v, p, nil
}

// element walks one element at p and returns the position after it.
func (w *walker) element(p, depth, index, recursion int) (int, error) {
	if recursion > maxDepth {
		return 0, ErrMalformed
	}
	tag, err := w.byteAt(p)
	if err != nil {
		return 0, err
	}
	n, p, err := w.readLen(p + 1)
	if err != nil {
		return 0, err
	}
	if n > maxElementLength {
		return 0, ErrMalformed
	}
	st := w.st
	switch tag & 0x1f {
	case 0x02: // INTEGER (0x20d9410)
		if st.inPubkey {
			q, m := p, n
			for {
				c, err := w.byteAt(q)
				if err != nil {
					return 0, err
				}
				if c != 0 {
					break
				}
				q++
				m--
			}
			v, err := w.slice(q, m)
			if err != nil {
				return 0, err
			}
			switch {
			case index == 0 && w.mode == modePeek:
				st.peekMod = v
			case index == 0 && w.mode == modeLeaf && m <= maxModulusLen:
				st.mod = append([]byte(nil), v...)
			case index == 1 && w.mode == modePeek:
				st.peekExp = v
			case index == 1 && w.mode == modeLeaf && m <= maxExponentLen:
				st.exp = append([]byte(nil), v...)
			}
		}
		return p + n, nil

	case 0x03: // BIT STRING (0x20d9508)
		if depth == 1 && w.mode != modePeek {
			if n < 1 {
				return 0, ErrMalformed
			}
			if st.sig, err = w.slice(p+1, n-1); err != nil {
				return 0, err
			}
		}
		if st.inPubkey {
			end, err := w.element(p+1, depth, 0, recursion+1)
			if err != nil {
				return 0, err
			}
			st.inPubkey = false
			return end, nil // the DS continues after the inner element
		}
		return p + n, nil

	case 0x06: // OBJECT IDENTIFIER (0x20d9588)
		for i, oid := range oidTable {
			v, err := w.slice(p, len(oid))
			if err != nil || string(v) != string(oid) {
				continue
			}
			switch i {
			case 1, 2:
				if w.mode == modeLeaf {
					st.pubkeyAlg = i
				}
				st.inPubkey = true
			case 3, 4:
				if w.mode != modePeek {
					st.sigAlg = i
				}
			case oidIndexCN:
				if w.mode != modePeek {
					st.nextIsCN = true
				}
			}
			break
		}
		return p + n, nil

	case 0x0c, 0x13, 0x14, 0x16: // UTF8, Printable, T61, IA5 strings (0x20d9620)
		if w.mode != modePeek {
			v, err := w.slice(p, n)
			if err != nil {
				return 0, err
			}
			if st.afterDates {
				st.subject = appendName(st.subject, v)
				if st.nextIsCN && n <= maxCNLen {
					st.cn = append([]byte(nil), v...)
				}
			} else {
				st.issuer = appendName(st.issuer, v)
			}
		}
		st.nextIsCN = false
		return p + n, nil

	case 0x17, 0x18: // UTCTime, GeneralizedTime (0x20d96a0)
		if w.mode != modePeek {
			v, err := w.slice(p, n)
			if err != nil {
				return 0, err
			}
			t, err := parseTime(v, tag&0x1f)
			if err != nil {
				return 0, err
			}
			switch {
			case index == 0 && st.now >= t:
				st.valid = true
			case index != 0 && st.now > t:
				st.valid = false
			}
		}
		st.afterDates = true
		return p + n, nil

	case 0x10: // SEQUENCE (0x20d96f4)
		if depth == 0 && index == 0 && w.mode != modePeek {
			st.tbsStart = p
		}
		end, err := w.children(p, p+n, depth, recursion)
		if err != nil {
			return 0, err
		}
		if depth == 1 && index == 0 && w.mode != modePeek {
			st.tbsEnd = end
		}
		return end, nil

	case 0x11: // SET (0x20d9784)
		return w.children(p, p+n, depth, recursion)
	}

	if tag == 0xa0 { // explicit [0] (0x20d97dc)
		return w.children(p, p+n, depth, recursion)
	}
	return p + n, nil
}

func (w *walker) children(p, end, depth, recursion int) (int, error) {
	for i := 0; p < end; i++ {
		var err error
		if p, err = w.element(p, depth+1, i, recursion+1); err != nil {
			return 0, err
		}
	}
	return p, nil
}

// appendName adds a string to a name the way 0x20d9900 does: ", " between
// parts, embedded NULs kept, at most 0xff bytes.
func appendName(dst, s []byte) []byte {
	if len(dst) >= maxNameLen {
		return dst
	}
	if len(dst) > 0 {
		dst = append(dst, ',', ' ')
	}
	for _, c := range s {
		if len(dst) >= maxNameLen {
			break
		}
		dst = append(dst, c)
	}
	return dst
}

// cString returns b up to its first NUL, as strcmp sees it.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// parseTime decodes UTCTime/GeneralizedTime as 0x20d9870 does (date only).
func parseTime(v []byte, kind byte) (Date, error) {
	digits := func(i int) (int, error) {
		if i+1 >= len(v) {
			return 0, ErrMalformed
		}
		return int(v[i]-'0')*10 + int(v[i+1]-'0'), nil
	}
	var year, i int
	if kind == 0x17 {
		y, err := digits(0)
		if err != nil {
			return 0, err
		}
		if y < 50 {
			year = 2000 + y
		} else {
			year = 1900 + y
		}
		i = 2
	} else {
		hi, err := digits(0)
		if err != nil {
			return 0, err
		}
		lo, err := digits(2)
		if err != nil {
			return 0, err
		}
		year, i = hi*100+lo, 4
	}
	month, err := digits(i)
	if err != nil {
		return 0, err
	}
	day, err := digits(i + 2)
	if err != nil {
		return 0, err
	}
	return NewDate(year, month, day), nil
}

// rsaCheck is 0x20d9168: decrypt the signature with the issuer key and do
// the DS's loose PKCS#1 check.
func rsaCheck(sig, hash, modulus, exponent []byte) uint32 {
	if len(sig) == 0 || len(modulus) == 0 || len(exponent) == 0 {
		return ErrBadSignature
	}
	n := new(big.Int).SetBytes(modulus)
	if n.Sign() == 0 {
		return ErrBadSignature
	}
	k := len(modulus)
	m := new(big.Int).Exp(new(big.Int).SetBytes(sig), new(big.Int).SetBytes(exponent), n).FillBytes(make([]byte, k))
	if k < 2 || m[0] != 0 || m[1] != 1 {
		return ErrBadSignature
	}
	i := 2
	for i < k && m[i] == 0xff {
		i++
	}
	if i+1 >= k || m[i] != 0 || m[i+1] != 0x30 {
		return ErrBadSignature
	}
	if len(hash) > k || string(m[k-len(hash):]) != string(hash) {
		return ErrBadSignature
	}
	return 0
}

// anchorCheck is 0x20d9068.
func (v *Verifier) anchorCheck(st *state, cert []byte) (uint32, []byte) {
	var errBits uint32
	if !st.valid {
		errBits = ErrOutOfDate
	}
	if st.pubkeyAlg == pubkeyAlgUnset {
		return errBits | ErrUnknownKeyAlg, nil
	}
	if st.tbsStart > st.tbsEnd || st.tbsEnd > len(cert) {
		return errBits | ErrBadSignature, nil
	}
	tbs := cert[st.tbsStart:st.tbsEnd]
	var hash []byte
	switch st.sigAlg {
	case sigAlgMD5WithRSA:
		h := md5.Sum(tbs)
		hash = h[:]
	case sigAlgSHA1WithRSA:
		h := sha1.Sum(tbs)
		hash = h[:]
	default:
		return errBits | ErrUnknownSigAlg, nil
	}
	issuer := cString(st.issuer)
	for _, ca := range v.CAs {
		if ca.DN == issuer {
			return errBits | rsaCheck(st.sig, hash, ca.Modulus, ca.Exponent), hash
		}
	}
	return errBits | ErrNoRootCA, hash
}

// nameMismatch is 0x20d8fc4: true when the CN doesn't match the expected
// name. A '*' in the CN covers part of one label of the name.
func nameMismatch(name, cn string) bool {
	labelLen := func(s string) int {
		for i := 0; i < len(s); i++ {
			if s[i] == '.' {
				return i
			}
		}
		return len(s)
	}
	a, b := name+"\x00", cn+"\x00"
	for i, j := 0, 0; ; {
		if i >= len(a) || j >= len(b) {
			return true
		}
		ca, cb := a[i], b[j]
		i++
		j++
		if ca == cb {
			if ca == 0 {
				return false
			}
			continue
		}
		if cb != '*' {
			return true
		}
		i-- // back to the name character that didn't match
		na, nb := labelLen(a[i:]), labelLen(b[j:])
		if nb > na {
			return true
		}
		i += na - nb
	}
}

// Verify runs the DS's chain loop (0x20d8d88) over chain, leaf first.
func (v *Verifier) Verify(chain [][]byte) (Result, error) {
	var res Result
	if len(chain) == 0 {
		return res, errors.New("cps: empty chain")
	}
	st := &state{pubkeyAlg: pubkeyAlgUnset, now: v.Now}
	mode := modeLeaf
	var errBits uint32
	for depth, cert := range chain {
		st.inPubkey, st.afterDates, st.valid = false, false, false
		st.sigAlg, st.sig = pubkeyAlgUnset, nil
		st.issuer, st.subject, st.cn = nil, nil, nil
		w := &walker{buf: cert, st: st, mode: mode}
		if _, err := w.element(0, 0, 0, 0); err != nil {
			return res, fmt.Errorf("certificate %d: %w", depth, err)
		}
		if len(st.mod) < minModulusLen || len(st.exp) == 0 {
			return res, fmt.Errorf("certificate %d: %w: no usable leaf key", depth, ErrMalformed)
		}

		var hash []byte
		errBits, hash = v.anchorCheck(st, cert)
		step := Step{Depth: depth, Issuer: cString(st.issuer), Subject: cString(st.subject), CN: cString(st.cn)}
		if depth == 0 && v.ServerName != "" && nameMismatch(v.ServerName, step.CN) {
			errBits |= ErrBadServerName
		}
		low := errBits & errLowByteMask
		more := depth+1 < len(chain)
		if low == ErrNoRootCA && more {
			// Check this certificate's signature with the next one's key.
			sig := st.sig
			st.inPubkey = false
			peek := &walker{buf: chain[depth+1], st: st, mode: modePeek}
			st.peekMod, st.peekExp = nil, nil
			if _, err := peek.element(0, 0, 0, 0); err != nil {
				return res, fmt.Errorf("certificate %d: %w", depth+1, err)
			}
			errBits = errBits&^errLowByteMask | rsaCheck(sig, hash, st.peekMod, st.peekExp)
		}
		if v.Callback != nil {
			errBits = v.Callback(errBits, depth)
		}
		step.Anchored = low == 0
		step.Err = errBits
		res.Steps = append(res.Steps, step)

		if low == 0 || errBits != 0 || !more {
			break
		}
		mode = modeRest
		errBits = ErrNoRootCA
	}
	res.Accepted = errBits == 0
	res.Modulus, res.Exponent = st.mod, st.exp
	return res, nil
}

// SubjectDN returns a certificate's subject name the way the DS builds it,
// for creating a CA entry from a root certificate.
func SubjectDN(cert []byte) (string, error) {
	st := &state{pubkeyAlg: pubkeyAlgUnset}
	w := &walker{buf: cert, st: st, mode: modeLeaf}
	if _, err := w.element(0, 0, 0, 0); err != nil {
		return "", err
	}
	return cString(st.subject), nil
}
