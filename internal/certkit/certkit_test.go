package certkit

import (
	"bytes"
	"errors"
	"testing"
)

func TestAppendElement(t *testing.T) {
	long := append([]byte{0x30, 0x81, 0x90}, bytes.Repeat([]byte{0x05, 0x00}, 0x48)...)
	tests := []struct {
		name    string
		cert    []byte
		elem    []byte
		want    []byte
		wantErr error
	}{
		{"short form stays short", []byte{0x30, 0x02, 0x05, 0x00}, []byte{0x02, 0x01, 0x07},
			[]byte{0x30, 0x05, 0x05, 0x00, 0x02, 0x01, 0x07}, nil},
		{"declared length past the end", []byte{0x30, 0x7e}, nil, nil, ErrNotSequence},
		{"long form kept", long, []byte{0x02, 0x01, 0x07},
			append(append([]byte{0x30, 0x81, 0x93}, long[3:]...), 0x02, 0x01, 0x07), nil},
		{"not a sequence", []byte{0x31, 0x00}, []byte{0x05, 0x00}, nil, ErrNotSequence},
		{"trailing bytes", []byte{0x30, 0x00, 0xff}, []byte{0x05, 0x00}, nil, ErrNotSequence},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AppendElement(tt.cert, tt.elem)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err %v, want %v", err, tt.wantErr)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("got % x\nwant % x", got, tt.want)
			}
		})
	}
}

func TestDERLength(t *testing.T) {
	tests := []struct {
		n    int
		want []byte
	}{
		{0x7f, []byte{0x7f}},
		{0x80, []byte{0x81, 0x80}},
		{0x100, []byte{0x82, 0x01, 0x00}},
		{0x10000, []byte{0x83, 0x01, 0x00, 0x00}},
	}
	for _, tt := range tests {
		if got := derLength(tt.n); !bytes.Equal(got, tt.want) {
			t.Errorf("derLength(%#x) = % x", tt.n, got)
		}
	}
}
