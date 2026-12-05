package piv

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	ykpiv "github.com/go-piv/piv-go/v2/piv"
)

type wireFunc func([]byte) ([]byte, error)

func (f wireFunc) Transmit(b []byte) ([]byte, error) { return f(b) }
func tlv(tag byte, value []byte) []byte {
	out := []byte{tag}
	if len(value) < 128 {
		out = append(out, byte(len(value)))
	} else {
		out = append(out, 0x82, byte(len(value)>>8), byte(len(value)))
	}
	return append(out, value...)
}
func success(data []byte) []byte { return append(append([]byte{}, data...), 0x90, 0) }
func TestProtocolBoundsAndCancellation(t *testing.T) {
	for _, data := range [][]byte{{1}, {1, 128}, {1, 130, 0}, {1, 3, 1}, {1, 0, 1, 0}, {0x1f, 0}} {
		if _, err := decodeTLV(data); err == nil {
			t.Fatalf("malformed TLV accepted: %x", data)
		}
	}
	calls := 0
	p := protocol{ctx: context.Background(), wire: wireFunc(func(req []byte) ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte{1, 0x61, 2}, nil
		}
		if !bytes.Equal(req, []byte{0, 0xc0, 0, 0, 2}) {
			t.Fatal("wrong GET RESPONSE")
		}
		return []byte{2, 3, 0x90, 0}, nil
	})}
	got, err := p.command(0xf7, 0, 0x80, nil)
	if err != nil || !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("chaining: %x %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.ctx = ctx
	if _, err = p.command(1, 0, 0, nil); !errors.Is(err, context.Canceled) || calls != 2 {
		t.Fatal("canceled command transmitted")
	}
	p.ctx = context.Background()
	p.wire = wireFunc(func([]byte) ([]byte, error) { return []byte{0x63, 0xc2}, nil })
	_, err = p.command(1, 0, 0, nil)
	var auth ykpiv.AuthErr
	if !errors.As(err, &auth) || auth.Retries != 2 {
		t.Fatal("lost retry count")
	}
}

// Model the device side of mutual authentication independently of the client.
func authWire(t *testing.T, alg byte, key []byte, next wireFunc) wireFunc {
	t.Helper()
	var block cipher.Block
	var err error
	if alg == 3 {
		block, err = des.NewTripleDESCipher(key)
	} else {
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		t.Fatal(err)
	}
	witness := bytes.Repeat([]byte{0x37}, block.BlockSize())
	return func(req []byte) ([]byte, error) {
		if req[1] == 0xf7 && req[3] == 0x9b {
			return success(tlv(1, []byte{alg})), nil
		}
		if req[1] != 0x87 {
			return next(req)
		}
		fields, e := decodeTLV(req[5:])
		if e != nil {
			t.Fatal(e)
		}
		inner, e := decodeTLV(fields[0x7c])
		if e != nil {
			t.Fatal(e)
		}
		if len(inner[0x80]) == 0 {
			encrypted := make([]byte, len(witness))
			block.Encrypt(encrypted, witness)
			return success(tlv(0x7c, tlv(0x80, encrypted))), nil
		}
		if !bytes.Equal(inner[0x80], witness) {
			t.Fatal("incorrect witness decrypted")
		}
		encrypted := make([]byte, block.BlockSize())
		block.Encrypt(encrypted, inner[0x81])
		return success(tlv(0x7c, tlv(0x82, encrypted))), nil
	}
}
func TestManagementAuthenticationAlgorithms(t *testing.T) {
	for alg, size := range map[byte]int{3: 24, 8: 16, 10: 24, 12: 32} {
		key := bytes.Repeat([]byte{byte(size)}, size)
		p := protocol{ctx: context.Background(), wire: authWire(t, alg, key, func([]byte) ([]byte, error) { t.Fatal("unexpected command"); return nil, nil })}
		if err := p.authenticate(key); err != nil {
			t.Fatal(err)
		}
		if err := p.authenticate(key[:size-1]); err == nil {
			t.Fatal("wrong length accepted")
		}
	}
}
func TestCertificateDeletionBindsCertificateAndVerifiesRemoval(t *testing.T) {
	for _, stale := range []bool{false, true} {
		m, base, _ := fixture(t)
		cert := certificateFor(t, base.key)
		sum := sha256.Sum256(cert.Raw)
		expected := hex.EncodeToString(sum[:])
		if stale {
			expected = string(bytes.Repeat([]byte{'0'}, 64))
		}
		removed, writes := false, 0
		key := make([]byte, 24)
		w := authWire(t, 3, key, func(req []byte) ([]byte, error) {
			switch req[1] {
			case 0xcb:
				if removed {
					return []byte{0x6a, 0x82}, nil
				}
				return success(tlv(0x53, append(tlv(0x70, cert.Raw), 0x71, 1, 0))), nil
			case 0xdb:
				if !bytes.Equal(req[5:], []byte{0x5c, 3, 0x5f, 0xc1, 0x0a, 0x53, 0}) {
					t.Fatalf("wrong delete payload: %x", req)
				}
				removed = true
				writes++
				return success(nil), nil
			}
			t.Fatal("unexpected command")
			return nil, nil
		})
		m.protocolOverride = func(ctx context.Context, f func(protocol) error) error { return f(protocol{ctx: ctx, wire: w}) }
		err := m.DeleteCertificate(context.Background(), "9c", expected, key)
		if stale {
			if !errors.Is(err, ErrKeyChanged) || writes != 0 {
				t.Fatal("stale certificate deleted")
			}
		} else if err != nil || writes != 1 {
			t.Fatalf("delete failed: %v", err)
		}
	}
}
func TestKeyDeletionFirmwareAndFingerprintGuards(t *testing.T) {
	m, base, fp := fixture(t)
	m.device = Device{Serial: 123, Firmware: "5.4.3"}
	calls := 0
	m.protocolOverride = func(context.Context, func(protocol) error) error { calls++; return nil }
	if m.DeleteKey(context.Background(), "9c", fp, "DELETE 123 9c", make([]byte, 24)) == nil || calls != 0 {
		t.Fatal("old firmware deletion attempted")
	}
	m.device.Firmware = "5.7.0"
	key := make([]byte, 24)
	deleted := false
	metadata := append(tlv(1, []byte{0x14}), tlv(4, tlv(0x86, elliptic.Marshal(base.key.Curve, base.key.X, base.key.Y)))...)
	w := authWire(t, 3, key, func(req []byte) ([]byte, error) {
		switch req[1] {
		case 0xf7:
			if deleted {
				return []byte{0x6a, 0x88}, nil
			}
			return success(metadata), nil
		case 0xf6:
			if req[2] != 0xff || req[3] != 0x9c {
				t.Fatal("wrong key deleted")
			}
			deleted = true
			return success(nil), nil
		}
		t.Fatal("unexpected command")
		return nil, nil
	})
	m.protocolOverride = func(ctx context.Context, f func(protocol) error) error { return f(protocol{ctx: ctx, wire: w}) }
	if !errors.Is(m.DeleteKey(context.Background(), "9c", "stale", "DELETE 123 9c", key), ErrKeyChanged) || deleted {
		t.Fatal("stale key deleted")
	}
	if err := m.DeleteKey(context.Background(), "9c", fp, "DELETE 123 9c", key); err != nil || !deleted {
		t.Fatalf("key deletion failed: %v", err)
	}
}

func TestManagementRotationPreservesTouchAndChecksReadback(t *testing.T) {
	for _, touch := range []byte{1, 2} {
		m, _, _ := adminFixture(t)
		old, next := make([]byte, 24), bytes.Repeat([]byte{0x42}, 32)
		changed, writes := false, 0
		authentication := authWire(t, 3, old, func([]byte) ([]byte, error) { t.Fatal("unexpected auth command"); return nil, nil })
		w := wireFunc(func(req []byte) ([]byte, error) {
			if req[1] == 0xf7 && req[3] == 0x9b {
				alg := byte(3)
				if changed {
					alg = 12
				}
				return success(append(tlv(1, []byte{alg}), tlv(2, []byte{0, touch})...)), nil
			}
			if req[1] == 0x87 {
				return authentication(req)
			}
			if req[1] != 0xff || req[2] != 0xff {
				t.Fatal("unexpected management command")
			}
			want := byte(0xff)
			if touch == 2 {
				want = 0xfe
			}
			if req[3] != want {
				t.Fatal("management touch policy weakened")
			}
			if !bytes.Equal(req[5:], append([]byte{12, 0x9b, 32}, next...)) {
				t.Fatal("wrong management key payload")
			}
			writes++
			changed = true
			return success(nil), nil
		})
		m.protocolOverride = func(ctx context.Context, f func(protocol) error) error { return f(protocol{ctx: ctx, wire: w}) }
		if err := m.ChangeManagementKey(context.Background(), old, next); err != nil {
			t.Fatal(err)
		}
		if writes != 1 {
			t.Fatal("management change retried")
		}
	}
}
