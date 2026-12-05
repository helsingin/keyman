package piv

// This file supplies the small PIV command surface absent from piv-go:
// security metadata, certificate removal, and firmware 5.7 key deletion.
// Commands follow Yubico's PIV extensions and NIST SP 800-73. There are no
// shell commands, credential subprocesses, or automatic authentication retries.
import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/ebfe/scard"
	ykpiv "github.com/go-piv/piv-go/v2/piv"
)

type wire interface{ Transmit([]byte) ([]byte, error) }

type protocol struct {
	ctx  context.Context
	wire wire
}

func statusError(sw uint16) error {
	switch {
	case sw == 0x9000:
		return nil
	case sw == 0x6a82 || sw == 0x6a88:
		return ykpiv.ErrNotFound
	case sw&0xfff0 == 0x63c0:
		return ykpiv.AuthErr{Retries: int(sw & 15)}
	case sw == 0x6983 || sw == 0x6300:
		return ykpiv.AuthErr{}
	default:
		return fmt.Errorf("piv: card status %04x", sw)
	}
}

// command supports short commands and bounded GET RESPONSE chaining. These
// administrative commands fit in one APDU; secret data is never included in errors.
func (p protocol) command(ins, p1, p2 byte, data []byte) ([]byte, error) {
	if len(data) > 255 {
		return nil, errors.New("piv: administrative command too large")
	}
	req := []byte{0, ins, p1, p2, byte(len(data))}
	req = append(req, data...)
	var result []byte
	for n := 0; n < 64; n++ {
		if err := p.ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := p.wire.Transmit(req)
		clear(req)
		if err != nil {
			return nil, err
		}
		if len(resp) < 2 {
			return nil, errors.New("piv: truncated card response")
		}
		sw := binary.BigEndian.Uint16(resp[len(resp)-2:])
		result = append(result, resp[:len(resp)-2]...)
		if sw>>8 == 0x61 {
			req = []byte{0, 0xc0, 0, 0, byte(sw)}
			continue
		}
		if err := statusError(sw); err != nil {
			return nil, err
		}
		return result, nil
	}
	return nil, errors.New("piv: excessive card response chaining")
}

// decodeTLV rejects malformed lengths, duplicate tags and unsupported tag forms.
func decodeTLV(data []byte) (map[byte][]byte, error) {
	out := map[byte][]byte{}
	for len(data) > 0 {
		if len(data) < 2 || data[0]&31 == 31 {
			return nil, errors.New("piv: malformed metadata")
		}
		tag, n, offset := data[0], int(data[1]), 2
		if n&128 != 0 {
			count := n & 127
			if count == 0 || count > 2 || len(data) < 2+count {
				return nil, errors.New("piv: malformed metadata length")
			}
			n = 0
			for _, b := range data[2 : 2+count] {
				n = n*256 + int(b)
			}
			offset += count
		}
		if n > len(data)-offset {
			return nil, errors.New("piv: truncated metadata")
		}
		if _, ok := out[tag]; ok {
			return nil, errors.New("piv: duplicate metadata tag")
		}
		out[tag] = data[offset : offset+n]
		data = data[offset+n:]
	}
	return out, nil
}

func (p protocol) metadata(slot byte) (map[byte][]byte, error) {
	data, err := p.command(0xf7, 0, slot, nil)
	if err != nil {
		return nil, err
	}
	return decodeTLV(data)
}

func (p protocol) authenticate(key []byte) error {
	meta, err := p.metadata(0x9b)
	if err != nil {
		return err
	}
	if len(meta[1]) != 1 {
		return errors.New("piv: management algorithm unavailable")
	}
	alg := meta[1][0]
	var block cipher.Block
	switch alg {
	case 3:
		if len(key) != 24 {
			return errors.New("piv: management key requires 24 bytes")
		}
		block, err = des.NewTripleDESCipher(key)
	case 8, 10, 12:
		size := map[byte]int{8: 16, 10: 24, 12: 32}[alg]
		if len(key) != size {
			return fmt.Errorf("piv: management key requires %d bytes", size)
		}
		block, err = aes.NewCipher(key)
	default:
		return errors.New("piv: unsupported management algorithm")
	}
	if err != nil {
		return err
	}
	n := block.BlockSize()
	resp, err := p.command(0x87, alg, 0x9b, []byte{0x7c, 2, 0x80, 0})
	if err != nil {
		return err
	}
	outer, err := decodeTLV(resp)
	if err != nil {
		return err
	}
	inner, err := decodeTLV(outer[0x7c])
	if err != nil {
		return err
	}
	if len(inner[0x80]) != n {
		return errors.New("piv: invalid management witness")
	}
	witness := make([]byte, n)
	defer clear(witness)
	block.Decrypt(witness, inner[0x80])
	challenge := make([]byte, n)
	defer clear(challenge)
	if _, err = rand.Read(challenge); err != nil {
		return err
	}
	expected := make([]byte, n)
	defer clear(expected)
	block.Encrypt(expected, challenge)
	data := []byte{0x7c, byte(2 * (n + 2)), 0x80, byte(n)}
	data = append(data, witness...)
	data = append(data, 0x81, byte(n))
	data = append(data, challenge...)
	defer clear(data)
	resp, err = p.command(0x87, alg, 0x9b, data)
	if err != nil {
		return err
	}
	outer, err = decodeTLV(resp)
	if err != nil {
		return err
	}
	inner, err = decodeTLV(outer[0x7c])
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(inner[0x82], expected) != 1 {
		return errors.New("piv: management challenge verification failed")
	}
	return nil
}

// withProtocol temporarily replaces piv-go's exclusive connection with a native
// PC/SC transaction. Every connection rechecks serial and selects PIV; after a
// failed reconnect the Manager is closed, never left pointing at a dead handle.
// Caller holds m.mu. The operation must recheck the affected object under this
// transaction, since another application could act during the connection handoff.
func (m *Manager) withProtocol(ctx context.Context, operation func(protocol) error) (err error) {
	if m.protocolOverride != nil {
		return m.protocolOverride(ctx, operation)
	}
	if err = m.card.Close(); err != nil {
		m.closed = true
		return err
	}
	m.closed = true
	defer func() {
		yk, openErr := ykpiv.Open(m.device.Reader)
		if openErr == nil {
			actual, e := deviceInfo(m.device.Reader, yk)
			if e != nil || actual.Serial != m.device.Serial {
				_ = yk.Close()
				openErr = errors.New("piv: device changed during reconnect")
			} else {
				m.card = yk
				m.closed = false
			}
		}
		if openErr != nil {
			err = errors.Join(err, fmt.Errorf("piv: reconnect failed: %w", openErr))
		}
	}()
	sc, err := scard.EstablishContext()
	if err != nil {
		return err
	}
	defer sc.Release()
	c, err := sc.Connect(m.device.Reader, scard.ShareExclusive, scard.ProtocolAny)
	if err != nil {
		return err
	}
	defer c.Disconnect(scard.LeaveCard)
	if err = c.BeginTransaction(); err != nil {
		return err
	}
	defer c.EndTransaction(scard.LeaveCard)
	p := protocol{ctx: ctx, wire: c}
	if _, err = p.command(0xa4, 4, 0, []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}); err != nil {
		return err
	}
	serial, err := p.command(0xf8, 0, 0, nil)
	if err != nil {
		return err
	}
	if len(serial) != 4 || binary.BigEndian.Uint32(serial) != m.device.Serial {
		return errors.New("piv: device changed during connection handoff")
	}
	return operation(p)
}

type SecurityInfo struct {
	PINDefault           bool   `json:"pinDefault"`
	PUKDefault           bool   `json:"pukDefault"`
	ManagementKeyDefault bool   `json:"managementKeyDefault"`
	PINRetries           int    `json:"pinRetries"`
	PUKRetries           int    `json:"pukRetries"`
	ManagementAlgorithm  string `json:"managementAlgorithm"`
}

func (p protocol) security() (*SecurityInfo, error) {
	out := &SecurityInfo{}
	for _, slot := range []byte{0x80, 0x81, 0x9b} {
		meta, err := p.metadata(slot)
		if err != nil {
			return nil, err
		}
		if len(meta[5]) != 1 {
			return nil, errors.New("piv: default-credential status unavailable")
		}
		isDefault := meta[5][0] == 1
		if slot == 0x9b {
			if len(meta[1]) != 1 {
				return nil, errors.New("piv: management algorithm unavailable")
			}
			out.ManagementKeyDefault = isDefault
			out.ManagementAlgorithm = map[byte]string{3: "3DES", 8: "AES-128", 10: "AES-192", 12: "AES-256"}[meta[1][0]]
		} else {
			if len(meta[6]) != 2 {
				return nil, errors.New("piv: retry status unavailable")
			}
			if slot == 0x80 {
				out.PINDefault = isDefault
				out.PINRetries = int(meta[6][1])
			} else {
				out.PUKDefault = isDefault
				out.PUKRetries = int(meta[6][1])
			}
		}
	}
	return out, nil
}

func (m *Manager) Security(ctx context.Context) (*SecurityInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(ctx); err != nil {
		return nil, err
	}
	var out *SecurityInfo
	err := m.withProtocol(ctx, func(p protocol) (err error) { out, err = p.security(); return err })
	return out, err
}
