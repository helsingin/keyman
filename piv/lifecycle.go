package piv

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	ykpiv "github.com/go-piv/piv-go/v2/piv"
)

type Capabilities struct {
	DeleteKey     bool `json:"deleteKey"`
	AESManagement bool `json:"aesManagement"`
}

func firmwareAtLeast(version string, major, minor int) bool {
	var a, b, c int
	if _, err := fmt.Sscanf(version, "%d.%d.%d", &a, &b, &c); err != nil {
		return false
	}
	return a > major || a == major && b >= minor
}
func capabilities(version string) Capabilities {
	return Capabilities{DeleteKey: firmwareAtLeast(version, 5, 7), AESManagement: firmwareAtLeast(version, 5, 4)}
}
func inventorySnapshot(in *Inventory) string {
	// Names and local catalog state deliberately do not affect hardware identity.
	type item struct{ Slot, Key, Certificate string }
	state := struct {
		Serial uint32
		Slots  []item
	}{Serial: in.Device.Serial}
	for _, s := range in.Slots {
		state.Slots = append(state.Slots, item{s.Slot, s.Fingerprint, s.CertificateFingerprint})
	}
	data, _ := json.Marshal(state)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func validCode(code string) bool {
	if len(code) < 6 || len(code) > 8 {
		return false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

type credentialsCard interface {
	SetPIN(string, string) error
	SetPUK(string, string) error
	Unblock(string, string) error
	SetManagementKey([]byte, []byte) error
	Reset() error
}

// ChangeCode performs exactly one authentication attempt. New PINs and PUKs
// use portable 6–8 digit codes; current values may follow existing card policy.
func (m *Manager) ChangeCode(ctx context.Context, action, current, next string) error {
	if current == "" || !validCode(next) {
		return errors.New("piv: current code required; new code must contain 6–8 digits")
	}
	if action != "pin" && action != "puk" && action != "unblock" {
		return errors.New("piv: unknown credential action")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(ctx); err != nil {
		return err
	}
	c, ok := m.card.(credentialsCard)
	if !ok {
		return errors.New("piv: credential administration unavailable")
	}
	var err error
	switch action {
	case "pin":
		err = c.SetPIN(current, next)
	case "puk":
		err = c.SetPUK(current, next)
	case "unblock":
		err = c.Unblock(current, next)
	}
	if err != nil {
		return fmt.Errorf("piv: credential change failed; not retried: %w", err)
	}
	return nil
}

func (m *Manager) ChangeManagementKey(ctx context.Context, old, next []byte) error {
	if err := validateManagementKey(old); err != nil {
		return err
	}
	// New integrations use AES-256. Do not silently downgrade an administrator's
	// request to 3DES on old firmware.
	if len(next) != 32 {
		return errors.New("piv: new AES-256 management key must contain 32 random bytes")
	}
	if bytes.Equal(old, next) {
		return errors.New("piv: new management key must differ")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(ctx); err != nil {
		return err
	}
	if !capabilities(m.device.Firmware).AESManagement {
		return errors.New("piv: AES management requires firmware 5.4 or later")
	}
	return m.withProtocol(ctx, func(p protocol) error {
		meta, err := p.metadata(0x9b)
		if err != nil {
			return err
		}
		if len(meta[2]) != 2 || (meta[2][1] != 1 && meta[2][1] != 2) {
			return errors.New("piv: cannot preserve unknown management touch policy")
		}
		touch := meta[2][1]
		p2 := byte(0xff)
		if touch == 2 {
			p2 = 0xfe
		}
		if err = p.authenticate(old); err != nil {
			return err
		}
		data := append([]byte{12, 0x9b, 32}, next...)
		defer clear(data)
		if _, err = p.command(0xff, 0xff, p2, data); err != nil {
			return fmt.Errorf("piv: management key change uncertain; preserve both keys and inspect before attempting authentication again: %w", err)
		}
		after, err := p.metadata(0x9b)
		if err != nil {
			return fmt.Errorf("piv: management key changed but metadata readback failed: %w", err)
		}
		if !bytes.Equal(after[1], []byte{12}) || len(after[2]) != 2 || after[2][1] != touch {
			return errors.New("piv: management key policy readback mismatch")
		}
		return nil
	})
}

// Rotate creates a successor in a different empty slot. The old key and its
// certificate remain usable while the caller obtains and deploys a new cert.
// This works on firmware without deletion and avoids a destructive outage.
func (m *Manager) Rotate(ctx context.Context, source, expected, destination string, key []byte) (*SlotInfo, error) {
	if source == destination {
		return nil, errors.New("piv: rotation requires a different empty slot")
	}
	src, err := parseSlot(source)
	if err != nil {
		return nil, err
	}
	dst, err := parseSlot(destination)
	if err != nil {
		return nil, err
	}
	if err = validateManagementKey(key); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.ready(ctx); err != nil {
		return nil, err
	}
	if _, err = m.matchingKey(src, expected); err != nil {
		return nil, err
	}
	return m.generateLocked(ctx, destination, dst, key, ykpiv.Key{Algorithm: ykpiv.AlgorithmEC384, PINPolicy: ykpiv.PINPolicyAlways, TouchPolicy: ykpiv.TouchPolicyAlways})
}

// ImportPrivateKey is deliberately explicit: imported keys are not hardware-
// exclusive and cannot produce a genuine on-device-generation attestation.
func (m *Manager) ImportPrivateKey(ctx context.Context, id string, key, data []byte, acknowledge bool) (*SlotInfo, error) {
	if !acknowledge {
		return nil, errors.New("piv: acknowledge that the private key has existed outside hardware")
	}
	slot, err := parseSlot(id)
	if err != nil {
		return nil, err
	}
	if err = validateManagementKey(key); err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("piv: supply one unencrypted PKCS#8 or EC private-key PEM")
	}
	var private any
	switch block.Type {
	case "PRIVATE KEY":
		private, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		private, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, errors.New("piv: unsupported private-key PEM")
	}
	if err != nil {
		return nil, errors.New("piv: invalid private key")
	}
	ec, ok := private.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P384() {
		return nil, ErrUnsupported
	}
	expected, _, err := publicEncoding(&ec.PublicKey)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.ready(ctx); err != nil {
		return nil, err
	}
	before, err := m.slotInfo(id, slot)
	if err != nil {
		return nil, err
	}
	if before.Occupied {
		return nil, ErrOccupied
	}
	c, ok := m.card.(interface {
		SetPrivateKeyInsecure([]byte, ykpiv.Slot, crypto.PrivateKey, ykpiv.Key) error
	})
	if !ok {
		return nil, errors.New("piv: private-key import unavailable")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = c.SetPrivateKeyInsecure(key, slot, ec, ykpiv.Key{Algorithm: ykpiv.AlgorithmEC384, PINPolicy: ykpiv.PINPolicyAlways, TouchPolicy: ykpiv.TouchPolicyAlways}); err != nil {
		return nil, fmt.Errorf("piv: import uncertain; inspect slot before retrying: %w", err)
	}
	after, err := m.slotInfo(id, slot)
	if err != nil {
		return nil, err
	}
	if after.Fingerprint != expected {
		return nil, errors.New("piv: imported key readback mismatch")
	}
	return &after, nil
}

type Attestation struct {
	CertificatePEM string `json:"certificatePem"`
	IssuerPEM      string `json:"issuerPem"`
	Verified       bool   `json:"verified"`
}

func (m *Manager) Attest(ctx context.Context, id, expected string) (*Attestation, error) {
	slot, err := parseSlot(id)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.ready(ctx); err != nil {
		return nil, err
	}
	if _, err = m.matchingKey(slot, expected); err != nil {
		return nil, err
	}
	c, ok := m.card.(interface {
		Attest(ykpiv.Slot) (*x509.Certificate, error)
		AttestationCertificate() (*x509.Certificate, error)
	})
	if !ok {
		return nil, errors.New("piv: attestation unavailable")
	}
	cert, err := c.Attest(slot)
	if err != nil {
		return nil, err
	}
	issuer, err := c.AttestationCertificate()
	if err != nil {
		return nil, err
	}
	fp, _, err := publicEncoding(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	if fp != expected {
		return nil, ErrKeyChanged
	}
	if _, err = ykpiv.Verify(issuer, cert); err != nil {
		return nil, fmt.Errorf("piv: attestation did not verify against Yubico roots: %w", err)
	}
	return &Attestation{CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), IssuerPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})), Verified: true}, nil
}

func rawKeyFingerprint(meta map[byte][]byte) (string, error) {
	if len(meta[1]) != 1 {
		return "", errors.New("piv: missing key algorithm")
	}
	fields, err := decodeTLV(meta[4])
	if err != nil {
		return "", err
	}
	var pub crypto.PublicKey
	switch meta[1][0] {
	case 0x11, 0x14:
		var curve elliptic.Curve = elliptic.P384()
		if meta[1][0] == 0x11 {
			curve = elliptic.P256()
		}
		x, y := elliptic.Unmarshal(curve, fields[0x86])
		if x == nil {
			return "", errors.New("piv: invalid EC public key")
		}
		pub = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	case 6, 7, 5, 0x16:
		n := new(big.Int).SetBytes(fields[0x81])
		e := new(big.Int).SetBytes(fields[0x82])
		if n.Sign() <= 0 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 2147483647 {
			return "", errors.New("piv: invalid RSA public key")
		}
		pub = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case 0xe0:
		if len(fields[0x86]) != 32 {
			return "", errors.New("piv: invalid Ed25519 public key")
		}
		pub = ed25519.PublicKey(fields[0x86])
	case 0xe1:
		pub, err = ecdh.X25519().NewPublicKey(fields[0x86])
		if err != nil {
			return "", err
		}
	default:
		return "", errors.New("piv: key deletion cannot verify this algorithm")
	}
	fp, _, err := publicEncoding(pub)
	return fp, err
}

func objectID(slot ykpiv.Slot) []byte {
	return []byte{0x5c, 3, byte(slot.Object >> 16), byte(slot.Object >> 8), byte(slot.Object)}
}
func (p protocol) certificate(slot ykpiv.Slot) ([]byte, error) {
	data, err := p.command(0xcb, 0x3f, 0xff, objectID(slot))
	if err != nil {
		return nil, err
	}
	outer, err := decodeTLV(data)
	if err != nil {
		return nil, err
	}
	if len(outer[0x53]) == 0 {
		return nil, ykpiv.ErrNotFound
	}
	fields, err := decodeTLV(outer[0x53])
	if err != nil {
		return nil, err
	}
	if len(fields[0x71]) > 0 && fields[0x71][0] != 0 {
		return nil, errors.New("piv: compressed certificate administration unsupported")
	}
	if len(fields[0x70]) == 0 {
		return nil, ykpiv.ErrNotFound
	}
	return fields[0x70], nil
}

// DeleteCertificate checks the certificate's own digest, including orphaned
// certificates, and never modifies a private key. Valid on older firmware too.
func (m *Manager) DeleteCertificate(ctx context.Context, id, expected string, key []byte) error {
	slot, err := parseSlot(id)
	if err != nil {
		return err
	}
	if len(expected) != 64 {
		return errors.New("piv: expected certificate fingerprint required")
	}
	if err = validateManagementKey(key); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.ready(ctx); err != nil {
		return err
	}
	return m.withProtocol(ctx, func(p protocol) error {
		cert, err := p.certificate(slot)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(cert)
		if hex.EncodeToString(sum[:]) != expected {
			return ErrKeyChanged
		}
		if err = p.authenticate(key); err != nil {
			return err
		}
		if _, err = p.command(0xdb, 0x3f, 0xff, append(objectID(slot), 0x53, 0)); err != nil {
			return fmt.Errorf("piv: certificate deletion uncertain; inspect before retrying: %w", err)
		}
		_, err = p.certificate(slot)
		if errors.Is(err, ykpiv.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return errors.New("piv: certificate still present after deletion")
	})
}

// DeleteKey only deletes private key material; certificates remain separately
// manageable. Older firmware must rotate into an empty slot or explicitly reset.
func (m *Manager) DeleteKey(ctx context.Context, id, expected, confirmation string, key []byte) error {
	slot, err := parseSlot(id)
	if err != nil {
		return err
	}
	if expected == "" || confirmation != "DELETE "+strconv.FormatUint(uint64(m.device.Serial), 10)+" "+id {
		return errors.New("piv: type DELETE <serial> <slot> to authorize irreversible key deletion")
	}
	if err = validateManagementKey(key); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.ready(ctx); err != nil {
		return err
	}
	if !capabilities(m.device.Firmware).DeleteKey {
		return errors.New("piv: individual key deletion requires firmware 5.7; rotate into an empty slot")
	}
	return m.withProtocol(ctx, func(p protocol) error {
		meta, err := p.metadata(byte(slot.Key))
		if err != nil {
			return err
		}
		fp, err := rawKeyFingerprint(meta)
		if err != nil {
			return err
		}
		if fp != expected {
			return ErrKeyChanged
		}
		if err = p.authenticate(key); err != nil {
			return err
		}
		if _, err = p.command(0xf6, 0xff, byte(slot.Key), nil); err != nil {
			return fmt.Errorf("piv: key deletion uncertain; inspect before retrying: %w", err)
		}
		_, err = p.metadata(byte(slot.Key))
		if errors.Is(err, ykpiv.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return errors.New("piv: key still present after deletion")
	})
}

// Reset deliberately blocks PIN and PUK then resets the entire PIV application.
// Unlike all other operations this invokes the documented reset blocking
// sequence. Snapshot and typed serial prevent an unnoticed inventory change.
func (m *Manager) Reset(ctx context.Context, snapshot, confirmation string) error {
	if snapshot == "" || confirmation != "RESET "+strconv.FormatUint(uint64(m.device.Serial), 10) {
		return errors.New("piv: type RESET <serial> and supply a current inventory snapshot")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(ctx); err != nil {
		return err
	}
	current, err := m.inspectLocked(ctx)
	if err != nil {
		return err
	}
	if current.Snapshot != snapshot {
		return ErrKeyChanged
	}
	c, ok := m.card.(credentialsCard)
	if !ok {
		return errors.New("piv: reset unavailable")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = c.Reset(); err != nil {
		return fmt.Errorf("piv: reset interrupted; credentials may be blocked; inspect before proceeding: %w", err)
	}
	after, err := m.inspectLocked(ctx)
	if err != nil {
		return err
	}
	for _, slot := range after.Slots {
		if slot.Occupied {
			return errors.New("piv: reset readback found an occupied slot")
		}
	}
	return nil
}

func normalizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if len(name) > 100 || strings.ContainsAny(name, "\x00\r\n") {
		return "", errors.New("piv: name must be a single line of at most 100 bytes")
	}
	return name, nil
}
