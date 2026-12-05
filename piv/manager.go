// Package piv provides slot-based YubiKey PIV signing and certificate operations.
// It requires firmware 5.3 or later for authoritative slot metadata. New keys
// use P-384. P-256 is inventoried for compatibility, but is not provisioned.
// P-384 is a transitional classical algorithm, not post-quantum cryptography.
package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	ykpiv "github.com/go-piv/piv-go/v2/piv"
)

const DefaultAlgorithm = "ecdsa-p384"

var (
	ErrOccupied    = errors.New("piv: slot is occupied; use an empty slot for rotation")
	ErrKeyChanged  = errors.New("piv: slot public key changed; inspect the device again")
	ErrClosed      = errors.New("piv: connection closed")
	ErrUnsupported = errors.New("piv: operation supports P-384 keys only")
)

// Device identifies hardware without requiring a PIN. Error reports an
// inaccessible reader rather than silently treating it as an absent device.
type Device struct {
	Reader   string `json:"reader"`
	Serial   uint32 `json:"serial"`
	Firmware string `json:"firmware"`
	Error    string `json:"error,omitempty"`
}

type SlotInfo struct {
	Slot                   string `json:"slot"`
	Occupied               bool   `json:"occupied"`
	Algorithm              string `json:"algorithm,omitempty"`
	Fingerprint            string `json:"fingerprint,omitempty"`
	PublicKeyPEM           string `json:"publicKeyPem,omitempty"`
	PINPolicy              string `json:"pinPolicy,omitempty"`
	TouchPolicy            string `json:"touchPolicy,omitempty"`
	Origin                 string `json:"origin,omitempty"`
	CertificatePEM         string `json:"certificatePem,omitempty"`
	CertificateSubject     string `json:"certificateSubject,omitempty"`
	CertificateIssuer      string `json:"certificateIssuer,omitempty"`
	CertificateNotBefore   string `json:"certificateNotBefore,omitempty"`
	CertificateNotAfter    string `json:"certificateNotAfter,omitempty"`
	CertificateFingerprint string `json:"certificateFingerprint,omitempty"`
	Name                   string `json:"name,omitempty"`
	CertificateMatches     bool   `json:"certificateMatches"`
}

type Inventory struct {
	Device           Device        `json:"device"`
	DefaultAlgorithm string        `json:"defaultAlgorithm"`
	Slots            []SlotInfo    `json:"slots"`
	Snapshot         string        `json:"snapshot"`
	Capabilities     Capabilities  `json:"capabilities"`
	Security         *SecurityInfo `json:"security,omitempty"`
}

// card covers signing and provisioning; optional administrative interfaces are
// checked only by explicit lifecycle operations.
type card interface {
	Close() error
	KeyInfo(ykpiv.Slot) (ykpiv.KeyInfo, error)
	Certificate(ykpiv.Slot) (*x509.Certificate, error)
	GenerateKey([]byte, ykpiv.Slot, ykpiv.Key) (crypto.PublicKey, error)
	PrivateKey(ykpiv.Slot, crypto.PublicKey, ykpiv.KeyAuth) (crypto.PrivateKey, error)
	SetCertificate([]byte, ykpiv.Slot, *x509.Certificate) error
}

// Manager holds an exclusive PC/SC connection. Close it promptly so other
// applications can use the key. Operations are serialized and never retried.
type Manager struct {
	mu               sync.Mutex
	card             card
	device           Device
	closed           bool
	protocolOverride func(context.Context, func(protocol) error) error
}

func deviceInfo(reader string, yk *ykpiv.YubiKey) (Device, error) {
	serial, err := yk.Serial()
	v := yk.Version()
	return Device{Reader: reader, Serial: serial, Firmware: fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)}, err
}

// Discover only opens YubiKey readers and never authenticates.
func Discover(ctx context.Context) ([]Device, error) {
	readers, err := ykpiv.Cards()
	if err != nil {
		return nil, fmt.Errorf("piv: list readers: %w", err)
	}
	devices := []Device{}
	for _, reader := range readers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !strings.Contains(strings.ToLower(reader), "yubikey") {
			continue
		}
		d := Device{Reader: reader}
		yk, err := ykpiv.Open(reader)
		if err == nil {
			d, err = deviceInfo(reader, yk)
			err = errors.Join(err, yk.Close())
		}
		if err != nil {
			d.Error = err.Error()
		}
		devices = append(devices, d)
	}
	return devices, nil
}

// Open selects an exact serial number; it never falls back to the first token.
func Open(ctx context.Context, serial uint32) (*Manager, error) {
	if serial == 0 {
		return nil, errors.New("piv: device serial is required")
	}
	devices, err := Discover(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if d.Serial != serial || d.Error != "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		yk, err := ykpiv.Open(d.Reader)
		if err != nil {
			return nil, err
		}
		actual, err := deviceInfo(d.Reader, yk)
		if err != nil || actual.Serial != serial {
			_ = yk.Close()
			return nil, errors.New("piv: device changed while opening; rediscover devices")
		}
		v := yk.Version()
		if v.Major < 5 || (v.Major == 5 && v.Minor < 3) {
			_ = yk.Close()
			return nil, errors.New("piv: firmware 5.3 or later is required for slot metadata")
		}
		return &Manager{card: yk, device: actual}, nil
	}
	var failures []error
	for _, d := range devices {
		if d.Error != "" {
			failures = append(failures, fmt.Errorf("%s: %s", d.Reader, d.Error))
		}
	}
	if len(failures) > 0 {
		return nil, fmt.Errorf("piv: device %d unavailable: %w", serial, errors.Join(failures...))
	}
	return nil, fmt.Errorf("piv: device %d unavailable; reconnect and rediscover devices", serial)
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	return m.card.Close()
}

func (m *Manager) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.closed {
		return ErrClosed
	}
	return nil
}

func parseSlot(id string) (ykpiv.Slot, error) {
	switch id {
	case "9a":
		return ykpiv.SlotAuthentication, nil
	case "9c":
		return ykpiv.SlotSignature, nil
	case "9d":
		return ykpiv.SlotKeyManagement, nil
	case "9e":
		return ykpiv.SlotCardAuthentication, nil
	}
	for key := uint32(0x82); key <= 0x95; key++ {
		if id == fmt.Sprintf("%02x", key) {
			slot, _ := ykpiv.RetiredKeyManagementSlot(key)
			return slot, nil
		}
	}
	return ykpiv.Slot{}, fmt.Errorf("piv: invalid key slot %q (use 9a, 9c, 9d, 9e, or 82–95)", id)
}

func publicEncoding(pub crypto.PublicKey) (string, string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func (m *Manager) slotInfo(id string, slot ykpiv.Slot) (SlotInfo, error) {
	out := SlotInfo{Slot: id}
	info, err := m.card.KeyInfo(slot)
	if err != nil && !errors.Is(err, ykpiv.ErrNotFound) {
		return out, fmt.Errorf("piv: read slot %s: %w", id, err)
	}
	if err == nil {
		out.Occupied = true
		out.Algorithm = fmt.Sprintf("algorithm-%d", info.Algorithm)
		switch info.Algorithm {
		case ykpiv.AlgorithmEC384:
			out.Algorithm = DefaultAlgorithm
		case ykpiv.AlgorithmEC256:
			out.Algorithm = "ecdsa-p256"
		case ykpiv.AlgorithmRSA1024:
			out.Algorithm = "rsa-1024"
		case ykpiv.AlgorithmRSA2048:
			out.Algorithm = "rsa-2048"
		case ykpiv.AlgorithmRSA3072:
			out.Algorithm = "rsa-3072"
		case ykpiv.AlgorithmRSA4096:
			out.Algorithm = "rsa-4096"
		case ykpiv.AlgorithmEd25519:
			out.Algorithm = "ed25519"
		case ykpiv.AlgorithmX25519:
			out.Algorithm = "x25519"
		}
		out.Fingerprint, out.PublicKeyPEM, err = publicEncoding(info.PublicKey)
		if err != nil {
			return out, err
		}
		out.PINPolicy = map[ykpiv.PINPolicy]string{ykpiv.PINPolicyNever: "never", ykpiv.PINPolicyOnce: "once", ykpiv.PINPolicyAlways: "always"}[info.PINPolicy]
		out.TouchPolicy = map[ykpiv.TouchPolicy]string{ykpiv.TouchPolicyNever: "never", ykpiv.TouchPolicyAlways: "always", ykpiv.TouchPolicyCached: "cached"}[info.TouchPolicy]
		out.Origin = map[ykpiv.Origin]string{ykpiv.OriginGenerated: "generated", ykpiv.OriginImported: "imported"}[info.Origin]
	}
	cert, err := m.card.Certificate(slot)
	if err != nil && !errors.Is(err, ykpiv.ErrNotFound) {
		return out, fmt.Errorf("piv: read certificate %s: %w", id, err)
	}
	if err == nil {
		out.Occupied = true
		out.CertificateSubject = cert.Subject.String()
		out.CertificateIssuer = cert.Issuer.String()
		out.CertificateNotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
		out.CertificateNotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		sum := sha256.Sum256(cert.Raw)
		out.CertificateFingerprint = hex.EncodeToString(sum[:])
		out.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		fp, _, err := publicEncoding(cert.PublicKey)
		if err != nil {
			return out, err
		}
		out.CertificateMatches = fp == out.Fingerprint
	}
	return out, nil
}

func (m *Manager) Inspect(ctx context.Context) (*Inventory, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(ctx); err != nil {
		return nil, err
	}
	return m.inspectLocked(ctx)
}

func (m *Manager) inspectLocked(ctx context.Context) (*Inventory, error) {
	out := &Inventory{Device: m.device, DefaultAlgorithm: DefaultAlgorithm, Slots: []SlotInfo{}, Capabilities: capabilities(m.device.Firmware)}
	ids := []string{"9a", "9c", "9d", "9e"}
	for key := 0x82; key <= 0x95; key++ {
		ids = append(ids, fmt.Sprintf("%02x", key))
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		slot, _ := parseSlot(id)
		info, err := m.slotInfo(id, slot)
		if err != nil {
			return nil, err
		}
		out.Slots = append(out.Slots, info)
	}
	out.Snapshot = inventorySnapshot(out)
	return out, nil
}

type GenerateOptions struct {
	Algorithm   string `json:"algorithm"`
	PINPolicy   string `json:"pinPolicy"`
	TouchPolicy string `json:"touchPolicy"`
}

func generationPolicy(opts GenerateOptions) (ykpiv.Key, error) {
	if opts.Algorithm != "" && opts.Algorithm != DefaultAlgorithm {
		return ykpiv.Key{}, ErrUnsupported
	}
	key := ykpiv.Key{Algorithm: ykpiv.AlgorithmEC384, PINPolicy: ykpiv.PINPolicyAlways, TouchPolicy: ykpiv.TouchPolicyAlways}
	switch opts.PINPolicy {
	case "", "always":
	case "once":
		key.PINPolicy = ykpiv.PINPolicyOnce
	default:
		return key, errors.New("piv: PIN policy must be always or once")
	}
	switch opts.TouchPolicy {
	case "", "always":
	case "cached":
		key.TouchPolicy = ykpiv.TouchPolicyCached
	default:
		return key, errors.New("piv: touch policy must be always or cached")
	}
	return key, nil
}

func validateManagementKey(key []byte) error {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return errors.New("piv: an explicit 16, 24, or 32 byte management key is required")
	}
	return nil
}

// GenerateKey refuses both existing keys and orphaned certificates. It never
// overwrites a slot. No software key material is generated or imported.
func (m *Manager) GenerateKey(ctx context.Context, id string, managementKey []byte, opts GenerateOptions) (*SlotInfo, error) {
	slot, err := parseSlot(id)
	if err != nil {
		return nil, err
	}
	policy, err := generationPolicy(opts)
	if err != nil {
		return nil, err
	}
	if err := validateManagementKey(managementKey); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(ctx); err != nil {
		return nil, err
	}
	return m.generateLocked(ctx, id, slot, managementKey, policy)
}

func (m *Manager) generateLocked(ctx context.Context, id string, slot ykpiv.Slot, managementKey []byte, policy ykpiv.Key) (*SlotInfo, error) {
	before, err := m.slotInfo(id, slot)
	if err != nil {
		return nil, err
	}
	if before.Occupied {
		return nil, ErrOccupied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	public, err := m.card.GenerateKey(managementKey, slot, policy)
	if err != nil {
		return nil, fmt.Errorf("piv: generation failed; inspect slot before retrying: %w", err)
	}
	info, err := m.slotInfo(id, slot)
	if err != nil {
		return nil, fmt.Errorf("piv: key generated but inventory failed; inspect slot: %w", err)
	}
	expected, _, err := publicEncoding(public)
	if err != nil {
		return nil, err
	}
	if info.Fingerprint != expected {
		return nil, errors.New("piv: generated key readback mismatch")
	}
	return &info, nil
}

func (m *Manager) matchingKey(slot ykpiv.Slot, expected string) (ykpiv.KeyInfo, error) {
	if expected == "" {
		return ykpiv.KeyInfo{}, errors.New("piv: expected public-key fingerprint is required")
	}
	info, err := m.card.KeyInfo(slot)
	if err != nil {
		return info, err
	}
	fp, _, err := publicEncoding(info.PublicKey)
	if err != nil {
		return info, err
	}
	if fp != expected {
		return info, ErrKeyChanged
	}
	return info, nil
}

func p384Public(pub crypto.PublicKey) (*ecdsa.PublicKey, error) {
	p, ok := pub.(*ecdsa.PublicKey)
	if !ok || p.Curve != elliptic.P384() {
		return nil, ErrUnsupported
	}
	return p, nil
}
