package piv

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	ykpiv "github.com/go-piv/piv-go/v2/piv"
)

type signer struct {
	manager     *Manager
	ctx         context.Context
	slot        ykpiv.Slot
	fingerprint string
	public      *ecdsa.PublicKey
	pin         string
	failed      bool
}

// Signer binds a signer to the current public key, context, and open connection.
// No PIN is checked until Sign. After a hardware error the signer is disabled;
// callers must explicitly create a new signer to try again.
func (m *Manager) Signer(ctx context.Context, id, fingerprint, pin string) (crypto.Signer, error) {
	slot, err := parseSlot(id)
	if err != nil {
		return nil, err
	}
	if pin == "" {
		return nil, errors.New("piv: PIN is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(ctx); err != nil {
		return nil, err
	}
	info, err := m.matchingKey(slot, fingerprint)
	if err != nil {
		return nil, err
	}
	pub, err := p384Public(info.PublicKey)
	if err != nil {
		return nil, err
	}
	return &signer{manager: m, ctx: ctx, slot: slot, fingerprint: fingerprint, public: pub, pin: pin}, nil
}

func (s *signer) Public() crypto.PublicKey {
	// Give callers a copy; changing Public() must not change signature validation.
	der, _ := x509.MarshalPKIXPublicKey(s.public)
	pub, _ := x509.ParsePKIXPublicKey(der)
	return pub
}

func (s *signer) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA384 || len(digest) != 48 {
		return nil, errors.New("piv: P-384 signing requires a SHA-384 digest")
	}
	m := s.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(s.ctx); err != nil {
		return nil, err
	}
	if s.failed {
		return nil, errors.New("piv: signer disabled after failure; explicitly reopen signer")
	}
	if _, err := m.matchingKey(s.slot, s.fingerprint); err != nil {
		return nil, err
	}
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	// Always authenticate once per sign, even for an existing PIN-once slot.
	// The underlying library does not retry failed PIN verification.
	priv, err := m.card.PrivateKey(s.slot, s.public, ykpiv.KeyAuth{PIN: s.pin, PINPolicy: ykpiv.PINPolicyAlways})
	if err != nil {
		s.failed = true
		s.pin = ""
		return nil, err
	}
	cs, ok := priv.(crypto.Signer)
	if !ok {
		return nil, ErrUnsupported
	}
	sig, err := cs.Sign(random, digest, opts)
	if err != nil {
		s.failed = true
		s.pin = ""
		return nil, fmt.Errorf("piv: sign failed (not retried): %w", err)
	}
	if !ecdsa.VerifyASN1(s.public, digest, sig) {
		s.failed = true
		s.pin = ""
		return nil, errors.New("piv: device returned an invalid signature")
	}
	return sig, nil
}

// CreateCSR returns a PEM CSR signed by the key in the selected slot.
func (m *Manager) CreateCSR(ctx context.Context, id, fingerprint, pin string, subject pkix.Name, dnsNames []string) (string, error) {
	if subject.CommonName == "" {
		return "", errors.New("piv: common name is required")
	}
	s, err := m.Signer(ctx, id, fingerprint, pin)
	if err != nil {
		return "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: subject, DNSNames: append([]string(nil), dnsNames...), SignatureAlgorithm: x509.ECDSAWithSHA384,
	}, s)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// ImportCertificate installs one leaf certificate after comparing its public
// key with live slot metadata. A certificate renewal may replace the old cert;
// it never replaces the private key. Store issuer chains outside the device.
func (m *Manager) ImportCertificate(ctx context.Context, id, fingerprint string, managementKey, data []byte) error {
	slot, err := parseSlot(id)
	if err != nil {
		return err
	}
	if err := validateManagementKey(managementKey); err != nil {
		return err
	}
	if block, rest := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return errors.New("piv: supply exactly one certificate")
		}
		data = block.Bytes
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return err
	}
	fp, _, err := publicEncoding(cert.PublicKey)
	if err != nil {
		return err
	}
	if fp != fingerprint {
		return errors.New("piv: certificate does not match the selected public key")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ready(ctx); err != nil {
		return err
	}
	if _, err := m.matchingKey(slot, fingerprint); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.card.SetCertificate(managementKey, slot, cert); err != nil {
		return fmt.Errorf("piv: certificate import failed; inspect before retrying: %w", err)
	}
	readback, err := m.card.Certificate(slot)
	if err != nil {
		return fmt.Errorf("piv: certificate written but readback failed: %w", err)
	}
	if !bytes.Equal(readback.Raw, cert.Raw) {
		return errors.New("piv: certificate readback mismatch")
	}
	return nil
}
