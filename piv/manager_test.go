package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"

	ykpiv "github.com/go-piv/piv-go/v2/piv"
)

// Software keys are test fixtures only. Production generation calls the card.
type fakeCard struct {
	key                                   *ecdsa.PrivateKey
	cert                                  *x509.Certificate
	readErr                               error
	signErr                               error
	generateCalls, signCalls, importCalls int
	policy                                ykpiv.Key
}

func (c *fakeCard) Close() error { return nil }
func (c *fakeCard) KeyInfo(ykpiv.Slot) (ykpiv.KeyInfo, error) {
	if c.readErr != nil {
		return ykpiv.KeyInfo{}, c.readErr
	}
	if c.key == nil {
		return ykpiv.KeyInfo{}, ykpiv.ErrNotFound
	}
	algorithm := ykpiv.AlgorithmEC384
	if c.key.Curve == elliptic.P256() {
		algorithm = ykpiv.AlgorithmEC256
	}
	return ykpiv.KeyInfo{Algorithm: algorithm, PublicKey: &c.key.PublicKey, PINPolicy: ykpiv.PINPolicyAlways, TouchPolicy: ykpiv.TouchPolicyAlways, Origin: ykpiv.OriginGenerated}, nil
}
func (c *fakeCard) Certificate(ykpiv.Slot) (*x509.Certificate, error) {
	if c.cert == nil {
		return nil, ykpiv.ErrNotFound
	}
	return c.cert, nil
}
func (c *fakeCard) GenerateKey(_ []byte, _ ykpiv.Slot, policy ykpiv.Key) (crypto.PublicKey, error) {
	c.generateCalls++
	c.policy = policy
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c.key = key
	if err != nil {
		return nil, err
	}
	return &key.PublicKey, nil
}
func (c *fakeCard) PrivateKey(_ ykpiv.Slot, _ crypto.PublicKey, auth ykpiv.KeyAuth) (crypto.PrivateKey, error) {
	if auth.PIN == "" || auth.PINPolicy != ykpiv.PINPolicyAlways {
		return nil, errors.New("missing per-sign PIN authentication")
	}
	return fakeSigner{c}, nil
}
func (c *fakeCard) SetCertificate(_ []byte, _ ykpiv.Slot, cert *x509.Certificate) error {
	c.importCalls++
	c.cert = cert
	return nil
}

type fakeSigner struct{ card *fakeCard }

func (s fakeSigner) Public() crypto.PublicKey { return &s.card.key.PublicKey }
func (s fakeSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.card.signCalls++
	if s.card.signErr != nil {
		return nil, s.card.signErr
	}
	return s.card.key.Sign(rand.Reader, digest, opts)
}

func fixture(t *testing.T) (*Manager, *fakeCard, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &fakeCard{key: key}
	fp, _, err := publicEncoding(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &Manager{card: c}, c, fp
}

func certificateFor(t *testing.T, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "piv.test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestGenerateDefaultsAndRefusesOccupiedSlot(t *testing.T) {
	ctx := context.Background()
	c := &fakeCard{}
	m := &Manager{card: c}
	key, err := m.GenerateKey(ctx, "9c", make([]byte, 24), GenerateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if key.Algorithm != "ecdsa-p384" || c.policy.Algorithm != ykpiv.AlgorithmEC384 || c.policy.PINPolicy != ykpiv.PINPolicyAlways || c.policy.TouchPolicy != ykpiv.TouchPolicyAlways {
		t.Fatalf("unexpected default: %+v %+v", key, c.policy)
	}
	_, err = m.GenerateKey(ctx, "9c", make([]byte, 24), GenerateOptions{})
	if !errors.Is(err, ErrOccupied) || c.generateCalls != 1 {
		t.Fatalf("existing key overwritten: %v", err)
	}
}

func TestGenerateFailsClosed(t *testing.T) {
	for _, scenario := range []string{"certificate-only", "metadata-error", "p256", "invalid-slot", "missing-credential", "no-touch", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			_, c, _ := fixture(t)
			cert := certificateFor(t, c.key)
			c.key = nil
			m := &Manager{card: c}
			ctx := context.Background()
			id, secret, opts := "9c", make([]byte, 24), GenerateOptions{}
			switch scenario {
			case "certificate-only":
				c.cert = cert
			case "metadata-error":
				c.readErr = errors.New("reader removed")
			case "p256":
				opts.Algorithm = "ecdsa-p256"
			case "invalid-slot":
				id = "f9"
			case "missing-credential":
				secret = nil
			case "no-touch":
				opts.TouchPolicy = "never"
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := m.GenerateKey(ctx, id, secret, opts); err == nil {
				t.Fatal("expected rejection")
			}
			if c.generateCalls != 0 {
				t.Fatal("card was mutated")
			}
		})
	}
}

func TestCSRAndSignatureVerify(t *testing.T) {
	m, c, fp := fixture(t)
	ctx := context.Background()
	text, err := m.CreateCSR(ctx, "9c", fp, "test-pin", pkix.Name{CommonName: "piv.test"}, []string{"piv.test"})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		t.Fatal("no PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	if csr.SignatureAlgorithm != x509.ECDSAWithSHA384 || csr.Subject.CommonName != "piv.test" || len(csr.DNSNames) != 1 {
		t.Fatalf("bad CSR: %+v", csr)
	}
	signer, err := m.Signer(ctx, "9c", fp, "test-pin")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384([]byte("proof"))
	sig, err := signer.Sign(nil, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&c.key.PublicKey, digest[:], sig) {
		t.Fatal("signature invalid")
	}
	digest[0] ^= 1
	if ecdsa.VerifyASN1(&c.key.PublicKey, digest[:], sig) {
		t.Fatal("tampering accepted")
	}
}

func TestSignerDoesNotRetryPINFailure(t *testing.T) {
	m, c, fp := fixture(t)
	c.signErr = ykpiv.AuthErr{Retries: 2}
	s, err := m.Signer(context.Background(), "9c", fp, "wrong")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384(nil)
	_, err = s.Sign(nil, digest[:], crypto.SHA384)
	var auth ykpiv.AuthErr
	if !errors.As(err, &auth) || auth.Retries != 2 {
		t.Fatalf("lost retry count: %v", err)
	}
	if _, err := s.Sign(nil, digest[:], crypto.SHA384); err == nil {
		t.Fatal("retried failed signer")
	}
	if c.signCalls != 1 {
		t.Fatalf("PIN attempted %d times", c.signCalls)
	}
}

func TestSignerRejectsChangedKeyClosedSessionAndWrongDigest(t *testing.T) {
	for _, scenario := range []string{"changed-key", "closed", "wrong-digest", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			m, c, fp := fixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s, err := m.Signer(ctx, "9c", fp, "pin")
			if err != nil {
				t.Fatal(err)
			}
			digest := make([]byte, 48)
			switch scenario {
			case "changed-key":
				c.key, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			case "closed":
				_ = m.Close()
			case "wrong-digest":
				digest = make([]byte, 32)
			case "cancelled":
				cancel()
			}
			if _, err := s.Sign(nil, digest, crypto.SHA384); err == nil {
				t.Fatal("expected rejection")
			}
			if c.signCalls != 0 {
				t.Fatal("unexpected private-key operation")
			}
		})
	}
}

func TestCertificateImportChecksLiveKeyAndSingleCertificate(t *testing.T) {
	for _, scenario := range []string{"matching", "wrong-certificate", "changed-slot", "chain"} {
		t.Run(scenario, func(t *testing.T) {
			m, c, fp := fixture(t)
			cert := certificateFor(t, c.key)
			data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			switch scenario {
			case "wrong-certificate":
				_, other, _ := fixture(t)
				data = certificateFor(t, other.key).Raw
			case "changed-slot":
				c.key, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			case "chain":
				data = append(data, data...)
			}
			err := m.ImportCertificate(context.Background(), "9c", fp, make([]byte, 24), data)
			if scenario == "matching" {
				if err != nil || c.importCalls != 1 {
					t.Fatalf("import failed: %v", err)
				}
			} else if err == nil || c.importCalls != 0 {
				t.Fatalf("unsafe import: %v", err)
			}
		})
	}
}

func TestP256InventoryOnly(t *testing.T) {
	m, c, _ := fixture(t)
	c.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	info, err := m.slotInfo("9c", ykpiv.SlotSignature)
	if err != nil {
		t.Fatal(err)
	}
	if info.Algorithm != "ecdsa-p256" || !info.Occupied {
		t.Fatal("legacy key not inventoried")
	}
	if _, err := m.Signer(context.Background(), "9c", info.Fingerprint, "pin"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("legacy signing unexpectedly enabled: %v", err)
	}
}
