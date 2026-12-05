//go:build pivhardware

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
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestHardwareLifecycle writes only to one explicitly authorized, empty retired
// slot. It leaves the generated key and matching test certificate in that slot.
// There is no cleanup reset or key deletion, including on failure. PIN and PUK
// are never changed and intentionally wrong credentials are never submitted.
func TestHardwareLifecycle(t *testing.T) {
	serialText, slot := os.Getenv("KEYMAN_PIV_TEST_SERIAL"), os.Getenv("KEYMAN_PIV_WRITE_SLOT")
	if slot == "" {
		t.Skip("write test requires explicit KEYMAN_PIV_WRITE_SLOT and KEYMAN_PIV_WRITE_CONFIRM")
	}
	serial, err := strconv.ParseUint(serialText, 10, 32)
	if err != nil || serial == 0 {
		t.Fatal("invalid test serial")
	}
	n, err := strconv.ParseUint(slot, 16, 8)
	if err != nil || n < 0x82 || n > 0x95 {
		t.Fatal("write test requires a retired slot 82–95")
	}
	if os.Getenv("KEYMAN_PIV_WRITE_CONFIRM") != "WRITE "+serialText+" "+slot {
		t.Fatal("explicit WRITE <serial> <slot> confirmation required")
	}
	readSecret := func(variable string) []byte {
		path := os.Getenv(variable)
		if path == "" {
			t.Fatalf("%s file path required", variable)
		}
		data, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { clear(data) })
		return data
	}
	pin := strings.TrimSpace(string(readSecret("KEYMAN_PIV_PIN_FILE")))
	key, err := hex.DecodeString(strings.TrimSpace(string(readSecret("KEYMAN_PIV_MANAGEMENT_KEY_FILE"))))
	if err != nil {
		t.Fatal("management key is not hexadecimal")
	}
	defer clear(key)
	ctx := context.Background()
	m, err := Open(ctx, uint32(serial))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	before, err := m.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy := GenerateOptions{}
	created, err := m.GenerateKey(ctx, slot, key, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Created P-384 key in slot %s, fingerprint %s; it will remain on the device", slot, created.Fingerprint)
	if created.Algorithm != DefaultAlgorithm || created.Origin != "generated" || created.PINPolicy != "always" || created.TouchPolicy != "always" {
		t.Fatalf("unexpected generated policy: %+v", created)
	}
	proof, err := m.Attest(ctx, slot, created.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if !proof.Verified {
		t.Fatal("unverified attestation")
	}
	t.Log("Touch the YubiKey for a CSR signature")
	csrPEM, err := m.CreateCSR(ctx, slot, created.Fingerprint, pin, pkix.Name{CommonName: "keyman-piv-hardware-test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err = csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	t.Log("Touch the YubiKey for a signing proof")
	signer, err := m.Signer(ctx, slot, created.Fingerprint, pin)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384([]byte("keyman PIV hardware lifecycle"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.Public().(*ecdsa.PublicKey)
	if !ecdsa.VerifyASN1(pub, digest[:], signature) {
		t.Fatal("invalid signature")
	}
	digest[0] ^= 1
	if ecdsa.VerifyASN1(pub, digest[:], signature) {
		t.Fatal("tampering accepted")
	}
	// A temporary software issuer signs the test certificate; the PIV private key
	// never leaves hardware. This certificate is not a trusted identity.
	issuer, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: csr.Subject, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, pub, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ImportCertificate(ctx, slot, created.Fingerprint, key, cert); err != nil {
		t.Fatal(err)
	}
	after, err := m.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var certFingerprint string
	for _, s := range after.Slots {
		if s.Slot == slot {
			if !s.CertificateMatches {
				t.Fatal("certificate readback mismatch")
			}
			certFingerprint = s.CertificateFingerprint
		}
	}
	// Exercise certificate deletion and renewal without deleting the private key.
	if err = m.DeleteCertificate(ctx, slot, certFingerprint, key); err != nil {
		t.Fatal(err)
	}
	if err = m.ImportCertificate(ctx, slot, created.Fingerprint, key, cert); err != nil {
		t.Fatal(err)
	}
	after, err = m.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range before.Slots {
		if s.Slot != slot && (s.Fingerprint != after.Slots[i].Fingerprint || s.CertificateFingerprint != after.Slots[i].CertificateFingerprint) {
			t.Fatalf("unrelated slot %s changed", s.Slot)
		}
	}
	catalog := Catalog{Path: DefaultCatalogPath()}
	if err = m.NameKey(ctx, catalog, slot, created.Fingerprint, "Keyman hardware validation"); err != nil {
		t.Fatal(err)
	}
	t.Logf("Verified generation, attestation, CSR, signing, certificate import/removal/renewal, and naming on serial %d slot %s", serial, slot)
}
