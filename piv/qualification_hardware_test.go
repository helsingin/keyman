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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	ykpiv "github.com/go-piv/piv-go/v2/piv"
)

// TestHardwareQualification intentionally changes credentials, blocks the PIN,
// writes slots 82–84, and resets ALL PIV user data. It requires separate, exact
// authorization from the non-destructive inventory and limited lifecycle tests.
// A private recovery file is created BEFORE mutations and survives any failure;
// it is removed only after a verified final reset. Public evidence is checkpointed
// separately. No deferred reset hides failures or destroys evidence.
func TestHardwareQualification(t *testing.T) {
	serialText := os.Getenv("KEYMAN_PIV_TEST_SERIAL")
	confirmation := os.Getenv("KEYMAN_PIV_QUALIFY_CONFIRM")
	if confirmation == "" {
		t.Skip("requires KEYMAN_PIV_QUALIFY_CONFIRM='QUALIFY AND RESET <serial>'")
	}
	serial, err := strconv.ParseUint(serialText, 10, 32)
	if err != nil || serial == 0 || confirmation != "QUALIFY AND RESET "+serialText {
		t.Fatal("exact device and destructive qualification confirmation required")
	}
	reportPath, recoveryPath := os.Getenv("KEYMAN_PIV_QUALIFY_REPORT"), os.Getenv("KEYMAN_PIV_QUALIFY_RECOVERY")
	if reportPath == "" || recoveryPath == "" || filepath.Clean(reportPath) == filepath.Clean(recoveryPath) {
		t.Fatal("distinct public report and private recovery paths required")
	}
	ctx := context.Background()
	m, err := Open(ctx, uint32(serial))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	inspect := func() *Inventory { t.Helper(); in, e := m.Inspect(ctx); must(e); return in }
	security := func() *SecurityInfo { t.Helper(); info, e := m.Security(ctx); must(e); return info }
	find := func(in *Inventory, id string) SlotInfo {
		t.Helper()
		for _, s := range in.Slots {
			if s.Slot == id {
				return s
			}
		}
		t.Fatal("missing slot")
		return SlotInfo{}
	}
	before := inspect()
	initialSecurity := security()
	if !before.Capabilities.AESManagement {
		t.Fatal("qualification requires firmware 5.4+ for AES management")
	}
	if !initialSecurity.PINDefault || !initialSecurity.PUKDefault || !initialSecurity.ManagementKeyDefault || initialSecurity.PINRetries != 3 || initialSecurity.PUKRetries != 3 {
		t.Fatal("qualification requires factory PIV credentials and three retries; inspect and recover explicitly before rerunning")
	}
	for _, id := range []string{"83", "84"} {
		if find(before, id).Occupied {
			t.Fatalf("qualification requires empty slot %s", id)
		}
	}
	original := find(before, "82")
	if original.Occupied && original.Algorithm != DefaultAlgorithm {
		t.Fatal("slot 82 must be empty or contain a P-384 key")
	}

	type checkpoint struct {
		Name     string    `json:"name"`
		At       time.Time `json:"at"`
		Evidence any       `json:"evidence,omitempty"`
	}
	report := struct {
		Device          Device            `json:"device"`
		Host            map[string]string `json:"host"`
		Started         time.Time         `json:"started"`
		Completed       *time.Time        `json:"completed,omitempty"`
		Passed          bool              `json:"passed"`
		Initial         *Inventory        `json:"initial"`
		InitialSecurity *SecurityInfo     `json:"initialSecurity"`
		Checks          []checkpoint      `json:"checks"`
		Exclusions      []string          `json:"exclusions"`
		Final           *Inventory        `json:"final,omitempty"`
		FinalSecurity   *SecurityInfo     `json:"finalSecurity,omitempty"`
	}{Device: before.Device, Host: map[string]string{"os": runtime.GOOS, "architecture": runtime.GOARCH, "go": runtime.Version()}, Started: time.Now().UTC(), Initial: before, InitialSecurity: initialSecurity, Checks: []checkpoint{}, Exclusions: []string{"Only the recorded device/firmware and host were exercised; no power-loss or forced-disconnect qualification."}}
	if !before.Capabilities.DeleteKey {
		report.Exclusions = append(report.Exclusions, "Individual private-key deletion requires firmware 5.7+ and was not physically qualified on this device.")
	}
	writeReport := func() {
		t.Helper()
		data, e := json.MarshalIndent(report, "", "  ")
		must(e)
		must(os.WriteFile(reportPath+".tmp", append(data, '\n'), 0600))
		must(os.Rename(reportPath+".tmp", reportPath))
	}
	record := func(name string, evidence any) {
		t.Helper()
		report.Checks = append(report.Checks, checkpoint{Name: name, At: time.Now().UTC(), Evidence: evidence})
		writeReport()
		t.Log("PASS:", name)
	}
	writeReport()
	// Keep all possible intermediate credentials for explicit recovery after a
	// failed write. This private file is never included in the public report.
	used := map[string]bool{ykpiv.DefaultPIN: true, ykpiv.DefaultPUK: true}
	randomCode := func() string {
		for {
			n, e := rand.Int(rand.Reader, big.NewInt(100000000))
			must(e)
			s := fmt.Sprintf("%08d", n.Int64())
			if !used[s] {
				used[s] = true
				return s
			}
		}
	}
	pin1, pin2, recoveredPIN, puk1, puk2 := randomCode(), randomCode(), randomCode(), randomCode(), randomCode()
	key1, key2 := make([]byte, 32), make([]byte, 32)
	_, err = rand.Read(key1)
	must(err)
	_, err = rand.Read(key2)
	must(err)
	defer clear(key1)
	defer clear(key2)
	recovery := map[string]any{"serial": serial, "pinCandidates": []string{ykpiv.DefaultPIN, pin1, pin2, recoveredPIN}, "pukCandidates": []string{ykpiv.DefaultPUK, puk1, puk2}, "managementKeyCandidates": []string{hex.EncodeToString(ykpiv.DefaultManagementKey), hex.EncodeToString(key1), hex.EncodeToString(key2)}, "instructions": "Inspect the public report checkpoints. Do not guess or loop through credentials. Full PIV reset is explicitly authorized by this qualification invocation."}
	privateData, err := json.Marshal(recovery)
	must(err)
	recoveryFile, err := os.OpenFile(recoveryPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	must(err)
	_, err = recoveryFile.Write(privateData)
	clear(privateData)
	must(err)
	must(recoveryFile.Sync())
	must(recoveryFile.Close())
	t.Log("Private recovery file created; removed only after verified final reset")

	expectAuth := func(err error, retries int) {
		t.Helper()
		var auth ykpiv.AuthErr
		if !errors.As(err, &auth) || auth.Retries != retries {
			t.Fatalf("expected one failed attempt with %d retries left, got %v", retries, err)
		}
	}
	must(m.ChangeCode(ctx, "pin", ykpiv.DefaultPIN, pin1))
	expectAuth(m.ChangeCode(ctx, "pin", ykpiv.DefaultPIN, pin2), 2)
	if got := security(); got.PINDefault || got.PINRetries != 2 {
		t.Fatal("old PIN rejection did not match metadata")
	}
	must(m.ChangeCode(ctx, "pin", pin1, pin2))
	if got := security(); got.PINDefault || got.PINRetries != 3 {
		t.Fatal("new PIN did not restore retry count")
	}
	record("PIN change, old PIN rejection, and correct PIN retry restoration", security())
	must(m.ChangeCode(ctx, "puk", ykpiv.DefaultPUK, puk1))
	expectAuth(m.ChangeCode(ctx, "puk", ykpiv.DefaultPUK, puk2), 2)
	if got := security(); got.PUKDefault || got.PUKRetries != 2 {
		t.Fatal("old PUK rejection did not match metadata")
	}
	must(m.ChangeCode(ctx, "puk", puk1, puk2))
	if got := security(); got.PUKDefault || got.PUKRetries != 3 {
		t.Fatal("new PUK did not restore retry count")
	}
	record("PUK change, old PUK rejection, and correct PUK retry restoration", security())

	managementPolicy := func() byte {
		t.Helper()
		var value byte
		must(m.withProtocol(ctx, func(p protocol) error {
			meta, e := p.metadata(0x9b)
			if e != nil {
				return e
			}
			if len(meta[2]) != 2 {
				return errors.New("missing management policy")
			}
			value = meta[2][1]
			return nil
		}))
		return value
	}
	initialTouch := managementPolicy()
	must(m.ChangeManagementKey(ctx, ykpiv.DefaultManagementKey, key1))
	if got := security(); got.ManagementKeyDefault || got.ManagementAlgorithm != "AES-256" {
		t.Fatal("management key not changed to AES-256")
	}
	if managementPolicy() != initialTouch {
		t.Fatal("management touch policy changed")
	}
	// Authentication in new transactions prevents a previous authenticated session
	// from making these negative checks pass accidentally.
	must(m.withProtocol(ctx, func(p protocol) error {
		if e := p.authenticate(ykpiv.DefaultManagementKey); e == nil {
			return errors.New("old management key accepted")
		}
		return nil
	}))
	wrongKey := append([]byte(nil), key1...)
	wrongKey[0] ^= 1
	must(m.withProtocol(ctx, func(p protocol) error {
		if e := p.authenticate(wrongKey); e == nil {
			return errors.New("wrong AES key accepted")
		}
		return nil
	}))
	clear(wrongKey)
	record("AES-256 management rotation, old/wrong key rejection, original touch policy preserved", security())
	if !original.Occupied {
		created, e := m.GenerateKey(ctx, "82", key1, GenerateOptions{})
		must(e)
		original = *created
	}
	// Give the source a certificate so rotation proves preservation of both
	// objects even when qualification starts on a factory-empty device.
	if original.CertificatePEM == "" {
		block, _ := pem.Decode([]byte(original.PublicKeyPEM))
		if block == nil {
			t.Fatal("source public PEM missing")
		}
		public, e := x509.ParsePKIXPublicKey(block.Bytes)
		must(e)
		issuer, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		must(e)
		template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "keyman-qualification-source"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		cert, e := x509.CreateCertificate(rand.Reader, template, template, public, issuer)
		must(e)
		must(m.ImportCertificate(ctx, "82", original.Fingerprint, key1, cert))
	}
	sourceBefore := find(inspect(), "82")
	successor, err := m.Rotate(ctx, "82", sourceBefore.Fingerprint, "83", key1)
	must(err)
	afterRotation := find(inspect(), "82")
	if afterRotation.Fingerprint != sourceBefore.Fingerprint || afterRotation.CertificateFingerprint != sourceBefore.CertificateFingerprint || successor.Fingerprint == sourceBefore.Fingerprint {
		t.Fatal("rotation changed source identity")
	}
	record("Rotation generated a distinct successor and preserved source key/certificate", map[string]any{"source": sourceBefore, "successor": successor})

	sign := func(id, fp, pin string) {
		t.Helper()
		t.Logf("TOUCH REQUIRED: signing with slot %s", id)
		signer, e := m.Signer(ctx, id, fp, pin)
		must(e)
		digest := sha512.Sum384([]byte("Keyman destructive hardware qualification " + id))
		sig, e := signer.Sign(rand.Reader, digest[:], crypto.SHA384)
		must(e)
		pub, ok := signer.Public().(*ecdsa.PublicKey)
		if !ok || !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatal("signature verification failed")
		}
		digest[0] ^= 1
		if ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatal("tampering accepted")
		}
	}
	sign("82", sourceBefore.Fingerprint, pin2)
	sign("83", successor.Fingerprint, pin2)
	record("Both original and successor keys sign with the changed PIN; tampering rejected", nil)
	proof, err := m.Attest(ctx, "83", successor.Fingerprint)
	must(err)
	if !proof.Verified {
		t.Fatal("successor attestation failed")
	}
	record("Successor on-device generation attestation verified", proof)

	// Test-only software key fixture, deliberately imported and discarded. Its
	// private bytes are never included in the public report or recovery file.
	importedKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	der, err := x509.MarshalPKCS8PrivateKey(importedKey)
	must(err)
	defer clear(der)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(keyPEM)
	imported, err := m.ImportPrivateKey(ctx, "84", key1, keyPEM, true)
	must(err)
	expected, _, err := publicEncoding(&importedKey.PublicKey)
	must(err)
	if imported.Fingerprint != expected || imported.Origin != "imported" || imported.PINPolicy != "always" || imported.TouchPolicy != "always" {
		t.Fatal("private-key import readback mismatch")
	}
	sign("84", imported.Fingerprint, pin2)
	if _, err = m.Attest(ctx, "84", imported.Fingerprint); err == nil {
		t.Fatal("imported key wrongly accepted for generation attestation")
	}
	record("P-384 private-key import, policy/fingerprint readback, signing, attestation rejection", imported)

	// Deliberately exhaust exactly the observed PIN retry count. This bounded
	// blocking sequence exists ONLY in the destructive qualification test.
	retries := security().PINRetries
	if retries != 3 {
		t.Fatal("expected three attempts before PIN block test")
	}
	for left := retries - 1; left >= 0; left-- {
		expectAuth(m.ChangeCode(ctx, "pin", ykpiv.DefaultPIN, pin2), left)
		if security().PINRetries != left {
			t.Fatal("PIN retry count disagrees with failed attempt")
		}
	}
	expectAuth(m.ChangeCode(ctx, "pin", pin2, recoveredPIN), 0)
	record("PIN deliberately blocked; even correct PIN rejected while blocked", security())
	must(m.ChangeCode(ctx, "unblock", puk2, recoveredPIN))
	if got := security(); got.PINRetries != 3 || got.PUKRetries != 3 || got.PINDefault {
		t.Fatal("PIN unblock state invalid")
	}
	sign("83", successor.Fingerprint, recoveredPIN)
	record("PUK recovery restored PIN retries and working hardware signing", security())

	// Exercise authenticated certificate writes using the new AES management key.
	issuer, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	csrSigner, err := m.Signer(ctx, "83", successor.Fingerprint, recoveredPIN)
	must(err)
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "keyman-qualification"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, csrSigner.Public(), issuer)
	must(err)
	must(m.ImportCertificate(ctx, "83", successor.Fingerprint, key1, cert))
	certificate := find(inspect(), "83")
	if !certificate.CertificateMatches {
		t.Fatal("certificate not matched")
	}
	must(m.DeleteCertificate(ctx, "83", certificate.CertificateFingerprint, key1))
	noCertificate := find(inspect(), "83")
	if noCertificate.CertificatePEM != "" || noCertificate.Fingerprint != successor.Fingerprint {
		t.Fatal("certificate removal affected key or failed")
	}
	must(m.ImportCertificate(ctx, "83", successor.Fingerprint, key1, cert))
	record("AES-authenticated certificate import, removal, renewal, and key preservation", find(inspect(), "83"))

	// Enable management touch as an explicit test fixture, then prove production
	// rotation preserves it. This setup uses the documented SET MANAGEMENT KEY.
	must(m.withProtocol(ctx, func(p protocol) error {
		if e := p.authenticate(key1); e != nil {
			return e
		}
		payload := append([]byte{12, 0x9b, 32}, key1...)
		defer clear(payload)
		_, e := p.command(0xff, 0xff, 0xfe, payload)
		return e
	}))
	if managementPolicy() != 2 {
		t.Fatal("management touch fixture failed")
	}
	t.Log("TOUCH REQUIRED: rotating a touch-protected management key")
	must(m.ChangeManagementKey(ctx, key1, key2))
	if managementPolicy() != 2 {
		t.Fatal("management rotation removed touch requirement")
	}
	record("AES-256 to AES-256 rotation preserved management touch-always policy", security())
	t.Log("TOUCH REQUIRED: certificate write using the new touch-protected management key")
	must(m.ImportCertificate(ctx, "83", successor.Fingerprint, key2, cert))
	record("New touch-protected management key authenticated a certificate write", nil)

	// On older hardware this MUST reject before transmitting a deletion command.
	// A 5.7+ run qualifies the actual command, source independence, and orphan cert.
	if before.Capabilities.DeleteKey {
		t.Log("TOUCH REQUIRED: deleting successor private key")
		must(m.DeleteKey(ctx, "83", successor.Fingerprint, "DELETE "+serialText+" 83", key2))
		after := inspect()
		deleted := find(after, "83")
		if deleted.Fingerprint != "" || deleted.CertificateFingerprint != certificate.CertificateFingerprint || find(after, "82").Fingerprint != sourceBefore.Fingerprint || find(after, "84").Fingerprint != imported.Fingerprint {
			t.Fatal("key deletion affected wrong objects")
		}
		record("Individual private-key deletion preserved its certificate and unrelated keys", deleted)
	} else {
		err = m.DeleteKey(ctx, "83", successor.Fingerprint, "DELETE "+serialText+" 83", key2)
		if err == nil || find(inspect(), "83").Fingerprint != successor.Fingerprint {
			t.Fatal("unsupported deletion was not safely rejected")
		}
		record("Firmware gate rejected unsupported individual private-key deletion", nil)
	}
	preReset := inspect()
	for _, s := range before.Slots {
		if s.Slot != "82" && s.Slot != "83" && s.Slot != "84" {
			current := find(preReset, s.Slot)
			if current.Fingerprint != s.Fingerprint || current.CertificateFingerprint != s.CertificateFingerprint {
				t.Fatal("unrelated slot changed before authorized reset")
			}
		}
	}
	if err = m.Reset(ctx, before.Snapshot, "RESET "+serialText); !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("stale reset snapshot accepted: %v", err)
	}
	record("Unrelated slots preserved; stale reset snapshot rejected", nil)
	t.Log("Resetting all PIV user data using the current inventory snapshot")
	must(m.Reset(ctx, preReset.Snapshot, "RESET "+serialText))
	final := inspect()
	for _, s := range final.Slots {
		if s.Occupied {
			t.Fatal("slot occupied after reset")
		}
	}
	finalSecurity := security()
	if !finalSecurity.PINDefault || !finalSecurity.PUKDefault || !finalSecurity.ManagementKeyDefault || finalSecurity.PINRetries != 3 || finalSecurity.PUKRetries != 3 {
		t.Fatal("reset did not restore factory security state")
	}
	// Verify actual factory authentication as well as metadata, without retaining
	// authenticated sessions or creating new keys after the reset.
	must(m.ChangeCode(ctx, "pin", ykpiv.DefaultPIN, ykpiv.DefaultPIN))
	must(m.ChangeCode(ctx, "puk", ykpiv.DefaultPUK, ykpiv.DefaultPUK))
	must(m.withProtocol(ctx, func(p protocol) error { return p.authenticate(ykpiv.DefaultManagementKey) }))
	record("Full PIV reset erased all keys/certificates and restored working factory credentials", finalSecurity)
	must(m.Close())
	m, err = Open(ctx, uint32(serial))
	must(err)
	reopened := inspect()
	reopenedSecurity := security()
	if reopened.Snapshot != final.Snapshot || *reopenedSecurity != *finalSecurity {
		t.Fatal("reset state changed after connection reopen")
	}
	// Historical local names must not attach to empty slots after a reset.
	must((Catalog{Path: DefaultCatalogPath()}).Apply(ctx, reopened))
	for _, s := range reopened.Slots {
		if s.Name != "" {
			t.Fatal("stale catalog name attached after reset")
		}
	}
	record("Fresh connection verified reset state and no stale local names", nil)
	report.Final, report.FinalSecurity = reopened, reopenedSecurity
	now := time.Now().UTC()
	report.Completed = &now
	report.Passed = true
	writeReport()
	must(os.Remove(recoveryPath))
	t.Log("Qualification complete: device left with empty PIV slots and factory PIV credentials")
}
