package piv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	ykpiv "github.com/go-piv/piv-go/v2/piv"
)

type lifecycleCard struct {
	*fakeCard
	slots   map[uint32]*fakeCard
	calls   int
	failure error
}

func (c *lifecycleCard) at(s ykpiv.Slot) *fakeCard {
	f := c.slots[s.Key]
	if f == nil {
		f = &fakeCard{}
		c.slots[s.Key] = f
	}
	return f
}
func (c *lifecycleCard) KeyInfo(s ykpiv.Slot) (ykpiv.KeyInfo, error) { return c.at(s).KeyInfo(s) }
func (c *lifecycleCard) Certificate(s ykpiv.Slot) (*x509.Certificate, error) {
	return c.at(s).Certificate(s)
}
func (c *lifecycleCard) GenerateKey(k []byte, s ykpiv.Slot, p ykpiv.Key) (crypto.PublicKey, error) {
	c.calls++
	return c.at(s).GenerateKey(k, s, p)
}
func (c *lifecycleCard) SetPrivateKeyInsecure(_ []byte, s ykpiv.Slot, key crypto.PrivateKey, _ ykpiv.Key) error {
	c.calls++
	c.at(s).key = key.(*ecdsa.PrivateKey)
	return c.failure
}
func (c *lifecycleCard) SetPIN(string, string) error           { c.calls++; return c.failure }
func (c *lifecycleCard) SetPUK(string, string) error           { c.calls++; return c.failure }
func (c *lifecycleCard) Unblock(string, string) error          { c.calls++; return c.failure }
func (c *lifecycleCard) SetManagementKey([]byte, []byte) error { c.calls++; return c.failure }
func (c *lifecycleCard) Reset() error {
	c.calls++
	if c.failure == nil {
		c.slots = map[uint32]*fakeCard{}
	}
	return c.failure
}
func adminFixture(t *testing.T) (*Manager, *lifecycleCard, string) {
	m, base, fp := fixture(t)
	c := &lifecycleCard{fakeCard: base, slots: map[uint32]*fakeCard{0x9c: base}}
	m.card = c
	m.device = Device{Serial: 123, Firmware: "5.4.3"}
	return m, c, fp
}

func TestRotationPreservesSourceAndRefusesOccupiedDestination(t *testing.T) {
	m, c, fp := adminFixture(t)
	ctx := context.Background()
	source := c.at(ykpiv.SlotSignature).key
	out, err := m.Rotate(ctx, "9c", fp, "82", make([]byte, 24))
	if err != nil {
		t.Fatal(err)
	}
	if out.Fingerprint == fp || c.at(ykpiv.SlotSignature).key != source {
		t.Fatal("source replaced or successor not new")
	}
	for _, tt := range []struct{ source, fp, destination string }{{"9c", fp, "82"}, {"9c", "stale", "83"}, {"9c", fp, "9c"}} {
		if _, err = m.Rotate(ctx, tt.source, tt.fp, tt.destination, make([]byte, 24)); err == nil {
			t.Fatal("unsafe rotation accepted")
		}
	}
	if c.calls != 1 {
		t.Fatal("unexpected write")
	}
}
func TestCredentialValidationAndNoRetry(t *testing.T) {
	for _, action := range []string{"pin", "puk", "unblock"} {
		t.Run(action, func(t *testing.T) {
			m, c, _ := adminFixture(t)
			for _, next := range []string{"", "123", "123456789", "abcdef"} {
				if m.ChangeCode(context.Background(), action, "123456", next) == nil {
					t.Fatal("bad code accepted")
				}
			}
			if c.calls != 0 {
				t.Fatal("validation consumed authentication attempt")
			}
			c.failure = ykpiv.AuthErr{Retries: 2}
			err := m.ChangeCode(context.Background(), action, "123456", "654321")
			var auth ykpiv.AuthErr
			if !errors.As(err, &auth) || auth.Retries != 2 || c.calls != 1 {
				t.Fatalf("authentication retry or lost error: %v", err)
			}
		})
	}
	m, c, _ := adminFixture(t)
	if err := m.ChangeManagementKey(context.Background(), make([]byte, 24), make([]byte, 16)); err == nil {
		t.Fatal("weak new management key accepted")
	}
	m.device.Firmware = "5.3.0"
	if err := m.ChangeManagementKey(context.Background(), make([]byte, 24), make([]byte, 32)); err == nil {
		t.Fatal("unsupported AES accepted")
	}
	if c.calls != 0 {
		t.Fatal("unsupported management change wrote hardware")
	}
}
func TestResetRequiresConfirmationAndFreshSnapshot(t *testing.T) {
	m, c, _ := adminFixture(t)
	ctx := context.Background()
	before, err := m.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{before.Snapshot, "RESET 999"}, {"stale", "RESET 123"}, {"", "RESET 123"}} {
		if m.Reset(ctx, pair[0], pair[1]) == nil {
			t.Fatal("unsafe reset accepted")
		}
	}
	if c.calls != 0 {
		t.Fatal("unsafe reset reached card")
	}
	c.at(ykpiv.SlotAuthentication).cert = certificateFor(t, c.fakeCard.key)
	if m.Reset(ctx, before.Snapshot, "RESET 123") == nil {
		t.Fatal("certificate mutation did not invalidate reset")
	}
	current, err := m.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Reset(ctx, current.Snapshot, "RESET 123"); err != nil {
		t.Fatal(err)
	}
	if c.calls != 1 {
		t.Fatal("reset not called once")
	}
}
func TestPrivateImportAcknowledgementAndOccupancy(t *testing.T) {
	m, c, fp := adminFixture(t)
	der, err := x509.MarshalPKCS8PrivateKey(c.fakeCard.key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	ctx := context.Background()
	if _, err = m.ImportPrivateKey(ctx, "82", make([]byte, 24), data, false); err == nil {
		t.Fatal("unacknowledged import")
	}
	if _, err = m.ImportPrivateKey(ctx, "9c", make([]byte, 24), data, true); !errors.Is(err, ErrOccupied) {
		t.Fatal("occupied import")
	}
	if c.calls != 0 {
		t.Fatal("unsafe import reached card")
	}
	imported, err := m.ImportPrivateKey(ctx, "82", make([]byte, 24), data, true)
	if err != nil {
		t.Fatal(err)
	}
	if imported.Fingerprint != fp || c.calls != 1 {
		t.Fatal("import mismatch")
	}
}
func TestNamesStayBoundToHardwareIdentityAndHistory(t *testing.T) {
	m, _, fp := adminFixture(t)
	ctx := context.Background()
	catalog := Catalog{Path: filepath.Join(t.TempDir(), "state", "piv.json")}
	if err := m.NameKey(ctx, catalog, "9c", fp, "production"); err != nil {
		t.Fatal(err)
	}
	in, err := m.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = catalog.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	if in.Slots[1].Name != "production" {
		t.Fatal("name lost")
	}
	in.Slots[1].Fingerprint = "changed"
	in.Slots[1].Name = ""
	if err = catalog.Apply(ctx, in); err != nil {
		t.Fatal(err)
	}
	if in.Slots[1].Name != "" {
		t.Fatal("stale name transferred")
	}
	var wg sync.WaitGroup
	for _, slot := range []string{"82", "83", "84"} {
		wg.Add(1)
		go func(slot string) {
			defer wg.Done()
			if e := catalog.Save(ctx, KeyRecord{Serial: 123, Slot: slot, Fingerprint: fp, Name: slot, Predecessor: fp}); e != nil {
				t.Error(e)
			}
		}(slot)
	}
	wg.Wait()
	records, err := catalog.Records(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 4 {
		t.Fatal("concurrent update lost")
	}
	stat, err := os.Stat(catalog.Path)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0600 {
		t.Fatal("catalog permissions")
	}
	if err = os.WriteFile(catalog.Path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = catalog.Save(ctx, KeyRecord{Serial: 123, Slot: "9c", Fingerprint: fp}); err == nil {
		t.Fatal("corrupt catalog overwritten")
	}
	data, _ := os.ReadFile(catalog.Path)
	if string(data) != "broken" {
		t.Fatal("corrupt catalog changed")
	}
}

type interruptedGeneration struct{ *fakeCard }

func (c interruptedGeneration) GenerateKey(key []byte, slot ykpiv.Slot, policy ykpiv.Key) (crypto.PublicKey, error) {
	_, err := c.fakeCard.GenerateKey(key, slot, policy)
	if err != nil {
		return nil, err
	}
	return nil, errors.New("connection interrupted after hardware write")
}
func TestUncertainGenerationCannotOverwriteOnRetry(t *testing.T) {
	base := &fakeCard{}
	m := &Manager{card: interruptedGeneration{base}}
	if _, err := m.GenerateKey(context.Background(), "82", make([]byte, 24), GenerateOptions{}); err == nil {
		t.Fatal("interrupted write reported success")
	}
	if base.key == nil {
		t.Fatal("test must simulate committed hardware write")
	}
	original := base.key
	if _, err := m.GenerateKey(context.Background(), "82", make([]byte, 24), GenerateOptions{}); !errors.Is(err, ErrOccupied) {
		t.Fatal("uncertain generation retried over occupied slot")
	}
	if base.generateCalls != 1 || base.key != original {
		t.Fatal("generated key overwritten")
	}
}
