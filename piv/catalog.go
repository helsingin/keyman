package piv

// Names live on the host, bound to serial + slot + public-key fingerprint.
// A reset, replacement, or external write cannot silently transfer a name to
// another key. Historical records remain available for rotation review.
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

type KeyRecord struct {
	Serial      uint32    `json:"serial"`
	Slot        string    `json:"slot"`
	Fingerprint string    `json:"fingerprint"`
	Name        string    `json:"name"`
	Predecessor string    `json:"predecessor,omitempty"`
	Updated     time.Time `json:"updated"`
}
type Catalog struct{ Path string }

func DefaultCatalogPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "keyman", "piv.json")
}

func (c Catalog) transact(ctx context.Context, change func(*[]KeyRecord) error) ([]KeyRecord, error) {
	if c.Path == "" {
		return nil, errors.New("piv: local catalog path required")
	}
	if err := os.MkdirAll(filepath.Dir(c.Path), 0700); err != nil {
		return nil, err
	}
	lock := flock.New(c.Path + ".lock")
	locked, err := lock.TryLockContext(ctx, 25*time.Millisecond)
	if err != nil {
		return nil, err
	}
	if !locked {
		return nil, errors.New("piv: catalog busy")
	}
	defer lock.Unlock()
	records := []KeyRecord{}
	data, err := os.ReadFile(c.Path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err = json.Unmarshal(data, &records); err != nil {
			return nil, fmt.Errorf("piv: invalid catalog; file left unchanged: %w", err)
		}
	}
	if change == nil {
		return records, nil
	}
	if err = change(&records); err != nil {
		return nil, err
	}
	data, err = json.MarshalIndent(records, "", "  ")
	if err != nil {
		return nil, err
	}
	temp, err := os.CreateTemp(filepath.Dir(c.Path), ".piv-*.json")
	if err != nil {
		return nil, err
	}
	defer os.Remove(temp.Name())
	if _, err = temp.Write(append(data, '\n')); err != nil {
		_ = temp.Close()
		return nil, err
	}
	if err = temp.Sync(); err != nil {
		_ = temp.Close()
		return nil, err
	}
	if err = temp.Close(); err != nil {
		return nil, err
	}
	if err = os.Rename(temp.Name(), c.Path); err != nil {
		return nil, err
	}
	return records, nil
}
func (c Catalog) Records(ctx context.Context) ([]KeyRecord, error) { return c.transact(ctx, nil) }
func (c Catalog) Apply(ctx context.Context, in *Inventory) error {
	records, err := c.Records(ctx)
	if err != nil {
		return err
	}
	for i := range in.Slots {
		s := &in.Slots[i]
		for _, r := range records {
			if r.Serial == in.Device.Serial && r.Slot == s.Slot && r.Fingerprint == s.Fingerprint && s.Fingerprint != "" {
				s.Name = r.Name
			}
		}
	}
	return nil
}
func (c Catalog) Save(ctx context.Context, record KeyRecord) error {
	var err error
	record.Name, err = normalizeName(record.Name)
	if err != nil {
		return err
	}
	if record.Serial == 0 || len(record.Fingerprint) != 64 {
		return errors.New("piv: record requires serial and key fingerprint")
	}
	if _, err = parseSlot(record.Slot); err != nil {
		return err
	}
	record.Updated = time.Now().UTC()
	_, err = c.transact(ctx, func(records *[]KeyRecord) error {
		for i, r := range *records {
			if r.Serial == record.Serial && r.Slot == record.Slot && r.Fingerprint == record.Fingerprint {
				if record.Predecessor == "" {
					record.Predecessor = r.Predecessor
				}
				(*records)[i] = record
				return nil
			}
		}
		*records = append(*records, record)
		return nil
	})
	return err
}

func (m *Manager) NameKey(ctx context.Context, catalog Catalog, id, expected, name string) error {
	slot, err := parseSlot(id)
	if err != nil {
		return err
	}
	if _, err = normalizeName(name); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.ready(ctx); err != nil {
		return err
	}
	if _, err = m.matchingKey(slot, expected); err != nil {
		return err
	}
	return catalog.Save(ctx, KeyRecord{Serial: m.device.Serial, Slot: id, Fingerprint: expected, Name: name})
}
