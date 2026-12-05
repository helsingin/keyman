package piv

// Service gives CLI and HTTP the same lifecycle, naming and readback behavior.
import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
)

type AdminRequest struct {
	Action                 string `json:"action"`
	Slot                   string `json:"slot"`
	Fingerprint            string `json:"fingerprint"`
	CertificateFingerprint string `json:"certificateFingerprint"`
	Destination            string `json:"destination"`
	Name                   string `json:"name"`
	ManagementKey          string `json:"managementKey"`
	NewManagementKey       string `json:"newManagementKey"`
	CurrentCode            string `json:"currentCode"`
	NewCode                string `json:"newCode"`
	PrivateKeyPEM          string `json:"privateKeyPem"`
	AcknowledgeImport      bool   `json:"acknowledgeImport"`
	Confirmation           string `json:"confirmation"`
	Snapshot               string `json:"snapshot"`
}

type Service struct {
	Manager *Manager
	Catalog Catalog
}

func (s Service) Inspect(ctx context.Context) (*Inventory, error) {
	in, err := s.Manager.Inspect(ctx)
	if err != nil {
		return nil, err
	}
	in.Security, err = s.Manager.Security(ctx)
	if err != nil {
		return nil, err
	}
	if err = s.Catalog.Apply(ctx, in); err != nil {
		return nil, err
	}
	return in, nil
}

func (s Service) Admin(ctx context.Context, r AdminRequest) (any, error) {
	if _, err := normalizeName(r.Name); err != nil {
		return nil, err
	}
	var key []byte
	switch r.Action {
	case "generate", "rotate", "import-key", "delete-key", "delete-certificate", "management-key":
		var err error
		key, err = hex.DecodeString(r.ManagementKey)
		if err != nil {
			return nil, errors.New("piv: management key must be hexadecimal")
		}
		defer clear(key)
		if err = validateManagementKey(key); err != nil {
			return nil, err
		}
	}
	// Verify catalog availability before a new hardware write. A subsequent disk
	// failure is reported as a partial success with the exact key identity.
	switch r.Action {
	case "generate", "rotate", "import-key":
		if _, err := s.Catalog.Records(ctx); err != nil {
			return nil, err
		}
	}
	var created *SlotInfo
	var err error
	switch r.Action {
	case "generate":
		created, err = s.Manager.GenerateKey(ctx, r.Slot, key, GenerateOptions{})
	case "rotate":
		created, err = s.Manager.Rotate(ctx, r.Slot, r.Fingerprint, r.Destination, key)
	case "import-key":
		created, err = s.Manager.ImportPrivateKey(ctx, r.Slot, key, []byte(r.PrivateKeyPEM), r.AcknowledgeImport)
	case "name":
		err = s.Manager.NameKey(ctx, s.Catalog, r.Slot, r.Fingerprint, r.Name)
	case "pin", "puk", "unblock":
		err = s.Manager.ChangeCode(ctx, r.Action, r.CurrentCode, r.NewCode)
	case "management-key":
		var next []byte
		next, err = hex.DecodeString(r.NewManagementKey)
		defer clear(next)
		if err == nil {
			err = s.Manager.ChangeManagementKey(ctx, key, next)
		} else {
			err = errors.New("piv: new management key must be hexadecimal")
		}
	case "delete-key":
		err = s.Manager.DeleteKey(ctx, r.Slot, r.Fingerprint, r.Confirmation, key)
	case "delete-certificate":
		err = s.Manager.DeleteCertificate(ctx, r.Slot, r.CertificateFingerprint, key)
	case "reset":
		err = s.Manager.Reset(ctx, r.Snapshot, r.Confirmation)
	case "attest":
		return s.Manager.Attest(ctx, r.Slot, r.Fingerprint)
	case "history":
		records, e := s.Catalog.Records(ctx)
		if e != nil {
			return nil, e
		}
		filtered := []KeyRecord{}
		for _, record := range records {
			if record.Serial == s.Manager.device.Serial {
				filtered = append(filtered, record)
			}
		}
		return filtered, nil
	default:
		return nil, errors.New("piv: unknown administration action")
	}
	if err != nil {
		return nil, err
	}
	if created != nil {
		predecessor := ""
		if r.Action == "rotate" {
			predecessor = r.Fingerprint
		}
		err = s.Catalog.Save(ctx, KeyRecord{Serial: s.Manager.device.Serial, Slot: created.Slot, Fingerprint: created.Fingerprint, Name: r.Name, Predecessor: predecessor})
		if err != nil {
			return nil, fmt.Errorf("piv: key exists in slot %s with fingerprint %s, but saving its name failed; inspect and name this existing key: %w", created.Slot, created.Fingerprint, err)
		}
		created.Name = r.Name
		return created, nil
	}
	return map[string]string{"status": "completed"}, nil
}
