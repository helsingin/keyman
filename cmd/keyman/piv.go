package main

import (
	"context"
	"crypto"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	pivbackend "github.com/helsingin/keyman/piv"
)

func runPIV(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: keyman piv devices|inspect|generate|rotate|csr|sign|import|export|name|history|attest|import-key|delete-certificate|delete-key|pin|puk|unblock|management-key|reset [flags]")
	}
	command := args[0]
	fs := flag.NewFlagSet("piv "+command, flag.ContinueOnError)
	serialText := fs.String("serial", "", "exact YubiKey serial number")
	slot := fs.String("slot", "", "PIV slot (9a, 9c, 9d, 9e, 82–95)")
	fingerprint := fs.String("fingerprint", "", "expected SHA-256 public-key fingerprint from inspect")
	pinFile := fs.String("pin-file", "", "file containing PIV PIN (never passed as a command argument)")
	managementFile := fs.String("management-key-file", "", "file containing hexadecimal PIV management key")
	state := fs.String("state", pivbackend.DefaultCatalogPath(), "local PIV key catalog")
	name := fs.String("name", "", "local key name")
	destination := fs.String("destination", "", "empty successor slot for rotation")
	certificateFingerprint := fs.String("certificate-fingerprint", "", "expected certificate SHA-256 from inspect")
	currentFile := fs.String("current-code-file", "", "current PIN or PUK file")
	nextFile := fs.String("new-code-file", "", "new PIN or PUK file")
	nextManagementFile := fs.String("new-management-key-file", "", "new random 32-byte AES-256 management key, hexadecimal file")
	confirmation := fs.String("confirm", "", "typed DELETE <serial> <slot> or RESET <serial>")
	snapshot := fs.String("snapshot", "", "current inventory snapshot for reset")
	acknowledge := fs.Bool("acknowledge-external-key", false, "acknowledge imported private key has existed outside hardware")
	format := fs.String("export", "public-key", "export public-key or certificate PEM")
	input := fs.String("in", "", "certificate file or raw SHA-384 digest file")
	cn := fs.String("cn", "", "CSR common name")
	dns := fs.String("dns", "", "comma-separated CSR DNS names")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	ctx := context.Background()
	if command == "devices" {
		devices, err := pivbackend.Discover(ctx)
		if err != nil {
			return err
		}
		return printPIVJSON(devices)
	}
	switch command {
	case "inspect", "generate", "csr", "sign", "import", "export", "rotate", "name", "history", "attest", "import-key", "delete-certificate", "delete-key", "pin", "puk", "unblock", "management-key", "reset":
	default:
		return fmt.Errorf("unknown PIV command %q", command)
	}
	serial, err := strconv.ParseUint(*serialText, 10, 32)
	if err != nil || serial == 0 {
		return errors.New("-serial is required")
	}
	var pin string
	var managementKey, data []byte
	if command == "csr" || command == "sign" {
		secret, err := readPIVSecret(*pinFile)
		if err != nil {
			return err
		}
		pin = secret
	}
	if command == "generate" || command == "import" || command == "rotate" || command == "import-key" || command == "delete-key" || command == "delete-certificate" || command == "management-key" {
		secret, err := readPIVSecret(*managementFile)
		if err != nil {
			return err
		}
		managementKey, err = hex.DecodeString(secret)
		if err != nil {
			return errors.New("management key must be hexadecimal")
		}
		defer clear(managementKey)
	}
	if command == "sign" || command == "import" || command == "import-key" {
		data, err = os.ReadFile(*input)
		if err != nil {
			return err
		}
	}
	request := pivbackend.AdminRequest{Action: command, Slot: *slot, Fingerprint: *fingerprint, CertificateFingerprint: *certificateFingerprint, Name: *name, Destination: *destination, ManagementKey: hex.EncodeToString(managementKey), PrivateKeyPEM: string(data), AcknowledgeImport: *acknowledge, Confirmation: *confirmation, Snapshot: *snapshot}
	if command == "pin" || command == "puk" || command == "unblock" {
		request.CurrentCode, err = readPIVSecret(*currentFile)
		if err != nil {
			return err
		}
		request.NewCode, err = readPIVSecret(*nextFile)
		if err != nil {
			return err
		}
	}
	if command == "management-key" {
		request.NewManagementKey, err = readPIVSecret(*nextManagementFile)
		if err != nil {
			return err
		}
	}
	defer clear(data)
	m, err := pivbackend.Open(ctx, uint32(serial))
	if err != nil {
		return err
	}
	defer m.Close()
	service := pivbackend.Service{Manager: m, Catalog: pivbackend.Catalog{Path: *state}}
	switch command {
	case "inspect":
		inventory, err := service.Inspect(ctx)
		if err != nil {
			return err
		}
		return printPIVJSON(inventory)
	case "export":
		inventory, err := m.Inspect(ctx)
		if err != nil {
			return err
		}
		for _, item := range inventory.Slots {
			if item.Slot == *slot {
				if *format == "public-key" && item.PublicKeyPEM != "" {
					fmt.Print(item.PublicKeyPEM)
					return nil
				}
				if *format == "certificate" && item.CertificatePEM != "" {
					fmt.Print(item.CertificatePEM)
					return nil
				}
				return errors.New("requested export is unavailable (use public-key or certificate)")
			}
		}
		return errors.New("select a valid slot")
	case "csr":
		fmt.Fprintln(os.Stderr, "Touch the YubiKey when it blinks.")
		var names []string
		for _, name := range strings.Split(*dns, ",") {
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, name)
			}
		}
		csr, err := m.CreateCSR(ctx, *slot, *fingerprint, pin, pkix.Name{CommonName: *cn}, names)
		if err != nil {
			return err
		}
		fmt.Print(csr)
	case "sign":
		signer, err := m.Signer(ctx, *slot, *fingerprint, pin)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Touch the YubiKey when it blinks.")
		sig, err := signer.Sign(nil, data, crypto.SHA384)
		if err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(sig))
	case "import":
		if err := m.ImportCertificate(ctx, *slot, *fingerprint, managementKey, data); err != nil {
			return err
		}
		fmt.Println("Certificate imported.")
	default:
		result, err := service.Admin(ctx, request)
		if err != nil {
			return err
		}
		return printPIVJSON(result)
	}
	return nil
}

func readPIVSecret(path string) (string, error) {
	if path == "" {
		return "", errors.New("credential file is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	defer clear(data)
	value := strings.TrimRight(string(data), "\r\n")
	if value == "" {
		return "", errors.New("credential file is empty")
	}
	return value, nil
}

func printPIVJSON(value any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}
