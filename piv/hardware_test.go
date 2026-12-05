//go:build pivhardware

package piv

import (
	"context"
	"os"
	"strconv"
	"testing"
)

// TestHardwareInventory never authenticates, generates, imports, or resets.
func TestHardwareInventory(t *testing.T) {
	text := os.Getenv("KEYMAN_PIV_TEST_SERIAL")
	if text == "" {
		t.Skip("set KEYMAN_PIV_TEST_SERIAL for read-only hardware inspection")
	}
	serial, err := strconv.ParseUint(text, 10, 32)
	if err != nil || serial == 0 {
		t.Fatal("invalid KEYMAN_PIV_TEST_SERIAL")
	}
	m, err := Open(context.Background(), uint32(serial))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	info, err := m.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Device.Serial != uint32(serial) || len(info.Slots) != 24 || info.DefaultAlgorithm != "ecdsa-p384" {
		t.Fatalf("unexpected inventory: %+v", info)
	}
	security, err := m.Security(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("security: PIN retries=%d, PUK retries=%d, management algorithm=%s", security.PINRetries, security.PUKRetries, security.ManagementAlgorithm)
	t.Logf("inspected device %d, firmware %s, %d slots", info.Device.Serial, info.Device.Firmware, len(info.Slots))
}
