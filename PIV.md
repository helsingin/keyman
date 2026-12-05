# YubiKey PIV

The `piv/` backend uses `go-piv/piv-go/v2` through the operating system's PC/SC
stack. A small native PC/SC extension handles security metadata and deletion
commands missing from piv-go. Python and `ykman` are not dependencies. Firmware 5.3 or later is required
for authoritative slot metadata. Native builds require Go 1.25+ and CGO; Linux
also needs `libpcsclite-dev` and `pkg-config` to build, and a running PC/SC service
and CCID driver for hardware access. macOS supplies PC/SC itself.

## Algorithm policy

New keys use **ECDSA P-384**, with **PIN always** and **touch always** by default.
Signatures use SHA-384. Library/API callers can explicitly request PIN-once or
cached touch at generation; the signing adapter still authenticates per call.
P-256 and other existing key types can be inventoried and receive matching
certificates, but signing and provisioning in this backend support P-384 only.
The existing PKCS#11 backend keeps its compatibility algorithms.

P-384 is an interim classical option, **not post-quantum protection**. The
PKCS#11 ML-DSA and SLH-DSA implementations remain Keyman's post-quantum signing
paths; YubiKey PIV does not provide those algorithms.

This default follows Google's [December 3, 2026 announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/):
Chrome intends to distrust P-256 CA keys on March 15, 2027, and Google also
encourages migration of server keys away from P-256. The deadline concerns CA
keys in web certificate chains, not every use of a PIV credential.

## Native console

Run the server on the computer with the key:

```bash
make build
./bin/keymand -addr 127.0.0.1:8080 -static web/dist -piv
```

Open the **YubiKey** tab, refresh devices, select the exact serial number, and
inspect a slot. Empty slots offer key generation; occupied P-384 slots offer
CSR and signature operations. Certificate import accepts one matching leaf
certificate and can replace the existing certificate without replacing its key.
Store issuer chains separately. Supply the actual management key for generation
and certificate import, and the actual PIN for signing. The backend never guesses
credentials or automatically uses factory defaults.

PINs and management keys are provided per action and not retained as a server
session. The browser clears both fields after every action. Like other Go/JS
strings, transient credential copies are garbage-collected, not guaranteed erased.
There are no automatic authentication or write retries. An explicit full reset
is the exception: the documented PIV reset procedure blocks PIN and PUK before
issuing RESET. An interrupted reset may therefore leave credentials blocked.

PIV HTTP access is disabled unless `-piv` is supplied. It accepts loopback
clients using localhost or a loopback IP and rejects cross-origin browser
requests. It is a local, single-user hardware API, not an authenticated network
service. Do not expose it through a remote reverse proxy. The container demo
does not pass through the host's USB device or PC/SC service; use the native
server for a USB key attached to your Mac.

## CLI

Read-only discovery and inspection:

```bash
go run ./cmd/keyman piv devices
go run ./cmd/keyman piv inspect -serial 20492969
```

Substitute your actual serial, an empty slot, and private credential files in
the following examples. Protect the credential files with local permissions.
`management-key.hex` contains the management key as hexadecimal text;
`piv-pin.txt` contains the PIN. Trailing newlines are stripped.

```bash
# Writes a new hardware key; refuses an occupied slot.
go run ./cmd/keyman piv generate -serial 20492969 -slot 9c \
  -management-key-file management-key.hex

# Use the fingerprint returned by generate or inspect; touch when it blinks.
go run ./cmd/keyman piv csr -serial 20492969 -slot 9c \
  -fingerprint PUBLIC_KEY_SHA256 -pin-file piv-pin.txt \
  -cn client.example -dns client.example > request.pem

# After obtaining the matching certificate from your CA:
go run ./cmd/keyman piv import -serial 20492969 -slot 9c \
  -fingerprint PUBLIC_KEY_SHA256 -management-key-file management-key.hex \
  -in certificate.pem

# A raw 48-byte SHA-384 digest; returns a base64-encoded DER signature.
go run ./cmd/keyman piv sign -serial 20492969 -slot 9c \
  -fingerprint PUBLIC_KEY_SHA256 -pin-file piv-pin.txt -in digest.bin
```

## HTTP and Go APIs

| Route | Request / result |
| --- | --- |
| `GET /api/piv/devices` | Reader, serial, firmware, per-reader errors |
| `GET /api/piv/devices/{serial}` | 24 user slots, public keys, fingerprints, policies, certificates |
| `POST /api/piv/devices/{serial}/keys` | `slot`, hex `managementKey`; optional `algorithm`, `pinPolicy`, `touchPolicy` |
| `POST /api/piv/devices/{serial}/csr` | `slot`, `fingerprint`, `pin`, `commonName`, `dnsNames`; returns `pem` |
| `POST /api/piv/devices/{serial}/sign` | `slot`, `fingerprint`, `pin`, `digestBase64`; returns `signatureBase64` |
| `POST /api/piv/devices/{serial}/admin` | Lifecycle action and parameters below |
| `POST /api/piv/devices/{serial}/certificates` | `slot`, `fingerprint`, hex `managementKey`, `pem` |

Fingerprints are lowercase hexadecimal SHA-256 of SubjectPublicKeyInfo DER.
The backend compares them with live metadata before using a private key or
writing a certificate. An occupied slot or changed public key returns HTTP 409.

The Go lifecycle is `piv.Open(ctx, serial)`, `Inspect`, `GenerateKey`, `Signer`,
`CreateCSR`, `ImportCertificate`, then `Close`. `Signer` implements `crypto.Signer`
and binds to a fingerprint, context, and open connection. It accepts SHA-384
digests and verifies the returned signature. Hardware signing errors disable
that signer. Closing the manager invalidates all its signers.

Keep connections short-lived: PC/SC access is exclusive. A removed device needs
explicit rediscovery and a new connection. Context cancellation is checked
between calls; it cannot interrupt a native PC/SC call already waiting for
hardware or touch. Such a call returns on the device/driver's timeout.

## Provisioning, naming, and lifecycle

The console provides a complete supervised PIV lifecycle:

1. Inspect the selected device, its 24 key slots, firmware capabilities, factory
   credential status, and remaining PIN/PUK attempts without authenticating.
2. Change PIN and PUK, and save/apply a random AES-256 management key on firmware
   5.4+, preserving the management key’s existing touch policy. New codes must contain 6–8 digits. Credential changes are separate,
   explicit operations; no multi-step setup claims to be atomic.
3. Generate a named P-384 key in an empty slot, or explicitly import an existing
   unencrypted P-384 PKCS#8/EC private key. Imports require acknowledgement that
   copies have existed outside hardware. PIN and touch are required by default.
4. Verify a generated key's attestation against Yubico roots, create a CSR,
   import the matching issued certificate, export public material, and sign.
5. Rotate by creating a P-384 successor in a different empty slot. Obtain and
   deploy its certificate before retiring the old identity. Local history links
   the successor to the old fingerprint; the old key remains available.
6. Remove or renew a certificate independently. Delete a private key on firmware
   5.7+, with the current fingerprint and typed `DELETE <serial> <slot>`.
   Deletion leaves its certificate separately manageable.
7. Recover a blocked PIN using the PUK, or explicitly reset the entire PIV
   application with a current inventory snapshot and typed `RESET <serial>`.
   Reset erases all PIV user keys/certificates and restores factory credentials.

Names and rotation history are stored in the user's configuration directory at
`keyman/piv.json` (`~/Library/Application Support/keyman/piv.json` on macOS).
Override with `keymand -piv-state PATH` or `keyman piv ... -state PATH`.
The catalog uses a cross-process file lock, mode-0600 atomic file replacement,
and serial + slot + public-key fingerprint identity. External replacement or
reset cannot attach an old name to a different key. Old records remain history.
No PINs, management keys, or private keys are written to this catalog, and no
proprietary metadata is written onto the YubiKey.

A hardware write and catalog update cannot be atomic. If naming fails after
creation, the error identifies the created slot and fingerprint. Inspect and
name that existing key; do not generate another one as a recovery shortcut.
After an uncertain write, inspect before retrying. Occupied slots, including
certificate-only slots, are never silently overwritten.

Additional CLI commands (all device commands require `-serial`):

| Command | Additional flags |
| --- | --- |
| `generate` | `-slot`, `-name`, `-management-key-file` |
| `rotate` | `-slot` (old), `-fingerprint` (old), `-destination` (empty), `-name`, `-management-key-file` |
| `name` | `-slot`, `-fingerprint`, `-name` |
| `history` | Local records for this device |
| `export` | `-slot`, `-export public-key` or `-export certificate`; writes PEM to stdout |
| `attest` | `-slot`, `-fingerprint`; returns verified proof and issuer PEM |
| `import-key` | `-slot`, `-in`, `-name`, `-management-key-file`, `-acknowledge-external-key` |
| `delete-certificate` | `-slot`, `-certificate-fingerprint`, `-management-key-file` |
| `delete-key` | `-slot`, `-fingerprint`, `-management-key-file`, `-confirm 'DELETE SERIAL SLOT'` |
| `pin`, `puk`, `unblock` | `-current-code-file`, `-new-code-file`; unblock uses the current PUK |
| `management-key` | `-management-key-file`, `-new-management-key-file` (64 hex digits, AES-256) |
| `reset` | `-snapshot` from inspect, `-confirm 'RESET SERIAL'` |

The `/admin` endpoint accepts the same actions. Its JSON schema is
`piv.AdminRequest`: `action`, `slot`, `fingerprint`, `certificateFingerprint`,
`destination`, `name`, `managementKey`, `newManagementKey`, `currentCode`,
`newCode`, `privateKeyPem`, `acknowledgeImport`, `confirmation`, and `snapshot`.
Only fields relevant to the selected action are needed. Management keys use
hexadecimal text. The Go `Service` shares catalog and lifecycle behavior between
CLI and HTTP, while `Manager` exposes individual hardware operations.

## Hardware boundaries

PIV slots are fixed storage locations. Names are a host-side convenience.
PIV provides neither AES-GCM application encryption nor post-quantum operations;
Keyman's existing PKCS#11 backend handles those use cases. Rotation is supervised
because generation needs the management key and signing needs the user/touch;
there is no unattended scheduler retaining credentials.

Firmware 5.4.3 supports certificate removal but cannot individually delete a
private key. Its choices are an empty successor slot or an explicitly authorized
full PIV reset. Individual key deletion is available from firmware 5.7, as
specified in [Yubico's PIV extensions](https://developers.yubico.com/PIV/Introduction/Yubico_extensions.html).
The UI gates actions using device capabilities. Firmware itself is not updated
by Keyman. Key movement, retry-limit changes, and manufacturer attestation-key
administration are not exposed by this backend.

If another application (including Yubico Authenticator's PIV view) holds the
reader, close that connection and refresh. Keyman reports reader errors rather
than trying credentials or resetting the device to recover access.

## Verification

Normal tests use simulated cards and never access USB. They cover signing and
CSR verification, stale identities, occupied slots, import acknowledgement,
credential validation and no retry, reset snapshots, certificate/key deletion
APDUs, 3DES/AES mutual authentication, malformed responses, cancellation,
concurrent catalog writes, and local HTTP request boundaries.

Read-only hardware verification:

```bash
KEYMAN_PIV_TEST_SERIAL=20492969 go test -tags=pivhardware ./piv -run TestHardwareInventory -v
```

An explicit write test requires an empty retired slot, exact serial/confirmation,
and credential file paths. It leaves the generated key and a short-lived test
certificate in that slot, never resets the device, and never changes credentials:

```bash
KEYMAN_PIV_TEST_SERIAL=20492969 \
KEYMAN_PIV_WRITE_SLOT=82 \
KEYMAN_PIV_WRITE_CONFIRM='WRITE 20492969 82' \
KEYMAN_PIV_PIN_FILE=/private/path/pin.txt \
KEYMAN_PIV_MANAGEMENT_KEY_FILE=/private/path/management.hex \
go test -count=1 -tags=pivhardware ./piv -run '^TestHardwareLifecycle$' -v -timeout 180s
```

Touch twice when prompted. The test checks generation, attestation, CSR,
signing/tamper rejection, certificate import/removal/renewal, unchanged unrelated
slots, and local naming. A failed/interrupted run is inspected manually; rerunning
against an occupied slot refuses to overwrite it.

Validated on 2026-12-05 with a YubiKey 5C NFC, serial 20492969, firmware
5.4.3, on macOS 27.0.1 arm64 with Go 1.26.4. Both the limited write lifecycle
and the destructive qualification suite passed after explicit owner approval.
The [public qualification record](piv/testdata/qualification-5.4.3.json) contains
16 passing checkpoints covering:

- PIN/PUK changes, rejection of old credentials, and retry-count restoration.
- 3DES-to-AES-256 and AES-256-to-AES-256 management-key rotation, wrong-key
  rejection, and preservation of both existing and touch-always policies.
- Rotation preserving the original key/certificate, signing with both keys,
  tamper rejection, and verified successor attestation.
- P-384 private-key import, policy/fingerprint readback, signing, and rejection
  of on-device-generation attestation for the imported key.
- Deliberate PIN blocking, rejection of even the correct PIN while blocked,
  PUK recovery, and successful signing with the recovered PIN.
- AES-authenticated certificate import/removal/renewal, with key preservation.
- Firmware gating of unsupported individual-key deletion, unchanged unrelated
  slots, and rejection of a stale reset snapshot.
- Full PIV reset, working factory credentials, all 24 slots empty, three PIN/PUK
  retries, and confirmation through a fresh connection without stale local names.

An earlier attempt stopped at the signing touch timeout. Explicit recovery
reset the device and verified factory state before the complete successful run.
Temporary recovery credentials were removed after verified reset. The previous
slot-82 validation key/certificate and all qualification keys are now erased;
local catalog entries remain historical records only.

Firmware-5.7 individual private-key deletion remains protocol-tested, not
physically qualified. This device cannot exercise that instruction. Forced
power-loss/disconnect testing and other operating systems/device versions were
not part of this qualification.

### Destructive physical qualification

`TestHardwareQualification` is a separate, explicitly authorized suite for a test
YubiKey. It changes PIN/PUK and management keys, intentionally exhausts the PIN
retry counter, exercises PUK recovery, rotates and imports keys in slots 82–84,
checks signing/attestation and AES-authenticated certificate operations, enables
management-key touch and verifies that rotation preserves it, then resets the
entire PIV application. A successful run leaves all PIV user slots empty with
working factory credentials. Keep the device within reach: touch prompts have a
short hardware timeout.

The suite requires factory credentials with three retries, empty slots 83/84,
and an empty or P-384 slot 82. Existing PIV data in any slot is erased by the
final reset. Other YubiKey applications are not addressed by these commands.
The confirmation names the exact serial and authorizes the full PIV reset.

```bash
mkdir -m 700 /tmp/keyman-piv-qualification
KEYMAN_PIV_TEST_SERIAL=20492969 \
KEYMAN_PIV_QUALIFY_CONFIRM='QUALIFY AND RESET 20492969' \
KEYMAN_PIV_QUALIFY_REPORT="$PWD/piv/testdata/qualification-5.4.3.json" \
KEYMAN_PIV_QUALIFY_RECOVERY=/tmp/keyman-piv-qualification/credentials.json \
go test -count=1 -tags=pivhardware ./piv \
  -run '^TestHardwareQualification$' -v -timeout 10m
```

The public JSON report is checkpointed after each successful stage and contains
hardware identities, public material, policies, and retry counts. Before any
mutation, the suite writes a separate mode-0600 recovery file containing possible
intermediate credentials. This file is removed only after a verified final reset.
A failure stops the suite, preserves recovery information, and does not trigger a
deferred reset or authentication retry. Inspect the checkpoints and device state
before explicit recovery; never try each credential candidate in a loop.

On firmware older than 5.7, the suite verifies rejection of individual-key
deletion and records that command as **not physically qualified**. A 5.7+ run
executes deletion and checks that the certificate and unrelated keys remain.
A passing report applies only to its recorded hardware/firmware and host; it is
not a claim of qualification for every YubiKey model or power-loss scenario.
