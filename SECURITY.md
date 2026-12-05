# Security Policy

v1.x is the current release line. Release stability applies to the documented
APIs and workflows; hardware qualification is recorded separately for specific
devices, firmware, and host platforms. See [PIV compatibility and qualification](PIV.md#verification)
for the tested YubiKey configuration and remaining limits.

The console and HTTP API are local administration tools. PIV access is opt-in,
restricted to loopback/same-origin requests, and uses credentials per operation.
The demo container uses published demonstration credentials and software tokens;
it is not a production hardware security boundary. Protect real credential files
and qualify the intended device/provider before deploying an integration.

New PIV keys use P-384 with PIN and touch requirements. P-384 is classical
cryptography and does not provide post-quantum protection. Existing PKCS#11
compatibility algorithms remain available; choose algorithms according to the
application's requirements.

Do not file public issues containing:

- real HSM PINs
- production token labels
- private keys
- certificate subject conventions from private systems
- internal service names or network topology

