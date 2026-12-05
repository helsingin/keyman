module github.com/helsingin/keyman

// Withdrawn M1 release; token implementation restored to the v0.6.0 baseline.
retract v0.6.1

go 1.25.0

require (
	github.com/ebfe/scard v0.0.0-20241214075232-7af069cabc25
	github.com/gofrs/flock v0.12.1
	github.com/miekg/pkcs11 v1.1.2
)

require golang.org/x/sys v0.43.0 // indirect

require (
	github.com/go-piv/piv-go/v2 v2.6.0
	golang.org/x/crypto v0.50.0 // indirect
)
