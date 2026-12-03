package model

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint derives a stable identifier from the given parts.
//
// Findings are deduplicated across scans by fingerprint, so the derivation must
// depend only on the finding's identity (never on ordering or timestamps).
func Fingerprint(parts ...string) string {
	hash := sha256.New()
	for _, part := range parts {
		_, _ = hash.Write([]byte(part))
		_, _ = hash.Write([]byte("|"))
	}
	return hex.EncodeToString(hash.Sum(nil)[:16])
}
