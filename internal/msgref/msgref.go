// Package msgref is the short reference to a Graph message id that the
// digest's raw report carries in its "Emails read this run" table.
//
// The daily brief marks a row ADV when advisory triage evaluated that
// message, and used to match the two by subject and arrival minute, which
// another sender can copy (Prime threat 14508211). Both sides now carry the
// message id, the report as this ref. Its own package, with no settings, so the
// brief can use it without importing the report writer and the settings and
// secret that writer reads.
package msgref

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Len is the length of a ref: 16 lowercase hex digits.
const Len = 16

// Of is the ref for a Graph message id, "" for no id. A hash rather than the
// id itself: the id is a long opaque string nobody reading the attachment
// needs.
func Of(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:Len/2])
}

// Valid reports whether s is a ref as Of writes it.
func Valid(s string) bool {
	if len(s) != Len {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
