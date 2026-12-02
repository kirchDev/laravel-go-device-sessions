package devicesessions

import (
	"strconv"
	"strings"

	"go.laravel.com/str"
)

// bind converts a key as text, such as a cookie's value, into the value a
// query compares the key column with. It reports false for text that can't be
// a key of this type, so a forged or stale cookie finds no row instead of
// making PostgreSQL reject the query for a malformed integer or UUID.
//
// A text key keeps its case: Laravel writes ULIDs in upper case for some
// tables and in lower case for others, such as users with HasUlids, and
// SQLite and PostgreSQL text columns compare case-sensitively, so only the
// stored spelling finds the row.
func (k KeyType) bind(key string) (any, bool) {
	key = strings.TrimSpace(key)
	switch k {
	case KeyUUID:
		return key, isUUID(key)
	case KeyULID:
		return key, isULID(key)
	default:
		id, err := strconv.ParseInt(key, 10, 64)

		return id, err == nil && id > 0
	}
}

// generate returns a new key for a row, or "" for an auto-increment key that
// the database assigns.
func (k KeyType) generate() string {
	switch k {
	case KeyUUID:
		// Time-ordered, so new rows land at the end of the primary key's
		// index rather than at random pages of it.
		return str.UUID7()
	case KeyULID:
		return str.ULID()
	default:
		return ""
	}
}

func isUUID(key string) bool {
	if len(key) != 36 {
		return false
	}
	for i, c := range key {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}

	return true
}

func isULID(key string) bool {
	if len(key) != 26 || key[0] > '7' {
		return false
	}
	for _, c := range strings.ToUpper(key) {
		if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", c) {
			return false
		}
	}

	return true
}
