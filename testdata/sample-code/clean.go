package sample

import (
	"crypto/sha256"
	"database/sql"
)

// Documentation comment mentioning eval( and InsecureSkipVerify: true should not match.
func safeQuery(db *sql.DB, id string) error {
	_ = sha256.Sum256([]byte(id))
	_, err := db.Query("SELECT id FROM users WHERE id = $1", id)
	return err
}
