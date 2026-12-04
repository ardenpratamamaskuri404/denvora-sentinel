package sample

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"os/exec"
)

func insecureExamples(db *sql.DB, userID string, host string) {
	_ = &tls.Config{InsecureSkipVerify: true}
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", userID))
	_ = exec.Command("sh", "-c", "echo "+host)
	_ = md5.Sum([]byte(userID))
}
