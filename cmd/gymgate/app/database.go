package app

import (
	"database/sql"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// OpenDatabase opens (creating if needed) the SQLite database that stores each
// user's inside/outside state, and ensures the schema exists.
func OpenDatabase(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}

	// This app is the only writer and events are infrequent, so a single
	// connection keeps SQLite happy on Windows and avoids "database is locked".
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS users (
			id         TEXT PRIMARY KEY,
			inside     INTEGER NOT NULL DEFAULT 0,
			last_event TEXT
		)
	`); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	return db, nil
}

// getUserState reports whether the user is currently inside. A user we've never
// seen is treated as outside, so their first-ever event becomes an ENTER.
func getUserState(db *sql.DB, id string) bool {
	var inside bool

	err := db.QueryRow("SELECT inside FROM users WHERE id = ?", id).Scan(&inside)
	if err == sql.ErrNoRows {
		return false
	}
	if err != nil {
		fmt.Println("DB read failed for", id, "->", err)
		return false
	}

	return inside
}

// setUserState persists the user's new inside/outside state and stamps the
// time of the event.
func setUserState(db *sql.DB, id string, inside bool) {
	_, err := db.Exec(`
		INSERT INTO users (id, inside, last_event)
		VALUES (?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			inside     = excluded.inside,
			last_event = excluded.last_event
	`, id, inside, time.Now().Format("2006-01-02 15:04:05"))

	if err != nil {
		fmt.Println("DB write failed for", id, "->", err)
	}
}

// ResetAllUsers marks everybody as outside. Called after midnight because
// attendees may enter but never badge out.
func ResetAllUsers(db *sql.DB) error {
	_, err := db.Exec("UPDATE users SET inside = 0")
	return err
}

// LastEventDate returns the calendar date ("2006-01-02") of the most recent
// recorded event, or "" if no user has one yet. last_event is stored in
// sortable "2006-01-02 15:04:05" form, so MAX() yields the latest timestamp
// and its first 10 characters are that day. Used by the boot-time reset to
// tell whether the stored state predates today.
func LastEventDate(db *sql.DB) (string, error) {
	var last sql.NullString
	if err := db.QueryRow("SELECT MAX(last_event) FROM users").Scan(&last); err != nil {
		return "", err
	}
	if !last.Valid || len(last.String) < 10 {
		return "", nil
	}
	return last.String[:10], nil
}

// DashboardSummary returns the small attendance snapshot used by the local UI.
func DashboardSummary(db *sql.DB) (int, []RecentUser, error) {
	var insideCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE inside = 1").Scan(&insideCount); err != nil {
		return 0, nil, err
	}

	rows, err := db.Query(`
		SELECT id, inside, COALESCE(last_event, '')
		FROM users
		WHERE last_event IS NOT NULL
		ORDER BY last_event DESC
		LIMIT 8
	`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()

	recent := make([]RecentUser, 0, 8)
	for rows.Next() {
		var user RecentUser
		if err := rows.Scan(&user.ID, &user.Inside, &user.LastEvent); err != nil {
			return 0, nil, err
		}
		recent = append(recent, user)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	return insideCount, recent, nil
}

type RecentUser struct {
	ID        string `json:"id"`
	Inside    bool   `json:"inside"`
	LastEvent string `json:"lastEvent"`
}
