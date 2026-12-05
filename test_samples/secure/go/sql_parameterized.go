package main

import "database/sql"

func findUser(db *sql.DB, id string) (*sql.Row, error) {
	return db.QueryRow("SELECT name FROM users WHERE id = ?", id), nil
}
