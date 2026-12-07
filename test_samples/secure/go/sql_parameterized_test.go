package main

import "database/sql"

func findItem(db *sql.DB, id string) (*sql.Row, error) {
	return db.QueryRow("SELECT name FROM items WHERE id = ?", id), nil
}
