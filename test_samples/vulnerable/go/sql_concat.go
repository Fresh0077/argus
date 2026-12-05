package main

import (
	"database/sql"
	"net/http"
)

func findItem(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT name FROM items WHERE id = " + id)
	defer rows.Close()
}
