package main

import (
	"database/sql"
	"fmt"
	"net/http"
)

func lookup(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	query := fmt.Sprintf("SELECT name FROM items WHERE id = %s", id)
	rows, _ := db.Query(query)
	defer rows.Close()
}
