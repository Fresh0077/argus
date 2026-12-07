package main

import (
	"net"
	"net/http"
	"os/exec"
)

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if net.ParseIP(host) == nil {
		http.Error(w, "invalid host", http.StatusBadRequest)
		return
	}
	exec.Command("ping", "-c", "1", host).Run()
}
