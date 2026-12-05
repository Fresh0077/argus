package main

import (
	"errors"
	"os/exec"
)

var allowed = map[string]bool{"uptime": true, "whoami": true}

func run(name string) ([]byte, error) {
	if !allowed[name] {
		return nil, errors.New("denied")
	}
	return exec.Command(name).Output()
}
