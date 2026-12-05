package main

import "encoding/json"

func parseState(data []byte) (map[string]any, error) {
	var state map[string]any
	err := json.Unmarshal(data, &state)
	return state, err
}
