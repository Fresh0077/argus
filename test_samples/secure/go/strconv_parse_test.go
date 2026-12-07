package main

import "strconv"

func parseNumber(value string) (int, error) {
	return strconv.Atoi(value)
}
