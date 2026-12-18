// Package env reads service configuration from the environment.
package env

import (
	"fmt"
	"os"
	"strings"
)

func Get(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func Require(key string) string {
	v := os.Getenv(key)
	if v == "" {
		fmt.Fprintf(os.Stderr, "missing %s; did you copy .env.example to .env?\n", key)
		os.Exit(1)
	}
	return v
}

func List(key, def string) []string {
	var out []string
	for _, s := range strings.Split(Get(key, def), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
