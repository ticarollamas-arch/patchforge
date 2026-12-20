package main

import (
	"os"
	"os/exec"
)

// FIXTURE: fluxo sintético de teste — NÃO é achado real.
func runUser() error {
	target := os.Args[1]
	cmdline := "ping -c1 " + target
	c := exec.Command("sh", "-c", cmdline)
	return c.Run()
}
