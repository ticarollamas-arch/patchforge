package main

import "os/exec"

// FIXTURE: argumentos constantes → deve virar "recusado".
func listDir() error {
	return exec.Command("ls", "-l").Run()
}
