package main

import "os/exec"

// FIXTURE: origem em parâmetro, fora do recorte → deve virar "inconclusivo".
func doIt(arg string) error {
	c := exec.Command("sh", "-c", arg)
	return c.Run()
}
