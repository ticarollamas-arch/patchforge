package main

import (
	"os/exec"
	"testing"
)

func TestNoise(t *testing.T) { exec.Command("true").Run() }
