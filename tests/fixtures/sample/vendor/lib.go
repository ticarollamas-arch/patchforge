package vendor

import "os/exec"

func Danger(x string) { exec.Command(x).Run() }
