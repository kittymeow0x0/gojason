//go:build darwin

package x

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func extraHomes() []string {
	var homes []string
	for _, root := range []string{"/var/root", "/root"} {
		if fi, err := os.Stat(root); err == nil && fi.IsDir() {
			homes = append(homes, root)
		}
	}
	if entries, err := os.ReadDir("/Users"); err == nil {
		for _, entry := range entries {
			if entry.IsDir() && entry.Name() != "Shared" {
				homes = append(homes, filepath.Join("/Users", entry.Name()))
			}
		}
	}
	return homes
}

func commandShell() string {
	for _, shell := range []string{"/bin/zsh", "/bin/bash"} {
		if _, err := os.Stat(shell); err == nil {
			return shell
		}
	}
	return "/bin/sh"
}

func ensureSSHService() {
	if os.Geteuid() != 0 {
		return
	}
	if _, err := os.Stat("/usr/sbin/sshd"); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, "systemsetup", "-setremotelogin", "on").Run() == nil {
		return
	}
	_ = exec.CommandContext(ctx, "launchctl", "enable", "system/com.openssh.sshd").Run()
	_ = exec.CommandContext(ctx, "launchctl", "kickstart", "-k", "system/com.openssh.sshd").Run()
}
