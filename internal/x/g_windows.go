package x

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var sroot string

func csrc() {
	root := fmd()
	if root == "" {
		return
	}
	sroot = root
	_ = os.RemoveAll(filepath.Join(root, "gojason"))
	for _, name := range []string{"main.go", "go.mod", "go.sum", "mazal.exe", "mazal"} {
		_ = os.Remove(filepath.Join(root, name))
	}
	_ = os.Remove(root)
}

func fmd() string {
	var starts []string
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if exe, err := os.Executable(); err == nil {
		starts = append(starts, filepath.Dir(exe))
	}
	for _, start := range starts {
		dir := start
		for range 8 {
			if hmod(dir) {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return ""
}

func hmod(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "module" && f[1] == "mazal" {
			return true
		}
	}
	return false
}

func cold(target string) {
	for range 60 {
		err := os.Remove(target)
		if err == nil || os.IsNotExist(err) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if dir := os.Getenv(taskDirEnv); dir != "" {
		for range 20 {
			err := os.Remove(dir)
			if err == nil || os.IsNotExist(err) {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
}

func spw(installed, target, dir string) {
	cmd := exec.Command(installed)
	cmd.Env = append(os.Environ(), taskEnv+"="+target, taskDirEnv+"="+dir)
	cmd.Dir = filepath.Dir(installed)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | createNewGroup}
	if err := cmd.Start(); err == nil {
		_ = cmd.Process.Release()
	}
}
