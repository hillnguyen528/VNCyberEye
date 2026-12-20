//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
)

func defaultPolicyPath() string { return "/var/ossec/etc/shared/aiguard-policy.yml" }
func defaultLogPath() string    { return "/var/log/vncybereye-aiguard/events.json" }

func homeDirs() []string {
	ents, _ := os.ReadDir("/home")
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, filepath.Join("/home", e.Name()))
		}
	}
	if _, err := os.Stat("/root"); err == nil {
		out = append(out, "/root")
	}
	return out
}

func npmGlobalDirs() []string {
	return []string{
		"/usr/lib/node_modules",
		"/usr/local/lib/node_modules",
		"{home}/.npm-global/lib/node_modules",
		"{home}/.nvm/versions/node/*/lib/node_modules",
		"{home}/.local/share/pnpm/global/*/node_modules",
		"{home}/.bun/install/global/node_modules",
	}
}

func isElevated() bool { return os.Geteuid() == 0 }

// notifyUser: công cụ AI CLI chạy trong terminal → wall hiển thị ngay trong các phiên terminal.
func notifyUser(pi *procInfo, msg string) {
	if p, err := exec.LookPath("wall"); err == nil {
		_ = exec.Command(p, msg).Run()
	}
}

func openFiles(pids []int32) map[int32][]string { return openFilesGopsutil(pids) }
