//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

func defaultPolicyPath() string {
	// Wazuh agent đồng bộ mọi file trong /var/ossec/etc/shared/<nhóm>/ của manager về đây.
	return `C:\Program Files (x86)\ossec-agent\shared\aiguard-policy.yml`
}

func defaultLogPath() string { return `C:\ProgramData\VNCyberEye\aiguard\events.json` }

func homeDirs() []string {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	ents, _ := os.ReadDir(drive + `\Users`)
	var out []string
	for _, e := range ents {
		switch e.Name() {
		case "Public", "Default", "Default User", "All Users":
			continue
		}
		if e.IsDir() {
			out = append(out, filepath.Join(drive+`\Users`, e.Name()))
		}
	}
	return out
}

func npmGlobalDirs() []string {
	return []string{
		"{home}/AppData/Roaming/npm/node_modules",
		"{home}/AppData/Local/pnpm/global/*/node_modules",
		`C:/Program Files/nodejs/node_modules`,
	}
}

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// notifyUser: msg.exe gửi hộp thoại tới phiên của người dùng (chạy được từ tài khoản SYSTEM).
func notifyUser(pi *procInfo, msg string) {
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "msg.exe"), "*", "/TIME:60", msg)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func openFiles(pids []int32) map[int32][]string { return openFilesGopsutil(pids) }
