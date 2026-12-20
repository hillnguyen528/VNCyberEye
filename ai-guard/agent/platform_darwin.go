//go:build darwin

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func defaultPolicyPath() string { return "/Library/Ossec/etc/shared/aiguard-policy.yml" }
func defaultLogPath() string    { return "/Library/Logs/VNCyberEye/aiguard-events.json" }

func homeDirs() []string {
	ents, _ := os.ReadDir("/Users")
	var out []string
	for _, e := range ents {
		if e.IsDir() && e.Name() != "Shared" && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, filepath.Join("/Users", e.Name()))
		}
	}
	return out
}

func npmGlobalDirs() []string {
	return []string{
		"/opt/homebrew/lib/node_modules",
		"/usr/local/lib/node_modules",
		"{home}/.npm-global/lib/node_modules",
		"{home}/.nvm/versions/node/*/lib/node_modules",
		"{home}/.bun/install/global/node_modules",
	}
}

func isElevated() bool { return os.Geteuid() == 0 }

// notifyUser hiển thị thông báo trong phiên GUI của chủ tiến trình (daemon chạy root).
func notifyUser(pi *procInfo, msg string) {
	if pi.UID <= 0 {
		return
	}
	script := `display notification ` + strconv.Quote(msg) + ` with title "CyberEye-aiguard"`
	_ = exec.Command("/bin/launchctl", "asuser", strconv.Itoa(int(pi.UID)),
		"/usr/bin/osascript", "-e", script).Run()
}

// openFiles: gopsutil không hỗ trợ trên macOS → một lần gọi lsof cho mọi PID (-F: định dạng máy đọc).
func openFiles(pids []int32) map[int32][]string {
	out := map[int32][]string{}
	if len(pids) == 0 {
		return out
	}
	ids := make([]string, len(pids))
	for i, p := range pids {
		ids[i] = strconv.Itoa(int(p))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, _ := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-w", "-Fpn", "-p", strings.Join(ids, ",")).Output()
	var cur int32
	for _, l := range strings.Split(string(b), "\n") {
		if len(l) < 2 {
			continue
		}
		switch l[0] {
		case 'p':
			n, _ := strconv.Atoi(l[1:])
			cur = int32(n)
		case 'n':
			if strings.HasPrefix(l[1:], "/") {
				out[cur] = append(out[cur], l[1:])
			}
		}
	}
	return out
}
