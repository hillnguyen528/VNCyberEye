package main

// cybereye-aiguard protect — sinh cấu hình CHẶN TRƯỚC việc AI đọc vùng dữ liệu mật, cùng nguồn protected_paths với agent:
//   claude    → managed-settings.d/50-cybereye-aiguard.json (Claude Code: luật Read deny + sandbox denyRead)
//   santa     → FileAccessPolicyPlist (macOS, Santa File Access Authorization)
//   fapolicyd → /etc/fapolicyd/rules.d/80-cybereye-aiguard-data.rules (Linux)
// Windows không có cơ chế chặn đọc theo tiến trình sẵn có → dùng "claude" + aiguard (kill_agent) + phân quyền NTFS.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var winDrive = regexp.MustCompile(`^([A-Za-z]):[\\/]`)

type protTarget struct {
	home bool   // tương đối thư mục người dùng ({home}/...)
	rel  string // phần sau {home}/
	abs  string // đường dẫn tuyệt đối (dấu /)
	file bool   // một file cụ thể (tài liệu mật tìm được)
}

func targetsFor(p *Policy, osName string, index *dataIndex) []protTarget {
	var out []protTarget
	for _, raw := range p.DataProtection.ProtectedPaths {
		t := filepath.ToSlash(os.ExpandEnv(raw))
		switch {
		case strings.HasPrefix(t, "//"):
			continue // đường dẫn mạng UNC: chỉ aiguard theo dõi được, không có cú pháp chặn tương ứng
		case strings.HasPrefix(t, "{home}/"):
			out = append(out, protTarget{home: true, rel: strings.TrimPrefix(t, "{home}/")})
		case winDrive.MatchString(t):
			if osName == "windows" {
				out = append(out, protTarget{abs: t})
			}
		case strings.HasPrefix(t, "/"):
			if osName != "windows" && !(osName == "linux" && strings.HasPrefix(t, "/Users/")) && !(osName == "darwin" && strings.HasPrefix(t, "/home/")) {
				out = append(out, protTarget{abs: strings.TrimSuffix(t, "/")})
			}
		}
	}
	if index != nil {
		var files []string
		for f, e := range index.Files {
			if e.Level != "" {
				files = append(files, filepath.ToSlash(f))
			}
		}
		sort.Strings(files)
		if len(files) > 1000 {
			files = files[:1000]
		}
		for _, f := range files {
			out = append(out, protTarget{abs: f, file: true})
		}
	}
	return out
}

func cmdProtect(args []string) error {
	fs := flag.NewFlagSet("protect", flag.ExitOnError)
	policyPath := fs.String("policy", defaultPolicyPath(), "đường dẫn chính sách")
	format := fs.String("format", "claude", "claude | santa | fapolicyd")
	osName := fs.String("os", goos, "hệ điều hành đích: windows | darwin | linux")
	indexPath := fs.String("index", "", "data-index.json của agent: thêm từng tài liệu mật đã tìm thấy")
	bins := fs.String("bin", "", "santa/fapolicyd: danh sách file thực thi AI (phân cách bằng dấu phẩy); rỗng = tự tìm trên máy này")
	noSandbox := fs.Bool("no-sandbox", false, "claude: không bật sandbox (chỉ dùng luật Read deny — dễ bị lách)")
	gateway := fs.String("gateway", "", "claude: địa chỉ CyberEye-aiguard Gateway (vd. https://aigw.example.local:8443) → ép Claude Code gửi qua gateway")
	fs.Parse(args)

	p, _, err := loadPolicy(*policyPath, "")
	if err != nil {
		return err
	}
	var idx *dataIndex
	if *indexPath != "" {
		idx = loadDataIndex(*indexPath)
	}
	ts := targetsFor(p, *osName, idx)
	if len(ts) == 0 {
		return errors.New("data_protection.protected_paths không có đường dẫn nào cho " + *osName)
	}
	switch *format {
	case "claude":
		return protectClaude(ts, *osName, !*noSandbox, *gateway)
	case "santa":
		return protectSanta(ts, splitList(*bins))
	case "fapolicyd":
		return protectFapolicyd(ts, splitList(*bins))
	}
	return errors.New("format không hỗ trợ: " + *format)
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ---- Claude Code managed settings ----
// Read(//abs/**) chặn công cụ Read/Edit và các lệnh Bash nhận diện được (cat, head, sed...);
// sandbox.filesystem.denyRead chặn ở mức hệ điều hành cho mọi lệnh Bash và tiến trình con (macOS/Linux/WSL2).
func protectClaude(ts []protTarget, osName string, sandbox bool, gateway string) error {
	var deny, sandboxDeny []string
	for _, t := range ts {
		var rule, sb string
		switch {
		case t.home:
			rule, sb = "~/"+t.rel, "~/"+t.rel
		case winDrive.MatchString(t.abs):
			m := winDrive.FindStringSubmatch(t.abs)
			rule = "//" + strings.ToLower(m[1]) + "/" + t.abs[3:]
		default:
			rule, sb = "/"+t.abs, t.abs
		}
		if !t.file {
			rule += "/**"
		}
		deny = append(deny, "Read("+rule+")")
		if sb != "" {
			sandboxDeny = append(sandboxDeny, sb)
		}
	}
	cfg := map[string]any{
		"permissions": map[string]any{
			"deny":                         deny,
			"disableBypassPermissionsMode": "disable",
		},
	}
	if gateway != "" {
		// Managed settings có ưu tiên cao nhất; người dùng dùng khoá gateway riêng (ANTHROPIC_API_KEY=vce-…).
		cfg["env"] = map[string]string{"ANTHROPIC_BASE_URL": strings.TrimSuffix(gateway, "/")}
	}
	if sandbox && osName != "windows" && len(sandboxDeny) > 0 {
		cfg["sandbox"] = map[string]any{
			"enabled":    true,
			"filesystem": map[string]any{"denyRead": sandboxDeny},
		}
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	dest := map[string]string{
		"darwin":  "/Library/Application Support/ClaudeCode/managed-settings.d/50-cybereye-aiguard.json",
		"linux":   "/etc/claude-code/managed-settings.d/50-cybereye-aiguard.json",
		"windows": `C:\Program Files\ClaudeCode\managed-settings.d\50-cybereye-aiguard.json`,
	}[osName]
	fmt.Fprintf(os.Stderr, "# Lưu vào: %s (chỉ quản trị viên được ghi)\n", dest)
	fmt.Println(string(b))
	return nil
}

// ---- Santa File Access Authorization (macOS) ----
func protectSanta(ts []protTarget, bins []string) error {
	if len(bins) == 0 {
		bins = discoverAIBinaries("darwin")
	}
	var procs []string
	seen := map[string]bool{}
	for _, b := range bins {
		line := santaProcess(b)
		key, _, _ := strings.Cut(line, "<!--") // cùng TeamID+SigningID qua nhiều phiên bản → một dòng
		if !seen[key] {
			seen[key] = true
			procs = append(procs, line)
		}
	}
	if len(procs) == 0 {
		procs = append(procs, "        <!-- CHƯA CÓ: thêm <dict><key>BinaryPath</key><string>/đường/dẫn/thật</string></dict> hoặc TeamID+SigningID -->")
	}
	var paths []string
	for _, t := range ts {
		path := t.abs
		if t.home {
			path = "/Users/*/" + t.rel
		}
		prefix := "<true/>"
		if t.file {
			prefix = "<false/>"
		}
		paths = append(paths, fmt.Sprintf("        <dict><key>Path</key><string>%s</string><key>IsPrefix</key>%s</dict>", xmlEsc(path), prefix))
	}
	fmt.Printf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- CyberEye-aiguard — Santa FileAccessPolicyPlist: cấm tiến trình AI đọc/ghi vùng dữ liệu mật.
     Cấu hình Santa: FileAccessPolicyPlist = đường dẫn tới file này. Thử với AuditOnly=true trước khi chặn thật.
     Lưu ý Santa: đường dẫn phân biệt hoa thường, phải là đường dẫn thật (không qua symlink), không hỗ trợ **. -->
<plist version="1.0">
<dict>
  <key>Version</key><string>cybereye-aiguard-1</string>
  <key>WatchItems</key>
  <dict>
    <key>CyberEye_aiguard_DataGuard</key>
    <dict>
      <key>Paths</key>
      <array>
%s
      </array>
      <key>Options</key>
      <dict>
        <key>RuleType</key><string>PathsWithDeniedProcesses</string>
        <key>AllowReadAccess</key><false/>
        <key>AuditOnly</key><false/>
        <key>BlockMessage</key><string>CyberEye-aiguard: AI không được truy cập dữ liệu mật</string>
      </dict>
      <key>Processes</key>
      <array>
%s
      </array>
    </dict>
  </dict>
</dict>
</plist>
`, strings.Join(paths, "\n"), strings.Join(procs, "\n"))
	return nil
}

func santaProcess(bin string) string {
	real, err := filepath.EvalSymlinks(bin)
	if err != nil {
		real = bin
	}
	if out, err := exec.Command("codesign", "-dv", "--verbose=2", real).CombinedOutput(); err == nil {
		var team, ident string
		for _, l := range strings.Split(string(out), "\n") {
			if v, ok := strings.CutPrefix(l, "TeamIdentifier="); ok {
				team = v
			}
			if v, ok := strings.CutPrefix(l, "Identifier="); ok {
				ident = v
			}
		}
		if team != "" && team != "not set" && ident != "" {
			return fmt.Sprintf("        <dict><key>TeamID</key><string>%s</string><key>SigningID</key><string>%s</string></dict> <!-- %s -->", xmlEsc(team), xmlEsc(ident), xmlEsc(real))
		}
	}
	return fmt.Sprintf("        <dict><key>BinaryPath</key><string>%s</string></dict>", xmlEsc(real))
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// ---- fapolicyd (Linux) ----
func protectFapolicyd(ts []protTarget, bins []string) error {
	if len(bins) == 0 {
		bins = discoverAIBinaries("linux")
	}
	var dirs, files []string
	for _, t := range ts {
		switch {
		case t.home:
			for _, h := range homeDirsLinux() {
				dirs = append(dirs, h+"/"+strings.TrimSuffix(t.rel, "/"))
			}
		case t.file:
			files = append(files, t.abs)
		default:
			dirs = append(dirs, t.abs)
		}
	}
	fmt.Println("# CyberEye-aiguard — /etc/fapolicyd/rules.d/80-cybereye-aiguard-data.rules")
	fmt.Println("# Cấm tiến trình AI (và trình thông dịch node chạy AI CLI) mở vùng dữ liệu mật.")
	fmt.Println("# Đặt TRƯỚC các rule allow. Nạp: fagenrules --load && systemctl restart fapolicyd. Thử: fapolicyd --debug-deny")
	comms := []string{"node", "claude", "codex", "opencode", "aider", "gemini", "goose", "crush", "cursor-agent", "qwen"}
	for _, d := range dirs {
		for _, c := range comms {
			fmt.Printf("deny_audit perm=open comm=%s : dir=%s/\n", c, d)
		}
		for _, b := range bins {
			fmt.Printf("deny_audit perm=open exe=%s : dir=%s/\n", b, d)
		}
	}
	for _, f := range files {
		for _, c := range comms {
			fmt.Printf("deny_audit perm=open comm=%s : path=%s\n", c, f)
		}
	}
	return nil
}

func homeDirsLinux() []string {
	if goos == "linux" {
		return homeDirs()
	}
	return []string{"/root"} // sinh trên máy khác: bổ sung /home/<user> bằng tay
}

// discoverAIBinaries tìm file thực thi AI CLI bản native trên máy đang chạy lệnh.
func discoverAIBinaries(target string) []string {
	if target != goos {
		return nil
	}
	var out []string
	for _, h := range homeDirs() {
		m, _ := filepath.Glob(filepath.Join(h, ".local/share/claude/versions/*"))
		out = append(out, m...)
	}
	for _, n := range []string{"node", "opencode", "codex", "aider", "gemini", "cursor-agent", "goose", "crush"} {
		if p, err := exec.LookPath(n); err == nil {
			if r, err := filepath.EvalSymlinks(p); err == nil {
				p = r
			}
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
