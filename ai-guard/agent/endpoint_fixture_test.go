package main

// Sinh mẫu sự kiện THẬT của CyberEye-aiguard trên máy trạm (tiến trình AI, lệnh do AI chạy, kết nối, kiểm kê, chính sách,
// sức khoẻ, Data Guard) cho kiểm thử luật Wazuh: tests/detection/fixtures/aiguard_endpoint.jsonl.
// Gọi đúng các hàm ghi sự kiện của agent (onAIProcess, onNetwork, onDataAccess, …) — đổi định dạng mà quên luật thì test này hỏng.
// Cập nhật: UPDATE_FIXTURES=1 go test -run TestWazuhEndpointFixture

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

const endpointFixturePath = "../../tests/detection/fixtures/aiguard_endpoint.jsonl"

func TestWazuhEndpointFixture(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "events.json")
	out, err := newOutput(logPath, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	g := newGuard(policyFile, nil, out)
	g.host = "PC-TEST-01" // hồ sơ mặc định: chế độ audit
	g.reloadPolicy(true)  // → policy loaded
	g.pol.Response.NotifyUser = false
	g.snap = map[int32]*procInfo{}

	sigBy := func(verdict string) *Signature {
		for i := range g.pol.Signatures {
			if g.pol.verdict(g.pol.Signatures[i].ID) == verdict {
				return &g.pol.Signatures[i]
			}
		}
		t.Fatalf("chính sách mẫu không có công cụ %s", verdict)
		return nil
	}
	allowed, denied, unlisted := sigBy(VerdictAllowed), sigBy(VerdictDenied), sigBy(VerdictUnlisted)
	nextPID := int32(40000)
	fake := func(s *Signature, name string) *procInfo { // tiến trình không tồn tại: kết thúc → "gone"
		nextPID++
		pi := &procInfo{PID: nextPID, PPID: 1, Name: name, Exe: "/usr/local/bin/" + name, Argv: []string{name}, User: "an.nguyen", Sig: s}
		g.snap[pi.PID] = pi
		return pi
	}
	real := func(s *Signature) *procInfo { // tiến trình THẬT (sleep) để kết thúc được → "done"
		c := exec.Command("sleep", "60")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
		p, _ := process.NewProcess(int32(c.Process.Pid))
		ct, _ := p.CreateTime()
		pi := &procInfo{PID: int32(c.Process.Pid), PPID: int32(os.Getpid()), Create: ct, Name: "sleep", Exe: "/bin/sleep", Argv: []string{"sleep", "60"}, User: "an.nguyen", Sig: s}
		g.snap[pi.PID] = pi
		return pi
	}
	conn := gnet.ConnectionStat{Raddr: gnet.Addr{IP: "160.79.104.10", Port: 443}}
	dom := Domain{Name: "api.anthropic.com", Vendor: "Anthropic", Kind: "api"}
	secret := filepath.Join(dir, "mat", "KeHoach-2027.docx")

	type step struct {
		tag string
		run func()
	}
	steps := []step{
		{"policy-loaded", func() {}}, // đã ghi ở reloadPolicy
		{"policy-signature-invalid", func() { g.policyEvent("signature_invalid", "abc", errors.New("ed25519: chữ ký sai")) }},
		{"policy-load-error", func() { g.policyEvent("load_error", "", errors.New("yaml: dòng 3")) }},
		{"process-allowed", func() { g.onAIProcess(fake(allowed, "claude")) }},
		{"process-unlisted", func() { g.onAIProcess(fake(unlisted, "tool")) }},
		{"process-denied", func() { g.onAIProcess(fake(denied, "opencode")) }},
		{"process-denied-killed", func() { g.pol.Mode = ModeRestricted; g.onAIProcess(real(denied)); g.pol.Mode = ModeAudit }},
		{"process-unlisted-killed", func() { g.pol.Mode = ModeStrict; g.onAIProcess(real(unlisted)); g.pol.Mode = ModeAudit }},
		{"process-denied-gone", func() { g.pol.Mode = ModeRestricted; g.onAIProcess(fake(denied, "opencode")); g.pol.Mode = ModeAudit }},
		{"child-exec", func() { ai := fake(allowed, "claude"); c := fake(nil, "git"); c.PPID = ai.PID; g.onChildExec(c, ai) }},
		{"child-exec-high", func() {
			ai := fake(allowed, "claude")
			c := fake(nil, g.pol.ChildWatch.HighRisk[0])
			c.PPID = ai.PID
			g.onChildExec(c, ai)
		}},
		{"net-allowed", func() { g.onNetwork(fake(allowed, "claude"), conn, dom) }},
		{"net-browser", func() { g.onNetwork(fake(nil, "chrome"), conn, Domain{Name: "claude.ai", Vendor: "Anthropic", Kind: "web"}) }},
		{"net-unknown-client", func() { g.onNetwork(fake(nil, "python3"), conn, dom) }},
		{"net-denied", func() { g.onNetwork(fake(denied, "opencode"), conn, dom) }},
		{"net-unlisted", func() { g.onNetwork(fake(unlisted, "tool"), conn, dom) }},
		{"inventory-denied", func() {
			p := filepath.Join(dir, "cai-dat", denied.ID)
			os.MkdirAll(p, 0o755)
			sigs := g.pol.Signatures
			only := *denied
			only.Platforms, only.InstallPaths = nil, []string{p}
			g.pol.Signatures = []Signature{only}
			g.inventory()
			g.pol.Signatures = sigs
		}},
		{"inventory-allowed", func() {
			p := filepath.Join(dir, "cai-dat", allowed.ID)
			os.MkdirAll(p, 0o755)
			sigs := g.pol.Signatures
			only := *allowed
			only.Platforms, only.InstallPaths = nil, []string{p}
			g.pol.Signatures = []Signature{only}
			g.inventory()
			g.pol.Signatures = sigs
		}},
		{"health", func() { g.heartbeat() }},
		{"health-stopped", func() { // giống hệt main.go khi nhận tín hiệu dừng
			e := g.base("agent_health")
			e.AIGuard.Message = "CyberEye-aiguard dừng hoạt động"
			e.AIGuard.Risk = "medium"
			out.Write(e)
		}},
		{"data-access-mat", func() {
			g.pol.DataProtection.OnAccess = "alert"
			ai := fake(allowed, "claude")
			g.onDataAccess(ai, ai, "open_file", secret, filepath.Dir(secret), "MẬT")
		}},
		{"data-access-toimat", func() {
			g.pol.DataProtection.OnAccess = "alert"
			ai := fake(allowed, "claude")
			g.onDataAccess(ai, ai, "cmdline", secret, filepath.Dir(secret), "TỐI MẬT")
		}},
		{"data-access-toimat-killed", func() {
			g.pol.DataProtection.OnAccess = "kill_agent"
			ai := real(allowed)
			g.onDataAccess(ai, ai, "cwd", secret, filepath.Dir(secret), "TỐI MẬT")
		}},
		{"data-access-mat-gone", func() {
			g.pol.DataProtection.OnAccess = "kill_agent"
			ai := fake(allowed, "claude")
			g.onDataAccess(ai, ai, "open_file", secret, filepath.Dir(secret), "MẬT")
		}},
		{"classified-inside", func() {
			g.protected.set([]string{normPath(filepath.Dir(secret))}, nil, nil)
			g.onClassified(secret, dataEntry{Size: 100, Level: "TỐI MẬT", Marker: "TỐI MẬT"}, nil)
		}},
		{"classified-outside-mat", func() {
			g.protected.set(nil, nil, nil)
			g.onClassified(filepath.Join(dir, "Downloads", "luong.xlsx"), dataEntry{Size: 100, Level: "MẬT", Marker: "MẬT"}, nil)
		}},
		{"classified-outside-toimat", func() {
			g.onClassified(filepath.Join(dir, "Downloads", "kehoach.docx"), dataEntry{Size: 100, Level: "TỐI MẬT", Marker: "TỐI MẬT"}, nil)
		}},
		{"data-scan", func() {
			g.pol.DataProtection.Enabled = true
			g.pol.DataProtection.Scan.Roots = []string{filepath.Join(dir, "trong")}
			g.dataIdx.path = filepath.Join(dir, "data-index.json")
			os.MkdirAll(filepath.Join(dir, "trong"), 0o755)
			g.scanData()
		}},
	}
	var lines []string
	seen := 0
	for _, s := range steps {
		s.run()
		raw, _ := os.ReadFile(logPath)
		all := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(all) <= seen {
			t.Fatalf("%s không sinh sự kiện", s.tag)
		}
		for i, l := range all[seen:] {
			var m map[string]any
			if err := json.Unmarshal([]byte(l), &m); err != nil {
				t.Fatal(err)
			}
			tag := s.tag
			if i > 0 {
				tag += "-" + m["aiguard"].(map[string]any)["event_type"].(string)
			}
			lines = append(lines, normalizeEndpoint(t, tag, m, dir))
		}
		seen = len(all)
	}
	got := strings.Join(lines, "\n") + "\n"
	if os.Getenv("UPDATE_FIXTURES") == "1" {
		if err := os.WriteFile(endpointFixturePath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(endpointFixturePath)
	if err != nil || string(want) != got {
		t.Fatalf("sự kiện máy trạm đổi so với %s — kiểm tra luật Wazuh rồi chạy: UPDATE_FIXTURES=1 go test -run TestWazuhEndpointFixture\n--- mới:\n%s", endpointFixturePath, got)
	}
}

// normalizeEndpoint: bỏ các giá trị đổi theo lần chạy / theo máy (thời gian, pid, thư mục tạm, hash) để file mẫu ổn định.
func normalizeEndpoint(t *testing.T, tag string, m map[string]any, dir string) string {
	m["timestamp"] = "2026-12-01T09:00:00+07:00"
	ag := m["aiguard"].(map[string]any)
	ag["version"], ag["os"] = "test", "linux"
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, vv := range x {
				switch k {
				case "pid", "uptime_seconds", "processes", "seconds", "detections", "kills", "scan_errors", "sha256", "policy_hash", "hash":
					if _, ok := vv.(string); ok {
						x[k] = "x"
					} else {
						x[k] = 0
					}
				default:
					x[k] = walk(vv)
				}
			}
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
		case string:
			x = strings.ReplaceAll(x, dir, "/home/an.nguyen")
			x = strings.ReplaceAll(x, policyFile, "/etc/cybereye-aiguard/aiguard-policy.yml")
			return x
		}
		return v
	}
	walk(m)
	if h, ok := ag["health"].(map[string]any); ok {
		h["elevated"] = false // chạy test không có quyền quản trị — cố định để mẫu giống nhau trên mọi máy
	}
	b, err := json.Marshal(map[string]any{"tag": tag, "log": m})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
