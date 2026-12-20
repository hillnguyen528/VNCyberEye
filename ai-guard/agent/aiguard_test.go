package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const policyFile = "../policy/aiguard-policy.yml"

func mustPolicy(t *testing.T, host string) *Policy {
	t.Helper()
	p, _, err := loadPolicy(policyFile, host)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMatchSignatures(t *testing.T) {
	p := mustPolicy(t, "PC-TEST-01")
	cases := []struct {
		name, exe, cmd, want string
	}{
		// Claude Code bản native: tên tiến trình là số phiên bản, argv[0] = claude
		{"2.1.337", "/Users/a/.local/share/claude/versions/2.1.337", "claude", "claude-code"},
		{"node", "/usr/bin/node", "node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js", "claude-code"},
		{"node.exe", `C:\Program Files\nodejs\node.exe`, `"C:\Program Files\nodejs\node.exe" C:\Users\a\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js`, "claude-code"},
		// Claude Desktop phải thắng CLI dù tên tiến trình đều là "Claude"
		{"Claude", "/Applications/Claude.app/Contents/MacOS/Claude", "/Applications/Claude.app/Contents/MacOS/Claude", "claude-desktop"},
		{"claude.exe", `C:\Users\a\AppData\Local\AnthropicClaude\app-0.9.0\claude.exe`, "claude.exe", "claude-desktop"},
		{"codex", "/opt/homebrew/bin/codex", "codex exec fix", "codex-cli"},
		{"node", "/usr/bin/node", "node /home/a/.nvm/versions/node/v22/bin/gemini -p hi", "gemini-cli"},
		{"opencode", "/opt/homebrew/bin/opencode", "opencode --service", "opencode"},
		{"python3", "/usr/bin/python3", "python3 -m aider --model x", "aider"},
		{"ollama", "/usr/local/bin/ollama", "ollama serve", "ollama"},
		{"Cursor Helper (Renderer)", "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Renderer).app/Contents/MacOS/Cursor Helper (Renderer)", "", "cursor"},
		// Không được khớp nhầm
		{"node", "/usr/bin/node", "node server.js", ""},
		{"vim", "/usr/bin/vim", "vim notes-about-claude.txt", ""},
		{"python3", "/usr/bin/python3", "python3 manage.py runserver", ""},
	}
	for _, c := range cases {
		pi := &procInfo{Name: c.name, Exe: c.exe, Argv: strings.Fields(c.cmd)}
		got := ""
		if s := p.match(pi.names(), c.exe, c.cmd); s != nil {
			got = s.ID
		}
		if got != c.want {
			t.Errorf("%s | %s: got %q want %q", c.name, c.cmd, got, c.want)
		}
	}
}

func TestDecideModes(t *testing.T) {
	p := mustPolicy(t, "PC-TEST-01")
	want := map[string]map[string]string{
		ModeAudit:      {VerdictAllowed: ActionLog, VerdictDenied: ActionAlert, VerdictUnlisted: ActionAlert},
		ModeRestricted: {VerdictAllowed: ActionLog, VerdictDenied: ActionKill, VerdictUnlisted: ActionAlert},
		ModeStrict:     {VerdictAllowed: ActionLog, VerdictDenied: ActionKill, VerdictUnlisted: ActionKill},
	}
	for mode, m := range want {
		p.Mode = mode
		for v, a := range m {
			if got := p.decide(v); got != a {
				t.Errorf("mode %s verdict %s: got %s want %s", mode, v, got, a)
			}
		}
	}
}

func TestProfiles(t *testing.T) {
	dev := mustPolicy(t, "PC-DEV-005")
	if dev.profile != "phong-phat-trien" || dev.Mode != ModeAudit || dev.verdict("claude-code") != VerdictAllowed {
		t.Errorf("dev profile: %s %s %s", dev.profile, dev.Mode, dev.verdict("claude-code"))
	}
	if dev.verdict("opencode") != VerdictDenied {
		t.Error("dev: opencode vẫn phải bị cấm")
	}
	srv := mustPolicy(t, "SRV-SSH01")
	if srv.Mode != ModeStrict || srv.decide(srv.verdict("lm-studio")) != ActionLog || srv.decide(srv.verdict("claude-desktop")) != ActionKill {
		t.Errorf("server profile: %s", srv.Mode)
	}
	kt := mustPolicy(t, "kt-pc07")
	if kt.Mode != ModeRestricted {
		t.Errorf("hostname phải khớp không phân biệt hoa thường: %s", kt.Mode)
	}
	other := mustPolicy(t, "LAPTOP-XYZ")
	if other.profile != "" || other.Mode != ModeAudit {
		t.Errorf("mặc định: %q %s", other.profile, other.Mode)
	}
}

func TestRedact(t *testing.T) {
	argv := []string{"claude", "-p", "tóm tắt hợp đồng mật số 12", "--model=opus", "--api-key", "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAA"}
	min := redactCmdline(argv, "minimal", 256)
	if strings.Contains(min, "hợp đồng") || strings.Contains(min, "AAAAAAAA") || strings.Contains(min, "opus") {
		t.Errorf("minimal lộ dữ liệu: %s", min)
	}
	if !strings.HasPrefix(min, "claude -p --model=…") {
		t.Errorf("minimal: %s", min)
	}
	masked := redactCmdline([]string{"curl", "-H", "Authorization: Bearer abc.def.ghi", "https://u:pw@x.io", "OPENAI_API_KEY=sk-proj-BBBBBBBBBBBBBBBBBBBB"}, "masked", 512)
	for _, leak := range []string{"abc.def", ":pw@", "BBBBBBBB"} {
		if strings.Contains(masked, leak) {
			t.Errorf("masked lộ %q: %s", leak, masked)
		}
	}
	if redactCmdline(argv, "none", 256) != "" {
		t.Error("none phải rỗng")
	}
	long := redactCmdline([]string{"bash", "-c", strings.Repeat("ạ", 300)}, "masked", 100)
	if len(long) > 104 || !strings.HasSuffix(long, "…") {
		t.Errorf("cắt độ dài sai: %d", len(long))
	}
}

func TestSignVerify(t *testing.T) {
	dir := t.TempDir()
	raw, _ := os.ReadFile(policyFile)
	pol := filepath.Join(dir, "p.yml")
	os.WriteFile(pol, raw, 0o644)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyFile := filepath.Join(dir, "k.key")
	os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(priv.Seed())), 0o600)
	if err := cmdSign([]string{keyFile, pol}); err != nil {
		t.Fatal(err)
	}
	if err := verifyPolicy(raw, pol+".sig", pub); err != nil {
		t.Fatal("chữ ký hợp lệ bị từ chối:", err)
	}
	if err := verifyPolicy(append(raw, []byte("\nmode: audit\n")...), pol+".sig", pub); err == nil {
		t.Fatal("nội dung bị sửa nhưng vẫn qua")
	}

	// Chính sách bị sửa → agent ép về audit, không kill.
	os.WriteFile(pol, []byte(strings.Replace(string(raw), "mode: audit", "mode: strict", 1)), 0o644)
	g := newGuard(pol, pub, &Output{})
	g.reloadPolicy(true)
	if g.pol == nil || g.pol.Mode != ModeAudit || g.polVerified {
		t.Fatalf("chính sách sai chữ ký phải chạy audit: %+v", g.pol)
	}

	// Wazuh đồng bộ chính sách mới TRƯỚC, chữ ký về SAU: agent không được kẹt ở audit — đổi chữ ký cũng phải nạp lại
	if err := cmdSign([]string{keyFile, pol}); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	os.Chtimes(pol+".sig", later, later)
	g.reloadPolicy(false)
	if !g.polVerified || g.pol.Mode != ModeStrict {
		t.Fatalf("chữ ký mới về sau phải được nhận: verified=%v mode=%s", g.polVerified, g.pol.Mode)
	}
	p0 := g.pol
	g.reloadPolicy(false)
	if g.pol != p0 {
		t.Fatal("không đổi gì thì không nạp lại")
	}
}

func TestExpandPath(t *testing.T) {
	got := expandPath("{home}/.claude", []string{"/home/a", "/home/b"})
	if len(got) != 2 || got[1] != filepath.FromSlash("/home/b/.claude") {
		t.Errorf("%v", got)
	}
	if n := len(expandPath("{npm_global}/@openai/codex", []string{"/home/a"})); n < 2 {
		t.Errorf("npm_global phải mở rộng ra nhiều thư mục, có %d", n)
	}
}
