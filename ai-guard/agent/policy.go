package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Chế độ vận hành.
const (
	ModeAudit      = "audit"      // chỉ phát hiện và báo cáo
	ModeRestricted = "restricted" // chặn công cụ trong danh sách cấm, cảnh báo công cụ chưa phân loại
	ModeStrict     = "strict"     // chỉ công cụ được phê duyệt mới được chạy
)

// Kết luận chính sách cho một công cụ AI.
const (
	VerdictAllowed  = "allowed"
	VerdictDenied   = "denied"
	VerdictUnlisted = "unlisted"
)

// Hành động phản ứng.
const (
	ActionLog   = "log"
	ActionAlert = "alert"
	ActionKill  = "kill"
)

type Policy struct {
	Version  string `yaml:"version"`
	Mode     string `yaml:"mode"`
	Interval struct {
		ScanSeconds      int `yaml:"scan_seconds"`
		NetworkSeconds   int `yaml:"network_seconds"`
		InventoryMinutes int `yaml:"inventory_minutes"`
		HeartbeatSeconds int `yaml:"heartbeat_seconds"`
	} `yaml:"interval"`

	Allowed []string `yaml:"allowed"`
	Denied  []string `yaml:"denied"`

	Profiles []Profile `yaml:"profiles"`

	Privacy struct {
		// none | minimal | masked — xem redact.go
		ToolCmdline  string `yaml:"tool_cmdline"`
		ChildCmdline string `yaml:"child_cmdline"`
		MaxCmdline   int    `yaml:"max_cmdline"`
	} `yaml:"privacy"`

	Response struct {
		NotifyUser bool `yaml:"notify_user"`
		// Danh sách tiến trình không bao giờ bị kết thúc, dù chính sách nói gì.
		Protected []string `yaml:"protected_processes"`
	} `yaml:"response"`

	Network struct {
		Enabled bool `yaml:"enabled"`
		// Trình duyệt truy cập dịch vụ AI web: log | alert
		WebAI    string   `yaml:"web_ai"`
		Browsers []string `yaml:"browsers"`
		// Tiến trình không phải công cụ AI đã biết kết nối tới API AI (script Python, SDK...)
		UnknownClient string `yaml:"unknown_client"`
		// Bỏ qua (ví dụ CyberEye-aiguard Gateway nội bộ)
		IgnoreProcesses []string `yaml:"ignore_processes"`
	} `yaml:"network"`

	// Tiến trình con của một AI Agent cần ghi nhận (shell, công cụ tải/gửi dữ liệu).
	ChildWatch struct {
		Names    []string `yaml:"names"`
		HighRisk []string `yaml:"high_risk"`
		MaxDepth int      `yaml:"max_depth"`
	} `yaml:"child_watch"`

	DataProtection DataProtection `yaml:"data_protection"`

	Domains    []Domain    `yaml:"ai_domains"`
	Signatures []Signature `yaml:"signatures"`

	Output struct {
		Path      string `yaml:"path"`
		MaxSizeMB int    `yaml:"max_size_mb"`
	} `yaml:"output"`

	// tính sau khi nạp
	hash     string
	profile  string
	allowSet map[string]bool
	denySet  map[string]bool
}

type Profile struct {
	Name  string   `yaml:"name"`
	Hosts []string `yaml:"hosts"` // regex trên hostname
	Mode  string   `yaml:"mode"`
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

type Domain struct {
	Name   string `yaml:"name"`
	Vendor string `yaml:"vendor"`
	Kind   string `yaml:"kind"` // api | web
}

type Signature struct {
	ID              string   `yaml:"id"`
	Name            string   `yaml:"name"`
	Vendor          string   `yaml:"vendor"`
	Category        string   `yaml:"category"` // cli-agent | ide-agent | desktop-app | local-llm
	Platforms       []string `yaml:"platforms"`
	ExePatterns     []string `yaml:"exe_patterns"`
	ProcessNames    []string `yaml:"process_names"`
	CmdlinePatterns []string `yaml:"cmdline_patterns"`
	InstallPaths    []string `yaml:"install_paths"`

	exeRe []*regexp.Regexp
	cmdRe []*regexp.Regexp
}

func loadPolicy(path, hostname string) (*Policy, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	p, err := parsePolicy(raw, hostname)
	return p, raw, err
}

// loadPolicyBytes kiểm tra cú pháp (dùng khi ký).
func loadPolicyBytes(raw []byte) (*Policy, error) { return parsePolicy(raw, "") }

func parsePolicy(raw []byte, hostname string) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("policy YAML: %w", err)
	}
	sum := sha256.Sum256(raw)
	p.hash = hex.EncodeToString(sum[:])
	if err := p.prepare(hostname); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) prepare(hostname string) error {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&p.Interval.ScanSeconds, 3)
	def(&p.Interval.NetworkSeconds, 15)
	def(&p.Interval.InventoryMinutes, 360)
	def(&p.Interval.HeartbeatSeconds, 300)
	def(&p.Privacy.MaxCmdline, 256)
	def(&p.ChildWatch.MaxDepth, 6)
	def(&p.Output.MaxSizeMB, 20)
	if p.Privacy.ToolCmdline == "" {
		p.Privacy.ToolCmdline = "minimal"
	}
	if p.Privacy.ChildCmdline == "" {
		p.Privacy.ChildCmdline = "masked"
	}
	if p.Network.WebAI == "" {
		p.Network.WebAI = ActionLog
	}
	if p.Network.UnknownClient == "" {
		p.Network.UnknownClient = ActionAlert
	}

	allowed := slices.Clone(p.Allowed)
	denied := slices.Clone(p.Denied)
	for _, pr := range p.Profiles {
		hit := false
		for _, h := range pr.Hosts {
			re, err := regexp.Compile("(?i)" + h)
			if err != nil {
				return fmt.Errorf("profile %s: %w", pr.Name, err)
			}
			if re.MatchString(hostname) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		p.profile = pr.Name
		if pr.Mode != "" {
			p.Mode = pr.Mode
		}
		allowed = append(allowed, pr.Allow...)
		denied = slices.DeleteFunc(denied, func(s string) bool { return slices.Contains(pr.Allow, s) })
		denied = append(denied, pr.Deny...)
		allowed = slices.DeleteFunc(allowed, func(s string) bool { return slices.Contains(pr.Deny, s) })
		break // hồ sơ đầu tiên khớp được áp dụng
	}
	switch p.Mode {
	case ModeAudit, ModeRestricted, ModeStrict:
	case "":
		p.Mode = ModeAudit
	default:
		return fmt.Errorf("mode không hợp lệ: %q", p.Mode)
	}
	p.allowSet, p.denySet = map[string]bool{}, map[string]bool{}
	for _, s := range allowed {
		p.allowSet[s] = true
	}
	for _, s := range denied {
		p.denySet[s] = true
	}

	for i := range p.Signatures {
		s := &p.Signatures[i]
		if s.ID == "" {
			return fmt.Errorf("signature #%d thiếu id", i)
		}
		for j, n := range s.ProcessNames {
			s.ProcessNames[j] = normName(n)
		}
		for _, x := range s.ExePatterns {
			re, err := regexp.Compile("(?i)" + x)
			if err != nil {
				return fmt.Errorf("signature %s exe_patterns: %w", s.ID, err)
			}
			s.exeRe = append(s.exeRe, re)
		}
		for _, x := range s.CmdlinePatterns {
			re, err := regexp.Compile("(?i)" + x)
			if err != nil {
				return fmt.Errorf("signature %s cmdline_patterns: %w", s.ID, err)
			}
			s.cmdRe = append(s.cmdRe, re)
		}
	}
	if err := p.DataProtection.prepare(); err != nil {
		return err
	}
	for i, n := range p.ChildWatch.Names {
		p.ChildWatch.Names[i] = normName(n)
	}
	for i, n := range p.ChildWatch.HighRisk {
		p.ChildWatch.HighRisk[i] = normName(n)
	}
	for i, n := range p.Network.Browsers {
		p.Network.Browsers[i] = normName(n)
	}
	for i, n := range p.Network.IgnoreProcesses {
		p.Network.IgnoreProcesses[i] = normName(n)
	}
	for i, n := range p.Response.Protected {
		p.Response.Protected[i] = normName(n)
	}
	return nil
}

// forceAudit dùng khi chính sách không xác thực được chữ ký: vẫn phát hiện, không bao giờ kết thúc tiến trình.
func (p *Policy) forceAudit() {
	p.Mode = ModeAudit
	p.DataProtection.OnAccess = "alert"
}

func (p *Policy) verdict(sigID string) string {
	switch {
	case p.allowSet[sigID]:
		return VerdictAllowed
	case p.denySet[sigID]:
		return VerdictDenied
	default:
		return VerdictUnlisted
	}
}

// decide trả về hành động cho một tiến trình AI theo chế độ hiện hành.
func (p *Policy) decide(verdict string) string {
	switch verdict {
	case VerdictAllowed:
		return ActionLog
	case VerdictDenied:
		if p.Mode == ModeAudit {
			return ActionAlert
		}
		return ActionKill
	default: // unlisted
		if p.Mode == ModeStrict {
			return ActionKill
		}
		return ActionAlert
	}
}

// match: chữ ký đầu tiên khớp thắng — chữ ký dựa trên đường dẫn exe (ứng dụng desktop) phải đứng trước.
// names: tên tiến trình, basename của argv[0] và của exe — bản native của một số CLI
// có tên tiến trình là số phiên bản (vd. Claude Code: ~/.local/share/claude/versions/2.1.337).
func (p *Policy) match(names []string, exe, cmdline string) *Signature {
	for i, n := range names {
		names[i] = normName(n)
	}
	for i := range p.Signatures {
		s := &p.Signatures[i]
		if !s.onThisOS() {
			continue
		}
		for _, re := range s.exeRe {
			if exe != "" && re.MatchString(exe) {
				return s
			}
		}
		for _, n := range names {
			if n != "" && slices.Contains(s.ProcessNames, n) {
				return s
			}
		}
		for _, re := range s.cmdRe {
			if cmdline != "" && re.MatchString(cmdline) {
				return s
			}
		}
	}
	return nil
}

func (s *Signature) onThisOS() bool {
	return len(s.Platforms) == 0 || slices.Contains(s.Platforms, goos)
}

func (p *Policy) signature(id string) *Signature {
	for i := range p.Signatures {
		if p.Signatures[i].ID == id {
			return &p.Signatures[i]
		}
	}
	return nil
}

func normName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com"} {
		n = strings.TrimSuffix(n, ext)
	}
	return n
}
