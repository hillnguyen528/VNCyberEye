package main

import (
	"regexp"
	"strings"
)

// Không thu thập prompt, nội dung file hay bí mật. Dòng lệnh được rút gọn theo chế độ:
//   none    — bỏ hẳn
//   minimal — chỉ giữ chương trình, script và tên cờ (bỏ mọi giá trị/tham số tự do → không lộ prompt)
//   masked  — giữ nguyên nhưng che bí mật và cắt độ dài

var secretRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|passw(?:or)?d|pwd|auth)[\w-]*\s*[=:]\s*(?:bearer\s+|basic\s+)?|--(?:api[_-]?key|token|secret|password)\s+)("[^"]*"|'[^']*'|\S+)`),
	regexp.MustCompile(`(?i)(bearer\s+)\S+`),
	regexp.MustCompile(`\b(sk-(?:ant-|proj-)?)[A-Za-z0-9_\-]{12,}`),
	regexp.MustCompile(`\b(AIza)[0-9A-Za-z_\-]{20,}`),
	regexp.MustCompile(`\b(gh[pousr]_)[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`\b(xox[abposr]-)[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`(?i)(://[^/\s:@]+:)[^@\s]+(@)`),
}

func maskSecrets(s string) string {
	for i, re := range secretRes {
		switch i {
		case len(secretRes) - 1: // user:pass@host
			s = re.ReplaceAllString(s, "${1}***${2}")
		default:
			s = re.ReplaceAllString(s, "${1}***")
		}
	}
	return s
}

func redactCmdline(argv []string, mode string, max int) string {
	if len(argv) == 0 || mode == "none" {
		return ""
	}
	var out string
	switch mode {
	case "minimal":
		keep := []string{argv[0]}
		for i, a := range argv[1:] {
			switch {
			case strings.HasPrefix(a, "-"):
				if k, _, ok := strings.Cut(a, "="); ok {
					a = k + "=…"
				}
				keep = append(keep, a)
			case i == 0 && looksLikeScript(a):
				keep = append(keep, a)
			}
		}
		out = maskSecrets(strings.Join(keep, " "))
	default: // masked
		out = maskSecrets(strings.Join(argv, " "))
	}
	if max > 0 && len(out) > max {
		out = truncateUTF8(out, max) + "…"
	}
	return out
}

func looksLikeScript(a string) bool {
	l := strings.ToLower(a)
	for _, ext := range []string{".js", ".mjs", ".cjs", ".py", ".ps1", ".sh"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return strings.ContainsAny(a, `/\`) && !strings.Contains(a, " ")
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}
