package main

// Sinh mẫu sự kiện THẬT của gateway (API + web) cho kiểm thử luật Wazuh: tests/detection/fixtures/aiguard_gateway.jsonl.
// Mặc định: so khớp với file đã commit — đổi định dạng sự kiện mà quên cập nhật luật/kiểm thử thì test này hỏng.
// Cập nhật: UPDATE_FIXTURES=1 go test -run TestWazuhFixture

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

const fixturePath = "../../tests/detection/fixtures/aiguard_gateway.jsonl"

func TestWazuhFixture(t *testing.T) {
	h := newGwHarness(t)
	type step struct {
		tag string
		run func()
	}
	steps := []step{
		{"api-redact-password", func() {
			h.do("/v1/messages", anthropicHdr, anthropicMsg("Sửa lỗi: password=Sup3rS3cret! host=db01"))
		}},
		{"api-block-toimat", func() { h.do("/v1/messages", anthropicHdr, anthropicMsg("TỐI MẬT\nTóm tắt kế hoạch")) }},
		{"api-auth-failed", func() { h.do("/v1/messages", map[string]string{"x-api-key": "sai"}, anthropicMsg("x")) }},
		{"web-redact-password", func() { h.web(webReq("chatgpt.com", "paste", "password=Sup3rS3cret! host=db01")) }},
		{"web-block-mat", func() { h.web(webReq("claude.ai", "prompt", "MẬT\nDanh sách lương")) }},
		{"web-block-toimat", func() { h.web(webReq("gemini.google.com", "prompt", "TỐI MẬT\nKế hoạch nhân sự")) }},
		{"web-block-fingerprint", func() { h.web(webReq("chatgpt.com", "paste", strings.ReplaceAll(secretDocBody, "\n", " "))) }},
		{"web-site-blocked", func() { h.web(webReq("chat.deepseek.com", "prompt", "xin chào")) }},
		{"web-activity-blocked-site", func() {
			h.do("/web/v1/event", webHdr, map[string]any{"site": "chat.deepseek.com", "url": "https://chat.deepseek.com/", "kind": "blocked_site"})
		}},
		{"web-activity-unreachable", func() {
			h.do("/web/v1/event", webHdr, map[string]any{"site": "chatgpt.com", "url": "https://chatgpt.com/", "kind": "gateway_unreachable"})
		}},
		{"web-auth-failed", func() { h.do("/web/v1/check", nil, webReq("chatgpt.com", "prompt", "x")) }},
		{"api-alert-ip", func() { h.do("/v1/messages", anthropicHdr, anthropicMsg("Máy 10.10.20.5 không ping được, vì sao?")) }},
		{"api-block-mat", func() { h.do("/v1/messages", anthropicHdr, anthropicMsg("MẬT\nDanh sách lương")) }},
		{"api-unparsable", func() { // JSON hỏng (h.do luôn gửi JSON hợp lệ)
			req, _ := http.NewRequest("POST", h.srv.URL+"/v1/messages", strings.NewReader(`{"messages":[`))
			for k, v := range anthropicHdr {
				req.Header.Set(k, v)
			}
			req.Header.Set("Content-Type", "application/json")
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}},
		{"web-alert-ip", func() { h.web(webReq("chatgpt.com", "prompt", "Máy 192.168.1.20 không vào mạng")) }},
		{"web-activity-started", func() {
			h.do("/web/v1/event", webHdr, map[string]any{"site": "chatgpt.com", "url": "https://chatgpt.com/", "kind": "extension_started"})
		}},
		{"usage", func() { h.gw.flushUsage() }},
	}
	var lines []string
	seen := 0
	for _, s := range steps {
		s.run()
		raw, _ := os.ReadFile(h.logPath)
		all := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(all) <= seen {
			t.Fatalf("%s không sinh sự kiện", s.tag)
		}
		for i, l := range all[seen:] {
			var m map[string]any
			json.Unmarshal([]byte(l), &m)
			m["timestamp"] = "2026-12-01T09:00:00+07:00"
			ag := m["aiguard"].(map[string]any)
			ag["host"], ag["version"] = "aigw01", "test"
			tag := s.tag
			if i > 0 {
				tag += "-" + ag["event_type"].(string)
			}
			b, _ := json.Marshal(map[string]any{"tag": tag, "log": m})
			lines = append(lines, string(b))
		}
		seen = len(all)
	}
	got := strings.Join(lines, "\n") + "\n"
	if os.Getenv("UPDATE_FIXTURES") == "1" {
		if err := os.WriteFile(fixturePath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(fixturePath)
	if err != nil || string(want) != got {
		t.Fatalf("sự kiện gateway đổi so với %s — kiểm tra luật Wazuh rồi chạy: UPDATE_FIXTURES=1 go test -run TestWazuhFixture\n--- mới:\n%s", fixturePath, got)
	}
}
