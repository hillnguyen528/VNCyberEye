package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"strings"
	"testing"
)

var webHdr = map[string]string{"X-Api-Key": testUserKey}

func webReq(site, kind, text string, files ...map[string]any) map[string]any {
	m := map[string]any{"metadata": map[string]any{"site": site, "url": "https://" + site + "/c/abc?q=bi-mat#x", "kind": kind}, "text": text}
	if len(files) > 0 {
		var fl []any
		for _, f := range files {
			fl = append(fl, f)
		}
		m["files"] = fl
	}
	return m
}

func (h *gwHarness) web(body any) (int, map[string]any) {
	h.t.Helper()
	code, s := h.do("/web/v1/check", webHdr, body)
	var m map[string]any
	json.Unmarshal([]byte(s), &m)
	return code, m
}

func lastEvent(t *testing.T, h *gwHarness, typ string) map[string]any {
	t.Helper()
	ev := h.events()
	for i := len(ev) - 1; i >= 0; i-- {
		if ev[i]["event_type"] == typ {
			return ev[i]
		}
	}
	t.Fatalf("không có sự kiện %s; có: %v", typ, ev)
	return nil
}

func TestWebCleanPromptAllowedAndNotForwarded(t *testing.T) {
	h := newGwHarness(t)
	code, m := h.web(webReq("chatgpt.com", "prompt", "Viết giúp tôi email mời họp giao ban tuần sau."))
	if code != 200 || m["verdict"] != GwAllow {
		t.Fatalf("code=%d resp=%v", code, m)
	}
	if len(h.got) != 0 {
		t.Fatal("web check không được gửi gì cho upstream AI")
	}
	for _, e := range h.events() {
		if e["event_type"] == "web_prompt" {
			t.Fatalf("câu hỏi sạch không cần ghi log: %v", e)
		}
	}
}

func TestWebMarkedSecretBlocked(t *testing.T) {
	h := newGwHarness(t)
	_, m := h.web(webReq("claude.ai", "prompt", "TỐI MẬT\nTóm tắt giúp kế hoạch nhân sự quý 1"))
	if m["verdict"] != GwBlock || m["reason"] != "dlp" || !strings.Contains(m["message"].(string), "Dấu TỐI MẬT") {
		t.Fatalf("resp=%v", m)
	}
	e := lastEvent(t, h, "web_prompt")
	gw := e["gateway"].(map[string]any)
	if e["verdict"] != GwBlock || gw["site"] != "claude.ai" || gw["user"] != "an.nguyen" || gw["kind"] != "prompt" {
		t.Fatalf("event=%v", e)
	}
	if gw["path"] != "/c/abc" {
		t.Fatalf("path phải bỏ query/fragment: %v", gw["path"])
	}
	if e["dlp"].(map[string]any)["top_level"] != "TỐI MẬT" {
		t.Fatalf("dlp=%v", e["dlp"])
	}
}

func TestWebPasswordRedactedTextReturned(t *testing.T) {
	h := newGwHarness(t)
	_, m := h.web(webReq("gemini.google.com", "paste", "Sửa lỗi kết nối: password=Sup3rS3cret! host=db01"))
	if m["verdict"] != GwRedact {
		t.Fatalf("resp=%v", m)
	}
	txt, _ := m["text"].(string)
	if strings.Contains(txt, "Sup3rS3cret") || !strings.Contains(txt, "[MẬT KHẨU]") || !strings.Contains(txt, "host=db01") {
		t.Fatalf("text đã che sai: %q", txt)
	}
	if e := lastEvent(t, h, "web_prompt"); e["verdict"] != GwRedact || e["gateway"].(map[string]any)["kind"] != "paste" {
		t.Fatalf("event=%v", e)
	}
}

func TestWebFingerprintedDocumentBlockedEvenWithoutMarker(t *testing.T) {
	h := newGwHarness(t)
	// dán lại tài liệu mật đã xoá dấu độ mật, đổi xuống dòng
	_, m := h.web(webReq("chatgpt.com", "paste", "Sửa câu chữ giúp tôi: "+strings.ReplaceAll(secretDocBody, "\n", " ")))
	if m["verdict"] != GwBlock {
		t.Fatalf("resp=%v", m)
	}
	if d := lastEvent(t, h, "web_prompt")["dlp"].(map[string]any); d["top_kind"] != "fingerprint" {
		t.Fatalf("dlp=%v", d)
	}
}

func TestWebFileUpload(t *testing.T) {
	h := newGwHarness(t)
	mt := "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	secret := map[string]any{"filename": "nhan-su.docx", "file_data": "data:" + mt + ";base64," + docxB64(t, "MẬT", "Danh sách nhân sự")}
	clean := map[string]any{"filename": "thuc-don.docx", "file_data": docxB64(t, "Phòng hành chính", "Thực đơn tuần này")}
	if _, m := h.web(webReq("chatgpt.com", "file", "", secret)); m["verdict"] != GwBlock {
		t.Fatalf("file MẬT phải bị chặn: %v", m)
	}
	if e := lastEvent(t, h, "web_prompt"); e["gateway"].(map[string]any)["attachments"] != 1.0 {
		t.Fatalf("event=%v", e)
	}
	if _, m := h.web(webReq("chatgpt.com", "file", "", clean)); m["verdict"] != GwAllow {
		t.Fatalf("file thường phải qua: %v", m)
	}
	// mật khẩu nằm TRONG file: không che được trong file → chặn
	pw := map[string]any{"filename": "cau-hinh.txt", "file_data": "data:text/plain;base64," + b64("db_password=Sup3rS3cret!")}
	if _, m := h.web(webReq("chatgpt.com", "file", "", pw)); m["verdict"] != GwBlock {
		t.Fatalf("mật khẩu trong file phải bị chặn: %v", m)
	}
	// trang cấu hình upload: block
	if _, m := h.web(webReq("notebooklm.google.com", "file", "", clean)); m["verdict"] != GwBlock || m["reason"] != "upload_blocked" {
		t.Fatalf("notebooklm upload: %v", m)
	}
}

func TestWebSitePolicy(t *testing.T) {
	h := newGwHarness(t)
	if _, m := h.web(webReq("chat.deepseek.com", "prompt", "xin chào")); m["verdict"] != GwBlock || m["reason"] != "site_blocked" {
		t.Fatalf("deepseek: %v", m)
	}
	h.gw.cfg.Web.Sites = append(h.gw.cfg.Web.Sites, WebSite{Match: "ai.example.com", Name: "AI nội bộ", Action: WebAllow, Upload: "scan"})
	if _, m := h.web(webReq("ai.example.com", "prompt", "TỐI MẬT\nnội dung")); m["verdict"] != GwAllow {
		t.Fatalf("AI nội bộ (allow) không kiểm tra: %v", m)
	}
	// trang lạ → default_action (dlp)
	if _, m := h.web(webReq("new-ai.example", "prompt", "TỐI MẬT\nx")); m["verdict"] != GwBlock || m["reason"] != "dlp" {
		t.Fatalf("trang lạ: %v", m)
	}
	// người dùng chỉ được dùng AI nội bộ
	f := false
	h.gw.cfg.Users[0].AllowExternal = &f
	if _, m := h.web(webReq("chatgpt.com", "prompt", "xin chào")); m["verdict"] != GwBlock || m["reason"] != "external_denied" {
		t.Fatalf("external_denied: %v", m)
	}
}

func TestWebSiteMatching(t *testing.T) {
	c := WebConfig{Sites: []WebSite{{Match: "google.com", Action: WebBlock}, {Match: "gemini.google.com", Action: WebDLP}}}
	if err := c.prepare(); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"gemini.google.com": WebDLP, "GEMINI.google.com.": WebDLP, "gemini.google.com:443": WebDLP, "x.gemini.google.com": WebDLP,
		"mail.google.com": WebBlock, "google.com": WebBlock, "evilgoogle.com": WebDLP, "google.com.evil.io": WebDLP,
	} {
		if got := c.site(host).Action; got != want {
			t.Errorf("%s → %s, muốn %s", host, got, want)
		}
	}
	for _, bad := range []WebConfig{{DefaultAction: "x"}, {Upload: "x"}, {Sites: []WebSite{{Match: "https://a.com"}}}, {Sites: []WebSite{{Match: "a.com", Action: "nope"}}}} {
		if err := bad.prepare(); err == nil {
			t.Errorf("cấu hình sai phải báo lỗi: %+v", bad)
		}
	}
}

func TestWebAuthCORSAndPolicy(t *testing.T) {
	h := newGwHarness(t)
	if code, _ := h.do("/web/v1/check", nil, webReq("chatgpt.com", "prompt", "x")); code != 401 {
		t.Fatalf("thiếu khoá: %d", code)
	}
	if e := lastEvent(t, h, "gateway_auth_failed"); e["gateway"].(map[string]any)["provider"] != "web" {
		t.Fatalf("event=%v", e)
	}
	// trang web thường không được gọi (CORS), extension thì được
	if code, _ := h.do("/web/v1/check", map[string]string{"X-Api-Key": testUserKey, "Origin": "https://evil.example"}, webReq("chatgpt.com", "prompt", "x")); code != 403 {
		t.Fatalf("origin lạ: %d", code)
	}
	req, _ := http.NewRequest("OPTIONS", h.srv.URL+"/web/v1/check", nil)
	req.Header.Set("Origin", "chrome-extension://abcdefghijklmnop")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("Access-Control-Allow-Origin") != "chrome-extension://abcdefghijklmnop" ||
		!strings.Contains(resp.Header.Get("Access-Control-Allow-Headers"), "X-Api-Key") {
		t.Fatalf("preflight: %d %v", resp.StatusCode, resp.Header)
	}
	h.gw.cfg.Web.AllowedOrigins = []string{"chrome-extension://dungid"}
	if code, _ := h.do("/web/v1/check", map[string]string{"X-Api-Key": testUserKey, "Origin": "chrome-extension://khac"}, webReq("chatgpt.com", "prompt", "x")); code != 403 {
		t.Fatalf("extension khác: %d", code)
	}

	req, _ = http.NewRequest("GET", h.srv.URL+"/web/v1/policy", nil)
	req.Header.Set("X-Api-Key", testUserKey)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var p map[string]any
	json.Unmarshal(b, &p)
	if p["user"] != "an.nguyen" || p["fail_closed"] != true || len(p["sites"].([]any)) < 10 {
		t.Fatalf("policy=%s", b)
	}

	h.gw.cfg.Web.Enabled = false
	if code, _ := h.do("/web/v1/check", webHdr, webReq("chatgpt.com", "prompt", "x")); code != 404 {
		t.Fatalf("web tắt: %d", code)
	}
}

func TestWebActivityEvents(t *testing.T) {
	h := newGwHarness(t)
	if code, _ := h.do("/web/v1/event", webHdr, map[string]any{"site": "chat.deepseek.com", "url": "https://chat.deepseek.com/a?b=c", "kind": "blocked_site"}); code != 200 {
		t.Fatal(code)
	}
	e := lastEvent(t, h, "web_activity")
	if e["result"] != "blocked_site" || e["gateway"].(map[string]any)["site"] != "chat.deepseek.com" || e["gateway"].(map[string]any)["path"] != "/a" {
		t.Fatalf("event=%v", e)
	}
	if code, _ := h.do("/web/v1/event", webHdr, map[string]any{"site": "x", "kind": "anything"}); code != 400 {
		t.Fatalf("kind lạ phải 400: %d", code)
	}
}

// Thuộc tính: nội dung người dùng gửi không bao giờ xuất hiện trong log, dù bị chặn, che hay cho qua.
func TestWebLogNeverContainsContent(t *testing.T) {
	h := newGwHarness(t)
	rnd := rand.New(rand.NewSource(7))
	var secrets []string
	for i := 0; i < 60; i++ {
		tok := fmt.Sprintf("BIMAT%06dQX", rnd.Intn(1e6))
		secrets = append(secrets, tok)
		text := []string{
			"TỐI MẬT\nghi chú " + tok,
			"password=" + tok + " vui lòng kiểm tra",
			"Câu hỏi thường về " + tok,
		}[i%3]
		h.web(webReq([]string{"chatgpt.com", "claude.ai", "gemini.google.com"}[i%3], []string{"prompt", "paste"}[i%2], text))
	}
	h.gw.flushUsage()
	raw, _ := os.ReadFile(h.logPath)
	for _, s := range secrets {
		if strings.Contains(string(raw), s) {
			t.Fatalf("log chứa nội dung người dùng: %s", s)
		}
	}
	if !strings.Contains(string(raw), `"event_type":"web_prompt"`) || !strings.Contains(string(raw), `"event_type":"gateway_usage"`) {
		t.Fatal("thiếu sự kiện web_prompt / gateway_usage")
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
