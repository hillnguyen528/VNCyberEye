package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testUserKey = "vce-test-key-123456"

// Văn bản tài liệu mật đã đăng ký dấu vân tay (giả lập).
const secretDocBody = `Kế hoạch triển khai hệ thống giám sát an ninh mạng năm 2027 của đơn vị gồm ba giai đoạn chính.
Giai đoạn một tập trung nâng cấp trung tâm điều hành an ninh mạng tại trụ sở chính với ngân sách dự kiến bốn mươi hai tỷ đồng.
Giai đoạn hai mở rộng kết nối tới mười hai chi nhánh và triển khai cảm biến mạng tại các điểm trung chuyển dữ liệu quan trọng.
Giai đoạn ba hoàn thiện quy trình ứng cứu sự cố và diễn tập phối hợp với các cơ quan chức năng vào quý bốn.`

type gwHarness struct {
	t        *testing.T
	gw       *Gateway
	srv      *httptest.Server
	upstream *httptest.Server
	got      []*http.Request
	gotBody  []string
	logPath  string
}

func newGwHarness(t *testing.T) *gwHarness {
	t.Helper()
	h := &gwHarness{t: t}
	h.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.got = append(h.got, r.Clone(r.Context()))
		h.gotBody = append(h.gotBody, string(b))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(h.upstream.Close)

	dir := t.TempDir()
	fpDir := filepath.Join(dir, "mat")
	os.MkdirAll(fpDir, 0o755)
	os.WriteFile(filepath.Join(fpDir, "KeHoach-ANM-2027.txt"), []byte("TỐI MẬT\n"+secretDocBody), 0o644)
	h.logPath = filepath.Join(dir, "events.json")

	gcfg, err := loadGatewayConfig("../gateway/gateway.yml")
	if err != nil {
		t.Fatal(err)
	}
	gcfg.Output.Path = h.logPath
	gcfg.DLP.Fingerprints.Dirs = []string{fpDir}
	sum := sha256.Sum256([]byte(testUserKey))
	gcfg.Users = []GatewayUser{{Name: "an.nguyen", Department: "phong-phat-trien", keyHash: sum[:], KeySHA256: hex.EncodeToString(sum[:])}}
	for name, u := range gcfg.Upstreams {
		u.BaseURL = h.upstream.URL
		u.u, _ = u.u.Parse(h.upstream.URL)
		u.key = "REAL-" + name + "-KEY"
		u.kind = name
	}
	h.gw, err = newGateway(gcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.gw.out.Close)
	h.srv = httptest.NewServer(h.gw)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *gwHarness) do(path string, hdr map[string]string, body any) (int, string) {
	h.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", h.srv.URL+path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(rb)
}

func (h *gwHarness) events() []map[string]any {
	f, err := os.Open(h.logPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m map[string]any
		json.Unmarshal(sc.Bytes(), &m)
		out = append(out, m["aiguard"].(map[string]any))
	}
	return out
}

var anthropicHdr = map[string]string{"x-api-key": testUserKey, "anthropic-version": "2023-06-01"}

func anthropicMsg(content any) map[string]any {
	return map[string]any{"model": "claude-sonnet-5-5", "max_tokens": 100, "messages": []any{map[string]any{"role": "user", "content": content}}}
}

func TestGatewayCleanPassesWithRealKey(t *testing.T) {
	h := newGwHarness(t)
	code, _ := h.do("/v1/messages", anthropicHdr, anthropicMsg("Viết hàm Go đảo ngược chuỗi. Lưu ý bảo mật thông tin và đổi mật khẩu định kỳ."))
	if code != 200 || len(h.got) != 1 {
		t.Fatalf("code=%d forwarded=%d", code, len(h.got))
	}
	r := h.got[0]
	if r.Header.Get("X-Api-Key") != "REAL-anthropic-KEY" {
		t.Fatalf("upstream key = %q", r.Header.Get("X-Api-Key"))
	}
	if strings.Contains(h.gotBody[0], testUserKey) {
		t.Fatal("khoá người dùng bị gửi ra ngoài")
	}
}

func TestGatewayAuth(t *testing.T) {
	h := newGwHarness(t)
	code, body := h.do("/v1/messages", map[string]string{"x-api-key": "sai"}, anthropicMsg("hi"))
	if code != 401 || len(h.got) != 0 || !strings.Contains(body, `"type":"error"`) {
		t.Fatalf("code=%d body=%s", code, body)
	}
	ev := h.events()
	if len(ev) != 1 || ev[0]["event_type"] != "gateway_auth_failed" {
		t.Fatalf("events=%v", ev)
	}
}

func TestGatewayBlocksMarker(t *testing.T) {
	h := newGwHarness(t)
	prompt := "Tóm tắt giúp tôi văn bản sau:\nTỐI MẬT\nSố: 12/KH-ABC\nNội dung kế hoạch phòng thủ..."
	code, body := h.do("/v1/messages", anthropicHdr, anthropicMsg(prompt))
	if code != 400 || len(h.got) != 0 {
		t.Fatalf("code=%d forwarded=%d", code, len(h.got))
	}
	if !strings.Contains(body, "invalid_request_error") || !strings.Contains(body, "Dấu TỐI MẬT") {
		t.Fatalf("body=%s", body)
	}
	ev := h.events()
	raw, _ := json.Marshal(ev)
	if strings.Contains(string(raw), "phòng thủ") || strings.Contains(string(raw), "12/KH-ABC") {
		t.Fatal("log chứa nội dung câu hỏi")
	}
	if ev[0]["verdict"] != "block" || ev[0]["dlp"].(map[string]any)["top_level"] != "TỐI MẬT" {
		t.Fatalf("event=%v", ev[0])
	}
}

func TestGatewayRedacts(t *testing.T) {
	h := newGwHarness(t)
	prompt := "Sửa lỗi kết nối: DB_PASSWORD=Sup3rS3cret! host 10.1.2.3, gọi anh Bình 0912345678, khoá sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123"
	code, _ := h.do("/v1/messages", anthropicHdr, anthropicMsg(prompt))
	if code != 200 || len(h.got) != 1 {
		t.Fatalf("code=%d", code)
	}
	sent := h.gotBody[0]
	for _, leak := range []string{"Sup3rS3cret", "0912345678", "abcdefghijklmnop"} {
		if strings.Contains(sent, leak) {
			t.Fatalf("lọt %q: %s", leak, sent)
		}
	}
	for _, want := range []string{"PASSWORD=[MẬT KHẨU]", "[Số điện thoại VN]", "[Khoá API AI]", "10.1.2.3"} {
		if !strings.Contains(sent, want) {
			t.Fatalf("thiếu %q: %s", want, sent)
		}
	}
	ev := h.events()
	if len(ev) != 1 || ev[0]["verdict"] != "redact" {
		t.Fatalf("events=%v", ev)
	}
}

// Claude Code đọc file mật (đã bỏ dấu độ mật, xuống dòng khác) rồi gửi lên trong tool_result → dấu vân tay chặn.
func TestGatewayBlocksFingerprintInToolResult(t *testing.T) {
	h := newGwHarness(t)
	excerpt := strings.ReplaceAll(strings.Split(secretDocBody, "\n")[1]+" "+strings.Split(secretDocBody, "\n")[2], " ", "  \n ")
	body := map[string]any{"model": "claude-sonnet-5-5", "max_tokens": 100, "messages": []any{
		map[string]any{"role": "user", "content": "đọc file plan.md"},
		map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "t1", "name": "Read", "input": map[string]any{"file_path": "plan.md"}}}},
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": excerpt}}},
	}}
	code, resp := h.do("/v1/messages", anthropicHdr, body)
	if code != 400 || len(h.got) != 0 || !strings.Contains(resp, "KeHoach-ANM-2027.txt") || !strings.Contains(resp, "/clear") {
		t.Fatalf("code=%d resp=%s", code, resp)
	}
}

func docxB64(t *testing.T, header, body string) string {
	p := filepath.Join(t.TempDir(), "a.docx")
	writeDocx(t, p, map[string]string{"word/header1.xml": "<w:hdr>" + para(header) + "</w:hdr>", "word/document.xml": "<w:document><w:body>" + para(body) + "</w:body></w:document>"})
	b, _ := os.ReadFile(p)
	return base64.StdEncoding.EncodeToString(b)
}

func TestGatewayAttachments(t *testing.T) {
	h := newGwHarness(t)
	mt := "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	secret := docxB64(t, "MẬT", "Danh sách nhân sự")
	clean := docxB64(t, "Phòng hành chính", "Thực đơn tuần này")

	// OpenAI: data URL trong file_data
	oa := func(b64 string) map[string]any {
		return map[string]any{"model": "gpt-5", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "text", "text": "tóm tắt"},
			map[string]any{"type": "file", "file": map[string]any{"filename": "x.docx", "file_data": "data:" + mt + ";base64," + b64}}}}}}
	}
	oh := map[string]string{"Authorization": "Bearer " + testUserKey}
	if code, resp := h.do("/v1/chat/completions", oh, oa(secret)); code != 403 || !strings.Contains(resp, "aiguard_dlp_blocked") {
		t.Fatalf("openai secret: %d %s", code, resp)
	}
	if code, _ := h.do("/v1/chat/completions", oh, oa(clean)); code != 200 {
		t.Fatalf("openai clean: %d", code)
	}
	if h.got[0].Header.Get("Authorization") != "Bearer REAL-openai-KEY" {
		t.Fatal("openai upstream key")
	}

	// Anthropic: document base64
	an := anthropicMsg([]any{map[string]any{"type": "document", "source": map[string]any{"type": "base64", "media_type": mt, "data": secret}}})
	if code, _ := h.do("/v1/messages", anthropicHdr, an); code != 400 {
		t.Fatalf("anthropic doc: %d", code)
	}

	// Gemini: inlineData, khoá qua x-goog-api-key, mô hình trong đường dẫn
	gm := map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{
		map[string]any{"text": "tóm tắt"}, map[string]any{"inlineData": map[string]any{"mimeType": mt, "data": secret}}}}}}
	code, resp := h.do("/v1beta/models/gemini-2.5-pro:generateContent", map[string]string{"x-goog-api-key": testUserKey}, gm)
	if code != 403 || !strings.Contains(resp, "PERMISSION_DENIED") {
		t.Fatalf("gemini: %d %s", code, resp)
	}
	ev := h.events()
	last := ev[len(ev)-1]["gateway"].(map[string]any)
	if last["model"] != "gemini-2.5-pro" || last["provider"] != "gemini" {
		t.Fatalf("gemini event %v", last)
	}
}

func TestGatewayPrivateKeyAndFailClosed(t *testing.T) {
	h := newGwHarness(t)
	if code, _ := h.do("/v1/messages", anthropicHdr, anthropicMsg("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn...")); code != 400 {
		t.Fatalf("private key: %d", code)
	}
	req, _ := http.NewRequest("POST", h.srv.URL+"/v1/messages", strings.NewReader("{không phải json"))
	req.Header.Set("x-api-key", testUserKey)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 400 || len(h.got) != 0 {
		t.Fatalf("fail-closed: %d", resp.StatusCode)
	}
}
