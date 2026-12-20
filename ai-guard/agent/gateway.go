package main

// CyberEye-aiguard Gateway — proxy tương thích API Anthropic / OpenAI / Gemini, quét DLP nội dung trước khi gửi ra ngoài.
//
//   cybereye-aiguard gateway -config gateway.yml
//   cybereye-aiguard gateway-key -user hieu.nd -dept phong-phat-trien      # cấp khoá cho người dùng
//
// Người dùng chỉ có khoá gateway (vce-…); khoá thật của nhà cung cấp nằm trong biến môi trường trên máy gateway.
// Log (JSON cho Wazuh) KHÔNG chứa nội dung câu hỏi — chỉ người dùng, mô hình, luật DLP đã khớp, kết luận.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

type GatewayConfig struct {
	Listen    string `yaml:"listen"`
	TLSCert   string `yaml:"tls_cert"`
	TLSKey    string `yaml:"tls_key"`
	MaxBodyMB int    `yaml:"max_body_mb"`
	// Lỗi không quét được nội dung (JSON hỏng, quá lớn…) → chặn (fail-closed). Đặt false để cho qua.
	FailClosed *bool `yaml:"fail_closed"`
	Output     struct {
		Path          string `yaml:"path"`
		Stdout        bool   `yaml:"stdout"`
		UsageMinutes  int    `yaml:"usage_minutes"` // tổng hợp lượt dùng mỗi N phút
		LogAllowedReq bool   `yaml:"log_allowed_requests"`
	} `yaml:"output"`
	Upstreams map[string]*Upstream `yaml:"upstreams"` // anthropic | openai | gemini
	Users     []GatewayUser        `yaml:"users"`
	DLP       DLPConfig            `yaml:"dlp"`
	Web       WebConfig            `yaml:"web"` // kiểm soát chat AI trên web qua extension trình duyệt (gateway_web.go)
	// Thông báo trả về cho người dùng khi bị chặn
	BlockMessage string `yaml:"block_message"`
}

type Upstream struct {
	BaseURL   string `yaml:"base_url"`
	APIKeyEnv string `yaml:"api_key_env"`
	External  bool   `yaml:"external"` // dịch vụ bên ngoài đơn vị (false = AI nội bộ: Ollama, vLLM…)
	kind      string // anthropic | openai | gemini (khoá trong upstreams)
	u         *url.URL
	key       string
	proxy     *httputil.ReverseProxy
}

type GatewayUser struct {
	Name          string `yaml:"name"`
	Department    string `yaml:"department"`
	KeySHA256     string `yaml:"key_sha256"`
	AllowExternal *bool  `yaml:"allow_external"` // false: chỉ được dùng AI nội bộ
	Disabled      bool   `yaml:"disabled"`
	keyHash       []byte
}

type Gateway struct {
	cfg  *GatewayConfig
	dlp  *dlpEngine
	out  *Output
	host string

	usageMu sync.Mutex
	usage   map[string]*usageRow
}

type usageRow struct {
	User, Dept, Provider, Model          string
	Requests, Blocked, Redacted, Alerted int
	BytesIn                              int64
}

// ---------------- Sự kiện ----------------

type GatewayRef struct {
	User        string `json:"user"`
	Department  string `json:"department,omitempty"`
	ClientIP    string `json:"client_ip,omitempty"`
	Provider    string `json:"provider,omitempty"`
	Model       string `json:"model,omitempty"`
	Path        string `json:"path,omitempty"`
	Site        string `json:"site,omitempty"` // web: tên miền trang chat AI (chatgpt.com…)
	Kind        string `json:"kind,omitempty"` // web: prompt | paste | file | blocked_site | gateway_unreachable…
	KindVI      string `json:"kind_vi,omitempty"`
	Stream      bool   `json:"stream,omitempty"`
	PromptChars int    `json:"prompt_chars,omitempty"`
	Attachments int    `json:"attachments,omitempty"`
	Images      int    `json:"images,omitempty"`
	Status      int    `json:"status,omitempty"`
	Requests    int    `json:"requests,omitempty"` // gateway_usage
	Blocked     int    `json:"blocked,omitempty"`
	Redacted    int    `json:"redacted,omitempty"`
	Alerted     int    `json:"alerted,omitempty"`
	BytesIn     int64  `json:"bytes_in,omitempty"`
	Error       string `json:"error,omitempty"`
}

type DLPRef struct {
	Rules    string     `json:"rules"`    // danh sách luật, phân cách "; " (dễ tổng hợp trên Wazuh)
	TopRule  string     `json:"top_rule"` // luật nặng nhất
	TopLevel string     `json:"top_level,omitempty"`
	TopKind  string     `json:"top_kind"`
	Count    int        `json:"count"`
	Findings []*Finding `json:"findings"`
}

func (g *Gateway) event(evType string) *Event {
	return &Event{AIGuard: Payload{Product: product, Version: version, EventType: evType, Host: g.host, OS: goos}}
}

// ---------------- Khởi động ----------------

func loadGatewayConfig(path string) (*GatewayConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c GatewayConfig
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("gateway YAML: %w", err)
	}
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.MaxBodyMB <= 0 {
		c.MaxBodyMB = 32
	}
	if c.FailClosed == nil {
		t := true
		c.FailClosed = &t
	}
	if c.Output.UsageMinutes <= 0 {
		c.Output.UsageMinutes = 10
	}
	if c.BlockMessage == "" {
		c.BlockMessage = "CyberEye-aiguard Gateway đã chặn yêu cầu này vì chứa dữ liệu không được phép gửi ra ngoài"
	}
	for name, u := range c.Upstreams {
		pu, err := url.Parse(strings.TrimSuffix(u.BaseURL, "/"))
		if err != nil || pu.Host == "" {
			return nil, fmt.Errorf("upstream %s: base_url không hợp lệ", name)
		}
		u.u = pu
		u.kind = name
		if u.APIKeyEnv != "" {
			u.key = os.Getenv(u.APIKeyEnv)
		}
	}
	for i := range c.Users {
		h, err := hex.DecodeString(strings.TrimSpace(c.Users[i].KeySHA256))
		if err != nil || len(h) != sha256.Size {
			return nil, fmt.Errorf("user %s: key_sha256 không hợp lệ", c.Users[i].Name)
		}
		c.Users[i].keyHash = h
	}
	if err := c.Web.prepare(); err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	return &c, nil
}

func cmdGatewayKey(args []string) error {
	fs := flag.NewFlagSet("gateway-key", flag.ExitOnError)
	user := fs.String("user", "", "tên người dùng")
	dept := fs.String("dept", "", "phòng ban")
	fs.Parse(args)
	if *user == "" {
		return errors.New("cần -user")
	}
	raw := make([]byte, 24)
	rand.Read(raw)
	key := "vce-" + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(key))
	fmt.Fprintf(os.Stderr, "Khoá cấp cho %s (chỉ hiện MỘT lần, gửi riêng cho người dùng):\n%s\n\nThêm vào gateway.yml → users:\n", *user, key)
	fmt.Printf("  - {name: %s, department: %s, key_sha256: %s}\n", *user, *dept, hex.EncodeToString(sum[:]))
	return nil
}

func cmdGateway(args []string) error {
	fs := flag.NewFlagSet("gateway", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/cybereye-aiguard-gateway/gateway.yml", "file cấu hình")
	fs.Parse(args)
	cfg, err := loadGatewayConfig(*cfgPath)
	if err != nil {
		return err
	}
	g, err := newGateway(cfg)
	if err != nil {
		return err
	}
	defer g.out.Close()
	srv := &http.Server{Addr: cfg.Listen, Handler: g, ReadHeaderTimeout: 30 * time.Second}
	go g.usageLoop()
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		g.flushUsage()
		srv.Close()
	}()
	log.Printf("CyberEye-aiguard Gateway lắng nghe %s — %d người dùng, %d tài liệu mật đã đăng ký dấu vân tay", cfg.Listen, len(cfg.Users), len(g.dlp.fp.docs))
	if cfg.TLSCert != "" {
		err = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newGateway(cfg *GatewayConfig) (*Gateway, error) {
	dlp, err := newDLPEngine(&cfg.DLP)
	if err != nil {
		return nil, err
	}
	out, err := newOutput(cfg.Output.Path, 50, cfg.Output.Stdout)
	if err != nil {
		return nil, err
	}
	h, _ := os.Hostname()
	g := &Gateway{cfg: cfg, dlp: dlp, out: out, host: h, usage: map[string]*usageRow{}}
	for _, u := range cfg.Upstreams {
		g.setupProxy(u)
	}
	return g, nil
}

func (g *Gateway) setupProxy(u *Upstream) {
	target := u.u
	u.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = target.Host
			// Bỏ thông tin xác thực của người dùng, gắn khoá thật của đơn vị.
			r.Out.Header.Del("Authorization")
			r.Out.Header.Del("X-Api-Key")
			r.Out.Header.Del("X-Goog-Api-Key")
			q := r.Out.URL.Query()
			q.Del("key")
			r.Out.URL.RawQuery = q.Encode()
			r.Out.Header.Del("X-Forwarded-For")
			if u.key != "" {
				switch u.kind {
				case "anthropic":
					r.Out.Header.Set("X-Api-Key", u.key)
				case "gemini":
					r.Out.Header.Set("X-Goog-Api-Key", u.key)
				default:
					r.Out.Header.Set("Authorization", "Bearer "+u.key)
				}
			}
		},
		FlushInterval: -1, // SSE / streaming chuyển ngay
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("upstream %s: %v", target.Host, err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
}

// ---------------- Xử lý yêu cầu ----------------

func providerFor(r *http.Request) string {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/v1/messages") || r.Header.Get("Anthropic-Version") != "":
		return "anthropic"
	case strings.HasPrefix(p, "/v1beta/") || strings.Contains(p, ":generateContent") || strings.Contains(p, ":streamGenerateContent"):
		return "gemini"
	case strings.HasPrefix(p, "/v1/"):
		return "openai"
	}
	return ""
}

func clientKey(r *http.Request) string {
	if k := r.Header.Get("X-Api-Key"); k != "" {
		return k
	}
	if k := r.Header.Get("X-Goog-Api-Key"); k != "" {
		return k
	}
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		return strings.TrimPrefix(a, "Bearer ")
	}
	return r.URL.Query().Get("key")
}

func (g *Gateway) authenticate(r *http.Request) *GatewayUser {
	k := clientKey(r)
	if k == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(k))
	for i := range g.cfg.Users {
		u := &g.cfg.Users[i]
		if subtle.ConstantTimeCompare(sum[:], u.keyHash) == 1 && !u.Disabled {
			return u
		}
	}
	return nil
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Write([]byte("ok"))
		return
	}
	if strings.HasPrefix(r.URL.Path, "/web/") {
		g.serveWeb(w, r)
		return
	}
	prov := providerFor(r)
	up := g.cfg.Upstreams[prov]
	if prov == "" || up == nil {
		http.NotFound(w, r)
		return
	}
	user := g.authenticate(r)
	if user == nil {
		e := g.event("gateway_auth_failed")
		e.AIGuard.Gateway = &GatewayRef{User: "(không xác định)", ClientIP: clientIP(r), Provider: prov, Path: r.URL.Path}
		e.AIGuard.Risk = "medium"
		e.AIGuard.Message = "CyberEye-aiguard Gateway: khoá truy cập không hợp lệ từ " + clientIP(r)
		g.out.Write(e)
		writeAPIError(w, prov, http.StatusUnauthorized, "authentication_error", "Khoá CyberEye-aiguard Gateway không hợp lệ")
		return
	}
	ref := &GatewayRef{User: user.Name, Department: user.Department, ClientIP: clientIP(r), Provider: prov, Path: r.URL.Path}

	if up.External && user.AllowExternal != nil && !*user.AllowExternal {
		g.reject(w, prov, ref, nil, "external_denied", "Tài khoản của bạn chỉ được dùng AI nội bộ")
		return
	}

	var body []byte
	if r.Body != nil && r.Method != http.MethodGet {
		limit := int64(g.cfg.MaxBodyMB) << 20
		b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		r.Body.Close()
		if err != nil || int64(len(b)) > limit {
			if *g.cfg.FailClosed {
				g.reject(w, prov, ref, nil, "too_large", fmt.Sprintf("Yêu cầu vượt %d MB, không thể kiểm tra nội dung", g.cfg.MaxBodyMB))
				return
			}
		}
		body = b
	}

	fs := findings{}
	if len(body) > 0 {
		nb, info, err := g.inspect(body, fs)
		if err != nil && *g.cfg.FailClosed {
			ref.Error = err.Error()
			g.reject(w, prov, ref, nil, "unparsable", "Không đọc được nội dung yêu cầu để kiểm tra")
			return
		}
		ref.Model, ref.Stream, ref.PromptChars, ref.Attachments, ref.Images = info.model, info.stream, info.chars, info.attachments, info.images
		if nb != nil {
			body = nb
		}
	}
	if m := modelFromPath(r.URL.Path); ref.Model == "" && m != "" {
		ref.Model = m
	}

	verdict := fs.verdict()
	g.countUsage(ref, verdict, int64(len(body)))
	if verdict == GwBlock {
		g.reject(w, prov, ref, fs, "dlp", "")
		return
	}
	if verdict != GwAllow || g.cfg.Output.LogAllowedReq {
		e := g.event("gateway_request")
		e.AIGuard.Gateway = ref
		e.AIGuard.Verdict = verdict
		e.AIGuard.Action = verdict
		e.AIGuard.DLP = dlpRef(fs)
		e.AIGuard.Risk = map[string]string{GwAllow: "", GwAlert: "low", GwRedact: "medium"}[verdict]
		e.AIGuard.Message = gwMessage(ref, verdict, fs)
		g.out.Write(e)
	}

	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", fmt.Sprint(len(body)))
	up.proxy.ServeHTTP(w, r)
}

func modelFromPath(p string) string {
	// Gemini: /v1beta/models/gemini-2.5-pro:generateContent
	if i := strings.Index(p, "/models/"); i >= 0 {
		m := p[i+len("/models/"):]
		if j := strings.IndexAny(m, ":/"); j >= 0 {
			m = m[:j]
		}
		return m
	}
	return ""
}

func dlpRef(fs findings) *DLPRef {
	if len(fs) == 0 {
		return nil
	}
	list := fs.sorted()
	var names []string
	n := 0
	for _, f := range list {
		names = append(names, f.Rule)
		n += f.Count
	}
	top := fs.top()
	return &DLPRef{Rules: strings.Join(names, "; "), TopRule: top.Rule, TopLevel: top.Level, TopKind: top.Kind, Count: n, Findings: list}
}

func gwMessage(ref *GatewayRef, verdict string, fs findings) string {
	what := ""
	if t := fs.top(); t != nil {
		what = t.Rule
	}
	switch verdict {
	case GwBlock:
		return fmt.Sprintf("CyberEye-aiguard Gateway CHẶN câu hỏi của %s gửi %s: %s", ref.User, ref.Provider, what)
	case GwRedact:
		return fmt.Sprintf("CyberEye-aiguard Gateway đã che dữ liệu trong câu hỏi của %s gửi %s: %s", ref.User, ref.Provider, what)
	case GwAlert:
		return fmt.Sprintf("CyberEye-aiguard Gateway ghi nhận câu hỏi của %s gửi %s có: %s", ref.User, ref.Provider, what)
	}
	return fmt.Sprintf("CyberEye-aiguard Gateway: %s gửi câu hỏi tới %s", ref.User, ref.Provider)
}

// reject: trả lỗi đúng định dạng API để công cụ AI hiển thị thông báo cho người dùng, đồng thời ghi sự kiện.
func (g *Gateway) reject(w http.ResponseWriter, prov string, ref *GatewayRef, fs findings, reason, msg string) {
	e := g.event("gateway_request")
	e.AIGuard.Gateway = ref
	e.AIGuard.Verdict = GwBlock
	e.AIGuard.Action = GwBlock
	e.AIGuard.Risk = "high"
	e.AIGuard.Result = reason
	if fs != nil {
		e.AIGuard.DLP = dlpRef(fs)
		top := fs.top()
		msg = g.cfg.BlockMessage + " (" + top.Rule + ")"
		if top.Kind == "fingerprint" || top.Kind == "marker" || top.Kind == "label" {
			msg += ". Nếu đang dùng AI Agent, hãy bắt đầu phiên mới (/clear) vì nội dung đã nằm trong lịch sử hội thoại."
		}
	}
	if reason == "external_denied" {
		e.AIGuard.Risk = "medium"
	}
	e.AIGuard.Message = gwMessage(ref, GwBlock, fs)
	if fs == nil {
		e.AIGuard.Message = "CyberEye-aiguard Gateway chặn yêu cầu của " + ref.User + ": " + msg
	}
	g.out.Write(e)
	status := http.StatusForbidden
	if reason == "too_large" {
		status = http.StatusRequestEntityTooLarge
	}
	writeAPIError(w, prov, status, "permission_error", msg)
}

func writeAPIError(w http.ResponseWriter, prov string, status int, typ, msg string) {
	// Claude Code coi 403 là lỗi xác thực ("Failed to authenticate") → dùng 400 để thông báo DLP hiện nguyên văn, không thử lại.
	if prov == "anthropic" && status == http.StatusForbidden {
		status, typ = http.StatusBadRequest, "invalid_request_error"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	var v any
	switch prov {
	case "anthropic":
		v = map[string]any{"type": "error", "error": map[string]any{"type": typ, "message": msg}}
	case "gemini":
		v = map[string]any{"error": map[string]any{"code": status, "message": msg, "status": "PERMISSION_DENIED"}}
	default:
		v = map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": "aiguard_dlp_blocked"}}
	}
	json.NewEncoder(w).Encode(v)
}

// ---------------- Quét nội dung JSON ----------------

type reqInfo struct {
	model                      string
	stream                     bool
	chars, attachments, images int
}

// Không quét: định nghĩa công cụ (dài, do nhà cung cấp viết) và siêu dữ liệu.
var skipSubtree = map[string]bool{"tools": true, "tool_choice": true, "functions": true, "metadata": true, "response_format": true, "generationConfig": true, "safetySettings": true}
var skipString = map[string]bool{"model": true, "role": true, "type": true, "id": true, "tool_use_id": true, "tool_call_id": true,
	"name": true, "signature": true, "media_type": true, "mime_type": true, "mimeType": true, "encrypted_content": true,
	"stop_reason": true, "status": true, "detail": true, "file_id": true, "cache_control": true}

// inspect phân tích body JSON, quét mọi chuỗi nội dung + file đính kèm, che dữ liệu nếu cần.
// Trả về body mới (nil nếu không đổi).
func (g *Gateway) inspect(body []byte, fs findings) ([]byte, reqInfo, error) {
	var info reqInfo
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, info, fmt.Errorf("JSON: %w", err)
	}
	if m, ok := root.(map[string]any); ok {
		info.model, _ = m["model"].(string)
		info.stream, _ = m["stream"].(bool)
	}
	changed := false
	var walk func(v any, key string, parent map[string]any) any
	walk = func(v any, key string, parent map[string]any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if skipSubtree[k] {
					continue
				}
				x[k] = walk(val, k, x)
			}
		case []any:
			for i := range x {
				x[i] = walk(x[i], key, parent)
			}
		case string:
			if g.attachment(key, x, parent, fs, &info) {
				return x
			}
			if skipString[key] {
				return x
			}
			info.chars += len([]rune(x))
			if nx := g.dlp.scanText(x, fs, false); nx != x {
				changed = true
				return nx
			}
		}
		return v
	}
	root = walk(root, "", nil)
	if !changed {
		return nil, info, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return nil, info, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), info, nil
}

var mimeExt = map[string]string{
	"application/pdf": ".pdf",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   ".docx",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         ".xlsx",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
	"application/vnd.oasis.opendocument.text":                                   ".odt",
}

// attachment nhận diện dữ liệu file trong JSON:
//
//	Anthropic: {"type":"base64","media_type":"application/pdf","data":"…"} hoặc {"type":"text","media_type":"text/plain","data":"…"}
//	OpenAI:    "data:application/pdf;base64,…" (file_data, image_url.url, input_file)
//	Gemini:    {"inline_data"/"inlineData": {"mime_type"/"mimeType": "…", "data": "…"}}
//
// Trả về true nếu chuỗi là dữ liệu file (đã xử lý, không quét như văn bản thường).
func (g *Gateway) attachment(key, s string, parent map[string]any, fs findings, info *reqInfo) bool {
	var mt, b64 string
	switch {
	case strings.HasPrefix(s, "data:") && strings.Contains(s[:min(len(s), 200)], ";base64,"):
		head, data, _ := strings.Cut(s, ",")
		mt = strings.TrimSuffix(strings.TrimPrefix(head, "data:"), ";base64")
		b64 = data
	case key == "data" && parent != nil:
		for _, k := range []string{"media_type", "mime_type", "mimeType"} {
			if v, ok := parent[k].(string); ok {
				mt = v
			}
		}
		if mt == "" {
			return false
		}
		if t, _ := parent["type"].(string); t == "text" { // Anthropic document dạng văn bản thuần
			info.attachments++
			info.chars += len(s)
			g.dlp.scanText(s, fs, true)
			return true
		}
		b64 = s
	case key == "file_data" && !strings.HasPrefix(s, "data:"):
		mt, b64 = "application/octet-stream", s
		if fn, ok := parent["filename"].(string); ok {
			if t := mime.TypeByExtension(strings.ToLower(fileExt(fn))); t != "" {
				mt = t
			}
		}
	default:
		return false
	}
	mt, _, _ = mime.ParseMediaType(mt)
	if strings.HasPrefix(mt, "image/") {
		info.images++
		if g.dlp.cfg.Images != GwAllow {
			fs.add(Finding{Rule: "Gửi hình ảnh (không quét được nội dung)", Kind: "image", Action: g.dlp.cfg.Images, Count: 1, Where: "attachment"})
		}
		return true
	}
	info.attachments++
	if !g.dlp.cfg.Attachments.Scan {
		return true
	}
	if len(b64) > (g.dlp.cfg.Attachments.MaxMB<<20)*4/3 {
		fs.add(Finding{Rule: "File đính kèm quá lớn để kiểm tra", Kind: "pattern", Action: GwBlock, Count: 1, Where: "attachment"})
		return true
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(b64)
	}
	if err != nil {
		fs.add(Finding{Rule: "File đính kèm không giải mã được", Kind: "pattern", Action: GwBlock, Count: 1, Where: "attachment"})
		return true
	}
	ext := mimeExt[mt]
	if ext == "" && strings.HasPrefix(mt, "text/") || mt == "application/json" || mt == "application/csv" {
		ext = ".txt"
	}
	if ext == "" {
		// định dạng lạ: thử như Office (zip) rồi như văn bản
		if bytes.HasPrefix(raw, []byte("PK")) {
			ext = ".docx"
		} else if bytes.HasPrefix(raw, []byte("%PDF")) {
			ext = ".pdf"
		} else {
			ext = ".txt"
		}
	}
	text, label, err := extractBytes(raw, ext)
	if err != nil && ext == ".pdf" {
		fs.add(Finding{Rule: "PDF không trích được nội dung", Kind: "pattern", Action: GwAlert, Count: 1, Where: "attachment"})
	}
	g.dlp.scanLabel(label, fs)
	info.chars += len([]rune(text))
	g.dlp.scanText(text, fs, true)
	return true
}

func fileExt(name string) string {
	if i := strings.LastIndex(name, "."); i >= 0 {
		return name[i:]
	}
	return ""
}

// ---------------- Tổng hợp lượt dùng ----------------

func (g *Gateway) countUsage(ref *GatewayRef, verdict string, n int64) {
	g.usageMu.Lock()
	defer g.usageMu.Unlock()
	k := ref.User + "|" + ref.Provider + "|" + ref.Model
	row := g.usage[k]
	if row == nil {
		row = &usageRow{User: ref.User, Dept: ref.Department, Provider: ref.Provider, Model: ref.Model}
		g.usage[k] = row
	}
	row.Requests++
	row.BytesIn += n
	switch verdict {
	case GwBlock:
		row.Blocked++
	case GwRedact:
		row.Redacted++
	case GwAlert:
		row.Alerted++
	}
}

func (g *Gateway) usageLoop() {
	t := time.NewTicker(time.Duration(g.cfg.Output.UsageMinutes) * time.Minute)
	for range t.C {
		g.flushUsage()
	}
}

func (g *Gateway) flushUsage() {
	g.usageMu.Lock()
	rows := g.usage
	g.usage = map[string]*usageRow{}
	g.usageMu.Unlock()
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Strings(keys) // thứ tự ổn định: log dễ đọc, kiểm thử lặp lại được
	for _, k := range keys {
		r := rows[k]
		e := g.event("gateway_usage")
		e.AIGuard.Gateway = &GatewayRef{User: r.User, Department: r.Dept, Provider: r.Provider, Model: r.Model,
			Requests: r.Requests, Blocked: r.Blocked, Redacted: r.Redacted, Alerted: r.Alerted, BytesIn: r.BytesIn}
		e.AIGuard.Message = fmt.Sprintf("CyberEye-aiguard Gateway: %s gửi %d yêu cầu tới %s/%s (%d bị chặn, %d đã che)", r.User, r.Requests, r.Provider, r.Model, r.Blocked, r.Redacted)
		g.out.Write(e)
	}
}
