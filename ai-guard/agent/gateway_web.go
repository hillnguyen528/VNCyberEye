package main

// Kiểm soát chat AI trên WEB (chatgpt.com, claude.ai, gemini…): extension trình duyệt (ai-guard/browser) gọi gateway
// trước khi câu hỏi / văn bản dán / file được gửi đi. Dùng CHUNG bộ luật DLP, khoá người dùng và log với API,
// nên một vi phạm qua web và qua API hiện cùng một kiểu trên Wazuh.
//
//	GET  /web/v1/policy  → danh sách trang AI + cách xử lý (extension lưu tạm)
//	POST /web/v1/check   → {metadata:{site,url,kind}, text, files:[{filename,file_data(base64)}]} → {verdict, text?, message, rules}
//	POST /web/v1/event   → {site, url, kind: blocked_site|gateway_unreachable|extension_started|upload_blocked}
//
// Xác thực: header X-Api-Key = khoá vce-… của người dùng (cấp bằng `cybereye-aiguard gateway-key`, đặt qua chính sách trình duyệt).
// Log KHÔNG chứa nội dung — chỉ người dùng, trang, luật DLP đã khớp, kết luận.

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	WebDLP   = "dlp"   // cho dùng, kiểm tra nội dung trước khi gửi
	WebAllow = "allow" // cho dùng, không kiểm tra (vd. AI nội bộ của đơn vị)
	WebBlock = "block" // cấm dùng trang này
)

type WebConfig struct {
	Enabled bool `yaml:"enabled"`
	// Origin của extension được gọi API (chrome-extension://<id>). Rỗng = mọi extension (chrome-extension://, moz-extension://).
	AllowedOrigins []string `yaml:"allowed_origins"`
	// Extension không liên lạc được gateway: true = chặn gửi (mặc định), false = cho gửi và báo lại sau.
	FailClosed *bool `yaml:"fail_closed"`
	// Trang AI không có trong danh sách (extension vẫn nhận ra qua danh sách tên miền đi kèm): dlp | allow | block
	DefaultAction string    `yaml:"default_action"`
	Upload        string    `yaml:"upload"` // file đính kèm: scan (mặc định) | block
	Sites         []WebSite `yaml:"sites"`
	Message       string    `yaml:"message"` // thông báo khi chặn
	SiteMessage   string    `yaml:"site_message"`
}

type WebSite struct {
	Match  string `yaml:"match" json:"match"`   // tên miền (khớp cả tên miền con)
	Name   string `yaml:"name" json:"name"`     // tên hiển thị
	Action string `yaml:"action" json:"action"` // dlp | allow | block
	Upload string `yaml:"upload" json:"upload,omitempty"`
}

func (c *WebConfig) prepare() error {
	if c.FailClosed == nil {
		t := true
		c.FailClosed = &t
	}
	if c.DefaultAction == "" {
		c.DefaultAction = WebDLP
	}
	if c.Upload == "" {
		c.Upload = "scan"
	}
	if c.Message == "" {
		c.Message = "CyberEye-aiguard đã chặn nội dung này vì chứa dữ liệu không được phép gửi cho AI bên ngoài đơn vị"
	}
	if c.SiteMessage == "" {
		c.SiteMessage = "Đơn vị không cho phép dùng dịch vụ AI này. Hãy dùng dịch vụ AI được phê duyệt."
	}
	ok := map[string]bool{WebDLP: true, WebAllow: true, WebBlock: true}
	if !ok[c.DefaultAction] {
		return fmt.Errorf("default_action %q không hợp lệ (dlp|allow|block)", c.DefaultAction)
	}
	if c.Upload != "scan" && c.Upload != "block" {
		return fmt.Errorf("upload %q không hợp lệ (scan|block)", c.Upload)
	}
	for i := range c.Sites {
		s := &c.Sites[i]
		s.Match = strings.ToLower(strings.TrimSpace(s.Match))
		if s.Match == "" || strings.ContainsAny(s.Match, "/:* ") {
			return fmt.Errorf("sites[%d].match phải là tên miền (vd. chatgpt.com)", i)
		}
		if s.Action == "" {
			s.Action = c.DefaultAction
		}
		if !ok[s.Action] {
			return fmt.Errorf("sites[%d] (%s): action %q không hợp lệ", i, s.Match, s.Action)
		}
		if s.Upload == "" {
			s.Upload = c.Upload
		}
		if s.Upload != "scan" && s.Upload != "block" {
			return fmt.Errorf("sites[%d] (%s): upload %q không hợp lệ", i, s.Match, s.Upload)
		}
	}
	return nil
}

// site trả về cấu hình của trang (khớp tên miền dài nhất, cả tên miền con). Trang lạ → default_action.
func (c *WebConfig) site(host string) WebSite {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	best := -1
	for i, s := range c.Sites {
		if (host == s.Match || strings.HasSuffix(host, "."+s.Match)) && (best < 0 || len(s.Match) > len(c.Sites[best].Match)) {
			best = i
		}
	}
	if best >= 0 {
		return c.Sites[best]
	}
	return WebSite{Match: host, Name: host, Action: c.DefaultAction, Upload: c.Upload}
}

// cors: chỉ trả header cho origin của extension, nên trang web thường không gọi được API này từ trình duyệt.
func (g *Gateway) cors(w http.ResponseWriter, r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true // không phải trình duyệt (curl, kịch bản mô phỏng)
	}
	allowed := false
	if len(g.cfg.Web.AllowedOrigins) == 0 {
		allowed = strings.HasPrefix(o, "chrome-extension://") || strings.HasPrefix(o, "moz-extension://")
	}
	for _, a := range g.cfg.Web.AllowedOrigins {
		allowed = allowed || o == a
	}
	if !allowed {
		return false
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", o)
	h.Set("Access-Control-Allow-Headers", "Content-Type, X-Api-Key")
	h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	h.Set("Access-Control-Max-Age", "600")
	h.Add("Vary", "Origin")
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

func (g *Gateway) serveWeb(w http.ResponseWriter, r *http.Request) {
	if !g.cfg.Web.Enabled {
		http.NotFound(w, r)
		return
	}
	if !g.cors(w, r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin không được phép"})
		return
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	user := g.authenticate(r)
	if user == nil {
		e := g.event("gateway_auth_failed")
		e.AIGuard.Gateway = &GatewayRef{User: "(không xác định)", ClientIP: clientIP(r), Provider: "web", Path: r.URL.Path}
		e.AIGuard.Risk = "medium"
		e.AIGuard.Message = "CyberEye-aiguard Gateway (web): khoá truy cập không hợp lệ từ " + clientIP(r)
		g.out.Write(e)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Khoá CyberEye-aiguard Gateway không hợp lệ"})
		return
	}
	switch {
	case r.URL.Path == "/web/v1/policy" && r.Method == http.MethodGet:
		g.webPolicy(w, user)
	case r.URL.Path == "/web/v1/check" && r.Method == http.MethodPost:
		g.webCheck(w, r, user)
	case r.URL.Path == "/web/v1/event" && r.Method == http.MethodPost:
		g.webEvent(w, r, user)
	default:
		http.NotFound(w, r)
	}
}

func (g *Gateway) webPolicy(w http.ResponseWriter, user *GatewayUser) {
	c := &g.cfg.Web
	writeJSON(w, http.StatusOK, map[string]any{
		"user": user.Name, "department": user.Department,
		"fail_closed": *c.FailClosed, "default_action": c.DefaultAction, "upload": c.Upload,
		"sites": c.Sites, "message": c.Message, "site_message": c.SiteMessage,
		"external_allowed": user.AllowExternal == nil || *user.AllowExternal,
	})
}

type webCheckReq struct {
	Metadata struct {
		Site string `json:"site"`
		URL  string `json:"url"`
		Kind string `json:"kind"` // prompt | paste | file
	} `json:"metadata"`
}

func (g *Gateway) webCheck(w http.ResponseWriter, r *http.Request, user *GatewayUser) {
	limit := int64(g.cfg.MaxBodyMB) << 20
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	r.Body.Close()
	var req webCheckReq
	if err == nil {
		err = json.Unmarshal(body, &req)
	}
	site := g.cfg.Web.site(req.Metadata.Site)
	kind := req.Metadata.Kind
	switch kind {
	case "prompt", "paste", "file":
	default:
		kind = "prompt"
	}
	ref := &GatewayRef{User: user.Name, Department: user.Department, ClientIP: clientIP(r), Provider: "web", Model: site.Match,
		Site: site.Match, Kind: kind, Path: urlPath(req.Metadata.URL)}
	resp := map[string]any{"site": site.Match}

	block := func(result, msg string, fs findings) {
		e := g.event("web_prompt")
		e.AIGuard.Gateway, e.AIGuard.Verdict, e.AIGuard.Action, e.AIGuard.Result, e.AIGuard.Risk = ref, GwBlock, GwBlock, result, "high"
		if fs != nil {
			e.AIGuard.DLP = dlpRef(fs)
			if t := fs.top(); t != nil {
				msg = g.cfg.Web.Message + " (" + t.Rule + ")"
				resp["rules"] = ruleNames(fs)
			}
			e.AIGuard.Message = fmt.Sprintf("Chặn %s gửi %s lên %s: %s", user.Name, kindVI(kind), site.Match, fs.top().Rule)
		} else {
			e.AIGuard.Risk = "medium"
			e.AIGuard.Message = fmt.Sprintf("Chặn %s gửi %s lên %s: %s", user.Name, kindVI(kind), site.Match, msg)
		}
		g.out.Write(e)
		g.countUsage(ref, GwBlock, int64(len(body)))
		resp["verdict"], resp["message"], resp["reason"] = GwBlock, msg, result
		writeJSON(w, http.StatusOK, resp)
	}

	switch {
	case err != nil || int64(len(body)) > limit:
		ref.Error = "nội dung quá lớn hoặc không đọc được"
		if *g.cfg.FailClosed {
			block("unparsable", "Không đọc được nội dung để kiểm tra", nil)
			return
		}
	case site.Action == WebBlock:
		block("site_blocked", g.cfg.Web.SiteMessage, nil)
		return
	case site.Action == WebAllow:
		resp["verdict"] = GwAllow
		writeJSON(w, http.StatusOK, resp)
		return
	case user.AllowExternal != nil && !*user.AllowExternal:
		block("external_denied", "Tài khoản của bạn chỉ được dùng AI nội bộ", nil)
		return
	case kind == "file" && site.Upload == "block":
		block("upload_blocked", "Đơn vị không cho phép tải file lên dịch vụ AI này", nil)
		return
	}

	fs := findings{}
	nb, info, ierr := g.inspect(body, fs)
	if ierr != nil && *g.cfg.FailClosed {
		block("unparsable", "Không đọc được nội dung để kiểm tra", nil)
		return
	}
	ref.PromptChars, ref.Attachments, ref.Images = info.chars, info.attachments, info.images
	verdict := fs.verdict()
	if verdict == GwBlock {
		block("dlp", "", fs)
		return
	}
	g.countUsage(ref, verdict, int64(len(body)))
	resp["verdict"] = verdict
	if verdict == GwRedact {
		// Trả lại văn bản đã che để extension thay vào ô nhập; người dùng thấy rõ phần bị che trước khi gửi.
		var red struct {
			Text string `json:"text"`
		}
		if nb != nil && json.Unmarshal(nb, &red) == nil && kind != "file" {
			resp["text"] = red.Text
		} else {
			verdict = GwBlock // không che được (vd. trong file) → chặn
			block("dlp", "", fs)
			return
		}
		resp["message"] = "Đã che dữ liệu nhạy cảm (" + fs.top().Rule + "). Kiểm tra lại rồi gửi."
	}
	if verdict != GwAllow {
		resp["rules"] = ruleNames(fs)
	}
	if verdict != GwAllow || g.cfg.Output.LogAllowedReq {
		e := g.event("web_prompt")
		e.AIGuard.Gateway, e.AIGuard.Verdict, e.AIGuard.Action = ref, verdict, verdict
		e.AIGuard.DLP = dlpRef(fs)
		e.AIGuard.Risk = map[string]string{GwAllow: "", GwAlert: "low", GwRedact: "medium"}[verdict]
		what := ""
		if t := fs.top(); t != nil {
			what = ": " + t.Rule
		}
		e.AIGuard.Message = fmt.Sprintf("%s gửi %s lên %s (%s)%s", user.Name, kindVI(kind), site.Match, map[string]string{GwAllow: "cho phép", GwAlert: "ghi nhận", GwRedact: "đã che"}[verdict], what)
		g.out.Write(e)
	}
	writeJSON(w, http.StatusOK, resp)
}

var webEventKinds = map[string]struct{ risk, msg string }{
	"blocked_site":        {"medium", "%s mở trang AI bị cấm %s (extension đã chặn)"},
	"gateway_unreachable": {"medium", "Extension của %s không liên lạc được CyberEye-aiguard Gateway khi dùng %s"},
	"extension_started":   {"", "Extension CyberEye-aiguard hoạt động trên trình duyệt của %s (%s)"},
	"upload_blocked":      {"medium", "%s bị chặn tải file lên %s"},
}

func (g *Gateway) webEvent(w http.ResponseWriter, r *http.Request, user *GatewayUser) {
	var req struct {
		Site, URL, Kind string
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON không hợp lệ"})
		return
	}
	k, ok := webEventKinds[req.Kind]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind không hợp lệ"})
		return
	}
	site := g.cfg.Web.site(req.Site)
	e := g.event("web_activity")
	e.AIGuard.Gateway = &GatewayRef{User: user.Name, Department: user.Department, ClientIP: clientIP(r), Provider: "web",
		Model: site.Match, Site: site.Match, Kind: req.Kind, Path: urlPath(req.URL)}
	e.AIGuard.Result, e.AIGuard.Risk = req.Kind, k.risk
	e.AIGuard.Message = fmt.Sprintf(k.msg, user.Name, site.Match)
	g.out.Write(e)
	writeJSON(w, http.StatusOK, map[string]string{"ok": "1"})
}

func ruleNames(fs findings) []string {
	var out []string
	for _, f := range fs.sorted() {
		out = append(out, f.Rule)
	}
	return out
}

// urlPath chỉ giữ đường dẫn (bỏ query/fragment có thể chứa nội dung), cắt ngắn.
func urlPath(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
		if j := strings.Index(u, "/"); j >= 0 {
			u = u[j:]
		} else {
			u = "/"
		}
	}
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if len(u) > 120 {
		u = u[:120]
	}
	return u
}

func kindVI(k string) string {
	if k == "paste" || k == "file" {
		return vi(k)
	}
	return vi("prompt")
}

// cmdGatewayCheck nạp cấu hình + dựng bộ DLP (biên dịch mọi regex, đọc tài liệu dấu vân tay) như lúc chạy thật, rồi thoát.
func cmdGatewayCheck(args []string) error {
	fs := flag.NewFlagSet("gateway-check", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/cybereye-aiguard-gateway/gateway.yml", "file cấu hình")
	fs.Parse(args)
	cfg, err := loadGatewayConfig(*cfgPath)
	if err != nil {
		return err
	}
	dlp, err := newDLPEngine(&cfg.DLP)
	if err != nil {
		return err
	}
	if len(cfg.Users) == 0 {
		return fmt.Errorf("chưa có người dùng nào (users:)")
	}
	web := "tắt"
	if cfg.Web.Enabled {
		web = fmt.Sprintf("bật, %d trang, mặc định %s, fail_closed=%v", len(cfg.Web.Sites), cfg.Web.DefaultAction, *cfg.Web.FailClosed)
	}
	if len(cfg.DLP.Fingerprints.Dirs) > 0 && len(dlp.fp.docs) == 0 {
		fmt.Printf("CẢNH BÁO: fingerprints.dirs %v không có tài liệu nào — chặn theo dấu vân tay sẽ không hoạt động\n", cfg.DLP.Fingerprints.Dirs)
	}
	fmt.Printf("cấu hình hợp lệ: %d upstream, %d người dùng, %d tài liệu mật (dấu vân tay), web: %s\n",
		len(cfg.Upstreams), len(cfg.Users), len(dlp.fp.docs), web)
	return nil
}
