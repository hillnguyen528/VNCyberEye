package main

// Data Guard: (1) quét tìm tài liệu mật trên máy, (2) phát hiện / chặn AI Agent truy cập dữ liệu được bảo vệ.
// Chỉ ghi siêu dữ liệu (đường dẫn, độ mật, dấu hiệu khớp, SHA-256) — KHÔNG gửi nội dung tài liệu đi đâu cả.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/text/unicode/norm"
)

// Mức độ mật, xếp từ cao xuống thấp (dùng để chọn mức cao nhất khi một file khớp nhiều dấu hiệu).
var levelRank = map[string]int{"TUYỆT MẬT": 4, "TỐI MẬT": 3, "MẬT": 2, "NHÃN": 1, "TỪ KHOÁ": 1}

type Marker struct {
	Name    string `yaml:"name"`
	Level   string `yaml:"level"`
	Pattern string `yaml:"pattern"`
	re      *regexp.Regexp
}

type DataProtection struct {
	Enabled bool `yaml:"enabled"`
	// alert | kill_process (kết thúc tiến trình đang đọc) | kill_agent (kết thúc cả AI Agent)
	OnAccess       string   `yaml:"on_access"`
	ProtectedPaths []string `yaml:"protected_paths"`
	Scan           struct {
		Enabled          bool     `yaml:"enabled"`
		Roots            []string `yaml:"roots"`
		Exclude          []string `yaml:"exclude"`
		Extensions       []string `yaml:"extensions"`
		MaxFileMB        int      `yaml:"max_file_mb"`
		MaxFiles         int      `yaml:"max_files"`
		IntervalHours    int      `yaml:"interval_hours"`
		AutoProtect      bool     `yaml:"auto_protect"`       // tài liệu mật tìm được → tự thêm vào vùng bảo vệ
		ProtectParentDir bool     `yaml:"protect_parent_dir"` // bảo vệ cả thư mục chứa tài liệu mật
		// Tên nhãn Microsoft Purview / AIP được coi là mật (so khớp không phân biệt hoa thường, chứa chuỗi)
		SensitivityLabels []string `yaml:"sensitivity_labels"`
	} `yaml:"scan"`
	Markers []Marker `yaml:"markers"`
}

func (d *DataProtection) prepare() error {
	if d.OnAccess == "" {
		d.OnAccess = "alert"
	}
	switch d.OnAccess {
	case "alert", "kill_process", "kill_agent":
	default:
		return fmt.Errorf("data_protection.on_access không hợp lệ: %q", d.OnAccess)
	}
	s := &d.Scan
	if s.MaxFileMB <= 0 {
		s.MaxFileMB = 25
	}
	if s.MaxFiles <= 0 {
		s.MaxFiles = 200000
	}
	if s.IntervalHours <= 0 {
		s.IntervalHours = 24
	}
	if len(s.Extensions) == 0 {
		s.Extensions = []string{".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".pdf", ".txt", ".md", ".csv", ".rtf"}
	}
	for i, e := range s.Extensions {
		s.Extensions[i] = strings.ToLower(e)
	}
	for i := range d.Markers {
		m := &d.Markers[i]
		re, err := regexp.Compile(m.Pattern)
		if err != nil {
			return fmt.Errorf("marker %s: %w", m.Name, err)
		}
		m.re = re
		if m.Level == "" {
			m.Level = "TỪ KHOÁ"
		}
	}
	return nil
}

// ---------------- Vùng bảo vệ ----------------

// normPath chuẩn hoá để so khớp: dấu /, bỏ / cuối, chữ thường trên Windows/macOS (hệ tệp không phân biệt hoa thường).
func normPath(p string) string {
	p = filepath.ToSlash(filepath.Clean(p))
	if goos == "windows" || goos == "darwin" {
		p = strings.ToLower(p)
	}
	return strings.TrimSuffix(p, "/")
}

type protectedSet struct {
	mu        sync.RWMutex
	adminDirs []string          // vùng do quản trị khai báo trong chính sách
	dirs      []string          // adminDirs + thư mục cha của tài liệu mật (nếu bật) — khớp tiền tố
	files     map[string]string // tài liệu mật tìm được (đã chuẩn hoá) → độ mật
	orig      map[string]string // đường dẫn chuẩn hoá → đường dẫn gốc (để hiển thị)
}

func (ps *protectedSet) set(admin, dirs []string, files map[string]string, orig ...map[string]string) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.adminDirs, ps.dirs, ps.files = admin, dirs, files
	ps.orig = nil
	if len(orig) > 0 {
		ps.orig = orig[0]
	}
}

func (ps *protectedSet) display(n string) string {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	if o, ok := ps.orig[n]; ok {
		return o
	}
	return n
}

// declared: đường dẫn có nằm trong vùng bảo vệ do quản trị khai báo không.
func (ps *protectedSet) declared(p string) bool {
	n := normPath(p)
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	for _, d := range ps.adminDirs {
		if n == d || strings.HasPrefix(n, d+"/") {
			return true
		}
	}
	return false
}

// match trả về (đường dẫn vùng bảo vệ khớp, độ mật nếu là file mật đã biết).
func (ps *protectedSet) match(p string) (string, string, bool) {
	if p == "" {
		return "", "", false
	}
	n := normPath(p)
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	if lv, ok := ps.files[n]; ok {
		return n, lv, true
	}
	for _, d := range ps.dirs {
		if n == d || strings.HasPrefix(n, d+"/") {
			return d, "", true
		}
	}
	return "", "", false
}

// matchText tìm đường dẫn vùng bảo vệ xuất hiện trong một chuỗi (dòng lệnh).
func (ps *protectedSet) matchText(s string) (string, string, bool) {
	n := strings.ReplaceAll(s, `\`, "/")
	if goos == "windows" || goos == "darwin" {
		n = strings.ToLower(n)
	}
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	for _, d := range ps.dirs {
		if strings.Contains(n, d) {
			return d, "", true
		}
	}
	for f, lv := range ps.files {
		if strings.Contains(n, f) {
			return f, lv, true
		}
		// tên file đủ đặc trưng (vd. lệnh chạy trong cùng thư mục: cat "BaoCao-Mat.docx")
		if b := f[strings.LastIndex(f, "/")+1:]; len(b) >= 8 && strings.Contains(n, b) {
			return f, lv, true
		}
	}
	return "", "", false
}

// rebuildProtected mở rộng protected_paths ({home}, biến môi trường, glob) + file mật đã quét được.
func (g *Guard) rebuildProtected() {
	dp := &g.pol.DataProtection
	var dirs []string
	for _, tpl := range dp.ProtectedPaths {
		for _, p := range expandPath(tpl, homeDirs()) {
			if strings.ContainsAny(p, "*?[") {
				m, _ := filepath.Glob(p)
				for _, x := range m {
					dirs = append(dirs, normPath(x))
				}
				continue
			}
			dirs = append(dirs, normPath(p))
		}
	}
	slices.Sort(dirs)
	admin := slices.Clone(slices.Compact(dirs))
	files, orig := map[string]string{}, map[string]string{}
	for _, tpl := range dp.ProtectedPaths {
		for _, p := range expandPath(tpl, homeDirs()) {
			orig[normPath(p)] = filepath.Clean(p)
		}
	}
	if dp.Scan.AutoProtect {
		g.dataIdx.mu.Lock()
		for p, e := range g.dataIdx.Files {
			if e.Level == "" {
				continue
			}
			files[normPath(p)] = e.Level
			orig[normPath(p)] = p
			if dp.Scan.ProtectParentDir {
				dirs = append(dirs, normPath(filepath.Dir(p)))
			}
		}
		g.dataIdx.mu.Unlock()
	}
	slices.Sort(dirs)
	g.protected.set(admin, slices.Compact(dirs), files, orig)
}

// ---------------- AI Agent truy cập dữ liệu ----------------

func (g *Guard) checkDataAccess() {
	dp := &g.pol.DataProtection
	if !dp.Enabled {
		return
	}
	now := time.Now()
	for k, t := range g.dataSeen {
		if now.Sub(t) > time.Hour {
			delete(g.dataSeen, k)
		}
	}
	type cand struct{ pi, agent *procInfo }
	var cands []cand
	for _, pi := range g.snap {
		if pi.PID == int32(os.Getpid()) {
			continue
		}
		// Chỉ xét AI Agent và mọi tiến trình con cháu của nó (shell, cat, python, rg...).
		agent := pi
		if pi.Sig == nil || (pi.Sig.Category != "cli-agent" && pi.Sig.Category != "ide-agent") {
			agent = g.ancestor(pi, func(a *procInfo) bool {
				return a.Sig != nil && (a.Sig.Category == "cli-agent" || a.Sig.Category == "ide-agent")
			})
			if agent == nil {
				continue
			}
		}
		// Gốc của AI Agent (bỏ qua tiến trình phụ cùng công cụ)
		for {
			up := g.ancestor(agent, func(a *procInfo) bool { return a.Sig == agent.Sig })
			if up == nil {
				break
			}
			agent = up
		}
		cands = append(cands, cand{pi, agent})
	}
	if len(cands) == 0 {
		return
	}
	var rest []cand
	for _, c := range cands {
		p, err := process.NewProcess(c.pi.PID)
		if err != nil {
			continue
		}
		// 1) thư mục làm việc nằm trong vùng bảo vệ → AI đọc được mọi thứ trong đó
		if cwd, err := p.Cwd(); err == nil {
			if hit, lv, ok := g.protected.match(cwd); ok {
				g.onDataAccess(c.pi, c.agent, "cwd", cwd, hit, lv)
				continue
			}
		}
		// 2) dòng lệnh nhắc tới đường dẫn được bảo vệ (cat, Get-Content, python đọc file...)
		if c.pi != c.agent || c.pi.Sig == nil {
			if hit, lv, ok := g.protected.matchText(c.pi.cmdline()); ok {
				g.onDataAccess(c.pi, c.agent, "cmdline", g.protected.display(hit), hit, lv)
				continue
			}
		}
		rest = append(rest, c)
	}
	// 3) file đang mở (một lần gọi cho tất cả tiến trình)
	pids := make([]int32, 0, len(rest))
	for _, c := range rest {
		pids = append(pids, c.pi.PID)
	}
	open := openFiles(pids)
	for _, c := range rest {
		for _, f := range open[c.pi.PID] {
			if hit, lv, ok := g.protected.match(f); ok {
				g.onDataAccess(c.pi, c.agent, "open_file", f, hit, lv)
				break
			}
		}
	}
}

// openFilesGopsutil: Linux (/proc/<pid>/fd) và Windows (handle) qua gopsutil.
func openFilesGopsutil(pids []int32) map[int32][]string {
	out := map[int32][]string{}
	for _, pid := range pids {
		p, err := process.NewProcess(pid)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ofs, err := p.OpenFilesWithContext(ctx)
		cancel()
		if err != nil {
			continue
		}
		for _, of := range ofs {
			out[pid] = append(out[pid], of.Path)
		}
	}
	return out
}

func (g *Guard) onDataAccess(pi, agent *procInfo, how, path, hit, level string) {
	key := fmt.Sprintf("%d/%d/%s", pi.PID, pi.Create, hit)
	if _, dup := g.dataSeen[key]; dup {
		return
	}
	g.dataSeen[key] = time.Now()
	dp := &g.pol.DataProtection

	e := g.base("ai_data_access")
	e.AIGuard.Tool = toolRef(agent.Sig)
	e.AIGuard.Verdict = g.pol.verdict(agent.Sig.ID)
	e.AIGuard.Process = g.procRef(pi, g.pol.Privacy.ChildCmdline)
	if pi != agent {
		e.AIGuard.Parent = &ProcRef{PID: agent.PID, Name: agent.Name, Exe: agent.Exe}
	}
	e.AIGuard.Data = &DataRef{Path: path, Protected: hit, Level: level, Access: how, InsideProtected: true}
	e.AIGuard.Risk = "high"
	e.AIGuard.Action = ActionAlert
	what := "dữ liệu được bảo vệ"
	if level != "" {
		what = "tài liệu " + level
	}
	howVI := map[string]string{"cwd": "làm việc trong thư mục", "cmdline": "chạy lệnh truy cập", "open_file": "đang mở file"}[how]
	e.AIGuard.Message = fmt.Sprintf("%s %s %s: %s", agent.Sig.Name, howVI, what, path)

	switch dp.OnAccess {
	case "kill_process":
		e.AIGuard.Action = ActionKill
		e.AIGuard.Result = g.killTree(pi)
	case "kill_agent":
		e.AIGuard.Action = ActionKill
		e.AIGuard.Result = g.killTree(agent)
	}
	if e.AIGuard.Result == "done" {
		e.AIGuard.Message += " — đã kết thúc"
	}
	g.out.Write(e)
	if g.pol.Response.NotifyUser {
		go notifyUser(agent, fmt.Sprintf("CyberEye-aiguard: %s không được phép truy cập %s (%s). Sự việc đã được báo về bộ phận an ninh.", agent.Sig.Name, what, path))
	}
}

// ---------------- Quét tài liệu mật ----------------

type dataEntry struct {
	Size   int64  `json:"size"`
	Mtime  int64  `json:"mtime"`
	Level  string `json:"level,omitempty"`
	Marker string `json:"marker,omitempty"`
}

type dataIndex struct {
	mu       sync.Mutex
	path     string
	Files    map[string]dataEntry `json:"files"`
	LastScan time.Time            `json:"last_scan"`
}

func loadDataIndex(path string) *dataIndex {
	ix := &dataIndex{path: path, Files: map[string]dataEntry{}}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, ix)
		if ix.Files == nil {
			ix.Files = map[string]dataEntry{}
		}
	}
	return ix
}

func (ix *dataIndex) save() {
	if ix.path == "" {
		return
	}
	ix.mu.Lock()
	b, err := json.Marshal(ix)
	ix.mu.Unlock()
	if err == nil {
		tmp := ix.path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, ix.path)
		}
	}
}

// maybeScanData chạy quét nền theo chu kỳ (không chặn vòng quét tiến trình).
func (g *Guard) maybeScanData(force bool) {
	dp := &g.pol.DataProtection
	if !dp.Enabled || !dp.Scan.Enabled || g.scanning.Load() {
		return
	}
	g.dataIdx.mu.Lock()
	last := g.dataIdx.LastScan
	g.dataIdx.mu.Unlock()
	if !force && time.Since(last) < time.Duration(dp.Scan.IntervalHours)*time.Hour {
		return
	}
	g.scanning.Store(true)
	run := func() {
		defer g.scanning.Store(false)
		g.scanData()
	}
	if force {
		run()
	} else {
		go run()
	}
}

func (g *Guard) scanData() {
	dp := g.pol.DataProtection // bản sao: chính sách có thể được nạp lại trong lúc quét
	start := time.Now()
	homes := homeDirs()
	var roots []string
	for _, r := range dp.Scan.Roots {
		roots = append(roots, expandPath(r, homes)...)
	}
	var excl []string
	for _, x := range dp.Scan.Exclude {
		for _, p := range expandPath(x, homes) {
			excl = append(excl, normPath(p))
		}
	}
	seen := map[string]bool{}
	files, found, newFound, unsupported := 0, 0, 0, 0
	maxSize := int64(dp.Scan.MaxFileMB) << 20

	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			np := normPath(p)
			if d.IsDir() {
				name := d.Name()
				if np != normPath(root) && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "AppData" || name == "Library" ||
					slices.ContainsFunc(excl, func(x string) bool { return np == x || strings.HasPrefix(np, x+"/") })) {
					return fs.SkipDir
				}
				return nil
			}
			if files >= dp.Scan.MaxFiles || !d.Type().IsRegular() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if !slices.Contains(dp.Scan.Extensions, ext) || strings.HasPrefix(d.Name(), "~$") {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() > maxSize || info.Size() == 0 {
				return nil
			}
			files++
			seen[p] = true
			g.dataIdx.mu.Lock()
			old, ok := g.dataIdx.Files[p]
			g.dataIdx.mu.Unlock()
			if ok && old.Size == info.Size() && old.Mtime == info.ModTime().Unix() {
				if old.Level != "" {
					found++
				}
				return nil // không đổi kể từ lần quét trước
			}
			level, marker, err := classifyFile(p, ext, &dp)
			if err != nil {
				unsupported++
			}
			ent := dataEntry{Size: info.Size(), Mtime: info.ModTime().Unix(), Level: level, Marker: marker}
			g.dataIdx.mu.Lock()
			g.dataIdx.Files[p] = ent
			g.dataIdx.mu.Unlock()
			if level != "" {
				found++
				if !ok || old.Level != level {
					newFound++
					g.onClassified(p, ent, homes)
				}
			}
			return nil
		})
	}
	// bỏ file đã bị xoá / di chuyển khỏi chỉ mục
	g.dataIdx.mu.Lock()
	for p := range g.dataIdx.Files {
		if !seen[p] {
			delete(g.dataIdx.Files, p)
		}
	}
	g.dataIdx.LastScan = time.Now()
	g.dataIdx.mu.Unlock()
	g.dataIdx.save()
	g.rebuildProtected()

	e := g.base("data_scan")
	e.AIGuard.Scan = &ScanRef{Files: files, Classified: found, New: newFound, Unreadable: unsupported, Seconds: int(time.Since(start).Seconds())}
	e.AIGuard.Message = fmt.Sprintf("Quét tài liệu mật: %d file, %d tài liệu mật (%d mới)", files, found, newFound)
	g.out.Write(e)
}

func (g *Guard) onClassified(p string, ent dataEntry, homes []string) {
	inside := g.protected.declared(p)
	e := g.base("data_classified")
	e.AIGuard.Data = &DataRef{Path: p, Level: ent.Level, Marker: ent.Marker, InsideProtected: inside,
		Owner: ownerOfPath(p, homes), Size: ent.Size, SHA256: g.fileHash(p)}
	e.AIGuard.Risk = "low"
	if !inside {
		e.AIGuard.Risk = "medium"
		if levelRank[ent.Level] >= 3 {
			e.AIGuard.Risk = "high"
		}
	}
	where := "trong vùng bảo vệ"
	if !inside {
		where = "NGOÀI vùng bảo vệ"
	}
	e.AIGuard.Message = fmt.Sprintf("Tài liệu %s (%s) %s: %s", ent.Level, ent.Marker, where, p)
	g.out.Write(e)
}

// ---------------- Trích văn bản & phân loại ----------------

var (
	tagRe      = regexp.MustCompile(`<[^>]+>`)
	paraEndRe  = regexp.MustCompile(`</(w:p|a:p|text:p|text:h|si|row)>|<w:br/>|<w:cr/>|<text:line-break/>|<w:tab/>`)
	msipNameRe = regexp.MustCompile(`name="MSIP_Label_[0-9a-fA-F-]+_Name"[^>]*>\s*<vt:lpwstr>([^<]+)</vt:lpwstr>`)
)

func classifyFile(p, ext string, dp *DataProtection) (level, marker string, err error) {
	text, label, err := extractText(p, ext)
	if label != "" {
		for _, want := range dp.Scan.SensitivityLabels {
			if strings.Contains(strings.ToLower(label), strings.ToLower(want)) {
				level, marker = "NHÃN", "nhãn: "+label
				break
			}
		}
	}
	if text == "" {
		return level, marker, err
	}
	text = norm.NFC.String(text)
	for i := range dp.Markers {
		m := &dp.Markers[i]
		if m.re.MatchString(text) && levelRank[m.Level] > levelRank[level] {
			level, marker = m.Level, m.Name
		}
	}
	return level, marker, err
}

// extractText trả về văn bản (mỗi đoạn một dòng) và nhãn độ nhạy cảm (Microsoft Purview) nếu có.
func extractText(p, ext string) (string, string, error) {
	const maxText = 4 << 20
	switch ext {
	case ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp":
		zr, err := zip.OpenReader(p)
		if err != nil {
			return "", "", err
		}
		defer zr.Close()
		t, label := officeText(&zr.Reader, maxText)
		return t, label, nil
	case ".pdf":
		// Không tự giải mã PDF (font CID tiếng Việt): dùng pdftotext (poppler) nếu có, chỉ 3 trang đầu — nơi đóng dấu độ mật.
		bin, err := exec.LookPath("pdftotext")
		if err != nil {
			return "", "", fmt.Errorf("thiếu pdftotext")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, bin, "-l", "3", "-enc", "UTF-8", "-layout", p, "-").Output()
		return string(out), "", err
	default: // txt, md, csv, rtf
		f, err := os.Open(p)
		if err != nil {
			return "", "", err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxText))
		if bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
			b = b[3:]
		}
		return string(b), "", err
	}
}

// officeText lấy văn bản (mỗi đoạn một dòng) + nhãn Purview từ file Office Open XML / OpenDocument.
func officeText(zr *zip.Reader, maxText int) (string, string) {
	var buf strings.Builder
	label := ""
	for _, f := range zr.File {
		n := f.Name
		want := n == "word/document.xml" || strings.HasPrefix(n, "word/header") || strings.HasPrefix(n, "word/footer") ||
			n == "xl/sharedStrings.xml" || strings.HasPrefix(n, "ppt/slides/slide") || n == "content.xml" || n == "styles.xml"
		if n == "docProps/custom.xml" {
			if b, err := readZip(f, 1<<20); err == nil {
				if m := msipNameRe.FindSubmatch(b); m != nil {
					label = html.UnescapeString(string(m[1]))
				}
			}
			continue
		}
		if !want || !strings.HasSuffix(n, ".xml") || buf.Len() > maxText {
			continue
		}
		b, err := readZip(f, int64(maxText))
		if err != nil {
			continue
		}
		b = paraEndRe.ReplaceAll(b, []byte("\n"))
		buf.WriteString(html.UnescapeString(string(tagRe.ReplaceAll(b, nil))))
		buf.WriteByte('\n')
	}
	return buf.String(), label
}

// extractBytes: như extractText nhưng cho dữ liệu trong bộ nhớ (file đính kèm gửi qua CyberEye-aiguard Gateway).
func extractBytes(b []byte, ext string) (string, string, error) {
	const maxText = 4 << 20
	switch ext {
	case ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp":
		zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return "", "", err
		}
		t, label := officeText(zr, maxText)
		return t, label, nil
	case ".pdf":
		f, err := os.CreateTemp("", "aiguard-*.pdf")
		if err != nil {
			return "", "", err
		}
		defer os.Remove(f.Name())
		f.Write(b)
		f.Close()
		return extractText(f.Name(), ".pdf")
	default:
		b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
		if len(b) > maxText {
			b = b[:maxText]
		}
		return string(b), "", nil
	}
}

func readZip(f *zip.File, max int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, max))
}
