package main

// DLP của CyberEye-aiguard Gateway: quét nội dung câu hỏi / kết quả công cụ / file đính kèm trước khi gửi ra dịch vụ AI.
// Ba loại luật:
//   markers      — dấu độ mật (TUYỆT MẬT / TỐI MẬT / MẬT / "Độ mật:" …), dùng chung định dạng với Data Guard
//   patterns     — regex dữ liệu nhạy cảm (CCCD, SĐT, khoá API, khoá riêng tư, mật khẩu, IP nội bộ, từ khoá dự án…)
//   fingerprints — "dấu vân tay" các tài liệu mật đã đăng ký: phát hiện trích đoạn dù đã bỏ dấu độ mật
// Hành động: block > redact > alert > allow (lấy mức nặng nhất trong các luật khớp).

import (
	"fmt"
	"hash/fnv"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

const (
	GwAllow  = "allow"
	GwAlert  = "alert"
	GwRedact = "redact"
	GwBlock  = "block"
)

var actionRank = map[string]int{GwAllow: 0, GwAlert: 1, GwRedact: 2, GwBlock: 3}

type DLPPattern struct {
	Name    string `yaml:"name"`
	Pattern string `yaml:"pattern"`
	Action  string `yaml:"action"`  // block | redact | alert
	Replace string `yaml:"replace"` // chuỗi thay thế khi redact, mặc định [<Name>]
	re      *regexp.Regexp
}

type DLPConfig struct {
	Markers      []Marker          `yaml:"markers"`
	LevelActions map[string]string `yaml:"level_actions"` // độ mật → hành động
	Patterns     []DLPPattern      `yaml:"patterns"`
	Fingerprints struct {
		Dirs         []string `yaml:"dirs"`
		ShingleWords int      `yaml:"shingle_words"`
		MinMatches   int      `yaml:"min_matches"`
		Action       string   `yaml:"action"`
	} `yaml:"fingerprints"`
	Attachments struct {
		Scan  bool `yaml:"scan"`
		MaxMB int  `yaml:"max_mb"`
		// Hành động khi luật "redact" khớp bên trong file đính kèm (không thể che trong file nhị phân)
		RedactInFile string `yaml:"redact_in_file"`
	} `yaml:"attachments"`
	Images            string   `yaml:"images"` // allow | alert | block
	SensitivityLabels []string `yaml:"sensitivity_labels"`
}

func (c *DLPConfig) prepare() error {
	dp := DataProtection{Markers: c.Markers}
	if err := dp.prepare(); err != nil {
		return err
	}
	c.Markers = dp.Markers
	if c.LevelActions == nil {
		c.LevelActions = map[string]string{}
	}
	for lv, a := range map[string]string{"TUYỆT MẬT": GwBlock, "TỐI MẬT": GwBlock, "MẬT": GwBlock, "NHÃN": GwBlock, "TỪ KHOÁ": GwAlert} {
		if _, ok := c.LevelActions[lv]; !ok {
			c.LevelActions[lv] = a
		}
	}
	for i := range c.Patterns {
		p := &c.Patterns[i]
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			return fmt.Errorf("dlp pattern %s: %w", p.Name, err)
		}
		p.re = re
		if p.Action == "" {
			p.Action = GwAlert
		}
		if _, ok := actionRank[p.Action]; !ok {
			return fmt.Errorf("dlp pattern %s: action %q", p.Name, p.Action)
		}
		if p.Replace == "" {
			p.Replace = "[" + p.Name + "]"
		}
	}
	f := &c.Fingerprints
	if f.ShingleWords <= 0 {
		f.ShingleWords = 8
	}
	if f.MinMatches <= 0 {
		f.MinMatches = 3
	}
	if f.Action == "" {
		f.Action = GwBlock
	}
	if c.Attachments.MaxMB <= 0 {
		c.Attachments.MaxMB = 20
	}
	if c.Attachments.RedactInFile == "" {
		c.Attachments.RedactInFile = GwBlock
	}
	if c.Images == "" {
		c.Images = GwAlert
	}
	return nil
}

// Finding: một luật đã khớp — KHÔNG chứa nội dung khớp.
type Finding struct {
	Rule   string `json:"rule"`
	Kind   string `json:"kind"` // marker | pattern | fingerprint | label | image
	Level  string `json:"level,omitempty"`
	Action string `json:"action"`
	Count  int    `json:"count"`
	Where  string `json:"where"` // text | attachment
}

type findings map[string]*Finding

func (fs findings) add(f Finding) {
	key := f.Kind + "|" + f.Rule + "|" + f.Where
	if old, ok := fs[key]; ok {
		old.Count += f.Count
		return
	}
	cp := f
	fs[key] = &cp
}

func (fs findings) verdict() string {
	v := GwAllow
	for _, f := range fs {
		if actionRank[f.Action] > actionRank[v] {
			v = f.Action
		}
	}
	return v
}

// top: luật nặng nhất (để hiển thị / rule Wazuh).
func (fs findings) top() *Finding {
	var best *Finding
	for _, f := range fs {
		if best == nil || actionRank[f.Action] > actionRank[best.Action] ||
			(actionRank[f.Action] == actionRank[best.Action] && levelRank[f.Level] > levelRank[best.Level]) {
			best = f
		}
	}
	return best
}

func (fs findings) sorted() []*Finding {
	out := make([]*Finding, 0, len(fs))
	for _, f := range fs {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if actionRank[out[i].Action] != actionRank[out[j].Action] {
			return actionRank[out[i].Action] > actionRank[out[j].Action]
		}
		return out[i].Rule < out[j].Rule
	})
	return out
}

// ---------------- Dấu vân tay tài liệu mật ----------------

type fpDoc struct {
	Name  string
	Level string
}

type fingerprintDB struct {
	mu      sync.RWMutex
	k       int
	shingle map[uint64]int32 // hash → chỉ số tài liệu (tài liệu đầu tiên chứa đoạn đó)
	docs    []fpDoc
}

// words chuẩn hoá: NFC, chữ thường, chỉ giữ chữ và số → bỏ qua khác biệt định dạng/xuống dòng/dấu câu.
func fpWords(s string) []string {
	s = strings.ToLower(norm.NFC.String(s))
	return strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
}

func shingles(words []string, k int, fn func(uint64)) {
	if len(words) < k {
		return
	}
	h := fnv.New64a()
	for i := 0; i+k <= len(words); i++ {
		h.Reset()
		for _, w := range words[i : i+k] {
			h.Write([]byte(w))
			h.Write([]byte{0})
		}
		fn(h.Sum64())
	}
}

// loadFingerprints đọc các tài liệu mật đã đăng ký; chỉ giữ hash trong bộ nhớ, không lưu nội dung.
func loadFingerprints(cfg *DLPConfig) (*fingerprintDB, error) {
	db := &fingerprintDB{k: cfg.Fingerprints.ShingleWords, shingle: map[uint64]int32{}}
	dp := &DataProtection{Markers: cfg.Markers}
	dp.Scan.SensitivityLabels = cfg.SensitivityLabels
	for _, dir := range cfg.Fingerprints.Dirs {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if !strings.Contains(".docx.xlsx.pptx.odt.ods.odp.pdf.txt.md.csv.rtf", ext) || ext == "" {
				return nil
			}
			text, _, err := extractText(p, ext)
			if err != nil || strings.TrimSpace(text) == "" {
				return nil
			}
			level, _, _ := classifyFile(p, ext, dp)
			if level == "" {
				level = "MẬT" // tài liệu được đăng ký là mật, kể cả khi không có dấu
			}
			rel, _ := filepath.Rel(dir, p)
			idx := int32(len(db.docs))
			db.docs = append(db.docs, fpDoc{Name: filepath.ToSlash(rel), Level: level})
			shingles(fpWords(text), db.k, func(h uint64) {
				if _, ok := db.shingle[h]; !ok {
					db.shingle[h] = idx
				}
			})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return db, nil
}

// match trả về các tài liệu có ≥ min đoạn trùng với văn bản.
func (db *fingerprintDB) match(text string, min int) []fpDoc {
	if db == nil || len(db.shingle) == 0 {
		return nil
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	hits := map[int32]int{}
	seen := map[uint64]bool{}
	shingles(fpWords(text), db.k, func(h uint64) {
		if seen[h] {
			return
		}
		seen[h] = true
		if idx, ok := db.shingle[h]; ok {
			hits[idx]++
		}
	})
	var out []fpDoc
	for idx, n := range hits {
		if n >= min {
			out = append(out, db.docs[idx])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ---------------- Quét một đoạn văn bản ----------------

type dlpEngine struct {
	cfg *DLPConfig
	fp  *fingerprintDB
}

// scanText quét và (nếu luật yêu cầu) che dữ liệu; trả về văn bản sau khi che.
// inFile=true: văn bản trích từ file đính kèm → không che được, luật redact chuyển thành RedactInFile.
func (e *dlpEngine) scanText(s string, fs findings, inFile bool) string {
	if s == "" {
		return s
	}
	where := "text"
	if inFile {
		where = "attachment"
	}
	n := norm.NFC.String(s)
	for i := range e.cfg.Markers {
		m := &e.cfg.Markers[i]
		if c := len(m.re.FindAllStringIndex(n, 10)); c > 0 {
			fs.add(Finding{Rule: m.Name, Kind: "marker", Level: m.Level, Action: e.cfg.LevelActions[m.Level], Count: c, Where: where})
		}
	}
	changed := false
	for i := range e.cfg.Patterns {
		p := &e.cfg.Patterns[i]
		locs := p.re.FindAllStringIndex(n, -1)
		if len(locs) == 0 {
			continue
		}
		act := p.Action
		if act == GwRedact && inFile {
			act = e.cfg.Attachments.RedactInFile
		}
		fs.add(Finding{Rule: p.Name, Kind: "pattern", Action: act, Count: len(locs), Where: where})
		if act == GwRedact {
			n = p.re.ReplaceAllString(n, p.Replace)
			changed = true
		}
	}
	for _, d := range e.fp.match(n, e.cfg.Fingerprints.MinMatches) {
		fs.add(Finding{Rule: "Trích đoạn tài liệu mật: " + d.Name, Kind: "fingerprint", Level: d.Level, Action: e.cfg.Fingerprints.Action, Count: 1, Where: where})
	}
	if changed {
		return n
	}
	return s
}

func (e *dlpEngine) scanLabel(label string, fs findings) {
	for _, want := range e.cfg.SensitivityLabels {
		if label != "" && strings.Contains(strings.ToLower(label), strings.ToLower(want)) {
			fs.add(Finding{Rule: "Nhãn: " + label, Kind: "label", Level: "NHÃN", Action: e.cfg.LevelActions["NHÃN"], Count: 1, Where: "attachment"})
			return
		}
	}
}

func newDLPEngine(cfg *DLPConfig) (*dlpEngine, error) {
	if err := cfg.prepare(); err != nil {
		return nil, err
	}
	fp, err := loadFingerprints(cfg)
	if err != nil {
		return nil, err
	}
	return &dlpEngine{cfg: cfg, fp: fp}, nil
}
