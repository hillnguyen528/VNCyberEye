package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const product = "cybereye-aiguard"

// Event là một dòng JSON trong events.json — Wazuh agent đọc bằng <log_format>json</log_format>.
// Mọi trường nằm dưới khoá "aiguard" để rule Wazuh lọc bằng aiguard.*.
type Event struct {
	Timestamp string  `json:"timestamp"`
	AIGuard   Payload `json:"aiguard"`
}

type Payload struct {
	Product       string `json:"product"`
	Version       string `json:"version"`
	EventType     string `json:"event_type"` // ai_process | ai_child_exec | ai_network | ai_inventory | ai_data_access | data_classified | data_scan | policy | agent_health
	Host          string `json:"host"`
	OS            string `json:"os"`
	Mode          string `json:"mode,omitempty"`
	ModeVI        string `json:"mode_vi,omitempty"` // Mode bằng tiếng Việt (Write điền)
	Profile       string `json:"profile,omitempty"`
	PolicyVersion string `json:"policy_version,omitempty"`

	Tool      *ToolRef    `json:"tool,omitempty"`
	Verdict   string      `json:"verdict,omitempty"`
	Action    string      `json:"action,omitempty"`
	Result    string      `json:"result,omitempty"`    // kết quả hành động: done | failed | skipped_protected
	ResultVI  string      `json:"result_vi,omitempty"` // Result bằng tiếng Việt (Write điền) — luật Wazuh hiển thị trường này
	Risk      string      `json:"risk,omitempty"`      // low | medium | high
	Process   *ProcRef    `json:"process,omitempty"`
	Parent    *ProcRef    `json:"parent,omitempty"`
	Network   *NetRef     `json:"network,omitempty"`
	Inventory *InvRef     `json:"inventory,omitempty"`
	Health    *HealthRef  `json:"health,omitempty"`
	PolicyEvt *PolicyRef  `json:"policy,omitempty"`
	Data      *DataRef    `json:"data,omitempty"`
	Scan      *ScanRef    `json:"scan,omitempty"`
	Gateway   *GatewayRef `json:"gateway,omitempty"`
	DLP       *DLPRef     `json:"dlp,omitempty"`
	Message   string      `json:"message"`
}

type ToolRef struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Vendor   string `json:"vendor,omitempty"`
	Category string `json:"category,omitempty"`
}

type ProcRef struct {
	PID     int32  `json:"pid"`
	Name    string `json:"name"`
	Exe     string `json:"exe,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	User    string `json:"user,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Chain   string `json:"chain,omitempty"` // tên các tiến trình cha, gần nhất trước
}

type NetRef struct {
	RemoteIP   string `json:"remote_ip"`
	RemotePort uint32 `json:"remote_port"`
	Domain     string `json:"domain"`
	Vendor     string `json:"vendor,omitempty"`
	Kind       string `json:"kind,omitempty"`
}

type InvRef struct {
	Path string `json:"path"`
	User string `json:"user,omitempty"`
}

type HealthRef struct {
	UptimeSeconds  int64  `json:"uptime_seconds"`
	PolicyHash     string `json:"policy_hash"`
	PolicyVerified bool   `json:"policy_verified"`
	Signatures     int    `json:"signatures"`
	Processes      int    `json:"processes"`
	AIProcesses    int    `json:"ai_processes"`
	Detections     uint64 `json:"detections"`
	Kills          uint64 `json:"kills"`
	ScanErrors     uint64 `json:"scan_errors"`
	Elevated       bool   `json:"elevated"`
}

// DataRef: chỉ siêu dữ liệu của tài liệu — không bao giờ chứa nội dung.
type DataRef struct {
	Path            string `json:"path"`
	Level           string `json:"level,omitempty"`  // TUYỆT MẬT | TỐI MẬT | MẬT | NHÃN | TỪ KHOÁ
	Marker          string `json:"marker,omitempty"` // dấu hiệu đã khớp
	Access          string `json:"access,omitempty"` // cwd | cmdline | open_file
	Protected       string `json:"protected,omitempty"`
	InsideProtected bool   `json:"inside_protected"`
	Owner           string `json:"owner,omitempty"`
	Size            int64  `json:"size,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
}

type ScanRef struct {
	Files      int `json:"files"`
	Classified int `json:"classified"`
	New        int `json:"new"`
	Unreadable int `json:"unreadable"`
	Seconds    int `json:"seconds"`
}

type PolicyRef struct {
	Status string `json:"status"` // loaded | signature_invalid | load_error
	Hash   string `json:"hash,omitempty"`
	Path   string `json:"path"`
	Error  string `json:"error,omitempty"`
}

type Output struct {
	mu      sync.Mutex
	path    string
	maxSize int64
	stdout  bool
	f       *os.File
}

func newOutput(path string, maxMB int, stdout bool) (*Output, error) {
	o := &Output{path: path, maxSize: int64(maxMB) << 20, stdout: stdout}
	if path == "" {
		return o, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	return o, o.open()
}

func (o *Output) open() error {
	f, err := os.OpenFile(o.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	o.f = f
	return nil
}

// Nhãn tiếng Việt cho các giá trị kỹ thuật (mã giữ nguyên tiếng Anh để luật/tìm kiếm ổn định; mô tả hiển thị dùng *_vi).
var viLabels = map[string]string{
	// result
	"done": "đã thực hiện", "failed": "thất bại", "skipped_protected": "bỏ qua (tiến trình được bảo vệ)",
	"dlp": "chứa dữ liệu nhạy cảm", "external_denied": "tài khoản chỉ được dùng AI nội bộ", "too_large": "nội dung quá lớn để kiểm tra",
	"unparsable": "không đọc được nội dung để kiểm tra", "site_blocked": "trang AI không được phép", "upload_blocked": "không cho tải file lên",
	"blocked_site": "mở trang AI bị cấm", "gateway_unreachable": "không liên lạc được gateway", "extension_started": "extension bắt đầu hoạt động",
	// kind (web)
	"prompt": "câu hỏi", "paste": "văn bản dán", "file": "file",
	// mode
	"audit": "giám sát", "strict": "nghiêm ngặt", "enforce": "cưỡng chế", "monitor": "giám sát",
}

func vi(code string) string {
	if v, ok := viLabels[code]; ok {
		return v
	}
	return code
}

func (o *Output) Write(e *Event) {
	e.Timestamp = time.Now().Format(time.RFC3339Nano)
	if e.AIGuard.Result != "" {
		e.AIGuard.ResultVI = vi(e.AIGuard.Result)
	}
	if e.AIGuard.Mode != "" {
		e.AIGuard.ModeVI = vi(e.AIGuard.Mode)
	}
	if g := e.AIGuard.Gateway; g != nil && g.Kind != "" {
		g.KindVI = vi(g.Kind)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stdout {
		os.Stdout.Write(b)
	}
	if o.f == nil {
		return
	}
	if st, err := o.f.Stat(); err == nil && o.maxSize > 0 && st.Size()+int64(len(b)) > o.maxSize {
		o.f.Close()
		_ = os.Rename(o.path, o.path+".1") // Wazuh logcollector tự phát hiện file bị xoay vòng
		if err := o.open(); err != nil {
			fmt.Fprintln(os.Stderr, "aiguard: mở lại log:", err)
			return
		}
	}
	o.f.Write(b)
}

func (o *Output) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.f != nil {
		o.f.Close()
	}
}
