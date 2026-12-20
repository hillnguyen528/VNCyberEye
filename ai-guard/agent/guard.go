package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

type procKey struct {
	pid    int32
	create int64
}

type procInfo struct {
	PID    int32
	PPID   int32
	Create int64
	Name   string
	Exe    string
	Argv   []string
	User   string
	UID    int32
	Sig    *Signature
}

func (pi *procInfo) cmdline() string { return strings.Join(pi.Argv, " ") }

func (pi *procInfo) names() []string {
	n := []string{pi.Name}
	if len(pi.Argv) > 0 {
		n = append(n, baseName(pi.Argv[0]))
	}
	if pi.Exe != "" {
		n = append(n, baseName(pi.Exe))
	}
	return n
}

// baseName xử lý được cả \ lẫn / bất kể hệ điều hành đang chạy.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// isBrowser: "Google Chrome Helper (Renderer)", "Microsoft Edge Helper"... được tính là trình duyệt.
func (g *Guard) isBrowser(pi *procInfo) bool {
	check := func(name string) bool {
		n := normName(name)
		for _, b := range g.pol.Network.Browsers {
			if n == b || strings.HasPrefix(n, b+" ") {
				return true
			}
		}
		return false
	}
	return check(pi.Name) || g.ancestor(pi, func(a *procInfo) bool { return check(a.Name) }) != nil
}

type Guard struct {
	policyPath string
	pubKey     []byte
	host       string
	out        *Output

	pol         *Policy
	polVerified bool
	polMtime    time.Time
	sigMtime    time.Time // chữ ký về SAU chính sách (Wazuh đồng bộ từng tệp) → vẫn phải nạp lại

	seen map[procKey]*procInfo
	snap map[int32]*procInfo

	aiIPs       map[string]ipEntry // ip → tên miền AI
	netSeen     map[string]time.Time
	lastResolve time.Time
	lastNet     time.Time
	lastInv     time.Time
	lastBeat    time.Time
	start       time.Time
	hashCache   map[string]string

	detections, kills, scanErrors atomic.Uint64

	// Data Guard
	protected protectedSet
	dataIdx   *dataIndex
	dataSeen  map[string]time.Time
	scanning  atomic.Bool
}

type ipEntry struct {
	d    Domain
	seen time.Time
}

func newGuard(policyPath string, pubKey []byte, out *Output) *Guard {
	h, _ := os.Hostname()
	return &Guard{
		policyPath: policyPath, pubKey: pubKey, host: h, out: out,
		seen: map[procKey]*procInfo{}, aiIPs: map[string]ipEntry{},
		netSeen: map[string]time.Time{}, hashCache: map[string]string{},
		start: time.Now(), dataSeen: map[string]time.Time{}, dataIdx: &dataIndex{Files: map[string]dataEntry{}},
	}
}

func (g *Guard) base(evType string) *Event {
	e := &Event{AIGuard: Payload{
		Product: product, Version: version, EventType: evType,
		Host: g.host, OS: goos,
	}}
	if g.pol != nil {
		e.AIGuard.Mode = g.pol.Mode
		e.AIGuard.Profile = g.pol.profile
		e.AIGuard.PolicyVersion = g.pol.Version
	}
	return e
}

// ---------------- Chính sách ----------------

// reloadPolicy nạp lại khi file chính sách HOẶC file chữ ký thay đổi. Chính sách lỗi → giữ bản cũ.
// Chữ ký sai → vẫn dùng nhưng ép về audit (không kết thúc tiến trình theo chính sách không tin cậy).
func (g *Guard) reloadPolicy(force bool) {
	st, err := os.Stat(g.policyPath)
	if err != nil {
		if g.pol == nil || force {
			g.policyEvent("load_error", "", err)
		}
		return
	}
	var sigMt time.Time
	if len(g.pubKey) > 0 {
		if s, err := os.Stat(g.policyPath + ".sig"); err == nil {
			sigMt = s.ModTime()
		}
	}
	if !force && st.ModTime().Equal(g.polMtime) && sigMt.Equal(g.sigMtime) {
		return
	}
	g.polMtime, g.sigMtime = st.ModTime(), sigMt
	p, raw, err := loadPolicy(g.policyPath, g.host)
	if err != nil {
		g.policyEvent("load_error", "", err)
		return
	}
	verified := false
	if len(g.pubKey) > 0 {
		if err := verifyPolicy(raw, g.policyPath+".sig", g.pubKey); err != nil {
			p.forceAudit()
			g.pol = p
			g.policyEvent("signature_invalid", p.hash, err)
		} else {
			verified = true
		}
	}
	g.pol, g.polVerified = p, verified
	if verified || len(g.pubKey) == 0 {
		g.policyEvent("loaded", p.hash, nil)
	}
	g.lastResolve = time.Time{} // danh sách tên miền có thể đã đổi
	g.rebuildProtected()
	// Đánh giá lại các tiến trình đang chạy theo chính sách mới.
	clear(g.seen)
}

func (g *Guard) policyEvent(status, hash string, err error) {
	e := g.base("policy")
	e.AIGuard.PolicyEvt = &PolicyRef{Status: status, Hash: hash, Path: g.policyPath}
	switch status {
	case "loaded":
		e.AIGuard.Message = fmt.Sprintf("Đã nạp chính sách AI %s (chế độ %s)", g.pol.Version, g.pol.Mode)
	case "signature_invalid":
		e.AIGuard.Message = "Chữ ký chính sách AI không hợp lệ — chuyển về chế độ audit"
		e.AIGuard.Risk = "high"
	default:
		e.AIGuard.Message = "Không nạp được chính sách AI"
		e.AIGuard.Risk = "medium"
	}
	if err != nil {
		e.AIGuard.PolicyEvt.Error = err.Error()
	}
	g.out.Write(e)
}

// ---------------- Tiến trình ----------------

func (g *Guard) scanProcesses() {
	procs, err := process.Processes()
	if err != nil {
		g.scanErrors.Add(1)
		return
	}
	snap := make(map[int32]*procInfo, len(procs))
	alive := make(map[procKey]bool, len(procs))
	var fresh []*procInfo
	for _, p := range procs {
		ct, err := p.CreateTime()
		if err != nil {
			continue // tiến trình đã thoát
		}
		k := procKey{p.Pid, ct}
		alive[k] = true
		if pi, ok := g.seen[k]; ok {
			snap[p.Pid] = pi
			continue
		}
		pi := readProc(p, ct)
		pi.Sig = g.pol.match(pi.names(), pi.Exe, pi.cmdline())
		g.seen[k] = pi
		snap[p.Pid] = pi
		fresh = append(fresh, pi)
	}
	for k := range g.seen {
		if !alive[k] {
			delete(g.seen, k)
		}
	}
	g.snap = snap

	for _, pi := range fresh {
		if pi.PID == int32(os.Getpid()) {
			continue
		}
		if pi.Sig != nil {
			// Tiến trình phụ (helper/renderer/worker) của cùng một công cụ → không báo trùng.
			if anc := g.ancestor(pi, func(a *procInfo) bool { return a.Sig == pi.Sig }); anc != nil {
				continue
			}
			g.onAIProcess(pi)
			continue
		}
		if len(g.pol.ChildWatch.Names) > 0 && slices.Contains(g.pol.ChildWatch.Names, normName(pi.Name)) {
			if anc := g.ancestor(pi, func(a *procInfo) bool {
				return a.Sig != nil && (a.Sig.Category == "cli-agent" || a.Sig.Category == "ide-agent")
			}); anc != nil {
				g.onChildExec(pi, anc)
			}
		}
	}
}

func readProc(p *process.Process, ct int64) *procInfo {
	pi := &procInfo{PID: p.Pid, Create: ct}
	pi.PPID, _ = p.Ppid()
	pi.Name, _ = p.Name()
	pi.Exe, _ = p.Exe()
	pi.Argv, _ = p.CmdlineSlice()
	pi.User, _ = p.Username()
	if uids, err := p.Uids(); err == nil && len(uids) > 0 {
		pi.UID = int32(uids[0])
	}
	return pi
}

// ancestor đi ngược cây tiến trình (có kiểm tra tái sử dụng PID).
func (g *Guard) ancestor(pi *procInfo, pred func(*procInfo) bool) *procInfo {
	cur := pi
	for i := 0; i < g.pol.ChildWatch.MaxDepth; i++ {
		par, ok := g.snap[cur.PPID]
		if !ok || par == cur || par.Create > cur.Create {
			return nil
		}
		if pred(par) {
			return par
		}
		cur = par
	}
	return nil
}

func (g *Guard) chain(pi *procInfo) string {
	var names []string
	cur := pi
	for i := 0; i < 5; i++ {
		par, ok := g.snap[cur.PPID]
		if !ok || par == cur || par.Create > cur.Create {
			break
		}
		names = append(names, par.Name)
		cur = par
	}
	return strings.Join(names, " < ")
}

func (g *Guard) procRef(pi *procInfo, cmdMode string) *ProcRef {
	return &ProcRef{
		PID: pi.PID, Name: pi.Name, Exe: pi.Exe, User: pi.User,
		Cmdline: redactCmdline(pi.Argv, cmdMode, g.pol.Privacy.MaxCmdline),
		SHA256:  g.fileHash(pi.Exe),
		Chain:   g.chain(pi),
	}
}

func toolRef(s *Signature) *ToolRef {
	return &ToolRef{ID: s.ID, Name: s.Name, Vendor: s.Vendor, Category: s.Category}
}

func (g *Guard) onAIProcess(pi *procInfo) {
	g.detections.Add(1)
	verdict := g.pol.verdict(pi.Sig.ID)
	action := g.pol.decide(verdict)

	e := g.base("ai_process")
	e.AIGuard.Tool = toolRef(pi.Sig)
	e.AIGuard.Verdict = verdict
	e.AIGuard.Action = action
	e.AIGuard.Process = g.procRef(pi, g.pol.Privacy.ToolCmdline)
	if par, ok := g.snap[pi.PPID]; ok {
		e.AIGuard.Parent = &ProcRef{PID: par.PID, Name: par.Name, Exe: par.Exe}
	}
	switch verdict {
	case VerdictAllowed:
		e.AIGuard.Risk = "low"
		e.AIGuard.Message = fmt.Sprintf("%s đang chạy — được phép theo chính sách", pi.Sig.Name)
	case VerdictDenied:
		e.AIGuard.Risk = "high"
		e.AIGuard.Message = fmt.Sprintf("%s nằm trong danh sách cấm", pi.Sig.Name)
	default:
		e.AIGuard.Risk = "medium"
		e.AIGuard.Message = fmt.Sprintf("%s chưa được phân loại trong chính sách", pi.Sig.Name)
	}

	if action == ActionKill {
		e.AIGuard.Result = g.killTree(pi)
		if e.AIGuard.Result == "done" {
			e.AIGuard.Message += " — đã kết thúc tiến trình"
		}
	}
	g.out.Write(e)
	if g.pol.Response.NotifyUser && verdict != VerdictAllowed {
		msg := fmt.Sprintf("CyberEye-aiguard: %s không được phép sử dụng trên máy này theo chính sách của đơn vị.", pi.Sig.Name)
		if action != ActionKill {
			msg = fmt.Sprintf("CyberEye-aiguard: việc sử dụng %s đã được ghi nhận và báo về bộ phận an ninh (SOC).", pi.Sig.Name)
		}
		go notifyUser(pi, msg)
	}
}

func (g *Guard) onChildExec(pi, ai *procInfo) {
	e := g.base("ai_child_exec")
	e.AIGuard.Tool = toolRef(ai.Sig)
	e.AIGuard.Verdict = g.pol.verdict(ai.Sig.ID)
	e.AIGuard.Process = g.procRef(pi, g.pol.Privacy.ChildCmdline)
	e.AIGuard.Parent = &ProcRef{PID: ai.PID, Name: ai.Name, Exe: ai.Exe}
	e.AIGuard.Risk = "low"
	if slices.Contains(g.pol.ChildWatch.HighRisk, normName(pi.Name)) {
		e.AIGuard.Risk = "high"
	}
	e.AIGuard.Message = fmt.Sprintf("%s thực thi %s", ai.Sig.Name, pi.Name)
	g.out.Write(e)
}

func (g *Guard) isProtected(pi *procInfo) bool {
	n := normName(pi.Name)
	return pi.PID <= 4 || pi.PID == int32(os.Getpid()) || slices.Contains(g.pol.Response.Protected, n)
}

// killTree kết thúc các tiến trình con trước rồi đến tiến trình gốc.
func (g *Guard) killTree(root *procInfo) string {
	if g.isProtected(root) {
		return "skipped_protected"
	}
	var kids []*procInfo
	for _, c := range g.snap {
		if c != root && g.ancestor(c, func(a *procInfo) bool { return a == root }) != nil && !g.isProtected(c) {
			kids = append(kids, c)
		}
	}
	for _, c := range kids {
		if p, err := process.NewProcess(c.PID); err == nil {
			if ct, _ := p.CreateTime(); ct == c.Create {
				_ = p.Kill()
			}
		}
	}
	p, err := process.NewProcess(root.PID)
	if err != nil {
		return "gone"
	}
	if ct, _ := p.CreateTime(); ct != root.Create {
		return "gone"
	}
	if err := p.Kill(); err != nil {
		return "failed"
	}
	g.kills.Add(1)
	return "done"
}

func (g *Guard) fileHash(path string) string {
	if path == "" {
		return ""
	}
	if h, ok := g.hashCache[path]; ok {
		return h
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() > 512<<20 { // bỏ qua file quá lớn
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	s := hex.EncodeToString(h.Sum(nil))
	if len(g.hashCache) > 4096 {
		clear(g.hashCache)
	}
	g.hashCache[path] = s
	return s
}

// ---------------- Mạng ----------------

func (g *Guard) resolveDomains() {
	now := time.Now()
	for _, d := range g.pol.Domains {
		ips, err := net.LookupIP(d.Name)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			g.aiIPs[ip.String()] = ipEntry{d: d, seen: now}
		}
	}
	// IP của CDN đổi liên tục: giữ 24 giờ.
	for ip, e := range g.aiIPs {
		if now.Sub(e.seen) > 24*time.Hour {
			delete(g.aiIPs, ip)
		}
	}
	g.lastResolve = now
}

func (g *Guard) scanNetwork() {
	if !g.pol.Network.Enabled || len(g.pol.Domains) == 0 {
		return
	}
	if time.Since(g.lastResolve) > 5*time.Minute {
		g.resolveDomains()
	}
	conns, err := gnet.Connections("tcp")
	if err != nil {
		g.scanErrors.Add(1)
		return
	}
	now := time.Now()
	for k, t := range g.netSeen {
		if now.Sub(t) > 30*time.Minute {
			delete(g.netSeen, k)
		}
	}
	for _, c := range conns {
		if c.Status != "ESTABLISHED" && c.Status != "SYN_SENT" {
			continue
		}
		ent, ok := g.aiIPs[c.Raddr.IP]
		if !ok {
			continue
		}
		pi := g.snap[c.Pid]
		if pi == nil {
			continue
		}
		if slices.Contains(g.pol.Network.IgnoreProcesses, normName(pi.Name)) {
			continue
		}
		// Gắn kết nối của tiến trình con về công cụ AI gốc (vd. node worker của Claude Code).
		owner := pi
		if pi.Sig == nil {
			if anc := g.ancestor(pi, func(a *procInfo) bool { return a.Sig != nil }); anc != nil {
				owner = anc
			}
		}
		key := fmt.Sprintf("%d/%d/%s", owner.PID, owner.Create, ent.d.Name)
		if _, dup := g.netSeen[key]; dup {
			continue
		}
		g.netSeen[key] = now
		g.onNetwork(owner, c, ent.d)
	}
}

func (g *Guard) onNetwork(pi *procInfo, c gnet.ConnectionStat, d Domain) {
	e := g.base("ai_network")
	e.AIGuard.Process = &ProcRef{PID: pi.PID, Name: pi.Name, Exe: pi.Exe, User: pi.User}
	e.AIGuard.Network = &NetRef{RemoteIP: c.Raddr.IP, RemotePort: c.Raddr.Port, Domain: d.Name, Vendor: d.Vendor, Kind: d.Kind}
	switch {
	case pi.Sig != nil:
		e.AIGuard.Tool = toolRef(pi.Sig)
		e.AIGuard.Verdict = g.pol.verdict(pi.Sig.ID)
		e.AIGuard.Action = ActionLog
		e.AIGuard.Risk = map[string]string{VerdictAllowed: "low", VerdictDenied: "high", VerdictUnlisted: "medium"}[e.AIGuard.Verdict]
		e.AIGuard.Message = fmt.Sprintf("%s kết nối tới %s", pi.Sig.Name, d.Name)
	case g.isBrowser(pi):
		e.AIGuard.Tool = &ToolRef{ID: "web-ai", Name: "Dịch vụ AI qua trình duyệt", Vendor: d.Vendor, Category: "web"}
		e.AIGuard.Verdict = VerdictUnlisted
		e.AIGuard.Action = g.pol.Network.WebAI
		e.AIGuard.Risk = "low"
		e.AIGuard.Message = fmt.Sprintf("Trình duyệt %s truy cập %s", pi.Name, d.Name)
	default:
		e.AIGuard.Tool = &ToolRef{ID: "unknown-ai-client", Name: "Ứng dụng chưa nhận diện gọi API AI", Vendor: d.Vendor, Category: "unknown"}
		e.AIGuard.Verdict = VerdictUnlisted
		e.AIGuard.Action = g.pol.Network.UnknownClient
		e.AIGuard.Risk = "medium"
		e.AIGuard.Message = fmt.Sprintf("Tiến trình %s (chưa nhận diện) kết nối tới %s", pi.Name, d.Name)
		e.AIGuard.Process.Cmdline = redactCmdline(pi.Argv, g.pol.Privacy.ToolCmdline, g.pol.Privacy.MaxCmdline)
		e.AIGuard.Process.Chain = g.chain(pi)
	}
	g.out.Write(e)
}

// ---------------- Kiểm kê (công cụ đã cài nhưng có thể chưa chạy) ----------------

func (g *Guard) inventory() {
	g.rebuildProtected() // glob / thư mục người dùng mới
	homes := homeDirs()
	for i := range g.pol.Signatures {
		s := &g.pol.Signatures[i]
		if !s.onThisOS() {
			continue
		}
		found := map[string]bool{}
		for _, tpl := range s.InstallPaths {
			for _, pat := range expandPath(tpl, homes) {
				matches, _ := filepath.Glob(pat)
				for _, m := range matches {
					if found[m] {
						continue
					}
					found[m] = true
					e := g.base("ai_inventory")
					e.AIGuard.Tool = toolRef(s)
					e.AIGuard.Verdict = g.pol.verdict(s.ID)
					e.AIGuard.Inventory = &InvRef{Path: m, User: ownerOfPath(m, homes)}
					e.AIGuard.Risk = map[string]string{VerdictAllowed: "low", VerdictDenied: "medium", VerdictUnlisted: "low"}[e.AIGuard.Verdict]
					e.AIGuard.Message = fmt.Sprintf("Phát hiện %s đã cài đặt tại %s", s.Name, m)
					g.out.Write(e)
				}
			}
		}
	}
	g.lastInv = time.Now()
}

// expandPath thay {home} (mọi thư mục người dùng) và {npm_global} (thư mục node_modules toàn cục).
func expandPath(tpl string, homes []string) []string {
	var out []string
	bases := []string{tpl}
	if strings.Contains(tpl, "{npm_global}") {
		bases = nil
		for _, ng := range npmGlobalDirs() {
			bases = append(bases, strings.ReplaceAll(tpl, "{npm_global}", ng))
		}
	}
	for _, b := range bases {
		if strings.Contains(b, "{home}") {
			for _, h := range homes {
				out = append(out, filepath.FromSlash(strings.ReplaceAll(b, "{home}", filepath.ToSlash(h))))
			}
		} else {
			out = append(out, filepath.FromSlash(os.ExpandEnv(b)))
		}
	}
	return out
}

func ownerOfPath(p string, homes []string) string {
	for _, h := range homes {
		if strings.HasPrefix(strings.ToLower(p), strings.ToLower(h)+string(filepath.Separator)) {
			return filepath.Base(h)
		}
	}
	return ""
}

// ---------------- Sức khoẻ agent ----------------

func (g *Guard) heartbeat() {
	e := g.base("agent_health")
	ai := 0
	for _, pi := range g.snap {
		if pi.Sig != nil {
			ai++
		}
	}
	e.AIGuard.Health = &HealthRef{
		UptimeSeconds:  int64(time.Since(g.start).Seconds()),
		PolicyHash:     g.pol.hash,
		PolicyVerified: g.polVerified,
		Signatures:     len(g.pol.Signatures),
		Processes:      len(g.snap),
		AIProcesses:    ai,
		Detections:     g.detections.Load(),
		Kills:          g.kills.Load(),
		ScanErrors:     g.scanErrors.Load(),
		Elevated:       isElevated(),
	}
	e.AIGuard.Message = "CyberEye-aiguard đang hoạt động"
	g.out.Write(e)
	g.lastBeat = time.Now()
}

// tick là một vòng làm việc; gọi mỗi Interval.ScanSeconds.
func (g *Guard) tick() {
	g.reloadPolicy(false)
	if g.pol == nil {
		return
	}
	g.scanProcesses()
	g.checkDataAccess()
	g.maybeScanData(false)
	if time.Since(g.lastNet) >= time.Duration(g.pol.Interval.NetworkSeconds)*time.Second {
		g.scanNetwork()
		g.lastNet = time.Now()
	}
	if time.Since(g.lastInv) >= time.Duration(g.pol.Interval.InventoryMinutes)*time.Minute {
		g.inventory()
	}
	if time.Since(g.lastBeat) >= time.Duration(g.pol.Interval.HeartbeatSeconds)*time.Second {
		g.heartbeat()
	}
}
