// CyberEye-aiguard — agent giám sát & kiểm soát việc dùng công cụ AI trên Windows, macOS, Linux.
// Ghi sự kiện JSON cho Wazuh agent đọc; không thu thập prompt, nội dung file hay nội dung terminal.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

var (
	version        = "0.1.0"
	embeddedPubKey = "" // -ldflags "-X main.embeddedPubKey=<base64>"
	goos           = runtime.GOOS
)

func usage() {
	fmt.Fprint(os.Stderr, `CyberEye-aiguard `+version+`

Cách dùng:
  cybereye-aiguard run    [-policy FILE] [-log FILE] [-pubkey KEY] [-stdout]   chạy liên tục (dịch vụ)
  cybereye-aiguard scan   [-policy FILE] [-pubkey KEY] [-data] [-index FILE]   quét một lần, in sự kiện ra màn hình (-data: quét cả tài liệu mật)
  cybereye-aiguard keygen [prefix]                                             tạo cặp khoá ký chính sách
  cybereye-aiguard sign   <file.key> <policy.yml>                              ký chính sách → policy.yml.sig
  cybereye-aiguard verify <file.pub> <policy.yml>                              kiểm tra chữ ký
  cybereye-aiguard domains [-policy FILE] [-format list|hosts|dnsmasq|unbound|rpz|squid] [-kind api|web]
                                                                      xuất tên miền AI cho DNS/proxy chặn
  cybereye-aiguard protect [-policy FILE] [-format claude|santa|fapolicyd] [-os windows|darwin|linux] [-index FILE]
                                                                      sinh cấu hình CHẶN AI đọc vùng dữ liệu mật
  cybereye-aiguard gateway -config gateway.yml                                  chạy CyberEye-aiguard Gateway (quét DLP nội dung gửi tới AI)
  cybereye-aiguard gateway-check -config gateway.yml                            kiểm tra cấu hình gateway (luật DLP, web, người dùng), không chạy
  cybereye-aiguard gateway-key -user TÊN -dept PHÒNG                           cấp khoá gateway cho người dùng
  cybereye-aiguard version
`)
}

func main() {
	cmd, args := "run", os.Args[1:]
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = cmdRun(args, false)
	case "scan":
		err = cmdRun(args, true)
	case "keygen":
		err = cmdKeygen(args)
	case "sign":
		err = cmdSign(args)
	case "verify":
		err = cmdVerify(args)
	case "domains":
		err = cmdDomains(args)
	case "protect":
		err = cmdProtect(args)
	case "gateway":
		err = cmdGateway(args)
	case "gateway-check":
		err = cmdGatewayCheck(args)
	case "gateway-key":
		err = cmdGatewayKey(args)
	case "version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "aiguard:", err)
		os.Exit(1)
	}
}

func cmdRun(args []string, once bool) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	policyPath := fs.String("policy", defaultPolicyPath(), "đường dẫn chính sách (mặc định: thư mục shared của Wazuh agent)")
	logPath := fs.String("log", "", "file sự kiện JSON (mặc định theo chính sách / hệ điều hành)")
	pubKey := fs.String("pubkey", embeddedPubKey, "khoá công khai Ed25519 (base64 hoặc đường dẫn file); rỗng = không kiểm chữ ký")
	stdout := fs.Bool("stdout", once, "in sự kiện ra stdout")
	dataScan := fs.Bool("data", false, "scan: quét luôn tài liệu mật (data_protection.scan)")
	indexPath := fs.String("index", "", "file chỉ mục tài liệu mật (mặc định cạnh file log)")
	fs.Parse(args)

	var pub []byte
	if *pubKey != "" {
		k, err := decodeKey(*pubKey)
		if err != nil {
			return fmt.Errorf("pubkey: %w", err)
		}
		pub = k
	}

	// Đọc chính sách trước để biết output.path.
	path := *logPath
	if path == "" && !once {
		if p, _, err := loadPolicy(*policyPath, ""); err == nil && p.Output.Path != "" {
			path = os.ExpandEnv(p.Output.Path)
		} else {
			path = defaultLogPath()
		}
	}
	out, err := newOutput(path, 20, *stdout)
	if err != nil {
		return err
	}
	defer out.Close()

	g := newGuard(*policyPath, pub, out)
	if *indexPath == "" && path != "" {
		*indexPath = filepath.Join(filepath.Dir(path), "data-index.json")
	}
	g.dataIdx = loadDataIndex(*indexPath)
	g.reloadPolicy(true)
	if g.pol == nil {
		return fmt.Errorf("không nạp được chính sách %s", *policyPath)
	}
	if once {
		if *dataScan {
			g.maybeScanData(true)
		}
		g.scanProcesses()
		g.checkDataAccess()
		g.scanNetwork()
		g.inventory()
		g.heartbeat()
		return nil
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	g.tick()
	for {
		select {
		case <-sig:
			e := g.base("agent_health")
			e.AIGuard.Message = "CyberEye-aiguard dừng hoạt động"
			e.AIGuard.Risk = "medium"
			out.Write(e)
			return nil
		case <-time.After(time.Duration(g.pol.Interval.ScanSeconds) * time.Second):
			g.tick()
		}
	}
}
