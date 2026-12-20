package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

// cmdDomains xuất danh sách tên miền AI trong chính sách sang định dạng chặn ở tầng mạng,
// để DNS / proxy / firewall dùng chung một nguồn với agent.
func cmdDomains(args []string) error {
	fs := flag.NewFlagSet("domains", flag.ExitOnError)
	policyPath := fs.String("policy", defaultPolicyPath(), "đường dẫn chính sách")
	format := fs.String("format", "list", "list | hosts | dnsmasq | unbound | rpz | squid")
	kind := fs.String("kind", "", "chỉ xuất loại: api | web (rỗng = tất cả)")
	fs.Parse(args)

	p, _, err := loadPolicy(*policyPath, "")
	if err != nil {
		return err
	}
	w := os.Stdout
	if *format == "rpz" {
		fmt.Fprintln(w, "$TTL 300\n@ SOA localhost. root.localhost. 1 3600 600 86400 300\n  NS localhost.")
	}
	for _, d := range p.Domains {
		if *kind != "" && d.Kind != *kind {
			continue
		}
		switch *format {
		case "list":
			fmt.Fprintln(w, d.Name)
		case "hosts":
			fmt.Fprintf(w, "0.0.0.0 %s\n", d.Name)
		case "dnsmasq":
			fmt.Fprintf(w, "address=/%s/0.0.0.0\n", d.Name)
		case "unbound":
			fmt.Fprintf(w, "local-zone: \"%s.\" always_nxdomain\n", d.Name)
		case "rpz":
			fmt.Fprintf(w, "%s CNAME .\n*.%s CNAME .\n", d.Name, d.Name)
		case "squid":
			fmt.Fprintf(w, ".%s\n", d.Name)
		default:
			return errors.New("format không hỗ trợ: " + *format)
		}
	}
	return nil
}
