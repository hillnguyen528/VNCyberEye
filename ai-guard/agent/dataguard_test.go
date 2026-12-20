package main

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
)

func writeDocx(t *testing.T, path string, parts map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range parts {
		w, _ := zw.Create(name)
		io.WriteString(w, body)
	}
	zw.Close()
	f.Close()
}

func para(runs ...string) string {
	var b strings.Builder
	b.WriteString("<w:p>")
	for _, r := range runs {
		b.WriteString("<w:r><w:t>" + r + "</w:t></w:r>")
	}
	b.WriteString("</w:p>")
	return b.String()
}

func TestClassifyDocuments(t *testing.T) {
	p := mustPolicy(t, "PC-TEST-01")
	dp := &p.DataProtection
	dir := t.TempDir()
	doc := func(header, body string) map[string]string {
		return map[string]string{
			"word/document.xml": `<w:document><w:body>` + body + `</w:body></w:document>`,
			"word/header1.xml":  `<w:hdr>` + header + `</w:hdr>`,
		}
	}
	cases := []struct {
		name  string
		parts map[string]string
		text  string
		want  string
	}{
		// dấu TỐI MẬT trong header, chữ tách thành nhiều run
		{"toimat.docx", doc(para("TỐI ", "MẬT"), para("Kế hoạch năm 2027")), "", "TỐI MẬT"},
		{"tuyetmat.docx", doc("", para("BỘ X")+para("TUYỆT MẬT")+para("Nội dung")), "", "TUYỆT MẬT"},
		// không được nhầm: "bảo mật", "mật khẩu", "MẬT KHẨU" giữa câu
		{"thuong.docx", doc("", para("Quy định bảo mật thông tin")+para("Đổi MẬT KHẨU định kỳ")+para("mật")), "", ""},
		{"domat.txt", nil, "Số: 12/KH\nĐộ mật: Tối mật\n", "TỐI MẬT"},
		// văn bản dựng sẵn ở dạng tổ hợp (NFD) vẫn nhận ra
		{"nfd.txt", nil, norm.NFD.String("CÔNG VĂN\nMẬT\n"), "MẬT"},
		{"label.docx", map[string]string{
			"word/document.xml":   `<w:document><w:body>` + para("Báo cáo") + `</w:body></w:document>`,
			"docProps/custom.xml": `<Properties><property fmtid="{x}" pid="2" name="MSIP_Label_1b2c3d4e-0000-1111-2222-333344445555_Name"><vt:lpwstr>Highly Confidential</vt:lpwstr></property></Properties>`,
		}, "", "NHÃN"},
		{"xlsx.xlsx", map[string]string{"xl/sharedStrings.xml": `<sst><si><t>Bảng lương</t></si><si><t>MẬT</t></si></sst>`}, "", "MẬT"},
	}
	for _, c := range cases {
		path := filepath.Join(dir, c.name)
		if c.parts != nil {
			writeDocx(t, path, c.parts)
		} else {
			os.WriteFile(path, []byte(c.text), 0o644)
		}
		got, marker, _ := classifyFile(path, strings.ToLower(filepath.Ext(path)), dp)
		if got != c.want {
			t.Errorf("%s: got %q (%s) want %q", c.name, got, marker, c.want)
		}
	}
}

func TestProtectedSet(t *testing.T) {
	var ps protectedSet
	ps.set([]string{normPath("/srv/mat")}, []string{normPath("/srv/mat")}, map[string]string{normPath("/home/a/Downloads/KeHoach-2027.docx"): "TỐI MẬT"})
	if _, _, ok := ps.match("/srv/mat/a/b.pdf"); !ok {
		t.Error("file trong thư mục bảo vệ phải khớp")
	}
	if _, _, ok := ps.match("/srv/matkhau.txt"); ok {
		t.Error("/srv/matkhau.txt không nằm trong /srv/mat")
	}
	if _, lv, ok := ps.match("/home/a/Downloads/KeHoach-2027.docx"); !ok || lv != "TỐI MẬT" {
		t.Error("tài liệu mật tìm được phải khớp kèm độ mật")
	}
	if _, _, ok := ps.matchText(`python3 -c "open('/srv/mat/luong.xlsx').read()"`); !ok {
		t.Error("dòng lệnh nhắc tới vùng bảo vệ phải khớp")
	}
	if _, _, ok := ps.matchText(`cat KeHoach-2027.docx`); !ok {
		t.Error("tên file mật trong dòng lệnh phải khớp")
	}
	if ps.declared("/home/a/Downloads/KeHoach-2027.docx") {
		t.Error("tài liệu tự phát hiện không phải vùng do quản trị khai báo")
	}
}

func TestProtectTargets(t *testing.T) {
	p := mustPolicy(t, "PC-TEST-01")
	got := map[string][]string{}
	for _, osn := range []string{"windows", "darwin", "linux"} {
		for _, x := range targetsFor(p, osn, nil) {
			s := x.abs
			if x.home {
				s = "~/" + x.rel
			}
			got[osn] = append(got[osn], s)
		}
	}
	has := func(osn, s string) bool {
		for _, x := range got[osn] {
			if x == s {
				return true
			}
		}
		return false
	}
	if !has("windows", "D:/HoSoMat") || has("linux", "D:/HoSoMat") {
		t.Errorf("ổ D: chỉ dành cho Windows: %v", got)
	}
	if !has("linux", "/srv/mat") || has("windows", "/srv/mat") || !has("darwin", "~/Documents/Mat") {
		t.Errorf("%v", got)
	}
	for _, osn := range []string{"windows", "darwin", "linux"} {
		for _, x := range got[osn] {
			if strings.HasPrefix(x, "//") || strings.HasPrefix(x, "/fileserver") {
				t.Errorf("UNC không được sinh luật: %s", x)
			}
		}
	}
}
