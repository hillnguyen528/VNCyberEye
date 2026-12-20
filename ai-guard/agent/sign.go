package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Chính sách được ký Ed25519. File chữ ký: <policy>.sig chứa base64 của chữ ký.
// Khoá công khai được nhúng lúc build (-ldflags "-X main.embeddedPubKey=...") hoặc truyền bằng -pubkey.

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := os.ReadFile(s); err == nil {
		s = strings.TrimSpace(string(b))
	}
	return base64.StdEncoding.DecodeString(s)
}

func verifyPolicy(raw []byte, sigPath string, pub []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("khoá công khai không hợp lệ")
	}
	b, err := os.ReadFile(sigPath)
	if err != nil {
		return fmt.Errorf("thiếu chữ ký: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return fmt.Errorf("chữ ký sai định dạng: %w", err)
	}
	if !ed25519.Verify(pub, raw, sig) {
		return errors.New("chữ ký không khớp nội dung chính sách")
	}
	return nil
}

func cmdKeygen(args []string) error {
	prefix := "aiguard"
	if len(args) > 0 {
		prefix = args[0]
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(prefix+".key", []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(prefix+".pub", []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("Đã tạo %s.key (BÍ MẬT — giữ trên máy quản trị) và %s.pub\n", prefix, prefix)
	return nil
}

func cmdSign(args []string) error {
	if len(args) != 2 {
		return errors.New("cách dùng: cybereye-aiguard sign <file.key> <policy.yml>")
	}
	seed, err := decodeKey(args[0])
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("khoá bí mật không hợp lệ")
	}
	raw, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	if _, err := loadPolicyBytes(raw); err != nil {
		return fmt.Errorf("chính sách lỗi, không ký: %w", err)
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), raw)
	out := args[1] + ".sig"
	if err := os.WriteFile(out, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Println("Đã ký:", out)
	return nil
}

func cmdVerify(args []string) error {
	if len(args) != 2 {
		return errors.New("cách dùng: cybereye-aiguard verify <file.pub> <policy.yml>")
	}
	pub, err := decodeKey(args[0])
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	if err := verifyPolicy(raw, args[1]+".sig", pub); err != nil {
		return err
	}
	fmt.Println("Chữ ký hợp lệ")
	return nil
}
