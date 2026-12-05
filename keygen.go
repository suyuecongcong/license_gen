package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

func runKeygen() error {
	keysDir := "keys"
	privPath := filepath.Join(keysDir, "private.pem")
	pubPath := filepath.Join(keysDir, "public.pem")

	if _, err := os.Stat(privPath); err == nil {
		return fmt.Errorf("密钥文件已存在: %s（如需重新生成请先删除）", privPath)
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("生成密钥失败: %w", err)
	}

	if err := os.MkdirAll(keysDir, 0700); err != nil {
		return fmt.Errorf("创建目录失败: %w", err)
	}

	privFile, err := os.OpenFile(privPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("创建私钥文件失败: %w", err)
	}
	defer privFile.Close()

	privBytes := x509.MarshalPKCS1PrivateKey(privKey)
	if err := pem.Encode(privFile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: privBytes}); err != nil {
		return fmt.Errorf("写入私钥失败: %w", err)
	}

	pubFile, err := os.Create(pubPath)
	if err != nil {
		return fmt.Errorf("创建公钥文件失败: %w", err)
	}
	defer pubFile.Close()

	pubBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return fmt.Errorf("序列化公钥失败: %w", err)
	}
	if err := pem.Encode(pubFile, &pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}); err != nil {
		return fmt.Errorf("写入公钥失败: %w", err)
	}

	fmt.Printf("密钥对已生成:\n  私钥: %s\n  公钥: %s\n", privPath, pubPath)
	fmt.Println("\n请将公钥复制到主程序 internal/license/public.pem 中")
	return nil
}
