package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type licensePayload struct {
	DeviceCode string `json:"dev"`
	AssetLimit int    `json:"lim"`
	ExpiresAt  int64  `json:"exp"`
	IssuedAt   int64  `json:"iat"`
	Issuer     string `json:"iss"`
}

func loadPrivateKey() (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(filepath.Join("keys", "private.pem"))
	if err != nil {
		return nil, fmt.Errorf("读取私钥失败: %w（请先运行 keygen 命令）", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("解析私钥 PEM 失败")
	}

	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

type IssueResult struct {
	LicenseKey string `json:"license_key"`
	DeviceCode string `json:"device_code"`
	AssetLimit int    `json:"asset_limit"`
	ExpiresAt  string `json:"expires_at"`
}

func issueLicense(deviceCode string, assetLimit int, expireDate string) (*IssueResult, error) {
	privKey, err := loadPrivateKey()
	if err != nil {
		return nil, err
	}

	// 永久授权：expireDate 为空或 "permanent" 时 ExpiresAt=0
	var expiresAtUnix int64
	var expiresAtDisplay string
	if expireDate == "" || expireDate == "permanent" {
		expiresAtUnix = 0 // 0 表示永久授权
		expiresAtDisplay = "永久"
	} else {
		expiresAt, err := time.Parse("2006-01-02", expireDate)
		if err != nil {
			return nil, fmt.Errorf("日期格式错误，请使用 YYYY-MM-DD: %w", err)
		}
		if expiresAt.Before(time.Now()) {
			return nil, fmt.Errorf("过期日期不能早于当前时间")
		}
		expiresAtUnix = expiresAt.Unix()
		expiresAtDisplay = expiresAt.Format("2006-01-02")
	}

	if assetLimit <= 1000 {
		return nil, fmt.Errorf("资产上限必须大于免费额度 1000")
	}

	payload := licensePayload{
		DeviceCode: deviceCode,
		AssetLimit: assetLimit,
		ExpiresAt:  expiresAtUnix,
		IssuedAt:   time.Now().Unix(),
		Issuer:     "ITAssetPro",
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("序列化 payload 失败: %w", err)
	}

	hashed := sha256.Sum256(payloadJSON)
	sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, hashed[:])
	if err != nil {
		return nil, fmt.Errorf("签名失败: %w", err)
	}

	licenseKey := fmt.Sprintf("ITAP.%s.%s",
		base64.RawURLEncoding.EncodeToString(payloadJSON),
		base64.RawURLEncoding.EncodeToString(sig),
	)

	return &IssueResult{
		LicenseKey: licenseKey,
		DeviceCode: deviceCode,
		AssetLimit: assetLimit,
		ExpiresAt:  expiresAtDisplay,
	}, nil
}

func runIssue(deviceCode string, assetLimit int, expireDate string) error {
	result, err := issueLicense(deviceCode, assetLimit, expireDate)
	if err != nil {
		return err
	}

	fmt.Println("========== 授权码 ==========")
	fmt.Println(result.LicenseKey)
	fmt.Println("============================")
	fmt.Printf("\n设备码: %s\n", result.DeviceCode)
	fmt.Printf("资产上限: %d\n", result.AssetLimit)
	fmt.Printf("过期时间: %s\n", result.ExpiresAt)

	return nil
}

type DecodeResult struct {
	DeviceCode string `json:"device_code"`
	AssetLimit int    `json:"asset_limit"`
	ExpiresAt  string `json:"expires_at"`
	IssuedAt   string `json:"issued_at"`
	Issuer     string `json:"issuer"`
	Verified   bool   `json:"verified"`
}

func decodeLicense(licenseKey string) (*DecodeResult, error) {
	privKey, err := loadPrivateKey()
	if err != nil {
		return nil, err
	}

	licenseKey = strings.ReplaceAll(licenseKey, "\r", "")
	licenseKey = strings.ReplaceAll(licenseKey, "\n", "")
	licenseKey = strings.ReplaceAll(licenseKey, " ", "")
	licenseKey = strings.TrimSpace(licenseKey)

	if len(licenseKey) < 5 || licenseKey[:5] != "ITAP." {
		return nil, fmt.Errorf("无效的授权码格式")
	}

	firstDot := 4
	secondDot := -1
	for i := firstDot + 1; i < len(licenseKey); i++ {
		if licenseKey[i] == '.' {
			secondDot = i
			break
		}
	}
	if secondDot == -1 {
		return nil, fmt.Errorf("无效的授权码格式: 找不到分隔符")
	}

	payloadB64 := licenseKey[firstDot+1 : secondDot]
	sigB64 := licenseKey[secondDot+1:]

	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("解码 payload 失败: %w", err)
	}

	sigB64 = strings.TrimSpace(sigB64)

	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("解码签名失败: %w", err)
	}

	hashed := sha256.Sum256(payloadBytes)
	if err := rsa.VerifyPKCS1v15(&privKey.PublicKey, crypto.SHA256, hashed[:], sigBytes); err != nil {
		return nil, fmt.Errorf("签名验证失败: %w", err)
	}

	var payload licensePayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("解析 payload 失败: %w", err)
	}

	expiresAtDisplay := time.Unix(payload.ExpiresAt, 0).Format("2006-01-02 15:04:05")
	if payload.ExpiresAt == 0 {
		expiresAtDisplay = "永久"
	}

	return &DecodeResult{
		DeviceCode: payload.DeviceCode,
		AssetLimit: payload.AssetLimit,
		ExpiresAt:  expiresAtDisplay,
		IssuedAt:   time.Unix(payload.IssuedAt, 0).Format("2006-01-02 15:04:05"),
		Issuer:     payload.Issuer,
		Verified:   true,
	}, nil
}

func runDecode(licenseKey string) error {
	result, err := decodeLicense(licenseKey)
	if err != nil {
		return err
	}

	fmt.Println("========== 授权码内容 ==========")
	fmt.Printf("设备码:   %s\n", result.DeviceCode)
	fmt.Printf("资产上限: %d\n", result.AssetLimit)
	fmt.Printf("过期时间: %s\n", result.ExpiresAt)
	fmt.Printf("签发时间: %s\n", result.IssuedAt)
	fmt.Printf("签发者:   %s\n", result.Issuer)
	fmt.Println("签名验证: 通过")

	return nil
}
