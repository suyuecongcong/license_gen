package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func decodeBase64URL(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		t.Fatalf("base64 解码失败: %v", err)
	}
	return b
}

func encodeBase64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// setUpKeys 切换到独立临时目录并生成密钥对，
// 使依赖 keys/private.pem（相对当前目录）的逻辑互相隔离。
func setUpKeys(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	if err := runKeygen(); err != nil {
		t.Fatalf("准备密钥失败: %v", err)
	}
}

func TestRunKeygenCreatesPEMFiles(t *testing.T) {
	setUpKeys(t)

	privData, err := os.ReadFile(filepath.Join("keys", "private.pem"))
	if err != nil {
		t.Fatalf("私钥文件未创建: %v", err)
	}
	privBlock, _ := pem.Decode(privData)
	if privBlock == nil || privBlock.Type != "RSA PRIVATE KEY" {
		t.Fatalf("私钥 PEM 类型错误: %v", privBlock)
	}

	pubData, err := os.ReadFile(filepath.Join("keys", "public.pem"))
	if err != nil {
		t.Fatalf("公钥文件未创建: %v", err)
	}
	pubBlock, _ := pem.Decode(pubData)
	if pubBlock == nil || pubBlock.Type != "PUBLIC KEY" {
		t.Fatalf("公钥 PEM 类型错误: %v", pubBlock)
	}
}

func TestRunKeygenRefusesOverwrite(t *testing.T) {
	setUpKeys(t)

	if err := runKeygen(); err == nil {
		t.Fatal("密钥已存在时 runKeygen 应当报错")
	}
}

func issueAndDecode(t *testing.T, deviceCode string, assetLimit int, expireDate string) *DecodeResult {
	t.Helper()
	result, err := issueLicense(deviceCode, assetLimit, expireDate)
	if err != nil {
		t.Fatalf("签发授权码失败: %v", err)
	}
	decoded, err := decodeLicense(result.LicenseKey)
	if err != nil {
		t.Fatalf("解析授权码失败: %v", err)
	}
	return decoded
}

func TestIssuePermanentLicense(t *testing.T) {
	setUpKeys(t)

	decoded := issueAndDecode(t, "DEV-001", 5000, "")
	if decoded.DeviceCode != "DEV-001" || decoded.AssetLimit != 5000 {
		t.Fatalf("字段不匹配: %+v", decoded)
	}
	if decoded.ExpiresAt != "永久" {
		t.Fatalf("永久授权的过期时间应为「永久」, 实际 %q", decoded.ExpiresAt)
	}
	if !decoded.Verified || decoded.Issuer != "ITAssetPro" {
		t.Fatalf("签名验证或签发者不匹配: %+v", decoded)
	}
}

func TestIssuePermanentKeyword(t *testing.T) {
	setUpKeys(t)

	decoded := issueAndDecode(t, "DEV-002", 2000, "permanent")
	if decoded.ExpiresAt != "永久" {
		t.Fatalf("permanent 关键字应表示永久授权, 实际 %q", decoded.ExpiresAt)
	}
}

func TestIssueWithExpiryDate(t *testing.T) {
	setUpKeys(t)

	expire := time.Now().AddDate(1, 0, 0).Format("2006-01-02")
	result, err := issueLicense("DEV-003", 3000, expire)
	if err != nil {
		t.Fatalf("签发失败: %v", err)
	}
	if result.ExpiresAt != expire {
		t.Fatalf("过期时间显示 %q, 期望 %q", result.ExpiresAt, expire)
	}

	decoded, err := decodeLicense(result.LicenseKey)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if !strings.Contains(decoded.ExpiresAt, expire) {
		t.Fatalf("解析出的过期时间 %q 应包含日期 %q", decoded.ExpiresAt, expire)
	}

	// payload 内部必须保存真正的 Unix 时间戳而非 0
	var payload licensePayload
	if err := json.Unmarshal(mustDecodePayload(t, result.LicenseKey), &payload); err != nil {
		t.Fatalf("解析 payload 失败: %v", err)
	}
	if payload.ExpiresAt == 0 {
		t.Fatal("限时授权的 ExpiresAt 不应为 0（0 保留给永久授权）")
	}
}

func mustDecodePayload(t *testing.T, licenseKey string) []byte {
	t.Helper()
	parts := strings.Split(licenseKey, ".")
	if len(parts) != 3 {
		t.Fatalf("授权码分段数错误: %d", len(parts))
	}
	return decodeBase64URL(t, parts[1])
}

func TestIssueRejectsPastDate(t *testing.T) {
	setUpKeys(t)

	past := time.Now().AddDate(-1, 0, 0).Format("2006-01-02")
	if _, err := issueLicense("DEV", 2000, past); err == nil {
		t.Fatal("过期日期早于当前时间应当报错")
	}
}

func TestIssueRejectsBadDateFormat(t *testing.T) {
	setUpKeys(t)

	if _, err := issueLicense("DEV", 2000, "2026/01/02"); err == nil {
		t.Fatal("非 YYYY-MM-DD 格式应当报错")
	}
}

func TestIssueRejectsAssetLimitAtOrBelowFreeTier(t *testing.T) {
	setUpKeys(t)

	for _, limit := range []int{1000, 999, 0, -5} {
		if _, err := issueLicense("DEV", limit, ""); err == nil {
			t.Fatalf("资产上限 %d 不应通过（必须大于免费额度 1000）", limit)
		}
	}
}

func TestIssueWithoutKeys(t *testing.T) {
	t.Chdir(t.TempDir())

	_, err := issueLicense("DEV", 2000, "")
	if err == nil || !strings.Contains(err.Error(), "keygen") {
		t.Fatalf("缺少密钥时应提示先运行 keygen, 实际: %v", err)
	}
}

func TestDecodeRejectsBadFormat(t *testing.T) {
	setUpKeys(t)

	for _, key := range []string{
		"garbage",
		"ITAP.",
		"XXXX.payload.signature",
		"ITAP.!!!.???",
	} {
		if _, err := decodeLicense(key); err == nil {
			t.Fatalf("格式错误的授权码 %q 不应解析成功", key)
		}
	}
}

func TestDecodeRejectsTamperedPayload(t *testing.T) {
	setUpKeys(t)

	result, err := issueLicense("DEV-TAMPER", 2000, "")
	if err != nil {
		t.Fatalf("签发失败: %v", err)
	}
	parts := strings.Split(result.LicenseKey, ".")
	payload := []byte(decodeBase64URL(t, parts[1]))

	// 修改 payload 中的一个字节后重新编码，签名校验必须失败
	var flipped byte = 'X'
	for i := len(payload) - 2; i >= 0; i-- {
		if payload[i] != flipped {
			flipped = payload[i] ^ 0x01
			payload[i] = flipped
			break
		}
	}
	parts[1] = encodeBase64URL(payload)
	tampered := strings.Join(parts, ".")

	if _, err := decodeLicense(tampered); err == nil {
		t.Fatal("篡改 payload 后签名校验应当失败")
	}
}

func TestDecodeRejectsTamperedSignature(t *testing.T) {
	setUpKeys(t)

	result, err := issueLicense("DEV-TAMPER-SIG", 2000, "")
	if err != nil {
		t.Fatalf("签发失败: %v", err)
	}
	sig := decodeBase64URL(t, strings.Split(result.LicenseKey, ".")[2])
	sig[len(sig)-1] ^= 0xFF
	parts := strings.Split(result.LicenseKey, ".")
	parts[2] = encodeBase64URL(sig)

	if _, err := decodeLicense(strings.Join(parts, ".")); err == nil {
		t.Fatal("篡改签名后校验应当失败")
	}
}

func TestDecodeStripsWhitespace(t *testing.T) {
	setUpKeys(t)

	result, err := issueLicense("DEV-WS", 2000, "")
	if err != nil {
		t.Fatalf("签发失败: %v", err)
	}
	noisy := "\r\n " + result.LicenseKey + " \r\n"
	// 模拟复制按钮混入空白字符的场景（bc23f5d 修复的回归测试）
	inserted := result.LicenseKey[:10] + "\r\n" + result.LicenseKey[10:]

	for _, key := range []string{noisy, inserted} {
		decoded, err := decodeLicense(key)
		if err != nil {
			t.Fatalf("含空白字符的授权码应可解析: %v", err)
		}
		if decoded.DeviceCode != "DEV-WS" {
			t.Fatalf("解析字段不匹配: %+v", decoded)
		}
	}
}

// --- HTTP 处理器测试 ---

func postForm(t *testing.T, handler http.HandlerFunc, form url.Values) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec.Result()
}

func TestLoginRejectsWrongCredentials(t *testing.T) {
	resp := postForm(t, handleLogin, url.Values{
		"username": {"admin"}, "password": {"wrong"},
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误凭据应返回 401, 实际 %d", resp.StatusCode)
	}
}

func TestLoginRejectsGet(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "/api/login", nil)
	rec := httptest.NewRecorder()
	handleLogin(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/login 应返回 405, 实际 %d", rec.Code)
	}
}

func TestLoginSuccessStoresSession(t *testing.T) {
	resp := postForm(t, handleLogin, url.Values{
		"username": {"admin"}, "password": {"admin123"},
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("正确凭据应返回 200, 实际 %d", resp.StatusCode)
	}

	var cookies []*http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "session_token" {
			cookies = append(cookies, c)
		}
	}
	if len(cookies) != 1 || cookies[0].Value == "" {
		t.Fatal("登录成功应设置非空 session_token cookie")
	}
	sessMu.RLock()
	_, exists := sessions[cookies[0].Value]
	sessMu.RUnlock()
	if !exists {
		t.Fatal("登录成功后 session 应写入存储")
	}
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
}

func TestAuthMiddlewareRejectsMissingOrInvalidSession(t *testing.T) {
	handler := authMiddleware(okHandler())

	req, _ := http.NewRequest(http.MethodGet, "/api/decode", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("无 cookie 应返回 401, 实际 %d", rec.Code)
	}

	req, _ = http.NewRequest(http.MethodGet, "/api/decode", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: "unknown-token"})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("无效 session 应返回 401, 实际 %d", rec.Code)
	}
}

func TestAuthMiddlewareAllowsValidSession(t *testing.T) {
	sessMu.Lock()
	sessions["test-session-token"] = "admin"
	sessMu.Unlock()

	req, _ := http.NewRequest(http.MethodGet, "/api/decode", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: "test-session-token"})
	rec := httptest.NewRecorder()
	authMiddleware(okHandler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("有效 session 应放行, 实际 %d", rec.Code)
	}
}

func TestHandleKeygenAPI(t *testing.T) {
	setUpKeys(t)

	resp := postForm(t, handleKeygen, url.Values{})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("密钥已存在时 keygen API 应返回 400, 实际 %d", resp.StatusCode)
	}
}

func TestHandleKeygenAPICreatesKeys(t *testing.T) {
	t.Chdir(t.TempDir())

	resp := postForm(t, handleKeygen, url.Values{})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("keygen API 应返回 200, 实际 %d", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join("keys", "private.pem")); err != nil {
		t.Fatalf("keygen API 未创建私钥: %v", err)
	}

	req, _ := http.NewRequest(http.MethodGet, "/api/keygen", nil)
	rec := httptest.NewRecorder()
	handleKeygen(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/keygen 应返回 405, 实际 %d", rec.Code)
	}
}

func TestHandleIssueAPISuccess(t *testing.T) {
	setUpKeys(t)

	resp := postForm(t, handleIssue, url.Values{
		"device_code": {"DEV-API"}, "asset_limit": {"8000"}, "expire_date": {""},
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("issue API 应返回 200, 实际 %d", resp.StatusCode)
	}

	var result IssueResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("解析响应失败: %v", err)
	}
	if result.LicenseKey == "" || result.DeviceCode != "DEV-API" || result.AssetLimit != 8000 {
		t.Fatalf("响应字段不完整: %+v", result)
	}

	decoded, err := decodeLicense(result.LicenseKey)
	if err != nil || decoded.DeviceCode != "DEV-API" {
		t.Fatalf("API 签发的授权码应可解析: %v %+v", err, decoded)
	}
}

func TestHandleIssueAPIValidation(t *testing.T) {
	setUpKeys(t)

	cases := []url.Values{
		{"asset_limit": {"2000"}},                        // 缺 device_code
		{"device_code": {"DEV"}},                         // 缺 asset_limit
		{"device_code": {"DEV"}, "asset_limit": {"abc"}}, // 非整数
		{"device_code": {"DEV"}, "asset_limit": {"100"}}, // 低于免费额度
		{"device_code": {"DEV"}, "asset_limit": {"2000"}, "expire_date": {"bad-date"}},
	}
	for _, form := range cases {
		resp := postForm(t, handleIssue, form)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("参数 %v 应返回 400, 实际 %d", form, resp.StatusCode)
		}
	}
}

func TestHandleDecodeAPI(t *testing.T) {
	setUpKeys(t)

	result, err := issueLicense("DEV-DECODE", 6000, "")
	if err != nil {
		t.Fatalf("签发失败: %v", err)
	}

	resp := postForm(t, handleDecode, url.Values{"license_key": {result.LicenseKey}})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decode API 应返回 200, 实际 %d", resp.StatusCode)
	}

	var decoded DecodeResult
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		t.Fatalf("解析响应失败: %v", err)
	}
	if !decoded.Verified || decoded.DeviceCode != "DEV-DECODE" {
		t.Fatalf("decode API 响应不正确: %+v", decoded)
	}

	for _, form := range []url.Values{
		{"license_key": {""}},
		{"license_key": {"not-a-license"}},
	} {
		resp := postForm(t, handleDecode, form)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("参数 %v 应返回 400, 实际 %d", form, resp.StatusCode)
		}
	}
}

func TestHandleLogoutInvalidatesSession(t *testing.T) {
	sessMu.Lock()
	sessions["logout-test-token"] = "admin"
	sessMu.Unlock()

	req, _ := http.NewRequest(http.MethodPost, "/api/logout", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: "logout-test-token"})
	rec := httptest.NewRecorder()
	handleLogout(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout 应返回 200, 实际 %d", rec.Code)
	}

	sessMu.RLock()
	_, exists := sessions["logout-test-token"]
	sessMu.RUnlock()
	if exists {
		t.Fatal("logout 后 session 应被删除")
	}
}
