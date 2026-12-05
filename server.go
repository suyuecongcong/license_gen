package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
)

//go:embed static/index.html
var indexHTML []byte

// 默认登录凭据
const (
	defaultUsername = "admin"
	defaultPassword = "admin123"
)

// session 存储: sessionToken -> username
var (
	sessions = make(map[string]string)
	sessMu   sync.RWMutex
)

// 生成安全的随机 session token
func generateSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// 认证中间件，保护 /api/* 路径（排除 /api/login）
func authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 登录接口不需要认证
		if r.URL.Path == "/api/login" {
			next.ServeHTTP(w, r)
			return
		}

		// 从 cookie 中获取 session_token
		cookie, err := r.Cookie("session_token")
		if err != nil {
			writeError(w, http.StatusUnauthorized, "未登录，请先登录")
			return
		}

		// 验证 session 是否有效
		sessMu.RLock()
		_, exists := sessions[cookie.Value]
		sessMu.RUnlock()

		if !exists {
			writeError(w, http.StatusUnauthorized, "会话已过期，请重新登录")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// 处理登录请求
func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")

	// 验证凭据
	if username != defaultUsername || password != defaultPassword {
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	// 生成 session token
	token, err := generateSessionToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成会话令牌失败")
		return
	}

	// 存储 session
	sessMu.Lock()
	sessions[token] = username
	sessMu.Unlock()

	// 设置 HttpOnly cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})

	writeJSON(w, http.StatusOK, map[string]string{"message": "登录成功"})
}

// 处理登出请求
func handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}

	// 从 cookie 中获取 session_token 并删除
	if cookie, err := r.Cookie("session_token"); err == nil {
		sessMu.Lock()
		delete(sessions, cookie.Value)
		sessMu.Unlock()
	}

	// 清除客户端 cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})

	writeJSON(w, http.StatusOK, map[string]string{"message": "已登出"})
}

func runServe(addr string) error {
	if addr == "" {
		addr = ":8080"
	}

	mux := http.NewServeMux()

	// 首页
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("收到请求: %s %s\n", r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})

	// 登录接口（不需要认证）
	mux.HandleFunc("/api/login", handleLogin)

	// 受保护的 API 路由
	protected := http.NewServeMux()
	protected.HandleFunc("/api/keygen", handleKeygen)
	protected.HandleFunc("/api/issue", handleIssue)
	protected.HandleFunc("/api/decode", handleDecode)
	protected.HandleFunc("/api/logout", handleLogout)

	// 对 /api/ 路径应用认证中间件（/api/login 除外）
	mux.Handle("/api/", authMiddleware(protected))

	fmt.Printf("ITAssetPro 授权码管理服务已启动: http://localhost%s\n", addr)
	fmt.Printf("嵌入 HTML 大小: %d bytes\n", len(indexHTML))

	return http.ListenAndServe(addr, mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func handleKeygen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}

	if err := runKeygen(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "密钥对已生成"})
}

func handleIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}

	deviceCode := r.FormValue("device_code")
	assetsStr := r.FormValue("asset_limit")
	expireDate := r.FormValue("expire_date") // 空值表示永久授权

	if deviceCode == "" || assetsStr == "" {
		writeError(w, http.StatusBadRequest, "缺少必要参数: device_code, asset_limit")
		return
	}

	assetLimit, err := strconv.Atoi(assetsStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "资产数量必须为整数")
		return
	}

	result, err := issueLicense(deviceCode, assetLimit, expireDate)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func handleDecode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}

	licenseKey := r.FormValue("license_key")
	if licenseKey == "" {
		writeError(w, http.StatusBadRequest, "缺少必要参数: license_key")
		return
	}

	result, err := decodeLicense(licenseKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, result)
}
