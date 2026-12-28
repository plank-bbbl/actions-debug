package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Built-in GitHub login: OAuth device flow, the same protocol `gh auth
// login` uses, implemented here so no gh installation is needed (Termux
// included). The user opens github.com/login/device in any browser,
// types the one-time code, and this program polls for the token. No
// password ever touches this program.
//
// Client ID: device flow needs a public OAuth client id (no secret).
// The default is the GitHub CLI's public client id, so login works out
// of the box; set ACTIONS_DEBUG_CLIENT_ID to your own OAuth App's
// client id (with device flow enabled) to use your own app instead.
const defaultOAuthClientID = "178c6fc778ccc68e1d6a"

const oauthScopes = "repo workflow read:org"

type deviceFlow struct {
	BaseURL  string // https://github.com (or a GitHub Enterprise host)
	ClientID string
	HTTP     *http.Client
	Sleep    func(time.Duration)
}

func newDeviceFlow() *deviceFlow {
	base := os.Getenv("ACTIONS_DEBUG_OAUTH_URL")
	if base == "" {
		base = "https://github.com"
	}
	clientID := os.Getenv("ACTIONS_DEBUG_CLIENT_ID")
	if clientID == "" {
		clientID = defaultOAuthClientID
	}
	return &deviceFlow{
		BaseURL:  strings.TrimRight(base, "/"),
		ClientID: clientID,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
		Sleep:    time.Sleep,
	}
}

type deviceCode struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

func (d *deviceFlow) postForm(path string, form url.Values, out any) error {
	req, err := http.NewRequest(http.MethodPost, d.BaseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "actions-debug/"+Version)
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("GitHub 登录返回看不懂（HTTP %d）: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

func (d *deviceFlow) requestCode() (*deviceCode, error) {
	var dc deviceCode
	err := d.postForm("/login/device/code", url.Values{
		"client_id": {d.ClientID},
		"scope":     {oauthScopes},
	}, &dc)
	if err != nil {
		return nil, err
	}
	if dc.DeviceCode == "" || dc.UserCode == "" {
		return nil, errors.New("GitHub 没给 device code（client_id 不对？检查 ACTIONS_DEBUG_CLIENT_ID）")
	}
	if dc.Interval <= 0 {
		dc.Interval = 5
	}
	if dc.ExpiresIn <= 0 {
		dc.ExpiresIn = 900
	}
	if dc.VerificationURI == "" {
		dc.VerificationURI = d.BaseURL + "/login/device"
	}
	return &dc, nil
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Scope       string `json:"scope"`
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// poll waits until the user authorizes in the browser, following the
// device-flow rules: authorization_pending -> keep waiting,
// slow_down -> back off, expired/denied -> give up.
func (d *deviceFlow) poll(dc *deviceCode) (string, error) {
	interval := time.Duration(dc.Interval) * time.Second
	deadline := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	for {
		d.Sleep(interval)
		if time.Now().After(deadline) {
			return "", errors.New("登录码过期了，重新运行 actions-debug github-login")
		}
		var tr tokenResponse
		err := d.postForm("/login/oauth/access_token", url.Values{
			"client_id":   {d.ClientID},
			"device_code": {dc.DeviceCode},
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		}, &tr)
		if err != nil {
			return "", err
		}
		if tr.AccessToken != "" {
			return tr.AccessToken, nil
		}
		switch tr.Error {
		case "authorization_pending":
			// user hasn't finished in the browser yet
		case "slow_down":
			interval += 5 * time.Second
		case "expired_token":
			return "", errors.New("登录码过期了，重新运行 actions-debug github-login")
		case "access_denied":
			return "", errors.New("你在浏览器里拒绝了授权")
		default:
			msg := tr.Description
			if msg == "" {
				msg = tr.Error
			}
			return "", fmt.Errorf("GitHub 登录失败: %s", msg)
		}
	}
}

// openBrowser is best-effort: Termux, Linux, macOS, Windows. Failure is
// fine, the URL and code are printed for manual opening.
func openBrowser(target string) {
	var cmd *exec.Cmd
	switch {
	case os.Getenv("TERMUX_VERSION") != "" || strings.Contains(os.Getenv("PREFIX"), "com.termux"):
		cmd = exec.Command("termux-open-url", target)
	case runtime.GOOS == "darwin":
		cmd = exec.Command("open", target)
	case runtime.GOOS == "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	_ = cmd.Start()
}

// githubLogin runs the full device flow and stores the token on the
// local account (0600 file, same as bind-github).
func githubLogin(a *Account) error {
	flow := newDeviceFlow()
	dc, err := flow.requestCode()
	if err != nil {
		return err
	}
	fmt.Println()
	fmt.Println("登录 GitHub（自带 device flow，不用装 gh）：")
	fmt.Printf("  1. 打开 %s\n", dc.VerificationURI)
	fmt.Printf("  2. 输入一次性代码:  %s\n", dc.UserCode)
	fmt.Println("  3. 在浏览器里确认授权，回来等这里自动完成（Ctrl-C 取消）")
	openBrowser(dc.VerificationURI)
	token, err := flow.poll(dc)
	if err != nil {
		return err
	}
	probe := *a
	probe.Token = token
	client, err := newGHClient(&probe)
	if err != nil {
		return err
	}
	user, err := client.CurrentUser()
	if err != nil {
		return fmt.Errorf("拿到 token 但验证失败: %w", err)
	}
	a.Token = token
	a.GitHubUser = user.Login
	if err := saveAccount(a); err != nil {
		return err
	}
	fmt.Printf("GitHub 登录成功: %s（token 只存本机 %s，0600）\n", user.Login, accountPath())
	return nil
}

func cmdGitHubLogin(a *Account, args []string) error {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Println("用法: actions-debug github-login")
		fmt.Println("用 device flow 登录 GitHub：浏览器打开 github.com/login/device 输一次性代码即可，不用装 gh、不用粘贴 token。")
		return nil
	}
	return githubLogin(a)
}

// resolveToken finds a usable GitHub token: bound/device-flow token on
// the account, then env, then an existing gh CLI login.
func resolveToken(a *Account) string {
	if a != nil && a.Token != "" {
		return a.Token
	}
	for _, env := range []string{"ACTIONS_DEBUG_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"} {
		if v := os.Getenv(env); v != "" {
			return v
		}
	}
	if out, err := exec.Command("gh", "auth", "token").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	return ""
}

// ensureGitHub enforces "first use must log in to GitHub": no token
// anywhere + interactive terminal -> run device flow on the spot.
func ensureGitHub(a *Account) error {
	if resolveToken(a) != "" {
		return nil
	}
	if !isTTY() {
		return errors.New("还没登录 GitHub：运行 actions-debug github-login（device flow，不用装 gh）")
	}
	fmt.Println("首次使用需要先登录 GitHub 账号。")
	return githubLogin(a)
}
