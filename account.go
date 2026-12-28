package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"
)

var (
	errNoAccount   = errors.New("还没有账号：首次使用需要先注册")
	errNotLoggedIn = errors.New("未登录：先运行 actions-debug login")
)

const pbkdf2Iterations = 210000

type Account struct {
	Username   string    `json:"username"`
	Email      string    `json:"email"`
	Salt       string    `json:"salt"`
	Hash       string    `json:"hash"`
	Iterations int       `json:"iterations"`
	CreatedAt  time.Time `json:"created_at"`
	GitHubUser string    `json:"github_user,omitempty"`
	// Token is a GitHub PAT the user explicitly bound with bind-github.
	// It only ever lives in this 0600 file on the user's own machine.
	Token string `json:"token,omitempty"`
}

type Session struct {
	Username  string    `json:"username"`
	ExpiresAt time.Time `json:"expires_at"`
}

func configDir() string {
	if d := os.Getenv("ACTIONS_DEBUG_HOME"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".actions-debug"
	}
	return filepath.Join(home, ".actions-debug")
}

func accountPath() string { return filepath.Join(configDir(), "account.json") }
func sessionPath() string { return filepath.Join(configDir(), "session.json") }

func ensureConfigDir() error {
	return os.MkdirAll(configDir(), 0o700)
}

func loadAccount() (*Account, error) {
	data, err := os.ReadFile(accountPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoAccount
	}
	if err != nil {
		return nil, err
	}
	var a Account
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("账号文件损坏 %s: %w", accountPath(), err)
	}
	return &a, nil
}

func saveAccount(a *Account) error {
	if err := ensureConfigDir(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(accountPath(), append(data, '\n'), 0o600)
}

func saveSession(username string) error {
	if err := ensureConfigDir(); err != nil {
		return err
	}
	s := Session{Username: username, ExpiresAt: time.Now().Add(7 * 24 * time.Hour)}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(sessionPath(), append(data, '\n'), 0o600)
}

func loadSession() (*Session, error) {
	data, err := os.ReadFile(sessionPath())
	if err != nil {
		return nil, errNotLoggedIn
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil || time.Now().After(s.ExpiresAt) {
		return nil, errNotLoggedIn
	}
	return &s, nil
}

// pbkdf2SHA256 is a small stdlib-only PBKDF2-HMAC-SHA256 (single 32-byte block is enough).
func pbkdf2SHA256(password, salt []byte, iterations int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	var block [4]byte
	binary.BigEndian.PutUint32(block[:], 1)
	mac.Write(block[:])
	u := mac.Sum(nil)
	out := make([]byte, len(u))
	copy(out, u)
	for i := 1; i < iterations; i++ {
		mac = hmac.New(sha256.New, password)
		mac.Write(u)
		u = mac.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func validateRegistration(username, email, password string) error {
	if len(username) < 3 || len(username) > 32 || strings.ContainsAny(username, " \t\n") {
		return errors.New("用户名需 3-32 个字符且不能含空格")
	}
	if !strings.Contains(email, "@") || !strings.Contains(email[strings.Index(email, "@"):], ".") {
		return errors.New("邮箱格式不对")
	}
	if len(password) < 8 {
		return errors.New("密码至少 8 位")
	}
	return nil
}

func registerAccount(username, email, password string) (*Account, error) {
	if err := validateRegistration(username, email, password); err != nil {
		return nil, err
	}
	if _, err := loadAccount(); err == nil {
		return nil, errors.New("已经注册过账号了，直接 login（要换账号先删 " + accountPath() + "）")
	} else if !errors.Is(err, errNoAccount) {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	a := &Account{
		Username:   username,
		Email:      email,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Hash:       base64.StdEncoding.EncodeToString(pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations)),
		Iterations: pbkdf2Iterations,
		CreatedAt:  time.Now().UTC(),
	}
	if err := saveAccount(a); err != nil {
		return nil, err
	}
	if err := saveSession(username); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Account) checkPassword(password string) bool {
	salt, err1 := base64.StdEncoding.DecodeString(a.Salt)
	want, err2 := base64.StdEncoding.DecodeString(a.Hash)
	if err1 != nil || err2 != nil {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, a.Iterations)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func loginAccount(username, password string) (*Account, error) {
	a, err := loadAccount()
	if err != nil {
		return nil, err
	}
	if username != "" && username != a.Username {
		return nil, errors.New("用户名或密码不对")
	}
	if !a.checkPassword(password) {
		return nil, errors.New("用户名或密码不对")
	}
	if err := saveSession(a.Username); err != nil {
		return nil, err
	}
	return a, nil
}

// requireAuth enforces the "register first" rule for every real command.
func requireAuth() (*Account, error) {
	a, err := loadAccount()
	if err != nil {
		return nil, err
	}
	s, err := loadSession()
	if err != nil {
		return nil, err
	}
	if s.Username != a.Username {
		return nil, errNotLoggedIn
	}
	return a, nil
}

func isTTY() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func promptLine(r *bufio.Reader, label string) (string, error) {
	fmt.Print(label)
	line, err := r.ReadString('\n')
	return strings.TrimSpace(line), err
}

func promptPassword(label string) (string, error) {
	if isTTY() {
		fmt.Print(label)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		return string(b), err
	}
	r := bufio.NewReader(os.Stdin)
	return promptLine(r, label)
}

// interactiveRegister is the first-run flow: no account yet -> register now.
func interactiveRegister() (*Account, error) {
	fmt.Println("首次使用 Actions Debug，需要先注册一个本地账号（只存本机，不上传）。")
	r := bufio.NewReader(os.Stdin)
	username, err := promptLine(r, "用户名: ")
	if err != nil {
		return nil, err
	}
	email, err := promptLine(r, "邮箱: ")
	if err != nil {
		return nil, err
	}
	password, err := promptPassword("密码（至少 8 位）: ")
	if err != nil {
		return nil, err
	}
	again, err := promptPassword("再输一次密码: ")
	if err != nil {
		return nil, err
	}
	if password != again {
		return nil, errors.New("两次密码不一致")
	}
	a, err := registerAccount(username, email, password)
	if err != nil {
		return nil, err
	}
	fmt.Printf("注册成功，欢迎 %s。下一步：actions-debug bind-github 绑定 GitHub，或装了 gh 并登录过可直接用。\n", a.Username)
	return a, nil
}
