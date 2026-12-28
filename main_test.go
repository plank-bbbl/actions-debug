package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegisterLoginFlow(t *testing.T) {
	t.Setenv("ACTIONS_DEBUG_HOME", t.TempDir())

	if _, err := requireAuth(); !errors.Is(err, errNoAccount) {
		t.Fatalf("before register: want errNoAccount, got %v", err)
	}
	a, err := registerAccount("suzuki", "a@example.com", "password123")
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash == "" || strings.Contains(a.Hash, "password123") {
		t.Fatal("password must be hashed")
	}
	if _, err := registerAccount("other", "b@example.com", "password123"); err == nil {
		t.Fatal("second register should fail")
	}
	if _, err := requireAuth(); err != nil {
		t.Fatalf("after register should be logged in: %v", err)
	}
	// logout = remove session
	if err := os.Remove(sessionPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := requireAuth(); !errors.Is(err, errNotLoggedIn) {
		t.Fatalf("after logout: want errNotLoggedIn, got %v", err)
	}
	if _, err := loginAccount("suzuki", "wrong-password"); err == nil {
		t.Fatal("wrong password should fail")
	}
	if _, err := loginAccount("suzuki", "password123"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(accountPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("account file perms = %o, want 600", info.Mode().Perm())
	}
}

func TestValidateRegistration(t *testing.T) {
	cases := []struct{ u, e, p string }{
		{"ab", "a@example.com", "password123"},
		{"has space", "a@example.com", "password123"},
		{"okuser", "not-an-email", "password123"},
		{"okuser", "a@example.com", "short"},
	}
	for _, c := range cases {
		if err := validateRegistration(c.u, c.e, c.p); err == nil {
			t.Errorf("validateRegistration(%q,%q) should fail", c.u, c.e)
		}
	}
	if err := validateRegistration("okuser", "a@example.com", "password123"); err != nil {
		t.Error(err)
	}
}

func TestParseRepo(t *testing.T) {
	good := map[string]string{
		"plank-bbbl/actions-debug":                        "plank-bbbl/actions-debug",
		"https://github.com/plank-bbbl/actions-debug":     "plank-bbbl/actions-debug",
		"https://github.com/plank-bbbl/actions-debug.git": "plank-bbbl/actions-debug",
		"git@github.com:plank-bbbl/actions-debug.git":     "plank-bbbl/actions-debug",
		"ssh://git@github.com/plank-bbbl/actions-debug":   "plank-bbbl/actions-debug",
	}
	for in, want := range good {
		got, err := parseRepo(in)
		if err != nil || got != want {
			t.Errorf("parseRepo(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "noslash", "a/b/c", "https://example.com/a/b"} {
		if _, err := parseRepo(bad); err == nil {
			t.Errorf("parseRepo(%q) should fail", bad)
		}
	}
}

func TestParseID(t *testing.T) {
	if id, err := parseID("123456"); err != nil || id != 123456 {
		t.Fatalf("bare id: %d %v", id, err)
	}
	url := "https://github.com/plank-bbbl/actions-debug/actions/runs/987654321/job/111"
	if id, err := parseID(url); err != nil || id != 987654321 {
		t.Fatalf("url id: %d %v", id, err)
	}
	if _, err := parseID("abc"); err == nil {
		t.Fatal("abc should fail")
	}
}

func TestWorkflowTemplateSafeguards(t *testing.T) {
	if !workflowHasSafeguards(debugWorkflowYAML) {
		t.Fatal("generated workflow lost a safeguard")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".github", "workflows", "debug.yml")
	out, err := initWorkflow(path, false)
	if err != nil || out != path {
		t.Fatalf("initWorkflow: %q %v", out, err)
	}
	if _, err := initWorkflow(path, false); err == nil {
		t.Fatal("second init without --force should fail")
	}
	if _, err := initWorkflow(path, true); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "plank-bbbl/actions-debug@v1") {
		t.Fatal("workflow should use the actions-debug action")
	}
}

func TestGitHubClientAgainstMock(t *testing.T) {
	var dispatched map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"login": "plank-bbbl"})
	})
	mux.HandleFunc("/repos/o/r/actions/runs", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"workflow_runs": []map[string]any{
			{"id": 42, "name": "CI", "status": "completed", "conclusion": "failure", "run_number": 7},
		}})
	})
	mux.HandleFunc("/repos/o/r/actions/runs/42/logs", func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		f, _ := zw.Create("0_build.txt")
		f.Write([]byte("hello from the runner\n"))
		zw.Close()
		w.Write(buf.Bytes())
	})
	mux.HandleFunc("/repos/o/r/actions/workflows/debug.yml/dispatches", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&dispatched)
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &GHClient{BaseURL: srv.URL, Token: "test-token", HTTP: srv.Client()}
	user, err := c.CurrentUser()
	if err != nil || user.Login != "plank-bbbl" {
		t.Fatalf("CurrentUser: %+v %v", user, err)
	}
	runs, err := c.ListRuns("o/r", 5)
	if err != nil || len(runs) != 1 || runs[0].ID != 42 {
		t.Fatalf("ListRuns: %+v %v", runs, err)
	}
	logs, err := c.RunLogs("o/r", 42)
	if err != nil || !strings.Contains(logs, "hello from the runner") {
		t.Fatalf("RunLogs: %q %v", logs, err)
	}
	if err := c.Dispatch("o/r", "debug.yml", "main", map[string]string{"debug": "true"}); err != nil {
		t.Fatal(err)
	}
	inputs, _ := dispatched["inputs"].(map[string]any)
	if dispatched["ref"] != "main" || inputs["debug"] != "true" {
		t.Fatalf("dispatch body: %v", dispatched)
	}
}
