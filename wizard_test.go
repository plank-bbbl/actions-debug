package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeviceFlowPoll(t *testing.T) {
	polls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/login/device/code", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") == "" || !strings.Contains(r.FormValue("scope"), "workflow") {
			t.Errorf("device code form: %v", r.Form)
		}
		json.NewEncoder(w).Encode(map[string]any{
			"device_code": "dev123", "user_code": "ABCD-1234",
			"verification_uri": "https://github.com/login/device",
			"expires_in":       900, "interval": 1,
		})
	})
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" {
			t.Errorf("grant_type: %v", r.Form)
		}
		polls++
		switch polls {
		case 1:
			json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
		case 2:
			json.NewEncoder(w).Encode(map[string]string{"error": "slow_down"})
		default:
			json.NewEncoder(w).Encode(map[string]string{"access_token": "gho_test", "token_type": "bearer"})
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	flow := &deviceFlow{BaseURL: srv.URL, ClientID: "test-client", HTTP: srv.Client(), Sleep: func(time.Duration) {}}
	dc, err := flow.requestCode()
	if err != nil {
		t.Fatal(err)
	}
	if dc.UserCode != "ABCD-1234" {
		t.Fatalf("user code %q", dc.UserCode)
	}
	token, err := flow.poll(dc)
	if err != nil || token != "gho_test" || polls != 3 {
		t.Fatalf("poll: %q %v polls=%d", token, err, polls)
	}
}

func TestDeviceFlowDenied(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"error": "access_denied"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	flow := &deviceFlow{BaseURL: srv.URL, ClientID: "x", HTTP: srv.Client(), Sleep: func(time.Duration) {}}
	if _, err := flow.poll(&deviceCode{DeviceCode: "d", Interval: 1, ExpiresIn: 900}); err == nil {
		t.Fatal("denied should error")
	}
}

func TestBuildWorkflowVariants(t *testing.T) {
	debug := buildWorkflow(templateOptions{Kind: "debug", Name: "Debug", Trigger: "manual", Runner: "ubuntu-latest", Command: "make test", Debug: true})
	if !workflowHasSafeguards(debug) {
		t.Fatal("debug workflow lost safeguards:\n" + debug)
	}
	ci := buildWorkflow(templateOptions{Kind: "go", Name: "Go CI", Trigger: "pushpr", Runner: "ubuntu-latest", Branch: "dev", Command: "go test ./..."})
	for _, want := range []string{"push:", `branches: ["dev"]`, "pull_request:", "workflow_dispatch:", "setup-go", "go test ./...", "contents: read", "timeout-minutes:"} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci workflow missing %q\n%s", want, ci)
		}
	}
	if strings.Contains(ci, "tmate") || strings.Contains(ci, "inputs.debug") {
		t.Error("non-debug workflow should not open a terminal")
	}
	win := buildWorkflow(templateOptions{Kind: "debug", Name: "Debug", Trigger: "manual", Runner: "windows-latest", Command: "echo hi", Debug: true})
	for _, want := range []string{"设置中文", "zh-CN", "China Standard Time", "chcp 65001", "windows-latest"} {
		if !strings.Contains(win, want) {
			t.Errorf("windows workflow missing %q\n%s", want, win)
		}
	}
	if strings.Contains(debug, "设置中文") {
		t.Error("ubuntu workflow should not get the Windows Chinese step")
	}
}

// Drive the whole wizard with keystrokes: pick Go template (4),
// defaults everywhere, push+PR trigger (3), confirm write (Enter).
func TestTemplateWizardEndToEnd(t *testing.T) {
	root := t.TempDir()
	keys := "4\r" + // kind: Go
		"\r" + // name default
		"3\r" + // trigger push+PR
		"\r" + // branch main
		"\r" + // runner ubuntu
		"\r" + // command default
		"2\r" + // debug terminal: no
		"\r" + // filename go.yml
		"\r" // confirm write
	var out strings.Builder
	path, err := runTemplateWizard(strings.NewReader(keys), &out, root)
	if err != nil {
		t.Fatalf("wizard: %v\n%s", err, out.String())
	}
	if path != filepath.Join(root, ".github", "workflows", "go.yml") {
		t.Fatalf("path %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`name: "Go CI"`, "go test ./...", "pull_request:"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("written workflow missing %q", want)
		}
	}
	if got := listWorkflowFiles(root); len(got) != 1 || got[0] != "go.yml" {
		t.Fatalf("listWorkflowFiles: %v", got)
	}
}

func TestTemplateWizardCancelAndArrows(t *testing.T) {
	root := t.TempDir()
	// Down arrow then Esc at first menu.
	if _, err := runTemplateWizard(strings.NewReader("\x1b[B\x1b"), &strings.Builder{}, root); err == nil {
		t.Fatal("esc should cancel")
	}
	if got := listWorkflowFiles(root); len(got) != 0 {
		t.Fatalf("cancel must not write files: %v", got)
	}
}

func TestSanitizeFilename(t *testing.T) {
	if got, err := sanitizeFilename("../evil"); err != nil || got != "evil.yml" {
		t.Fatalf("sanitize: %q %v", got, err)
	}
	if got, _ := sanitizeFilename("ci.yaml"); got != "ci.yaml" {
		t.Fatalf("yaml kept: %q", got)
	}
}
