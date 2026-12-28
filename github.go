package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type GHClient struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func newGHClient(a *Account) (*GHClient, error) {
	token := ""
	if a != nil {
		token = a.Token
	}
	if token == "" {
		token = os.Getenv("ACTIONS_DEBUG_TOKEN")
	}
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	if token == "" {
		// Reuse an existing gh CLI login instead of storing another copy.
		if out, err := exec.Command("gh", "auth", "token").Output(); err == nil {
			token = strings.TrimSpace(string(out))
		}
	}
	if token == "" {
		return nil, errors.New("没有 GitHub token：运行 actions-debug bind-github，或先 gh auth login")
	}
	base := os.Getenv("ACTIONS_DEBUG_API_URL")
	if base == "" {
		base = "https://api.github.com"
	}
	return &GHClient{BaseURL: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Timeout: 60 * time.Second}}, nil
}

func (c *GHClient) do(method, path string, body any) (int, []byte, http.Header, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "actions-debug/"+Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return resp.StatusCode, data, resp.Header, err
}

func apiError(status int, data []byte) error {
	var e struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(data, &e)
	if e.Message != "" {
		return fmt.Errorf("GitHub API %d: %s", status, e.Message)
	}
	return fmt.Errorf("GitHub API %d: %s", status, strings.TrimSpace(string(data)))
}

func (c *GHClient) getJSON(path string, out any) error {
	status, data, _, err := c.do(http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return apiError(status, data)
	}
	return json.Unmarshal(data, out)
}

func (c *GHClient) post(path string, body any) error {
	status, data, _, err := c.do(http.MethodPost, path, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return apiError(status, data)
	}
	return nil
}

type GHUser struct {
	Login string `json:"login"`
}

func (c *GHClient) CurrentUser() (*GHUser, error) {
	var u GHUser
	if err := c.getJSON("/user", &u); err != nil {
		return nil, err
	}
	return &u, nil
}

type WorkflowRun struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	DisplayTitle string    `json:"display_title"`
	Status       string    `json:"status"`
	Conclusion   string    `json:"conclusion"`
	HeadBranch   string    `json:"head_branch"`
	Event        string    `json:"event"`
	RunNumber    int       `json:"run_number"`
	HTMLURL      string    `json:"html_url"`
	CreatedAt    time.Time `json:"created_at"`
}

type JobStep struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Number     int    `json:"number"`
}

type Job struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion"`
	HTMLURL    string    `json:"html_url"`
	Steps      []JobStep `json:"steps"`
}

func (c *GHClient) ListRuns(repo string, limit int) ([]WorkflowRun, error) {
	var out struct {
		WorkflowRuns []WorkflowRun `json:"workflow_runs"`
	}
	path := fmt.Sprintf("/repos/%s/actions/runs?per_page=%d", repo, limit)
	if err := c.getJSON(path, &out); err != nil {
		return nil, err
	}
	return out.WorkflowRuns, nil
}

func (c *GHClient) GetRun(repo string, id int64) (*WorkflowRun, error) {
	var run WorkflowRun
	if err := c.getJSON(fmt.Sprintf("/repos/%s/actions/runs/%d", repo, id), &run); err != nil {
		return nil, err
	}
	return &run, nil
}

func (c *GHClient) ListJobs(repo string, runID int64) ([]Job, error) {
	var out struct {
		Jobs []Job `json:"jobs"`
	}
	if err := c.getJSON(fmt.Sprintf("/repos/%s/actions/runs/%d/jobs?per_page=100", repo, runID), &out); err != nil {
		return nil, err
	}
	return out.Jobs, nil
}

func (c *GHClient) Rerun(repo string, runID int64, failedOnly bool) error {
	path := fmt.Sprintf("/repos/%s/actions/runs/%d/rerun", repo, runID)
	if failedOnly {
		path += "-failed-jobs"
	}
	return c.post(path, map[string]any{})
}

func (c *GHClient) Cancel(repo string, runID int64) error {
	return c.post(fmt.Sprintf("/repos/%s/actions/runs/%d/cancel", repo, runID), map[string]any{})
}

func (c *GHClient) Dispatch(repo, workflow, ref string, inputs map[string]string) error {
	body := map[string]any{"ref": ref}
	if len(inputs) > 0 {
		body["inputs"] = inputs
	}
	return c.post(fmt.Sprintf("/repos/%s/actions/workflows/%s/dispatches", repo, url.PathEscape(workflow)), body)
}

type Workflow struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Path  string `json:"path"`
	State string `json:"state"`
}

func (c *GHClient) ListWorkflows(repo string) ([]Workflow, error) {
	var out struct {
		Workflows []Workflow `json:"workflows"`
	}
	if err := c.getJSON(fmt.Sprintf("/repos/%s/actions/workflows?per_page=100", repo), &out); err != nil {
		return nil, err
	}
	return out.Workflows, nil
}

// RunLogs downloads the run log archive and returns it as plain text,
// one file after another, like cat-ing the whole run in a terminal.
func (c *GHClient) RunLogs(repo string, runID int64) (string, error) {
	status, data, _, err := c.do(http.MethodGet, fmt.Sprintf("/repos/%s/actions/runs/%d/logs", repo, runID), nil)
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", apiError(status, data)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		// Some servers return plain text instead of a zip.
		return string(data), nil
	}
	names := make([]string, 0, len(zr.File))
	byName := map[string]*zip.File{}
	for _, f := range zr.File {
		names = append(names, f.Name)
		byName[f.Name] = f
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		rc, err := byName[name].Open()
		if err != nil {
			continue
		}
		content, _ := io.ReadAll(io.LimitReader(rc, 16<<20))
		rc.Close()
		fmt.Fprintf(&b, "===== %s =====\n%s\n", name, content)
	}
	return b.String(), nil
}

func (c *GHClient) JobLogs(repo string, jobID int64) (string, error) {
	status, data, _, err := c.do(http.MethodGet, fmt.Sprintf("/repos/%s/actions/jobs/%d/logs", repo, jobID), nil)
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", apiError(status, data)
	}
	return string(data), nil
}

func (c *GHClient) RateLimit() (remaining, limit int, err error) {
	var out struct {
		Rate struct {
			Limit     int `json:"limit"`
			Remaining int `json:"remaining"`
		} `json:"rate"`
	}
	if err := c.getJSON("/rate_limit", &out); err != nil {
		return 0, 0, err
	}
	return out.Rate.Remaining, out.Rate.Limit, nil
}

var repoRe = regexp.MustCompile(`^[\w.-]+/[\w.-]+$`)

// parseRepo accepts owner/repo, https://github.com/owner/repo(.git),
// git@github.com:owner/repo.git and ssh://git@github.com/owner/repo.git.
func parseRepo(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimSuffix(s, "/")
	for _, prefix := range []string{"https://github.com/", "http://github.com/", "ssh://git@github.com/", "git@github.com:"} {
		s = strings.TrimPrefix(s, prefix)
	}
	if !repoRe.MatchString(s) {
		return "", fmt.Errorf("仓库格式不对，要 owner/repo，收到 %q", s)
	}
	return s, nil
}

// detectRepo: explicit flag > env > git remote origin of the current directory.
func detectRepo(flagVal string) (string, error) {
	if flagVal != "" {
		return parseRepo(flagVal)
	}
	if v := os.Getenv("ACTIONS_DEBUG_REPO"); v != "" {
		return parseRepo(v)
	}
	out, err := exec.Command("git", "remote", "get-url", "origin").Output()
	if err == nil {
		if repo, err := parseRepo(string(out)); err == nil {
			return repo, nil
		}
	}
	return "", errors.New("不知道是哪个仓库：加 --repo owner/repo，或在仓库目录里运行")
}

func parseID(s string) (int64, error) {
	// Accept a bare id or a full run URL .../actions/runs/123456
	if i := strings.LastIndex(s, "/runs/"); i >= 0 {
		s = s[i+len("/runs/"):]
		s = strings.SplitN(s, "/", 2)[0]
		s = strings.SplitN(s, "?", 2)[0]
	}
	id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("run id 不对: %q", s)
	}
	return id, nil
}

func statusIcon(status, conclusion string) string {
	switch {
	case conclusion == "success":
		return "✓"
	case conclusion == "failure" || conclusion == "timed_out":
		return "✗"
	case conclusion == "cancelled" || conclusion == "skipped":
		return "⊘"
	case status == "in_progress":
		return "●"
	case status == "queued" || status == "waiting" || status == "pending":
		return "…"
	default:
		return "?"
	}
}
