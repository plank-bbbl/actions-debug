package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "0.2.0"

const usage = `Actions Debug — 像终端一样调试 GitHub Actions

首次使用需要注册本地账号 + 登录 GitHub（自带 device flow，不用装 gh）：
  actions-debug register            注册（交互式，注册完自动登录 GitHub）
  actions-debug github-login        登录 GitHub（浏览器输一次性代码）
  actions-debug login               登录本地账号
  actions-debug whoami              看当前账号
  actions-debug logout              退出登录
  actions-debug bind-github         手动绑定 GitHub token（可选）

调试命令（需登录）：
  actions-debug shell               进入终端式交互界面（推荐）
  actions-debug init                TUI 向导创建 workflow 模板（不会写 YAML 用这个）
  actions-debug init --yes          直接生成默认 debug.yml（非交互）
  actions-debug runs [--repo o/r]   列最近的 workflow runs
  actions-debug watch <run-id>      盯着一个 run 直到结束（像 tail -f）
  actions-debug jobs <run-id>       看 run 里每个 job / step 的状态
  actions-debug logs <run-id>       拉完整日志到终端
  actions-debug logs --job <job-id> 拉单个 job 日志
  actions-debug rerun <run-id> [--failed]
  actions-debug cancel <run-id>
  actions-debug workflows           列仓库里的 workflow
  actions-debug dispatch <workflow.yml> [--ref main] [-f debug=true]
  actions-debug doctor              自检：账号 / token / 仓库 / API 额度

仓库默认从当前目录的 git remote 推断，也可 --repo owner/repo 指定。
run-id 可以直接粘贴 run 的网页链接。

其它：
  actions-debug version
  actions-debug help
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		// Bare invocation = open the terminal. First run registers.
		account, err := ensureAuth()
		if err != nil {
			return err
		}
		if err := ensureGitHub(account); err != nil {
			return err
		}
		return cmdShell(nil)
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "version", "--version", "-v":
		fmt.Println("actions-debug", Version)
		return nil
	case "register":
		return cmdRegister(args[1:])
	case "login":
		return cmdLogin(args[1:])
	case "logout":
		_ = os.Remove(sessionPath())
		fmt.Println("已退出登录")
		return nil
	case "whoami":
		a, err := requireAuth()
		if err != nil {
			return err
		}
		fmt.Printf("%s <%s>，注册于 %s", a.Username, a.Email, a.CreatedAt.Format("2006-01-02"))
		if a.GitHubUser != "" {
			fmt.Printf("，GitHub: %s", a.GitHubUser)
		}
		fmt.Println()
		return nil
	}

	// Everything below needs an account. First run -> register on the spot.
	account, err := ensureAuth()
	if err != nil {
		return err
	}
	// First use must log in to GitHub before any real debugging.
	switch args[0] {
	case "shell", "repl", "runs", "watch", "jobs", "logs", "rerun", "cancel", "workflows", "dispatch":
		if err := ensureGitHub(account); err != nil {
			return err
		}
	}
	switch args[0] {
	case "bind-github":
		return cmdBindGitHub(account, args[1:])
	case "github-login", "login-github":
		return cmdGitHubLogin(account, args[1:])
	case "init":
		return cmdInit(args[1:])
	case "shell", "repl":
		return cmdShell(args[1:])
	case "runs":
		return cmdRuns(account, args[1:])
	case "watch":
		return cmdWatch(account, args[1:])
	case "jobs":
		return cmdJobs(account, args[1:])
	case "logs":
		return cmdLogs(account, args[1:])
	case "rerun":
		return cmdRerun(account, args[1:], false)
	case "cancel":
		return cmdRerun(account, args[1:], true)
	case "workflows":
		return cmdWorkflows(account, args[1:])
	case "dispatch":
		return cmdDispatch(account, args[1:])
	case "doctor":
		return cmdDoctor(account, args[1:])
	default:
		return fmt.Errorf("不认识的命令 %q，运行 actions-debug help", args[0])
	}
}

// ensureAuth: registered+logged in -> account; no account + TTY -> register
// interactively (the required first step); otherwise explain what to do.
func ensureAuth() (*Account, error) {
	a, err := requireAuth()
	if err == nil {
		return a, nil
	}
	if errors.Is(err, errNoAccount) {
		if isTTY() {
			a, err := interactiveRegister()
			if err != nil {
				return nil, err
			}
			if err := githubLogin(a); err != nil {
				return nil, err
			}
			return a, nil
		}
		return nil, fmt.Errorf("%w：运行 actions-debug register", errNoAccount)
	}
	return nil, err
}

func cmdRegister(args []string) error {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	username := fs.String("username", "", "用户名")
	email := fs.String("email", "", "邮箱")
	password := fs.String("password", "", "密码（也可环境变量 ACTIONS_DEBUG_PASSWORD）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" && *email == "" && *password == "" && isTTY() {
		a, err := interactiveRegister()
		if err != nil {
			return err
		}
		return githubLogin(a)
	}
	pw := *password
	if pw == "" {
		pw = os.Getenv("ACTIONS_DEBUG_PASSWORD")
	}
	a, err := registerAccount(*username, *email, pw)
	if err != nil {
		return err
	}
	fmt.Printf("注册成功，欢迎 %s（已自动登录）。下一步登录 GitHub: actions-debug github-login\n", a.Username)
	return nil
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	username := fs.String("username", "", "用户名")
	password := fs.String("password", "", "密码（也可环境变量 ACTIONS_DEBUG_PASSWORD）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pw := *password
	if pw == "" {
		pw = os.Getenv("ACTIONS_DEBUG_PASSWORD")
	}
	if pw == "" {
		var err error
		pw, err = promptPassword("密码: ")
		if err != nil {
			return err
		}
	}
	a, err := loginAccount(*username, pw)
	if err != nil {
		return err
	}
	fmt.Printf("登录成功，%s\n", a.Username)
	return nil
}

func cmdBindGitHub(a *Account, args []string) error {
	fs := flag.NewFlagSet("bind-github", flag.ContinueOnError)
	token := fs.String("token", "", "GitHub PAT（也可环境变量 GH_TOKEN）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tok := *token
	if tok == "" {
		tok = os.Getenv("GH_TOKEN")
	}
	if tok == "" && isTTY() {
		fmt.Println("需要一个 GitHub token：fine-grained PAT，只给目标仓库 Actions 读写权限即可。")
		fmt.Println("创建：https://github.com/settings/personal-access-tokens/new")
		var err error
		tok, err = promptPassword("粘贴 token: ")
		if err != nil {
			return err
		}
	}
	if tok == "" {
		return errors.New("没有 token：--token 或环境变量 GH_TOKEN")
	}
	probe := *a
	probe.Token = tok
	client, err := newGHClient(&probe)
	if err != nil {
		return err
	}
	user, err := client.CurrentUser()
	if err != nil {
		return fmt.Errorf("token 验证失败: %w", err)
	}
	a.Token = tok
	a.GitHubUser = user.Login
	if err := saveAccount(a); err != nil {
		return err
	}
	fmt.Printf("已绑定 GitHub 账号 %s（token 只存在本机 %s，权限 0600）\n", user.Login, accountPath())
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	path := fs.String("path", "", "输出路径，默认 .github/workflows/debug.yml")
	force := fs.Bool("force", false, "覆盖已有文件")
	tuiFlag := fs.Bool("tui", false, "强制打开 TUI 向导创建模板")
	yes := fs.Bool("yes", false, "非交互：直接生成默认 debug.yml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// On a terminal, default to the TUI wizard: it guides people who
	// don't know how to write a workflow template by hand.
	if *tuiFlag || (!*yes && *path == "" && isTTY()) {
		_, err := templateWizardTTY()
		if errors.Is(err, errTUICancel) {
			fmt.Println("已取消，没写任何文件。")
			return nil
		}
		return err
	}
	out, err := initWorkflow(*path, *force)
	if err != nil {
		return err
	}
	fmt.Printf("已生成 %s\n", out)
	fmt.Println("提交推送后：actions-debug dispatch debug.yml -f debug=true 即可开调试终端；")
	fmt.Println("或在 GitHub 网页 Actions 页手动 Run workflow 并勾选 debug。")
	return nil
}

func repoFlag(fs *flag.FlagSet) *string {
	return fs.String("repo", "", "owner/repo，默认从 git remote 推断")
}

// parseFlags parses flags anywhere in args (before or after positionals),
// e.g. `logs 123 --tail 50`, which the stdlib flag package alone rejects.
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	rest := args
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return nil, err
		}
		rest = fs.Args()
		if len(rest) > 0 {
			positional = append(positional, rest[0])
			rest = rest[1:]
		}
	}
	return positional, nil
}

func cmdRuns(a *Account, args []string) error {
	fs := flag.NewFlagSet("runs", flag.ContinueOnError)
	repoF := repoFlag(fs)
	limit := fs.Int("limit", 15, "条数")
	if err := fs.Parse(args); err != nil {
		return err
	}
	repo, err := detectRepo(*repoF)
	if err != nil {
		return err
	}
	client, err := newGHClient(a)
	if err != nil {
		return err
	}
	runs, err := client.ListRuns(repo, *limit)
	if err != nil {
		return err
	}
	printRuns(repo, runs)
	return nil
}

func printRuns(repo string, runs []WorkflowRun) {
	fmt.Printf("%s 最近 %d 个 run：\n", repo, len(runs))
	for _, r := range runs {
		state := r.Status
		if r.Conclusion != "" {
			state = r.Conclusion
		}
		fmt.Printf("%s #%-4d %-12s %-28s %-14s %s  id=%d\n",
			statusIcon(r.Status, r.Conclusion), r.RunNumber, state,
			truncate(r.Name, 28), truncate(r.HeadBranch, 14),
			r.CreatedAt.Local().Format("01-02 15:04"), r.ID)
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func cmdJobs(a *Account, args []string) error {
	fs := flag.NewFlagSet("jobs", flag.ContinueOnError)
	repoF := repoFlag(fs)
	positional, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		return errors.New("用法: actions-debug jobs <run-id>")
	}
	repo, err := detectRepo(*repoF)
	if err != nil {
		return err
	}
	id, err := parseID(positional[0])
	if err != nil {
		return err
	}
	client, err := newGHClient(a)
	if err != nil {
		return err
	}
	jobs, err := client.ListJobs(repo, id)
	if err != nil {
		return err
	}
	printJobs(jobs)
	return nil
}

func printJobs(jobs []Job) {
	for _, j := range jobs {
		state := j.Status
		if j.Conclusion != "" {
			state = j.Conclusion
		}
		fmt.Printf("%s %s [%s]  job-id=%d\n", statusIcon(j.Status, j.Conclusion), j.Name, state, j.ID)
		for _, s := range j.Steps {
			st := s.Status
			if s.Conclusion != "" {
				st = s.Conclusion
			}
			fmt.Printf("    %s %-40s %s\n", statusIcon(s.Status, s.Conclusion), truncate(s.Name, 40), st)
		}
	}
}

func cmdWatch(a *Account, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	repoF := repoFlag(fs)
	interval := fs.Int("interval", 5, "轮询秒数")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		return errors.New("用法: actions-debug watch <run-id>")
	}
	repo, err := detectRepo(*repoF)
	if err != nil {
		return err
	}
	id, err := parseID(positional[0])
	if err != nil {
		return err
	}
	client, err := newGHClient(a)
	if err != nil {
		return err
	}
	return watchRun(client, repo, id, time.Duration(*interval)*time.Second)
}

func watchRun(client *GHClient, repo string, id int64, interval time.Duration) error {
	if interval < time.Second {
		interval = time.Second
	}
	last := ""
	for {
		run, err := client.GetRun(repo, id)
		if err != nil {
			return err
		}
		jobs, _ := client.ListJobs(repo, id)
		var lines []string
		state := run.Status
		if run.Conclusion != "" {
			state = run.Conclusion
		}
		lines = append(lines, fmt.Sprintf("%s %s #%d [%s] %s", statusIcon(run.Status, run.Conclusion), run.Name, run.RunNumber, state, run.HTMLURL))
		for _, j := range jobs {
			js := j.Status
			if j.Conclusion != "" {
				js = j.Conclusion
			}
			lines = append(lines, fmt.Sprintf("  %s %s [%s]", statusIcon(j.Status, j.Conclusion), j.Name, js))
			for _, s := range j.Steps {
				if s.Status == "in_progress" {
					lines = append(lines, fmt.Sprintf("    ● 正在跑: %s", s.Name))
				}
			}
		}
		snapshot := strings.Join(lines, "\n")
		if snapshot != last {
			fmt.Printf("[%s]\n%s\n", time.Now().Format("15:04:05"), snapshot)
			last = snapshot
		}
		if run.Status == "completed" {
			if run.Conclusion == "success" {
				fmt.Println("✓ 成功。看日志: actions-debug logs", id)
				return nil
			}
			fmt.Printf("✗ 结束，结论 %s。看日志: actions-debug logs %d ；重跑失败的 job: actions-debug rerun %d --failed\n", run.Conclusion, id, id)
			return fmt.Errorf("run %s", run.Conclusion)
		}
		time.Sleep(interval)
	}
}

func cmdLogs(a *Account, args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	repoF := repoFlag(fs)
	jobID := fs.Int64("job", 0, "只看某个 job 的日志")
	tail := fs.Int("tail", 0, "只显示最后 N 行，0=全部")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	repo, err := detectRepo(*repoF)
	if err != nil {
		return err
	}
	client, err := newGHClient(a)
	if err != nil {
		return err
	}
	var text string
	if *jobID > 0 {
		text, err = client.JobLogs(repo, *jobID)
	} else {
		if len(positional) < 1 {
			return errors.New("用法: actions-debug logs <run-id> 或 logs --job <job-id>")
		}
		var id int64
		id, err = parseID(positional[0])
		if err == nil {
			text, err = client.RunLogs(repo, id)
		}
	}
	if err != nil {
		return err
	}
	if *tail > 0 {
		lines := strings.Split(text, "\n")
		if len(lines) > *tail {
			lines = lines[len(lines)-*tail:]
		}
		text = strings.Join(lines, "\n")
	}
	fmt.Print(text)
	if !strings.HasSuffix(text, "\n") {
		fmt.Println()
	}
	return nil
}

func cmdRerun(a *Account, args []string, cancel bool) error {
	name := "rerun"
	if cancel {
		name = "cancel"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	repoF := repoFlag(fs)
	failed := fs.Bool("failed", false, "只重跑失败的 job")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		return fmt.Errorf("用法: actions-debug %s <run-id>", name)
	}
	repo, err := detectRepo(*repoF)
	if err != nil {
		return err
	}
	id, err := parseID(positional[0])
	if err != nil {
		return err
	}
	client, err := newGHClient(a)
	if err != nil {
		return err
	}
	if cancel {
		if err := client.Cancel(repo, id); err != nil {
			return err
		}
		fmt.Println("已请求取消 run", id)
		return nil
	}
	if err := client.Rerun(repo, id, *failed); err != nil {
		return err
	}
	fmt.Println("已重跑 run", id, "，盯着看: actions-debug watch", id)
	return nil
}

func cmdWorkflows(a *Account, args []string) error {
	fs := flag.NewFlagSet("workflows", flag.ContinueOnError)
	repoF := repoFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	repo, err := detectRepo(*repoF)
	if err != nil {
		return err
	}
	client, err := newGHClient(a)
	if err != nil {
		return err
	}
	wfs, err := client.ListWorkflows(repo)
	if err != nil {
		return err
	}
	for _, wf := range wfs {
		fmt.Printf("%-32s %-40s %s\n", wf.Path, truncate(wf.Name, 40), wf.State)
	}
	return nil
}

type kvFlags map[string]string

func (k kvFlags) String() string { return fmt.Sprint(map[string]string(k)) }
func (k kvFlags) Set(v string) error {
	i := strings.Index(v, "=")
	if i < 0 {
		return fmt.Errorf("输入要 key=value，收到 %q", v)
	}
	k[v[:i]] = v[i+1:]
	return nil
}

func cmdDispatch(a *Account, args []string) error {
	fs := flag.NewFlagSet("dispatch", flag.ContinueOnError)
	repoF := repoFlag(fs)
	ref := fs.String("ref", "main", "分支或 tag")
	inputs := kvFlags{}
	fs.Var(inputs, "f", "workflow 输入 key=value，可重复")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		return errors.New("用法: actions-debug dispatch <workflow.yml> [-f debug=true]")
	}
	repo, err := detectRepo(*repoF)
	if err != nil {
		return err
	}
	client, err := newGHClient(a)
	if err != nil {
		return err
	}
	if err := client.Dispatch(repo, positional[0], *ref, inputs); err != nil {
		return err
	}
	fmt.Printf("已触发 %s @ %s（%s）。看进度: actions-debug runs --repo %s\n", positional[0], *ref, repo, repo)
	if inputs["debug"] == "true" {
		fmt.Println("debug=true：job 跑到调试步骤时会打印 tmate SSH 连接命令，用你自己的 SSH 密钥连进去，调试完在终端里 exit 或 touch /tmp/continue 继续。")
	}
	return nil
}

func cmdDoctor(a *Account, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	repoF := repoFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Printf("账号: %s <%s> ✓\n", a.Username, a.Email)
	repo, err := detectRepo(*repoF)
	if err != nil {
		fmt.Println("仓库: 未确定（--repo owner/repo）")
	} else {
		fmt.Println("仓库:", repo)
	}
	client, err := newGHClient(a)
	if err != nil {
		fmt.Println("GitHub token: ✗", err)
		return nil
	}
	user, err := client.CurrentUser()
	if err != nil {
		fmt.Println("GitHub token: ✗", err)
		return nil
	}
	fmt.Println("GitHub token: ✓", user.Login)
	if remaining, limit, err := client.RateLimit(); err == nil {
		fmt.Printf("API 额度: %d/%d\n", remaining, limit)
	}
	return nil
}

// ---- terminal-like REPL ----

func cmdShell(args []string) error {
	fs := flag.NewFlagSet("shell", flag.ContinueOnError)
	repoF := repoFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	account, err := requireAuth()
	if err != nil {
		return err
	}
	repo, _ := detectRepo(*repoF) // may be empty; set later with `repo o/r`
	fmt.Printf("Actions Debug %s — %s 已登录。输入 help 看命令，exit 退出。\n", Version, account.Username)
	if repo != "" {
		fmt.Println("当前仓库:", repo)
	} else {
		fmt.Println("还没选仓库：repo owner/repo")
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if isTTY() && len(listWorkflowFiles(".")) == 0 {
		if _, err := os.Stat(".git"); err == nil {
			fmt.Print("当前仓库还没有 workflow 模板，要用 TUI 向导创建吗？[Y/n] ")
			if scanner.Scan() {
				ans := strings.ToLower(strings.TrimSpace(scanner.Text()))
				if ans == "" || ans == "y" || ans == "yes" {
					if _, err := templateWizardTTY(); err != nil && !errors.Is(err, errTUICancel) {
						fmt.Println("错误:", err)
					}
				}
			}
		}
	}
	for {
		fmt.Printf("actions-debug%s> ", repoSuffix(repo))
		if !scanner.Scan() {
			fmt.Println()
			return nil
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		cmd, rest := fields[0], fields[1:]
		switch cmd {
		case "exit", "quit":
			return nil
		case "help":
			fmt.Println(`  repo owner/repo        切换仓库
  runs [n]               最近的 runs
  watch <run-id>         盯一个 run 直到结束
  jobs <run-id>          job / step 状态
  logs <run-id> [tail]   拉日志（可只看最后 N 行）
  rerun <run-id> [--failed]
  cancel <run-id>
  workflows              列 workflow
  dispatch <wf.yml> [k=v ...]   手动触发（debug=true 开调试终端）
  init                   TUI 向导创建 workflow 模板
  doctor / whoami / exit`)
		case "repo":
			if len(rest) < 1 {
				fmt.Println("当前仓库:", repo)
				continue
			}
			r, err := parseRepo(rest[0])
			if err != nil {
				fmt.Println("错误:", err)
				continue
			}
			repo = r
			fmt.Println("当前仓库:", repo)
		case "whoami":
			fmt.Println(account.Username, "<"+account.Email+">")
		case "init":
			if err := cmdInit(rest); err != nil {
				fmt.Println("错误:", err)
			}
		case "doctor":
			_ = cmdDoctor(account, repoArgs(repo))
		case "runs", "watch", "jobs", "logs", "rerun", "cancel", "workflows", "dispatch":
			if repo == "" {
				fmt.Println("先选仓库：repo owner/repo")
				continue
			}
			if err := shellDispatch(account, repo, cmd, rest); err != nil {
				fmt.Println("错误:", err)
			}
		default:
			fmt.Println("不认识的命令，help 看列表")
		}
	}
}

func repoSuffix(repo string) string {
	if repo == "" {
		return ""
	}
	return "(" + repo + ")"
}

func repoArgs(repo string) []string {
	if repo == "" {
		return nil
	}
	return []string{"--repo", repo}
}

func shellDispatch(a *Account, repo, cmd string, rest []string) error {
	client, err := newGHClient(a)
	if err != nil {
		return err
	}
	switch cmd {
	case "runs":
		limit := 15
		if len(rest) > 0 {
			fmt.Sscanf(rest[0], "%d", &limit)
		}
		runs, err := client.ListRuns(repo, limit)
		if err != nil {
			return err
		}
		printRuns(repo, runs)
	case "workflows":
		return cmdWorkflows(a, repoArgs(repo))
	case "watch":
		if len(rest) < 1 {
			return errors.New("watch <run-id>")
		}
		id, err := parseID(rest[0])
		if err != nil {
			return err
		}
		return watchRun(client, repo, id, 5*time.Second)
	case "jobs":
		if len(rest) < 1 {
			return errors.New("jobs <run-id>")
		}
		id, err := parseID(rest[0])
		if err != nil {
			return err
		}
		jobs, err := client.ListJobs(repo, id)
		if err != nil {
			return err
		}
		printJobs(jobs)
	case "logs":
		if len(rest) < 1 {
			return errors.New("logs <run-id> [tail]")
		}
		id, err := parseID(rest[0])
		if err != nil {
			return err
		}
		text, err := client.RunLogs(repo, id)
		if err != nil {
			return err
		}
		if len(rest) > 1 {
			var tail int
			if _, err := fmt.Sscanf(rest[1], "%d", &tail); err == nil && tail > 0 {
				lines := strings.Split(text, "\n")
				if len(lines) > tail {
					lines = lines[len(lines)-tail:]
				}
				text = strings.Join(lines, "\n")
			}
		}
		fmt.Print(text)
	case "rerun", "cancel":
		if len(rest) < 1 {
			return errors.New(cmd + " <run-id>")
		}
		id, err := parseID(rest[0])
		if err != nil {
			return err
		}
		if cmd == "cancel" {
			if err := client.Cancel(repo, id); err != nil {
				return err
			}
			fmt.Println("已请求取消", id)
		} else {
			failed := len(rest) > 1 && rest[1] == "--failed"
			if err := client.Rerun(repo, id, failed); err != nil {
				return err
			}
			fmt.Println("已重跑", id)
		}
	case "dispatch":
		if len(rest) < 1 {
			return errors.New("dispatch <workflow.yml> [k=v ...]")
		}
		inputs := map[string]string{}
		for _, kv := range rest[1:] {
			if i := strings.Index(kv, "="); i > 0 {
				inputs[kv[:i]] = kv[i+1:]
			}
		}
		if err := client.Dispatch(repo, rest[0], "main", inputs); err != nil {
			return err
		}
		fmt.Println("已触发", rest[0], inputs)
	}
	return nil
}
