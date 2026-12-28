#!/usr/bin/env python3
"""Actions Debug 网页版 (actions.plankhot.xyz)

和 CLI 版 (github.com/plank-bbbl/actions-debug) 同一套流程，搬到网页：
首次注册本站账号 -> GitHub device flow 登录（自带 CLI 协议，不用装 gh、
不用粘贴 token；也可手动绑 PAT）-> 终端式调试 Actions（runs/watch/jobs/
logs/rerun/cancel/workflows/dispatch）+ 模板向导（TUI 网页版，预览 YAML，
可一键写入仓库 .github/workflows/）。

安全：密码 PBKDF2 哈希；GitHub token 服务端加密存储（.secret 600）；
会话 cookie HttpOnly+Secure+SameSite=Lax，DB 只存会话哈希；
POST API 要求自定义请求头防 CSRF；注册/登录/device flow 按 IP 限流。
只调试用户自己有权限的仓库；模板护栏与 CLI 版一致（手动触发、debug
默认关、只读权限、硬超时），不要拿 runner 当服务器/桌面。
"""
import base64, hashlib, hmac, io, json, os, re, secrets, shlex, sqlite3
import time, urllib.request, urllib.error, urllib.parse, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(ROOT, "actions-debug.db")
SECRET_PATH = os.path.join(ROOT, ".secret")
PORT = int(os.environ.get("PORT", "18083"))
GH_API = os.environ.get("ACTIONS_DEBUG_API_URL", "https://api.github.com").rstrip("/")
GH_OAUTH = os.environ.get("ACTIONS_DEBUG_OAUTH_URL", "https://github.com").rstrip("/")
# GitHub CLI 的公开 OAuth client_id（公开值、无 secret，device flow 不需要
# secret），与 CLI 版一致；可用环境变量换自己的 OAuth App。
CLIENT_ID = os.environ.get("ACTIONS_DEBUG_CLIENT_ID", "178c6fc778ccc68e1d6a")
OAUTH_SCOPES = "repo workflow read:org"
SESSION_DAYS = 7
REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$")

# ---------- 基础：密钥/加密/DB ----------
def secret():
    if os.path.exists(SECRET_PATH):
        return open(SECRET_PATH, "rb").read().strip()
    s = secrets.token_bytes(32)
    with open(SECRET_PATH, "wb") as f:
        f.write(s)
    os.chmod(SECRET_PATH, 0o600)
    return s

def enc(plain):
    key, nonce = secret(), secrets.token_bytes(16)
    stream = hashlib.shake_256(key + nonce).digest(len(plain.encode()))
    ct = bytes(a ^ b for a, b in zip(plain.encode(), stream))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    return base64.b64encode(nonce + tag + ct).decode()

def dec(blob):
    raw = base64.b64decode(blob)
    nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
    if not hmac.compare_digest(tag, hmac.new(secret(), nonce + ct, hashlib.sha256).digest()[:16]):
        raise ValueError("bad tag")
    stream = hashlib.shake_256(secret() + nonce).digest(len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream)).decode()

def db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,
      username TEXT UNIQUE, email TEXT, pw_hash TEXT, pw_salt TEXT,
      github_login TEXT, github_token_enc TEXT, created INTEGER);
    CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,
      user_id INTEGER, expires INTEGER);
    CREATE TABLE IF NOT EXISTS device_flows(id INTEGER PRIMARY KEY,
      user_id INTEGER, device_code_enc TEXT, user_code TEXT,
      interval_s INTEGER, expires INTEGER, last_poll INTEGER);
    """)
    return c

def hash_pw(pw, salt_hex):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), 200_000).hex()

# ---------- 限流（内存滑动窗口） ----------
_hits = {}
def window_ok(key, limit, span):
    now = time.time()
    lst = [t for t in _hits.get(key, []) if now - t < span]
    if len(lst) >= limit:
        _hits[key] = lst
        return False
    lst.append(now)
    _hits[key] = lst
    return True

# ---------- GitHub API ----------
class GHError(Exception):
    pass

def gh(token, method, path, body=None, raw=False):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(GH_API + path, data=data, method=method, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "actions-debug-web/0.1.0",
        **({"Content-Type": "application/json"} if data else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            payload = r.read(64 << 20)
            return payload if raw else json.loads(payload or b"{}")
    except urllib.error.HTTPError as e:
        payload = e.read(1 << 20)
        try:
            msg = json.loads(payload).get("message", "")
        except Exception:
            msg = payload.decode("utf-8", "replace")[:200]
        raise GHError(f"GitHub API {e.code}: {msg}")
    except urllib.error.URLError as e:
        raise GHError(f"连不上 GitHub: {e.reason}")

def parse_repo(s):
    s = (s or "").strip().removesuffix(".git").rstrip("/")
    for p in ("https://github.com/", "http://github.com/",
              "ssh://git@github.com/", "git@github.com:"):
        s = s.removeprefix(p)
    if not REPO_RE.match(s):
        raise GHError(f"仓库格式不对，要 owner/repo，收到 {s!r}")
    return s

def parse_id(s):
    if "/runs/" in s:
        s = s.rsplit("/runs/", 1)[1].split("/")[0].split("?")[0]
    if not s.isdigit() or int(s) <= 0:
        raise GHError(f"run id 不对: {s!r}")
    return int(s)

def icon(status, conclusion):
    return {"success": "✓", "failure": "✗", "timed_out": "✗",
            "cancelled": "⊘", "skipped": "⊘"}.get(conclusion) or \
           {"in_progress": "●", "queued": "…", "waiting": "…",
            "pending": "…"}.get(status, "?")

def fmt_time(iso):
    return (iso or "")[5:16].replace("T", " ")

# ---------- 模板向导（与 CLI wizard.go 同逻辑） ----------
PRESETS = {
    "debug":   dict(label="调试终端（进 runner 开终端查问题）", name="Debug",
                    filename="debug.yml", command='echo "replace me with the failing command"',
                    setup="", debug=True),
    "ci":      dict(label="CI 构建/测试（通用）", name="CI", filename="ci.yml",
                    command="make test", setup="", debug=False),
    "android": dict(label="Android APK 构建（Gradle）", name="Android CI",
                    filename="android.yml", command="./gradlew assembleDebug",
                    setup='      - uses: actions/setup-java@v4\n        with:\n'
                          '          distribution: temurin\n          java-version: "17"\n',
                    debug=False),
    "go":      dict(label="Go 构建/测试", name="Go CI", filename="go.yml",
                    command="go test ./...",
                    setup='      - uses: actions/setup-go@v5\n        with:\n'
                          '          go-version: "1.24"\n', debug=False),
    "python":  dict(label="Python 测试", name="Python CI", filename="python.yml",
                    command="python -m pytest -q",
                    setup='      - uses: actions/setup-python@v5\n        with:\n'
                          '          python-version: "3.12"\n', debug=False),
    "blank":   dict(label="空白手动 workflow（自己填命令）", name="Manual",
                    filename="manual.yml", command="echo hello", setup="", debug=False),
}

def slug(s):
    out = []
    for r in (s or "").strip().lower():
        if r.isalnum() and r.isascii():
            out.append(r)
        elif out and out[-1] != "-":
            out.append("-")
    return "".join(out).strip("-") or "job"

def sanitize_filename(name):
    name = os.path.basename((name or "").strip())
    if not name or name == "." or ".." in name or not re.fullmatch(r"[\w.-]+", name):
        raise GHError(f"文件名不对: {name!r}")
    if not (name.endswith(".yml") or name.endswith(".yaml")):
        name += ".yml"
    return name

def build_workflow(o):
    preset = PRESETS.get(o.get("kind"), PRESETS["debug"])
    name = (o.get("name") or preset["name"]).strip()[:80] or preset["name"]
    trigger = o.get("trigger") if o.get("trigger") in ("manual", "push", "pushpr") else "manual"
    branch = (o.get("branch") or "main").strip()[:100] or "main"
    runner = o.get("runner") if o.get("runner") in (
        "ubuntu-latest", "windows-latest", "macos-latest") else "ubuntu-latest"
    debug = bool(o.get("debug"))
    cmd = (o.get("command") or "").strip()[:4000] or "echo hello"
    b = ["# Generated by actions-debug (web wizard) — https://actions.plankhot.xyz\n",
         f'name: "{name}"\n\non:\n']
    if trigger in ("push", "pushpr"):
        b.append(f'  push:\n    branches: ["{branch}"]\n')
        if trigger == "pushpr":
            b.append("  pull_request:\n")
    if debug:
        b.append('  workflow_dispatch:\n    inputs:\n      debug:\n'
                 '        description: "Open interactive debug terminal (tmate, actor only)"\n'
                 '        type: boolean\n        default: false\n')
    else:
        b.append("  workflow_dispatch:\n")
    b.append("\npermissions:\n  contents: read\n")
    if debug:
        b.append("  actions: read\n")
    b.append(f"\nconcurrency:\n  group: {slug(name)}-${{{{ github.ref }}}}\n"
             f"  cancel-in-progress: false\n\njobs:\n  {slug(name)}:\n"
             f"    runs-on: {runner}\n    timeout-minutes: {45 if debug else 30}\n"
             "    steps:\n      - uses: actions/checkout@v4\n")
    if preset["setup"]:
        b.append(preset["setup"])
    if o.get("kind") == "debug":
        b.append('\n      - name: Show environment (no secrets)\n        shell: bash\n        run: |\n'
                 '          echo "repo=$GITHUB_REPOSITORY ref=$GITHUB_REF sha=$GITHUB_SHA actor=$GITHUB_ACTOR"\n'
                 '          uname -a\n          pwd && ls -la\n')
    b.append("\n      - name: Run\n        shell: bash\n        run: |\n")
    for line in cmd.split("\n"):
        b.append("          " + line + "\n")
    if debug:
        b.append('\n      - name: Interactive debug terminal\n'
                 '        if: ${{ !cancelled() && inputs.debug }}\n'
                 '        uses: plank-bbbl/actions-debug@v1\n'
                 '        with:\n          enabled: "true"\n'
                 '          # limit-access-to-actor: "false"  # only if actor has no GitHub SSH key; anyone seeing log SSH string can connect\n')
    return "".join(b)

# ---------- 终端命令 ----------
HELP = """命令：
  repo owner/repo        切换当前仓库
  runs [数量]            最近的 run
  watch <run-id>         盯一个 run 到结束（自动刷新）
  jobs <run-id>          每个 job / step 状态
  logs <run-id> [行数]   拉日志（默认最后 100 行）
  rerun <run-id> [--failed]  重跑（--failed 只重跑失败 job）
  cancel <run-id>        取消 run
  workflows              列 workflow
  dispatch <文件> [ref=分支] [k=v ...]   手动触发，如 dispatch debug.yml debug=true
  init                   打开模板向导（不会写 YAML 用这个）
  whoami / doctor        看账号 / 自检
  clear                  清屏
run-id 可以直接粘贴网页链接。"""

def term_command(user, repo, line):
    """返回 (输出文本, 新repo或None, 特殊动作或None)。"""
    try:
        args = shlex.split(line)
    except ValueError:
        args = line.split()
    if not args:
        return "", None, None
    cmd, rest = args[0].lower(), args[1:]
    if cmd in ("help", "?"):
        return HELP, None, None
    if cmd == "clear":
        return "", None, "clear"
    if cmd == "init":
        return "打开模板向导…", None, "wizard"
    if cmd == "whoami":
        return (f"本站账号: {user['username']}\n"
                f"GitHub: {user['github_login'] or '未登录'}"), None, None
    if cmd == "repo":
        if not rest:
            return f"当前仓库: {repo or '未设置，repo owner/repo 切换'}", None, None
        new = parse_repo(rest[0])
        return f"当前仓库: {new}", new, None
    token = dec(user["github_token_enc"]) if user["github_token_enc"] else None
    if not token:
        return "还没登录 GitHub：先在上面完成 GitHub 登录。", None, "github"
    if cmd == "doctor":
        me = gh(token, "GET", "/user")
        rl = gh(token, "GET", "/rate_limit")["rate"]
        return (f"GitHub: {me['login']}\nAPI 额度: {rl['remaining']}/{rl['limit']}\n"
                f"当前仓库: {repo or '未设置'}"), None, None
    if not repo:
        return "先设置仓库：repo owner/repo", None, None
    repo = parse_repo(repo)
    if cmd == "runs":
        limit = min(int(rest[0]), 50) if rest and rest[0].isdigit() else 15
        runs = gh(token, "GET", f"/repos/{repo}/actions/runs?per_page={limit}")["workflow_runs"]
        if not runs:
            return f"{repo} 还没有 run。没有 workflow 的话输入 init 用向导创建。", None, None
        lines = [f"{repo} 最近 {len(runs)} 个 run："]
        for r in runs:
            lines.append(f"{icon(r['status'], r.get('conclusion'))} #{r['run_number']:<5} "
                         f"{(r.get('conclusion') or r['status']):<12} {r['name']:<20} "
                         f"{r.get('head_branch') or '-':<12} {fmt_time(r['created_at'])}  id={r['id']}")
        return "\n".join(lines), None, None
    if cmd == "workflows":
        wfs = gh(token, "GET", f"/repos/{repo}/actions/workflows?per_page=100")["workflows"]
        if not wfs:
            return f"{repo} 还没有 workflow。输入 init 用向导创建。", None, None
        return "\n".join(f"{w['state']:<10} {w['name']}  ({w['path']})" for w in wfs), None, None
    if cmd in ("watch", "jobs"):
        if not rest:
            return f"用法: {cmd} <run-id>", None, None
        rid = parse_id(rest[0])
        run = gh(token, "GET", f"/repos/{repo}/actions/runs/{rid}")
        jobs = gh(token, "GET", f"/repos/{repo}/actions/runs/{rid}/jobs?per_page=100")["jobs"]
        lines = [f"{icon(run['status'], run.get('conclusion'))} #{run['run_number']} {run['name']} "
                 f"{run.get('conclusion') or run['status']}  {run['html_url']}"]
        for j in jobs:
            lines.append(f"  {icon(j['status'], j.get('conclusion'))} {j['name']} "
                         f"({j.get('conclusion') or j['status']})")
            for s in j.get("steps") or []:
                lines.append(f"      {icon(s['status'], s.get('conclusion'))} {s['name']}")
        done = run["status"] == "completed"
        if cmd == "watch":
            lines.append("[watch:done]" if done else "[watch:running]")
        return "\n".join(lines), None, None
    if cmd == "logs":
        if not rest:
            return "用法: logs <run-id> [行数]", None, None
        rid = parse_id(rest[0])
        tail = min(int(rest[1]), 2000) if len(rest) > 1 and rest[1].isdigit() else 100
        data = gh(token, "GET", f"/repos/{repo}/actions/runs/{rid}/logs", raw=True)
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            parts = []
            for name in sorted(zf.namelist()):
                parts.append(f"===== {name} =====\n" +
                             zf.read(name).decode("utf-8", "replace"))
            text = "\n".join(parts)
        except zipfile.BadZipFile:
            text = data.decode("utf-8", "replace")
        lines = text.splitlines()
        return "\n".join(lines[-tail:]) or "（日志为空，run 可能还没跑完）", None, None
    if cmd == "rerun":
        if not rest:
            return "用法: rerun <run-id> [--failed]", None, None
        rid = parse_id(rest[0])
        path = f"/repos/{repo}/actions/runs/{rid}/rerun" + \
               ("-failed-jobs" if "--failed" in rest else "")
        gh(token, "POST", path, {})
        return f"已重跑 {rid}" + ("（只失败 job）" if "--failed" in rest else ""), None, None
    if cmd == "cancel":
        if not rest:
            return "用法: cancel <run-id>", None, None
        rid = parse_id(rest[0])
        gh(token, "POST", f"/repos/{repo}/actions/runs/{rid}/cancel", {})
        return f"已取消 {rid}", None, None
    if cmd == "dispatch":
        if not rest:
            return "用法: dispatch <workflow文件> [ref=分支] [k=v ...]", None, None
        wf = os.path.basename(rest[0])
        ref, inputs = "main", {}
        for a in rest[1:]:
            if a.startswith("-f") and "=" in a:
                a = a[2:].lstrip()
            if "=" in a:
                k, v = a.split("=", 1)
                if k == "ref":
                    ref = v
                else:
                    inputs[k] = v
        body = {"ref": ref}
        if inputs:
            body["inputs"] = inputs
        gh(token, "POST",
           f"/repos/{repo}/actions/workflows/{urllib.parse.quote(wf)}/dispatches", body)
        return f"已触发 {wf}（ref={ref}" + (f", inputs={inputs}" if inputs else "") + \
               "）。输入 runs 看进度。", None, None
    return f"不认识的命令: {cmd}，输入 help 看命令。", None, None

# ---------- 页面 ----------
PAGE = r"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Actions Debug 网页版 — 像终端一样调试 GitHub Actions</title>
<meta name="description" content="Actions Debug 网页版：注册后登录 GitHub，像终端一样看 run、盯进度、拉日志、重跑失败 job；模板向导不用写 YAML，一键生成 workflow。">
<style>
*{box-sizing:border-box}body{margin:0;background:#0d1117;color:#e6edf3;
font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
a{color:#58a6ff}header{padding:18px 16px 6px;max-width:920px;margin:auto}
h1{font-size:22px;margin:0}header p{color:#8b949e;margin:6px 0 0;font-size:14px}
main{max-width:920px;margin:auto;padding:12px 16px 40px}
.card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:16px;margin:12px 0}
input,select,textarea{background:#0d1117;color:#e6edf3;border:1px solid #30363d;
border-radius:8px;padding:10px;width:100%;font-size:15px;margin:4px 0 10px}
button{background:#238636;color:#fff;border:0;border-radius:8px;padding:10px 18px;
font-size:15px;cursor:pointer}button.ghost{background:#21262d;border:1px solid #30363d}
button:active{opacity:.8}.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1}
.tabs{display:flex;gap:8px;margin:12px 0}.tabs button{flex:1}
.tabs button.on{background:#1f6feb}
#term{background:#010409;border:1px solid #30363d;border-radius:12px;padding:12px;
height:52vh;overflow:auto;font-family:ui-monospace,Menlo,Consolas,monospace;
font-size:13px;line-height:1.55;white-space:pre-wrap;word-break:break-all}
#term .cmd{color:#7ee787}#term .err{color:#ff7b72}
.prompt{display:flex;gap:8px;margin-top:10px;align-items:center}
.prompt span{font-family:ui-monospace,monospace;color:#7ee787;white-space:nowrap}
.prompt input{margin:0;font-family:ui-monospace,monospace}
pre{background:#010409;border:1px solid #30363d;border-radius:8px;padding:12px;
overflow:auto;font-size:12.5px;line-height:1.5}
label{font-size:13px;color:#8b949e}.big{font-size:30px;letter-spacing:3px;
font-family:ui-monospace,monospace;text-align:center;padding:10px}
.msg{color:#d29922;font-size:14px;min-height:20px}.ok{color:#3fb950}
.hidden{display:none}footer{color:#8b949e;font-size:13px;text-align:center;padding:20px}
.check{display:flex;align-items:center;gap:8px}.check input{width:auto;margin:0}
</style></head><body>
<header><h1>🖥️ Actions Debug 网页版</h1>
<p>像终端一样调试 GitHub Actions：看 run、盯进度、拉日志、重跑失败 job。
不会写 workflow？模板向导回答几个问题就行。CLI 版：
<a href="https://github.com/plank-bbbl/actions-debug">plank-bbbl/actions-debug</a></p></header>
<main>
<div id="auth" class="card hidden">
 <h3 style="margin-top:0">首次使用：注册账号</h3>
 <p style="color:#8b949e;font-size:14px">先注册本站账号，再登录 GitHub，之后才能用调试终端。</p>
 <label>用户名</label><input id="au" autocomplete="username" placeholder="3-20 位字母/数字/下划线">
 <label>邮箱（注册时填）</label><input id="ae" type="email" autocomplete="email">
 <label>密码（至少 8 位）</label><input id="ap" type="password" autocomplete="current-password">
 <div class="row"><button onclick="register()">注册</button>
 <button class="ghost" onclick="login()">已有账号，登录</button></div>
 <p class="msg" id="amsg"></p>
</div>

<div id="gh" class="card hidden">
 <h3 style="margin-top:0">登录 GitHub</h3>
 <p style="color:#8b949e;font-size:14px">自带 device flow 协议（和 gh auth login 一样），
 不用装 gh、不用粘贴 token。点下面按钮，拿到一次性代码后去 GitHub 输入授权。</p>
 <div id="ghstart"><button onclick="ghStart()">登录 GitHub</button></div>
 <div id="ghcode" class="hidden">
  <p>1. 打开 <a href="https://github.com/login/device" target="_blank" rel="noopener">github.com/login/device</a></p>
  <p>2. 输入一次性代码：</p><div class="big" id="usercode"></div>
  <p>3. 在 GitHub 确认授权，这里会自动完成。</p>
 </div>
 <p class="msg" id="ghmsg"></p>
 <details><summary style="color:#8b949e;font-size:14px">或者手动绑定 PAT</summary>
  <input id="pat" type="password" placeholder="fine-grained PAT（需 Actions 读写权限）">
  <button class="ghost" onclick="bindPat()">绑定</button></details>
</div>

<div id="app" class="hidden">
 <div class="card" style="padding:10px 16px">
  <span id="who"></span>
  <span style="float:right"><button class="ghost" onclick="logout()">退出</button></span>
 </div>
 <div class="tabs">
  <button id="tab-term" class="on" onclick="showTab('term')">终端</button>
  <button id="tab-wiz" onclick="showTab('wiz')">模板向导</button>
 </div>
 <section id="pane-term">
  <div id="term"></div>
  <div class="prompt"><span id="ps1">actions-debug&gt;</span>
   <input id="tin" placeholder="输入 help 看命令" autocomplete="off"
    autocapitalize="off" spellcheck="false"></div>
 </section>
 <section id="pane-wiz" class="hidden">
  <div class="card">
   <h3 style="margin-top:0">创建 workflow 模板（向导）</h3>
   <label>1. 要哪种模板？</label><select id="wkind" onchange="presetChanged()"></select>
   <label>2. workflow 名字</label><input id="wname">
   <label>3. 什么时候运行？</label>
   <select id="wtrigger" onchange="preview()">
    <option value="manual">只手动触发</option>
    <option value="push">push + 手动</option>
    <option value="pushpr">push + PR + 手动</option></select>
   <label>监听分支（push 时）</label><input id="wbranch" value="main" oninput="preview()">
   <label>4. 在哪种机器上跑？</label>
   <select id="wrunner" onchange="preview()">
    <option>ubuntu-latest</option><option>windows-latest</option>
    <option>macos-latest</option></select>
   <label>5. 要跑的命令</label><textarea id="wcmd" rows="2" oninput="preview()"></textarea>
   <label class="check"><input type="checkbox" id="wdebug" onchange="preview()">
    6. 加交互调试终端（手动触发时勾选 debug 才开）</label>
   <label>7. 文件名（放 .github/workflows/ 下）</label>
   <input id="wfile" oninput="preview()">
   <label>预览</label><pre id="wpreview"></pre>
   <div class="row">
    <button class="ghost" onclick="copyYaml()">复制 YAML</button>
    <button class="ghost" onclick="downloadYaml()">下载文件</button>
   </div>
   <hr style="border-color:#30363d">
   <label>一键写入仓库（owner/repo）</label><input id="wrepo" placeholder="owner/repo">
   <label class="check"><input type="checkbox" id="woverwrite"> 文件已存在时覆盖</label>
   <button onclick="writeRepo()" style="margin-top:10px">写入仓库 .github/workflows/</button>
   <p class="msg" id="wmsg"></p>
  </div>
 </section>
</div>
</main>
<footer>Actions Debug · <a href="https://github.com/plank-bbbl/actions-debug">开源 CLI 版</a>
 · <a href="https://plankhot.xyz/">PlankHot</a><br>
只调试你自己的 workflow，不要拿 runner 当服务器/桌面。</footer>
<script>
const $=id=>document.getElementById(id);
let me=null, repo=localStorage.getItem('ad_repo')||'', presets={}, history=[], hi=-1, watching=null;
async function api(path, body){
  const r=await fetch(path,{method:body?'POST':'GET',
    headers:{'Content-Type':'application/json','X-Requested-With':'actions-debug-web'},
    body:body?JSON.stringify(body):undefined});
  const d=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.error||('HTTP '+r.status));
  return d;
}
async function refresh(){
  try{ me=await api('/api/me'); }catch(e){ me=null; }
  $('auth').classList.toggle('hidden', !!me);
  $('gh').classList.toggle('hidden', !me || !!me.github_login);
  $('app').classList.toggle('hidden', !me);
  if(me){
    $('who').textContent='本站账号 '+me.username+
      (me.github_login?(' · GitHub '+me.github_login):' · GitHub 未登录');
    if(!window._booted){ window._booted=1; bootTerm(); loadPresets(); }
  }
}
async function register(){
  try{ await api('/api/register',{username:$('au').value,email:$('ae').value,
    password:$('ap').value}); $('amsg').textContent='注册成功，接下来登录 GitHub。';
    refresh(); }catch(e){ $('amsg').textContent=e.message; }
}
async function login(){
  try{ await api('/api/login',{username:$('au').value,password:$('ap').value});
    refresh(); }catch(e){ $('amsg').textContent=e.message; }
}
async function logout(){ await api('/api/logout',{}); location.reload(); }
let pollTimer=null;
async function ghStart(){
  try{
    const d=await api('/api/github/device/start',{});
    $('ghstart').classList.add('hidden'); $('ghcode').classList.remove('hidden');
    $('usercode').textContent=d.user_code;
    $('ghmsg').textContent='等待你在 GitHub 授权…';
    clearInterval(pollTimer);
    pollTimer=setInterval(ghPoll, Math.max(d.interval,5)*1000);
  }catch(e){ $('ghmsg').textContent=e.message; }
}
async function ghPoll(){
  try{
    const d=await api('/api/github/device/poll',{});
    if(d.status==='ok'){ clearInterval(pollTimer);
      $('ghmsg').innerHTML='<span class="ok">GitHub 登录成功：'+d.github_login+'</span>';
      refresh(); }
    else if(d.status==='expired'||d.status==='denied'){
      clearInterval(pollTimer); $('ghmsg').textContent='代码已失效，重新点登录。';
      $('ghstart').classList.remove('hidden'); $('ghcode').classList.add('hidden'); }
  }catch(e){ $('ghmsg').textContent=e.message; }
}
async function bindPat(){
  try{ const d=await api('/api/github/bind',{token:$('pat').value});
    $('ghmsg').innerHTML='<span class="ok">已绑定 GitHub：'+d.github_login+'</span>';
    refresh(); }catch(e){ $('ghmsg').textContent=e.message; }
}
function showTab(t){
  $('pane-term').classList.toggle('hidden',t!=='term');
  $('pane-wiz').classList.toggle('hidden',t!=='wiz');
  $('tab-term').classList.toggle('on',t==='term');
  $('tab-wiz').classList.toggle('on',t==='wiz');
  if(t==='term') $('tin').focus();
}
function print(text, cls){
  const div=document.createElement('div'); if(cls) div.className=cls;
  div.textContent=text; $('term').appendChild(div);
  $('term').scrollTop=$('term').scrollHeight;
}
function ps1(){ $('ps1').textContent='actions-debug'+(repo?'('+repo+')':'')+'>'; }
function bootTerm(){
  print('Actions Debug 网页版 — 输入 help 看命令。');
  if(repo) print('当前仓库: '+repo); else print('先设置仓库：repo owner/repo');
  if(!me.github_login) print('还没登录 GitHub：先完成上面的 GitHub 登录。','err');
  ps1(); $('tin').focus();
}
async function runCmd(line, echo=true){
  if(echo) print('> '+line,'cmd');
  try{
    const d=await api('/api/term',{repo:repo,command:line});
    if(d.repo){ repo=d.repo; localStorage.setItem('ad_repo',repo); ps1();
      if(!$('wrepo').value) $('wrepo').value=repo; }
    if(d.action==='clear'){ $('term').innerHTML=''; return d; }
    if(d.action==='wizard'){ showTab('wiz'); }
    if(d.output) print(d.output.replace('[watch:done]','').replace('[watch:running]','').trimEnd());
    return d;
  }catch(e){ print(e.message,'err'); return null; }
}
$('tin').addEventListener('keydown', async e=>{
  if(e.key==='ArrowUp'){ e.preventDefault();
    if(hi<history.length-1){ hi++; $('tin').value=history[history.length-1-hi]; } return; }
  if(e.key==='ArrowDown'){ e.preventDefault();
    if(hi>0){ hi--; $('tin').value=history[history.length-1-hi]; }
    else{ hi=-1; $('tin').value=''; } return; }
  if(e.key!=='Enter') return;
  const line=$('tin').value.trim(); $('tin').value=''; hi=-1;
  if(!line) return;
  history.push(line);
  if(watching){ clearInterval(watching); watching=null; }
  const d=await runCmd(line);
  if(line.startsWith('watch ') && d && d.output && d.output.includes('[watch:running]')){
    print('盯着中，每 5 秒刷新，输入任意命令停止…');
    watching=setInterval(async()=>{
      const r=await runCmd(line,false);
      if(!r || !r.output || r.output.includes('[watch:done]')){
        clearInterval(watching); watching=null; print('run 结束了。'); }
    },5000);
  }
});
async function loadPresets(){
  const d=await api('/api/template/presets'); presets=d.presets;
  $('wkind').innerHTML=Object.entries(presets)
    .map(([k,p])=>'<option value="'+k+'">'+p.label+'</option>').join('');
  if(repo) $('wrepo').value=repo;
  presetChanged();
}
function presetChanged(){
  const p=presets[$('wkind').value]; if(!p) return;
  $('wname').value=p.name; $('wcmd').value=p.command;
  $('wfile').value=p.filename; $('wdebug').checked=p.debug;
  preview();
}
function wizBody(){ return {kind:$('wkind').value,name:$('wname').value,
  trigger:$('wtrigger').value,branch:$('wbranch').value,runner:$('wrunner').value,
  command:$('wcmd').value,debug:$('wdebug').checked,filename:$('wfile').value}; }
let previewTimer=null;
function preview(){
  clearTimeout(previewTimer);
  previewTimer=setTimeout(async()=>{
    try{ const d=await api('/api/template/preview',wizBody());
      $('wpreview').textContent=d.yaml; $('wmsg').textContent='';
    }catch(e){ $('wmsg').textContent=e.message; }
  },250);
}
['wname'].forEach(id=>$(id).addEventListener('input',preview));
async function copyYaml(){
  await navigator.clipboard.writeText($('wpreview').textContent);
  $('wmsg').innerHTML='<span class="ok">已复制，粘贴到 .github/workflows/'+
    $('wfile').value+' 即可。</span>';
}
function downloadYaml(){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([$('wpreview').textContent],
    {type:'text/yaml'}));
  a.download=$('wfile').value||'debug.yml'; a.click();
}
async function writeRepo(){
  try{
    const d=await api('/api/template/write',
      {...wizBody(),repo:$('wrepo').value,overwrite:$('woverwrite').checked});
    $('wmsg').innerHTML='<span class="ok">已写入 '+d.path+
      '，去终端 dispatch '+( $('wfile').value)+' 触发。</span>';
    repo=$('wrepo').value.trim(); localStorage.setItem('ad_repo',repo); ps1();
  }catch(e){ $('wmsg').textContent=e.message; }
}
refresh();
</script></body></html>
"""

# ---------- HTTP ----------
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 90
    server_version = "nginx"; sys_version = ""
    def log_message(self, *a): pass
    def ip(self):
        return self.headers.get("X-Real-IP") or self.client_address[0]
    def send_body(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
        self.close_connection = True
    def send_json(self, code, obj, extra=None):
        self.send_body(code, json.dumps(obj, ensure_ascii=False),
                       "application/json; charset=utf-8", extra)
    def json_body(self):
        n = int(self.headers.get("Content-Length", 0))
        if n < 0 or n > 1 << 20: raise ValueError("body 太大")
        return json.loads(self.rfile.read(n) or b"{}")
    def current_user(self):
        m = re.search(r"ad_session=([A-Za-z0-9_-]+)", self.headers.get("Cookie") or "")
        if not m: return None
        th = hashlib.sha256(m.group(1).encode()).hexdigest()
        c = db()
        r = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
                      "WHERE s.token_hash=? AND s.expires>?", (th, int(time.time()))).fetchone()
        c.close(); return r
    def start_session(self, user_id):
        token = secrets.token_urlsafe(32)
        th = hashlib.sha256(token.encode()).hexdigest()
        c = db()
        c.execute("INSERT INTO sessions VALUES(?,?,?)",
                  (th, user_id, int(time.time()) + SESSION_DAYS * 86400))
        c.commit(); c.close()
        return {"Set-Cookie": f"ad_session={token}; Path=/; HttpOnly; Secure; "
                              f"SameSite=Lax; Max-Age={SESSION_DAYS*86400}"}

    def do_GET(self): self.route()
    def do_POST(self): self.route()
    def do_HEAD(self): self.route()

    def route(self):
        path = urlparse(self.path).path
        try:
            if path in ("/", "/index.html") and self.command in ("GET", "HEAD"):
                return self.send_body(200, PAGE, extra={"Cache-Control": "no-cache"})
            if path == "/healthz":
                return self.send_json(200, {"ok": True, "service": "actions-debug-web"})
            if path == "/robots.txt":
                return self.send_body(200, "User-agent: *\nAllow: /\nDisallow: /api/\n",
                                      "text/plain; charset=utf-8")
            if path.startswith("/api/"):
                return self.api(path)
            return self.send_json(404, {"error": "not found"})
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as e:
            try: self.send_json(500, {"error": "服务器错误：" + str(e)[:160]})
            except Exception: pass

    def api(self, path):
        if self.command == "POST" and \
                self.headers.get("X-Requested-With") != "actions-debug-web":
            return self.send_json(403, {"error": "bad request"})
        body = self.json_body() if self.command == "POST" else {}

        if path == "/api/register" and self.command == "POST":
            if not window_ok("reg:" + self.ip(), 5, 3600):
                return self.send_json(429, {"error": "注册太频繁，稍后再试"})
            u = str(body.get("username", "")).strip()
            email = str(body.get("email", "")).strip()
            pw = str(body.get("password", ""))
            if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", u):
                return self.send_json(400, {"error": "用户名需 3-20 位字母/数字/下划线"})
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                return self.send_json(400, {"error": "邮箱格式不对"})
            if len(pw) < 8:
                return self.send_json(400, {"error": "密码至少 8 位"})
            salt = secrets.token_hex(16)
            c = db()
            try:
                cur = c.execute(
                    "INSERT INTO users(username,email,pw_hash,pw_salt,created) "
                    "VALUES(?,?,?,?,?)", (u, email, hash_pw(pw, salt), salt, int(time.time())))
                c.commit(); uid = cur.lastrowid
            except sqlite3.IntegrityError:
                c.close()
                return self.send_json(409, {"error": "用户名已被注册，换一个或直接登录"})
            c.close()
            return self.send_json(200, {"ok": True}, self.start_session(uid))

        if path == "/api/login" and self.command == "POST":
            if not window_ok("login:" + self.ip(), 20, 3600):
                return self.send_json(429, {"error": "登录太频繁，稍后再试"})
            u = str(body.get("username", "")).strip()
            pw = str(body.get("password", ""))
            c = db()
            r = c.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
            c.close()
            if not r or not hmac.compare_digest(hash_pw(pw, r["pw_salt"]), r["pw_hash"]):
                return self.send_json(401, {"error": "用户名或密码不对"})
            return self.send_json(200, {"ok": True}, self.start_session(r["id"]))

        user = self.current_user()
        if not user:
            return self.send_json(401, {"error": "先注册/登录本站账号"})

        if path == "/api/me":
            return self.send_json(200, {"username": user["username"],
                                        "github_login": user["github_login"]})
        if path == "/api/logout" and self.command == "POST":
            m = re.search(r"ad_session=([A-Za-z0-9_-]+)", self.headers.get("Cookie") or "")
            if m:
                c = db()
                c.execute("DELETE FROM sessions WHERE token_hash=?",
                          (hashlib.sha256(m.group(1).encode()).hexdigest(),))
                c.commit(); c.close()
            return self.send_json(200, {"ok": True},
                {"Set-Cookie": "ad_session=; Path=/; HttpOnly; Secure; Max-Age=0"})

        if path == "/api/github/device/start" and self.command == "POST":
            if not window_ok("device:" + self.ip(), 10, 3600):
                return self.send_json(429, {"error": "太频繁，稍后再试"})
            data = urllib.parse.urlencode(
                {"client_id": CLIENT_ID, "scope": OAUTH_SCOPES}).encode()
            req = urllib.request.Request(
                GH_OAUTH + "/login/device/code", data=data, method="POST",
                headers={"Accept": "application/json",
                         "User-Agent": "actions-debug-web/0.1.0"})
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    d = json.loads(r.read())
            except Exception as e:
                return self.send_json(502, {"error": f"GitHub device flow 失败: {e}"})
            if not d.get("device_code"):
                return self.send_json(502, {"error": "GitHub 没给 device code"})
            c = db()
            c.execute("DELETE FROM device_flows WHERE user_id=?", (user["id"],))
            c.execute("INSERT INTO device_flows(user_id,device_code_enc,user_code,"
                      "interval_s,expires,last_poll) VALUES(?,?,?,?,?,0)",
                      (user["id"], enc(d["device_code"]), d["user_code"],
                       int(d.get("interval", 5)),
                       int(time.time()) + int(d.get("expires_in", 900))))
            c.commit(); c.close()
            return self.send_json(200, {"user_code": d["user_code"],
                "verification_uri": d.get("verification_uri",
                                          "https://github.com/login/device"),
                "interval": int(d.get("interval", 5))})

        if path == "/api/github/device/poll" and self.command == "POST":
            c = db()
            f = c.execute("SELECT * FROM device_flows WHERE user_id=?",
                          (user["id"],)).fetchone()
            if not f or f["expires"] < int(time.time()):
                c.close()
                return self.send_json(200, {"status": "expired"})
            if time.time() - f["last_poll"] < max(f["interval_s"] - 1, 1):
                c.close()
                return self.send_json(200, {"status": "pending"})
            c.execute("UPDATE device_flows SET last_poll=? WHERE id=?",
                      (int(time.time()), f["id"]))
            c.commit()
            device_code = dec(f["device_code_enc"])
            data = urllib.parse.urlencode({
                "client_id": CLIENT_ID, "device_code": device_code,
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}).encode()
            req = urllib.request.Request(
                GH_OAUTH + "/login/oauth/access_token", data=data, method="POST",
                headers={"Accept": "application/json",
                         "User-Agent": "actions-debug-web/0.1.0"})
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    d = json.loads(r.read())
            except Exception as e:
                c.close()
                return self.send_json(502, {"error": f"轮询 GitHub 失败: {e}"})
            err = d.get("error")
            if err == "authorization_pending":
                c.close(); return self.send_json(200, {"status": "pending"})
            if err == "slow_down":
                c.execute("UPDATE device_flows SET interval_s=interval_s+5 WHERE id=?",
                          (f["id"],)); c.commit(); c.close()
                return self.send_json(200, {"status": "pending"})
            if err or not d.get("access_token"):
                c.execute("DELETE FROM device_flows WHERE id=?", (f["id"],))
                c.commit(); c.close()
                return self.send_json(200, {"status": "denied"})
            token = d["access_token"]
            try:
                login = gh(token, "GET", "/user")["login"]
            except GHError as e:
                c.close(); return self.send_json(502, {"error": str(e)})
            c.execute("UPDATE users SET github_login=?, github_token_enc=? WHERE id=?",
                      (login, enc(token), user["id"]))
            c.execute("DELETE FROM device_flows WHERE id=?", (f["id"],))
            c.commit(); c.close()
            return self.send_json(200, {"status": "ok", "github_login": login})

        if path == "/api/github/bind" and self.command == "POST":
            token = str(body.get("token", "")).strip()
            if len(token) < 20:
                return self.send_json(400, {"error": "token 不对"})
            try:
                login = gh(token, "GET", "/user")["login"]
            except GHError as e:
                return self.send_json(400, {"error": str(e)})
            c = db()
            c.execute("UPDATE users SET github_login=?, github_token_enc=? WHERE id=?",
                      (login, enc(token), user["id"]))
            c.commit(); c.close()
            return self.send_json(200, {"ok": True, "github_login": login})

        if path == "/api/term" and self.command == "POST":
            if not window_ok("term:" + str(user["id"]), 300, 3600):
                return self.send_json(429, {"error": "命令太频繁，稍后再试"})
            line = str(body.get("command", ""))[:500]
            repo = str(body.get("repo", ""))[:200]
            try:
                out, new_repo, action = term_command(user, repo, line)
            except GHError as e:
                out, new_repo, action = str(e), None, None
            return self.send_json(200, {"output": out[:200000],
                                        "repo": new_repo, "action": action})

        if path == "/api/template/presets":
            return self.send_json(200, {"presets": {
                k: {f: p[f] for f in ("label", "name", "filename", "command", "debug")}
                for k, p in PRESETS.items()}})

        if path == "/api/template/preview" and self.command == "POST":
            try:
                filename = sanitize_filename(body.get("filename", "debug.yml"))
            except GHError as e:
                return self.send_json(400, {"error": str(e)})
            return self.send_json(200, {"yaml": build_workflow(body),
                                        "filename": filename})

        if path == "/api/template/write" and self.command == "POST":
            if not user["github_token_enc"]:
                return self.send_json(400, {"error": "先登录 GitHub"})
            try:
                repo = parse_repo(str(body.get("repo", "")))
                filename = sanitize_filename(body.get("filename", "debug.yml"))
            except GHError as e:
                return self.send_json(400, {"error": str(e)})
            token = dec(user["github_token_enc"])
            yaml = build_workflow(body)
            wpath = f".github/workflows/{filename}"
            sha = None
            try:
                existing = gh(token, "GET",
                              f"/repos/{repo}/contents/{wpath}")
                sha = existing.get("sha")
            except GHError as e:
                if "404" not in str(e):
                    return self.send_json(400, {"error": str(e)})
            if sha and not body.get("overwrite"):
                return self.send_json(409, {
                    "error": f"{wpath} 已存在，勾选覆盖再写，或改文件名"})
            payload = {"message": f"Add {filename} via Actions Debug web wizard",
                       "content": base64.b64encode(yaml.encode()).decode()}
            if sha:
                payload["sha"] = sha
            try:
                gh(token, "PUT", f"/repos/{repo}/contents/{wpath}", payload)
            except GHError as e:
                return self.send_json(400, {"error": str(e)})
            return self.send_json(200, {"ok": True, "path": f"{repo}/{wpath}"})

        return self.send_json(404, {"error": "not found"})

if __name__ == "__main__":
    db().close()
    secret()
    print(f"actions-debug-web on 127.0.0.1:{PORT}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
