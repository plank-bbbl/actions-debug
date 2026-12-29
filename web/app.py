#!/usr/bin/env python3
"""Actions Debug 网页版 (actions.plankhot.xyz)

和 CLI 版 (github.com/plank-bbbl/actions-debug) 同一套流程，搬到网页：
首次注册本站账号 -> GitHub device flow 登录（自带 CLI 协议，不用装 gh、
不用粘贴 token；也可手动绑 PAT）-> GUI 点选调试 Actions（选仓库/run/日志/触发）+ 高级终端（runs/watch/jobs/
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
    oauth_migrate(c)
    c.commit()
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


# ---- Plank 第三方登录 (auth.plankhot.xyz OAuth: GitHub/Lark/B站) ----
# 新账号只能第三方登录创建（防秒注册）；老账号密码登录保留，
# 登录后可点绑定把第三方身份绑到老账号。client_secret 只在服务器
# oauth.env (600)，不进代码/聊天。
OAUTH_CLIENT_ID = "plank_actions"
OAUTH_REDIRECT = os.environ.get("PLANK_OAUTH_REDIRECT",
                                "https://actions.plankhot.xyz/auth/callback")
AUTH_PUBLIC = os.environ.get("PLANK_AUTH_PUBLIC", "https://auth.plankhot.xyz")
AUTH_LOCAL = os.environ.get("PLANK_AUTH_LOCAL", "http://127.0.0.1:18081")
OAUTH_PROVIDERS = ("github", "lark", "bilibili")
def oauth_secret():
    v = os.environ.get("PLANK_OAUTH_SECRET", "")
    if v:
        return v
    try:
        for line in open(os.path.join(ROOT, "oauth.env")):
            k, _, val = line.strip().partition("=")
            if k.strip() == "CLIENT_SECRET":
                return val.strip()
    except OSError:
        pass
    return ""
def oauth_authorize_url(provider, state):
    import urllib.parse as _up
    q = _up.urlencode({"client_id": OAUTH_CLIENT_ID,
                        "redirect_uri": OAUTH_REDIRECT,
                        "response_type": "code", "scope": "openid profile",
                        "state": state, "provider": provider})
    return AUTH_PUBLIC + "/oauth/authorize?" + q
def oauth_exchange(code):
    """code -> userinfo dict (sub/provider/name/email/avatar) or None.
    Token exchange goes to the local auth service, not via Cloudflare."""
    import urllib.parse as _up
    sec = oauth_secret()
    if not sec or not code:
        return None
    try:
        data = _up.urlencode({"grant_type": "authorization_code",
                               "code": code, "client_id": OAUTH_CLIENT_ID,
                               "client_secret": sec,
                               "redirect_uri": OAUTH_REDIRECT}).encode()
        req = urllib.request.Request(AUTH_LOCAL + "/oauth/token", data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req, timeout=15) as r:
            tok = json.loads(r.read() or b"{}")
        req = urllib.request.Request(AUTH_LOCAL + "/oauth/userinfo",
            headers={"Authorization": "Bearer " + tok["access_token"]})
        with urllib.request.urlopen(req, timeout=15) as r:
            info = json.loads(r.read() or b"{}")
        return info if info.get("sub") else None
    except Exception:
        return None
def oauth_migrate(c):
    cols = [r[1] for r in c.execute("PRAGMA table_info(users)")]
    for col in ("auth_sub", "auth_provider", "auth_name"):
        if col not in cols:
            c.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_auth_sub "
              "ON users(auth_sub) WHERE auth_sub IS NOT NULL AND auth_sub<>''")


# ---- Cap 人机验证 (cap.plankhot.xyz, 自托管) ----
CAP_SCOPE = "actions"
CAP_LOCAL = os.environ.get("PLANK_CAP_LOCAL", "http://127.0.0.1:18090")
def cap_secret():
    v = os.environ.get("PLANK_CAP_SECRET", "")
    if v:
        return v
    try:
        for line in open(os.path.join(ROOT, "oauth.env")):
            k, _, val = line.strip().partition("=")
            if k.strip() == "CAP_SECRET":
                return val.strip()
    except OSError:
        pass
    return ""
def cap_verify(token):
    """Verify a Cap token server-side (single-use, fail closed)."""
    sec = cap_secret()
    if not sec or not token:
        return False
    try:
        req = urllib.request.Request(
            CAP_LOCAL + "/" + CAP_SCOPE + "/siteverify",
            data=json.dumps({"secret": sec, "response": str(token)}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read() or b"{}").get("success") is True
    except Exception:
        return False

def oauth_username(c, info):
    prov = str(info.get("provider") or "oauth")
    name = re.sub(r"[^A-Za-z0-9_]", "_", str(info.get("name") or "")).strip("_")
    prefix = {"github":"gh","lark":"lark","bilibili":"bili"}.get(prov, prov)
    base = (f"{prefix}_{name}" if name else f"{prefix}_{info.get('provider_id','')}")[:20]
    if len(base) < 3:
        base = (base + "_user")[:20]
    cand = base
    while c.execute("SELECT id FROM users WHERE username=?", (cand,)).fetchone():
        cand = (base[:15] + "_" + secrets.token_hex(2))[:20]
    return cand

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

WINDOWS_CHINESE_STEP = '\n      - name: 设置中文（Windows 自动）\n        if: runner.os == \'Windows\'\n        shell: pwsh\n        run: |\n          $ErrorActionPreference = \'Continue\'\n          chcp 65001 | Out-Null\n          [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)\n          [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)\n          $OutputEncoding = [Text.UTF8Encoding]::new($false)\n          try { Set-WinUserLanguageList -LanguageList zh-CN -Force } catch {}\n          try { Set-Culture zh-CN } catch {}\n          try { Set-WinHomeLocation -GeoId 45 } catch {}\n          try { Set-TimeZone -Id \'China Standard Time\' } catch {}\n          try { Set-WinSystemLocale zh-CN } catch {}\n          foreach ($kv in @{LANG=\'zh_CN.UTF-8\'; LANGUAGE=\'zh_CN:zh\'; PYTHONUTF8=\'1\'; PYTHONIOENCODING=\'utf-8\'}.GetEnumerator()) {\n            [Environment]::SetEnvironmentVariable($kv.Key, $kv.Value, \'User\')\n            [Environment]::SetEnvironmentVariable($kv.Key, $kv.Value, \'Machine\')\n            "$($kv.Key)=$($kv.Value)" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8\n          }\n          $profileBlock = @\'\n          # actions-debug: Chinese UTF-8 terminal\n          chcp 65001 > $null\n          [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)\n          [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)\n          $OutputEncoding = [Text.UTF8Encoding]::new($false)\n          $env:LANG = \'zh_CN.UTF-8\'; $env:LANGUAGE = \'zh_CN:zh\'\n          try { Set-Culture zh-CN } catch {}\n          \'@\n          foreach ($p in @("$HOME\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1", "$HOME\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1")) {\n            New-Item -ItemType Directory -Force -Path (Split-Path $p) | Out-Null\n            if (-not (Test-Path $p) -or -not (Select-String -Path $p -SimpleMatch \'actions-debug: Chinese\' -Quiet)) {\n              Add-Content -Path $p -Value $profileBlock -Encoding utf8\n            }\n          }\n          try { New-Item -Path \'HKCU:\\Software\\Microsoft\\Command Processor\' -Force | Out-Null; Set-ItemProperty -Path \'HKCU:\\Software\\Microsoft\\Command Processor\' -Name AutoRun -Value \'chcp 65001>nul\' } catch {}\n          try { git config --global core.quotepath false; git config --global i18n.commitEncoding utf-8; git config --global i18n.logOutputEncoding utf-8 } catch {}\n          Write-Host "中文已设置: Culture=$((Get-Culture).Name) TimeZone=$((Get-TimeZone).Id)"\n          Write-Host \'你好，Windows 中文终端\'\n'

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
    if runner.startswith("windows"):
        b.append(WINDOWS_CHINESE_STEP)
    if o.get("kind") == "debug":
        b.append('\n      - name: Show environment (no secrets)\n        run: |\n'
                 '          echo "repo=$GITHUB_REPOSITORY ref=$GITHUB_REF sha=$GITHUB_SHA actor=$GITHUB_ACTOR"\n'
                 '          uname -a\n          pwd && ls -la\n')
    b.append("\n      - name: Run\n        run: |\n")
    for line in cmd.split("\n"):
        b.append("          " + line + "\n")
    if debug:
        b.append('\n      - name: Interactive debug terminal\n'
                 '        if: ${{ inputs.debug }}\n'
                 '        uses: plank-bbbl/actions-debug@v1\n'
                 '        with:\n          enabled: "true"\n')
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
<title>Actions Debug 网页版 — 点选调试 GitHub Actions</title>
<meta name="description" content="Actions Debug 网页版 GUI：点选仓库、workflow 和 run，看日志、触发、重跑，不用敲命令；模板向导不用写 YAML。">
<style>
*{box-sizing:border-box}body{margin:0;background:#0d1117;color:#e6edf3;
font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
a{color:#58a6ff}header{padding:18px 16px 6px;max-width:920px;margin:auto}
h1{font-size:22px;margin:0}header p{color:#8b949e;margin:6px 0 0;font-size:14px}
main{max-width:920px;margin:auto;padding:12px 16px 40px}
.card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:16px;margin:12px 0}
.card h3{margin:0 0 10px}.hint{color:#8b949e;font-size:13px;margin:4px 0 10px}
input,select,textarea{background:#0d1117;color:#e6edf3;border:1px solid #30363d;
border-radius:8px;padding:11px;width:100%;font-size:15px;margin:4px 0 10px}
button{background:#238636;color:#fff;border:0;border-radius:8px;padding:11px 16px;
font-size:15px;cursor:pointer}button.ghost{background:#21262d;border:1px solid #30363d;color:#e6edf3}
button.blue{background:#1f6feb}button.danger{background:#b62324}
button:disabled{opacity:.5}button:active{opacity:.8}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1}
.tabs{display:flex;gap:8px;margin:12px 0}.tabs button{flex:1;background:#21262d;border:1px solid #30363d}
.tabs button.on{background:#1f6feb}
.item{display:flex;justify-content:space-between;align-items:center;gap:10px;
background:#0d1117;border:1px solid #30363d;border-radius:10px;padding:12px;margin:8px 0;cursor:pointer}
.item:hover{border-color:#58a6ff}.item.sel{border-color:#1f6feb;background:#12233d}
.item .t{font-weight:600}.item .s{color:#8b949e;font-size:13px;margin-top:2px}
.badge{white-space:nowrap;font-size:13px;padding:4px 10px;border-radius:20px;background:#21262d}
.badge.ok{color:#3fb950}.badge.bad{color:#ff7b72}.badge.run{color:#d29922}
#term{background:#010409;border:1px solid #30363d;border-radius:12px;padding:12px;
height:52vh;overflow:auto;font-family:ui-monospace,Menlo,Consolas,monospace;
font-size:13px;line-height:1.55;white-space:pre-wrap;word-break:break-all}
#term .cmd{color:#7ee787}#term .err{color:#ff7b72}
.prompt{display:flex;gap:8px;margin-top:10px;align-items:center}
.prompt span{font-family:ui-monospace,monospace;color:#7ee787;white-space:nowrap}
.prompt input{margin:0;font-family:ui-monospace,monospace}
pre{background:#010409;border:1px solid #30363d;border-radius:8px;padding:12px;
overflow:auto;font-size:12.5px;line-height:1.5;max-height:55vh;white-space:pre-wrap;word-break:break-all}
label{font-size:13px;color:#8b949e}.big{font-size:30px;letter-spacing:3px;
font-family:ui-monospace,monospace;text-align:center;padding:10px}
.msg{color:#d29922;font-size:14px;min-height:20px}.ok{color:#3fb950}
.hidden{display:none}footer{color:#8b949e;font-size:13px;text-align:center;padding:20px}
.check{display:flex;align-items:center;gap:8px;font-size:14px;color:#e6edf3}
.check input{width:auto;margin:0}.step{color:#58a6ff}
</style></head><body>
<header><h1>🖥️ Actions Debug 网页版</h1>
<p>点选就能调试 GitHub Actions，不用敲命令：选仓库 → 点触发/点运行记录 → 看日志。
CLI 版：<a href="https://github.com/plank-bbbl/actions-debug">plank-bbbl/actions-debug</a></p></header>
<main>
<div id="auth" class="card hidden">
 <h3>第三方登录（防秒注册）</h3>
 <p class="hint">新账号只能用第三方账号创建。登录后再授权 GitHub（device flow），就能点选调试。</p>
 <cap-widget id="capw" data-cap-api-endpoint="https://cap.plankhot.xyz/actions/"></cap-widget>
 <p class="hint" id="caphint">先点上面的人机验证，再选登录方式。</p>
 <div class="row">
  <button onclick="oauthGo('github')">🐙 用 GitHub 登录</button>
  <button class="ghost" onclick="oauthGo('lark')">🕊️ 用 Lark 登录</button>
  <button class="ghost" onclick="oauthGo('bilibili')">📺 用 B站扫码</button>
 </div>
 <h3>老账号密码登录</h3>
 <label>用户名</label><input id="au" autocomplete="username">
 <label>密码</label><input id="ap" type="password" autocomplete="current-password">
 <button class="ghost" onclick="login()">登录</button>
 <p class="msg" id="amsg"></p>
</div>

<div id="gh" class="card hidden">
 <h3>登录 GitHub</h3>
 <p class="hint">不用装 gh、不用粘贴 token。点按钮，拿到一次性代码后去 GitHub 输入授权。</p>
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
  <button id="tab-gui" class="on" onclick="showTab('gui')">① 调试（点选）</button>
  <button id="tab-wiz" onclick="showTab('wiz')">② 创建模板</button>
  <button id="tab-term" onclick="showTab('term')">高级终端</button>
 </div>

 <section id="pane-gui">
  <div class="card">
   <h3><span class="step">第 1 步</span> 选仓库</h3>
   <select id="grepo" onchange="pickRepo()"><option value="">正在加载你的仓库…</option></select>
   <div class="row">
    <input id="grepo-manual" placeholder="或手动填 owner/repo，如 plank-bbbl/testwin" style="margin:0">
    <button class="ghost" style="flex:0 0 auto" onclick="manualRepo()">使用这个</button>
   </div>
   <p class="msg" id="gmsg"></p>
  </div>

  <div class="card" id="wfcard">
   <h3><span class="step">第 2 步</span> 触发运行</h3>
   <p class="hint">点 workflow 右边的「触发运行」就开始跑。勾上调试终端，跑的时候能在日志里拿到 SSH 地址进 runner。</p>
   <label>分支</label><input id="gbranch" value="main">
   <label class="check"><input type="checkbox" id="gdebug"> 开调试终端（tmate，只限你本人 SSH 密钥）</label>
   <div id="gwfs"><p class="hint">先选仓库。</p></div>
  </div>

  <div class="card">
   <h3><span class="step">第 3 步</span> 运行记录（点一条看详情）</h3>
   <button class="ghost" onclick="loadRuns()">🔄 刷新</button>
   <div id="gruns"><p class="hint">先选仓库。</p></div>
  </div>

  <div class="card hidden" id="detail">
   <h3 id="dtitle">运行详情</h3>
   <div id="djobs"></div>
   <div class="row" style="margin-top:10px">
    <button class="blue" onclick="guiLogs()">📄 看日志</button>
    <button class="ghost" onclick="guiRerun(false)">重跑</button>
    <button class="ghost" onclick="guiRerun(true)">只重跑失败</button>
    <button class="danger" onclick="guiCancel()">取消</button>
   </div>
   <p><a id="dlink" href="#" target="_blank" rel="noopener">在 GitHub 打开这条运行 ↗</a></p>
   <pre id="dlogs" class="hidden"></pre>
  </div>
 </section>

 <section id="pane-wiz" class="hidden">
  <div class="card">
   <h3>创建 workflow 模板（向导）</h3>
   <p class="hint">仓库还没有 workflow？选一种，回答几个问题，一键写入仓库。</p>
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

 <section id="pane-term" class="hidden">
  <p class="hint">高级用户用：敲命令调试（help 看命令）。新手用「① 调试（点选）」就行。</p>
  <div id="term"></div>
  <div class="prompt"><span id="ps1">actions-debug&gt;</span>
   <input id="tin" placeholder="输入 help 看命令" autocomplete="off"
    autocapitalize="off" spellcheck="false"></div>
 </section>
</div>
</main>
<footer>Actions Debug · <a href="https://github.com/plank-bbbl/actions-debug">开源 CLI 版</a>
 · <a href="https://plankhot.xyz/">PlankHot</a><br>
只调试你自己的 workflow，不要拿 runner 当服务器/桌面。</footer>

<script>
window.CAP_CUSTOM_WASM_URL='https://cap.plankhot.xyz/assets/cap_wasm_bg.wasm';
window.CAP_CUSTOM_HASHWX_URL='https://cap.plankhot.xyz/assets/hashwx.wasm';
window.CAP_PAKO_URL='https://cap.plankhot.xyz/assets/pako_inflate.min.js';
</script>
<script src="https://cap.plankhot.xyz/assets/widget.js"></script>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let me=null, repo=localStorage.getItem('ad_repo')||'', presets={}, history=[], hi=-1, watching=null;
let curRun=null, reposCache=[];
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
    $('who').innerHTML='本站账号 '+esc(me.username)+
      (me.github_login?(' · GitHub '+esc(me.github_login)):' · GitHub 未登录')+
      (me.auth_provider?(' · 已绑 '+esc(me.auth_provider)):' · <a href="/auth/login?provider=github">绑 GitHub</a> <a href="/auth/login?provider=lark">绑 Lark</a> <a href="/auth/login?provider=bilibili">绑 B站</a>');
    if(!window._booted){ window._booted=1; bootTerm(); loadPresets();
      if(me.github_login) loadRepos(); }
  }
}
async function register(){
  try{ await api('/api/register',{username:$('au').value,email:$('ae').value,
    password:$('ap').value}); $('amsg').textContent='注册成功，接下来登录 GitHub。';
    refresh(); }catch(e){ $('amsg').textContent=e.message; }
}
let capToken='';document.addEventListener('solve',e=>{if(e.target.id=='capw')capToken=e.detail.token});
function oauthGo(p){if(!capToken){$('caphint').textContent='先完成人机验证';return}
 location.href='/auth/login?provider='+p+'&cap_token='+encodeURIComponent(capToken)}
async function login(){
  try{ await api('/api/login',{username:$('au').value,password:$('ap').value,cap_token:capToken});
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
      $('ghmsg').innerHTML='<span class="ok">GitHub 登录成功：'+esc(d.github_login)+'</span>';
      window._booted=0; refresh(); }
    else if(d.status==='expired'||d.status==='denied'){
      clearInterval(pollTimer); $('ghmsg').textContent='代码已失效，重新点登录。';
      $('ghstart').classList.remove('hidden'); $('ghcode').classList.add('hidden'); }
  }catch(e){ $('ghmsg').textContent=e.message; }
}
async function bindPat(){
  try{ const d=await api('/api/github/bind',{token:$('pat').value});
    $('ghmsg').innerHTML='<span class="ok">已绑定 GitHub：'+esc(d.github_login)+'</span>';
    window._booted=0; refresh(); }catch(e){ $('ghmsg').textContent=e.message; }
}
function showTab(t){
  for(const x of ['gui','wiz','term']){
    $('pane-'+x).classList.toggle('hidden',t!==x);
    $('tab-'+x).classList.toggle('on',t===x);
  }
  if(t==='term') $('tin').focus();
}
/* ---- GUI 点选 ---- */
function badge(status,conclusion){
  const v=conclusion||status;
  const cls=conclusion==='success'?'ok':(conclusion?'bad':'run');
  const label={success:'✓ 成功',failure:'✗ 失败',cancelled:'⊘ 已取消',
    skipped:'⊘ 跳过',timed_out:'✗ 超时',in_progress:'● 运行中',
    queued:'… 排队中',waiting:'… 等待',pending:'… 等待'}[v]||v;
  return '<span class="badge '+cls+'">'+esc(label)+'</span>';
}
function gmsg(t,ok){ $('gmsg').innerHTML=ok?'<span class="ok">'+esc(t)+'</span>':esc(t); }
async function loadRepos(){
  try{
    const d=await api('/api/gui/repos',{}); reposCache=d.repos;
    $('grepo').innerHTML='<option value="">— 选一个仓库 —</option>'+
      d.repos.map(r=>'<option value="'+esc(r.full_name)+'">'+esc(r.full_name)+
        (r.private?'（私有）':'')+'</option>').join('');
    if(repo && d.repos.some(r=>r.full_name===repo)){ $('grepo').value=repo; pickRepo(); }
    else if(repo){ $('grepo-manual').value=repo; }
  }catch(e){ $('grepo').innerHTML='<option value="">加载失败</option>'; gmsg(e.message); }
}
function setRepo(r,branch){
  repo=r; localStorage.setItem('ad_repo',repo); ps1();
  $('wrepo').value=repo;
  if(branch) $('gbranch').value=branch;
  gmsg('当前仓库：'+repo,true);
  loadWorkflows(); loadRuns();
}
function pickRepo(){
  const r=$('grepo').value; if(!r) return;
  const info=reposCache.find(x=>x.full_name===r);
  setRepo(r, info?info.default_branch:'main');
}
function manualRepo(){
  const r=$('grepo-manual').value.trim();
  if(!/^[\w.-]+\/[\w.-]+$/.test(r)){ gmsg('格式不对，要 owner/repo'); return; }
  setRepo(r);
}
async function loadWorkflows(){
  if(!repo) return;
  $('gwfs').innerHTML='<p class="hint">加载中…</p>';
  try{
    const d=await api('/api/gui/workflows',{repo});
    if(!d.workflows.length){
      $('gwfs').innerHTML='<p class="hint">这个仓库还没有 workflow。点上面「② 创建模板」建一个。</p>';
      return;
    }
    $('gwfs').innerHTML=d.workflows.map(w=>
      '<div class="item" style="cursor:default"><div><div class="t">'+esc(w.name)+'</div>'+
      '<div class="s">'+esc(w.path)+(w.state!=='active'?' · '+esc(w.state):'')+'</div></div>'+
      '<button onclick="guiDispatch(\''+esc(w.file)+'\')">▶ 触发运行</button></div>').join('');
  }catch(e){ $('gwfs').innerHTML='<p class="hint">'+esc(e.message)+'</p>'; }
}
async function guiDispatch(file){
  try{
    const d=await api('/api/gui/dispatch',{repo,workflow:file,
      ref:$('gbranch').value.trim()||'main',debug:$('gdebug').checked});
    gmsg(d.message+'，下面运行记录里看进度。',true);
    setTimeout(loadRuns,2500);
  }catch(e){ gmsg(e.message); }
}
async function loadRuns(){
  if(!repo){ gmsg('先选仓库'); return; }
  try{
    const d=await api('/api/gui/runs',{repo});
    if(!d.runs.length){
      $('gruns').innerHTML='<p class="hint">还没有运行记录。用第 2 步触发一次，或先去「② 创建模板」。</p>';
      return;
    }
    $('gruns').innerHTML=d.runs.map(r=>
      '<div class="item'+(curRun===r.id?' sel':'')+'" onclick="openRun('+r.id+')">'+
      '<div><div class="t">#'+r.number+' '+esc(r.name)+'</div>'+
      '<div class="s">'+esc(r.branch)+' · '+esc(r.event)+' · '+
      esc((r.created_at||'').slice(5,16).replace('T',' '))+'</div></div>'+
      badge(r.status,r.conclusion)+'</div>').join('');
  }catch(e){ $('gruns').innerHTML='<p class="hint">'+esc(e.message)+'</p>'; }
}
async function openRun(id){
  curRun=id; $('detail').classList.remove('hidden');
  $('dtitle').textContent='运行详情 加载中…'; $('djobs').innerHTML='';
  $('dlogs').classList.add('hidden');
  $('detail').scrollIntoView({behavior:'smooth'});
  try{
    const d=await api('/api/gui/run',{repo,id});
    $('dtitle').innerHTML='#'+d.run.number+' '+esc(d.run.name)+' '+badge(d.run.status,d.run.conclusion);
    $('dlink').href=d.run.html_url;
    $('djobs').innerHTML=d.jobs.map(j=>
      '<div class="item" style="cursor:default;display:block"><div class="t">'+
      esc(j.icon)+' '+esc(j.name)+'</div>'+
      j.steps.map(s=>'<div class="s">'+esc(s.icon)+' '+esc(s.name)+'</div>').join('')+
      '</div>').join('')||'<p class="hint">还没有 job。</p>';
    loadRuns();
  }catch(e){ $('dtitle').textContent=e.message; }
}
async function guiLogs(){
  if(!curRun) return;
  $('dlogs').classList.remove('hidden'); $('dlogs').textContent='拉日志中…';
  try{
    const d=await api('/api/gui/logs',{repo,id:curRun});
    $('dlogs').textContent=d.logs;
    $('dlogs').scrollTop=$('dlogs').scrollHeight;
  }catch(e){ $('dlogs').textContent=e.message; }
}
async function guiRerun(failed){
  if(!curRun) return;
  try{ const d=await api('/api/gui/rerun',{repo,id:curRun,failed});
    gmsg(d.message,true); setTimeout(()=>{loadRuns();openRun(curRun);},2500);
  }catch(e){ gmsg(e.message); }
}
async function guiCancel(){
  if(!curRun) return;
  try{ const d=await api('/api/gui/cancel',{repo,id:curRun});
    gmsg(d.message,true); setTimeout(()=>{loadRuns();openRun(curRun);},2500);
  }catch(e){ gmsg(e.message); }
}
/* ---- 高级终端 ---- */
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
  ps1();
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
/* ---- 模板向导 ---- */
async function loadPresets(){
  const d=await api('/api/template/presets'); presets=d.presets;
  $('wkind').innerHTML=Object.entries(presets)
    .map(([k,p])=>'<option value="'+k+'">'+esc(p.label)+'</option>').join('');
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
    esc($('wfile').value)+' 即可。</span>';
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
    $('wmsg').innerHTML='<span class="ok">已写入 '+esc(d.path)+
      '，回「① 调试（点选）」点触发运行。</span>';
    repo=$('wrepo').value.trim(); localStorage.setItem('ad_repo',repo); ps1();
    loadWorkflows(); loadRuns();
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
            if path in ("/auth/login", "/auth/callback") and self.command == "GET":
                return self.oauth_http(path)
            if path.startswith("/api/"):
                return self.api(path)
            return self.send_json(404, {"error": "not found"})
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as e:
            try: self.send_json(500, {"error": "服务器错误：" + str(e)[:160]})
            except Exception: pass

    def oauth_http(self, path):
        qs = urllib.parse.parse_qs(urlparse(self.path).query)
        if path == "/auth/login":
            provider = (qs.get("provider") or ["github"])[0]
            if provider not in OAUTH_PROVIDERS:
                provider = "github"
            if not window_ok("oauth:" + self.ip(), 30, 3600):
                return self.send_json(429, {"error": "太频繁，稍后再试"})
            if not self.current_user() and not cap_verify((qs.get("cap_token") or [""])[0]):
                return self.send_json(403, {"error": "人机验证没过，回首页点 Cap 验证再登录"})
            state = secrets.token_urlsafe(24)
            return self.send_body(302, b"", "text/plain", {
                "Location": oauth_authorize_url(provider, state),
                "Set-Cookie": f"oauth_state={state}; Path=/auth; HttpOnly; "
                              "Secure; SameSite=Lax; Max-Age=600"})
        code = (qs.get("code") or [""])[0]
        state = (qs.get("state") or [""])[0]
        m = re.search(r"oauth_state=([A-Za-z0-9_-]+)", self.headers.get("Cookie") or "")
        want = m.group(1) if m else ""
        if not code or not state or not hmac.compare_digest(state, want):
            return self.send_json(400, {"error": "第三方登录验证失败，回首页重试"})
        info = oauth_exchange(code)
        if not info:
            return self.send_json(502, {"error": "第三方登录失败，稍后重试"})
        sub = str(info["sub"]); provider = str(info.get("provider") or "")
        c = db()
        row = c.execute("SELECT * FROM users WHERE auth_sub=?", (sub,)).fetchone()
        cur = self.current_user()
        if row:
            if cur and cur["id"] != row["id"]:
                c.close(); return self.send_json(409, {"error": "这个第三方账号已绑另一个账号"})
            uid = row["id"]
        elif cur:
            c.execute("UPDATE users SET auth_sub=?,auth_provider=?,auth_name=? WHERE id=?",
                      (sub, provider, str(info.get("name") or ""), cur["id"]))
            c.commit(); uid = cur["id"]
        else:
            u = oauth_username(c, info)
            cur2 = c.execute(
                "INSERT INTO users(username,email,pw_hash,pw_salt,created,"
                "auth_sub,auth_provider,auth_name) VALUES(?,?,?,?,?,?,?,?)",
                (u, str(info.get("email") or ""), "", "", int(time.time()),
                 sub, provider, str(info.get("name") or "")))
            c.commit(); uid = cur2.lastrowid
        c.close()
        extra = self.start_session(uid)
        # send_body takes one Set-Cookie; session cookie is the important one
        return self.send_body(302, b"", "text/plain",
                              {"Location": "/", **extra})

    def api(self, path):
        if self.command == "POST" and \
                self.headers.get("X-Requested-With") != "actions-debug-web":
            return self.send_json(403, {"error": "bad request"})
        body = self.json_body() if self.command == "POST" else {}

        if path == "/api/register" and self.command == "POST":
            return self.send_json(403, {"error": "已关闭密码注册，请用 GitHub/Lark/B站第三方登录"})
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
            if not cap_verify(body.get("cap_token", "")):
                return self.send_json(403, {"error": "人机验证没过，先点 Cap 验证"})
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
                                        "auth_provider": user["auth_provider"] if "auth_provider" in user.keys() else "",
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

        # ---------- GUI API（点选，不用敲命令） ----------
        if path.startswith("/api/gui/"):
            if not user["github_token_enc"]:
                return self.send_json(400, {"error": "先登录 GitHub"})
            if not window_ok("gui:" + str(user["id"]), 600, 3600):
                return self.send_json(429, {"error": "操作太频繁，稍后再试"})
            token = dec(user["github_token_enc"])
            try:
                if path == "/api/gui/repos":
                    repos = gh(token, "GET",
                        "/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator")
                    return self.send_json(200, {"repos": [
                        {"full_name": r["full_name"], "private": r["private"],
                         "default_branch": r.get("default_branch") or "main",
                         "updated_at": r.get("updated_at", "")} for r in repos]})
                repo = parse_repo(str(body.get("repo", "")))
                if path == "/api/gui/runs":
                    runs = gh(token, "GET",
                        f"/repos/{repo}/actions/runs?per_page=20")["workflow_runs"]
                    return self.send_json(200, {"runs": [
                        {"id": r["id"], "number": r["run_number"], "name": r["name"],
                         "status": r["status"], "conclusion": r.get("conclusion"),
                         "branch": r.get("head_branch") or "-",
                         "event": r.get("event", ""), "created_at": r["created_at"],
                         "html_url": r["html_url"],
                         "icon": icon(r["status"], r.get("conclusion"))}
                        for r in runs]})
                if path == "/api/gui/workflows":
                    wfs = gh(token, "GET",
                        f"/repos/{repo}/actions/workflows?per_page=100")["workflows"]
                    return self.send_json(200, {"workflows": [
                        {"id": w["id"], "name": w["name"], "state": w["state"],
                         "file": os.path.basename(w["path"]), "path": w["path"]}
                        for w in wfs]})
                if path == "/api/gui/dispatch":
                    wf = os.path.basename(str(body.get("workflow", "")))
                    if not wf:
                        return self.send_json(400, {"error": "没选 workflow"})
                    ref = str(body.get("ref", "main")).strip()[:100] or "main"
                    payload = {"ref": ref}
                    if body.get("debug"):
                        payload["inputs"] = {"debug": "true"}
                    gh(token, "POST",
                       f"/repos/{repo}/actions/workflows/{urllib.parse.quote(wf)}/dispatches",
                       payload)
                    return self.send_json(200, {"ok": True,
                        "message": f"已触发 {wf}（分支 {ref}" +
                                   ("，开调试终端" if body.get("debug") else "") + "）"})
                rid = parse_id(str(body.get("id", "")))
                if path == "/api/gui/run":
                    run = gh(token, "GET", f"/repos/{repo}/actions/runs/{rid}")
                    jobs = gh(token, "GET",
                        f"/repos/{repo}/actions/runs/{rid}/jobs?per_page=100")["jobs"]
                    return self.send_json(200, {
                        "run": {"id": run["id"], "number": run["run_number"],
                                "name": run["name"], "status": run["status"],
                                "conclusion": run.get("conclusion"),
                                "branch": run.get("head_branch") or "-",
                                "html_url": run["html_url"],
                                "icon": icon(run["status"], run.get("conclusion"))},
                        "jobs": [{"name": j["name"], "status": j["status"],
                                  "conclusion": j.get("conclusion"),
                                  "icon": icon(j["status"], j.get("conclusion")),
                                  "steps": [{"name": s["name"], "status": s["status"],
                                             "conclusion": s.get("conclusion"),
                                             "icon": icon(s["status"], s.get("conclusion"))}
                                            for s in (j.get("steps") or [])]}
                                 for j in jobs]})
                if path == "/api/gui/logs":
                    data = gh(token, "GET",
                              f"/repos/{repo}/actions/runs/{rid}/logs", raw=True)
                    try:
                        zf = zipfile.ZipFile(io.BytesIO(data))
                        text = "\n".join(
                            f"===== {n} =====\n" + zf.read(n).decode("utf-8", "replace")
                            for n in sorted(zf.namelist()))
                    except zipfile.BadZipFile:
                        text = data.decode("utf-8", "replace")
                    lines = text.splitlines()
                    return self.send_json(200, {
                        "logs": "\n".join(lines[-400:]) or "（日志为空，run 可能还没跑完）"})
                if path == "/api/gui/rerun":
                    p = f"/repos/{repo}/actions/runs/{rid}/rerun" + \
                        ("-failed-jobs" if body.get("failed") else "")
                    gh(token, "POST", p, {})
                    return self.send_json(200, {"ok": True, "message": "已重跑"})
                if path == "/api/gui/cancel":
                    gh(token, "POST", f"/repos/{repo}/actions/runs/{rid}/cancel", {})
                    return self.send_json(200, {"ok": True, "message": "已取消"})
            except GHError as e:
                return self.send_json(400, {"error": str(e)})
            return self.send_json(404, {"error": "not found"})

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
