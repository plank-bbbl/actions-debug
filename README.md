<div align="center">

# 🖥️ Actions Debug

**像终端一样调试 GitHub Actions**

看 run、盯进度、拉日志、重跑失败的 job，一条命令搞定；
需要进 runner 里看现场时，一键开交互调试终端。

[![Build](https://github.com/plank-bbbl/actions-debug/actions/workflows/build.yml/badge.svg)](https://github.com/plank-bbbl/actions-debug/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/plank-bbbl/actions-debug)](https://github.com/plank-bbbl/actions-debug/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.24-00ADD8.svg)](go.mod)

</div>

---

## 它解决什么问题

GitHub Actions 挂了的时候，常规流程是：打开网页 → 点进 run → 点进 job → 展开 step → 猜哪里错了 → 改一行 → push → 再等一轮。

Actions Debug 把这件事搬进终端：

- `runs` 一眼看最近的运行，成功失败清清楚楚
- `watch` 像 `tail -f` 一样盯着一个 run，哪个 step 正在跑实时显示
- `logs --tail 100` 直接把日志拉到终端，不用在网页里翻
- `rerun --failed` 只重跑失败的 job
- 真要进 runner 看现场：`dispatch debug.yml -f debug=true`，job 里开一个**交互终端**（upterm SSH），你连进去像用自己机器一样查文件、跑命令、看环境变量

## 网页版

不想装 CLI 的直接用网页版：**https://actions.plankhot.xyz/**

同一套流程：首次注册账号 → GitHub device flow 登录 → **GUI 点选调试**
（选仓库 → 点触发运行 → 点运行记录看日志/重跑/取消，不用敲命令）
+ 模板向导（预览 YAML，可一键写入仓库 `.github/workflows/`）
+ 高级终端（runs/watch/jobs/logs 等命令，老手用）。
源码在 [`web/`](web/)，纯 Python 标准库。

## 安装

从 [Releases](https://github.com/plank-bbbl/actions-debug/releases) 下载对应平台的二进制，免编译、免依赖：

| 平台 | 文件 |
| --- | --- |
| Linux x86_64 | `actions-debug-linux-amd64` |
| Linux arm64 / 手机 Termux | `actions-debug-linux-arm64` |
| Windows | `actions-debug-windows-amd64.exe` |
| macOS (Apple Silicon) | `actions-debug-darwin-arm64` |

```bash
chmod +x actions-debug-linux-arm64
./actions-debug-linux-arm64
```

也可以从源码构建（Go 1.24+）：

```bash
git clone https://github.com/plank-bbbl/actions-debug.git
cd actions-debug
go build -o actions-debug .
```

## 首次使用：注册账号 + 登录 GitHub

**首次运行需要注册本地账号，并登录 GitHub 账号**，之后才能用调试命令。本地账号只存在你自己机器的 `~/.actions-debug/` 里（密码 PBKDF2 哈希、文件权限 0600），不上传任何服务器，没有云端。

GitHub 登录是**自带的 device flow 协议**（和 `gh auth login` 一样），**不用装 gh、不用粘贴 token**：程序给你一个一次性代码，你在浏览器打开 `github.com/login/device` 输入并授权，程序自动拿到 token 存本机（0600）。手机 Termux 上会自动尝试用浏览器打开授权页。

```bash
$ actions-debug
首次使用 Actions Debug，需要先注册一个本地账号（只存本机，不上传）。
用户名: suzuki
邮箱: you@example.com
密码（至少 8 位）: ********
再输一次密码: ********
注册成功，欢迎 suzuki。接下来登录 GitHub。

登录 GitHub（自带 device flow，不用装 gh）：
  1. 打开 https://github.com/login/device
  2. 输入一次性代码:  XXXX-XXXX
  3. 在浏览器里确认授权，回来等这里自动完成
GitHub 登录成功: suzuki
```

之后单独重新登录 GitHub：`actions-debug github-login`。

也可以非交互注册 / 登录：

```bash
actions-debug register --username suzuki --email you@example.com --password '********'
actions-debug login
actions-debug whoami
actions-debug logout
```

### GitHub 登录方式

1. **device flow（默认，首次自动走）** —— `actions-debug github-login`，浏览器输一次性代码即可。权限范围 `repo workflow read:org`（看/触发/重跑 Actions 需要）。
2. **已经装了 `gh` 并登录过** —— 自动复用，不用重复登录。
3. **手动绑定 token** —— 建一个 [fine-grained PAT](https://github.com/settings/personal-access-tokens/new) 后 `actions-debug bind-github` 粘贴。

token 只存本机 `~/.actions-debug/account.json`（0600），不进任何仓库。device flow 默认用 GitHub CLI 的公开 OAuth client_id（公开值、无 secret）；想用自己的 OAuth App，设环境变量 `ACTIONS_DEBUG_CLIENT_ID`（需在 App 设置里启用 device flow）。

## 用法

### 终端模式（推荐）

```bash
$ actions-debug shell --repo plank-bbbl/actions-debug
Actions Debug 0.1.0 — suzuki 已登录。输入 help 看命令，exit 退出。
当前仓库: plank-bbbl/actions-debug
actions-debug(plank-bbbl/actions-debug)> runs
plank-bbbl/actions-debug 最近 15 个 run：
✓ #12   success      Build            main     12-28 13:40  id=12345678901
✗ #11   failure      Build            main     12-28 13:31  id=12345678900
actions-debug(plank-bbbl/actions-debug)> logs 12345678900 50
...最后 50 行日志...
actions-debug(plank-bbbl/actions-debug)> rerun 12345678900 --failed
已重跑 12345678900
actions-debug(plank-bbbl/actions-debug)> exit
```

REPL 命令：`repo` `runs` `watch` `jobs` `logs` `rerun` `cancel` `workflows` `dispatch` `init`（TUI 向导）`doctor` `whoami` `exit`。

### 单条命令

仓库默认从当前目录的 git remote 推断，也可 `--repo owner/repo`；run-id 可以直接粘贴网页链接。

```bash
actions-debug runs --repo owner/repo          # 最近的 runs
actions-debug watch <run-id>                  # 盯到结束，失败返回非零退出码
actions-debug jobs <run-id>                   # 每个 job / step 状态
actions-debug logs <run-id> --tail 100        # 拉日志
actions-debug logs --job <job-id>             # 单个 job 日志
actions-debug rerun <run-id> --failed         # 只重跑失败的 job
actions-debug cancel <run-id>
actions-debug workflows                       # 列 workflow
actions-debug dispatch debug.yml -f debug=true
actions-debug doctor                          # 自检账号/token/仓库/API 额度
```

### 进 runner 开交互终端

在你的仓库里生成调试 workflow：

不会写 workflow 模板？`init` 在终端里会打开 **TUI 向导**，回答几个问题就生成好：

```bash
$ actions-debug init
=== 创建 workflow 模板（TUI 向导）===
1/7 要哪种模板？
> 1. 调试终端（进 runner 开终端查问题）
  2. CI 构建/测试（通用）
  3. Android APK 构建（Gradle）
  4. Go 构建/测试
  5. Python 测试
  6. 空白手动 workflow（自己填命令）
# ↑↓/j/k 或数字键选择（手机键盘没方向键就按数字），Enter 确认
# 接着问：名字 → 触发方式 → runner → 要跑的命令 → 加不加调试终端 → 文件名
# 最后预览完整 YAML，确认才写入 .github/workflows/
```

在 `shell` 终端模式里，如果当前仓库还没有任何 workflow，也会主动问你要不要用 TUI 创建。非交互场景用 `actions-debug init --yes` 直接生成默认 `debug.yml`。

把你真正要调试的构建/测试步骤填进生成文件的 TODO 处。平时它只是个普通的手动 workflow；需要进现场时：

```bash
actions-debug dispatch debug.yml -f debug=true
actions-debug watch <run-id>    # 或去网页看日志
```

job 跑到调试步骤会打印一行 SSH 连接命令（形如 `ssh <token>@43.165.181.148 -p 80`），用你自己 GitHub 账号的 SSH 密钥连进去，就是 runner 里的终端。连接走我们自建的 uptermd 中继（PlankHot 服务器，SSH 与 HTTP 共用 80 端口分流，见 `server/`），不用公共中继。调试完 `exit` 退出会话，job 继续往下走。Windows runner 进去是 PowerShell（`pwsh`，没有就退回 Windows PowerShell），起始目录是仓库 workspace；想要 `cmd` 或 MSYS2 bash 就给 action 传 `shell: cmd` / `shell: bash`（`shell: powershell` 强制旧版 PowerShell）。Linux/macOS 进 runner 默认 shell。Windows 模板自动中文：选 windows-latest 生成的模板带「设置中文」步骤（zh-CN 语言/区域、北京时间、UTF-8 代码页 65001、PowerShell/cmd profile），action 本身在 Windows 开调试终端前也会再设一遍，进终端就是中文 UTF-8 环境（系统区域设置需重启才完全生效，runner 不重启）。

也可以不用 CLI 生成的 workflow，直接在自己的 workflow 里加一步：

```yaml
- name: Interactive debug terminal
  if: ${{ inputs.debug }}
  uses: plank-bbbl/actions-debug@v1
  with:
    enabled: "true"
```

（需要 workflow 有 `workflow_dispatch` 的 `debug` boolean 输入，默认 `false`。）

## 安全设计

调试终端是给**你自己仓库、你自己触发的 run** 用的，默认层层关着：

- 生成的 workflow 只有 `workflow_dispatch` 手动触发（能触发的人本来就有仓库写权限）
- `debug` 输入默认 `false`，不勾选不开终端
- upterm 限制只有触发者本人（`limit-access-to-actor`，认 GitHub SSH 密钥）能连；触发者 GitHub 账号必须先挂 SSH 公钥（github.com/settings/keys），没挂会直接报错。实在没钥匙可传 `limit-access-to-actor: "false"`，但看到日志 SSH 串的人都能连，慎用
- job 超时 45 分钟（composite step 不能设 timeout-minutes），忘了关也不会挂着
- workflow 权限只读（`contents: read` + `actions: read`）
- 本地账号和 token 只存本机，密码哈希存储，文件 0600

请只用它调试自己的 workflow，不要拿 runner 当通用服务器/桌面用——那违反 GitHub 的使用条款，也会被封号。

## 配置

| 环境变量 | 作用 |
| --- | --- |
| `ACTIONS_DEBUG_HOME` | 账号数据目录，默认 `~/.actions-debug` |
| `ACTIONS_DEBUG_REPO` | 默认仓库 `owner/repo` |
| `ACTIONS_DEBUG_TOKEN` / `GH_TOKEN` / `GITHUB_TOKEN` | GitHub token（优先于绑定的 token 之外依次尝试） |
| `ACTIONS_DEBUG_PASSWORD` | 非交互注册/登录的密码 |
| `ACTIONS_DEBUG_API_URL` | GitHub Enterprise API 地址 |
| `ACTIONS_DEBUG_CLIENT_ID` | device flow 用的 OAuth client_id（默认 GitHub CLI 公开值） |
| `ACTIONS_DEBUG_OAUTH_URL` | device flow 主机，默认 `https://github.com`（Enterprise 用） |

### Termux（手机）

下载 `actions-debug-linux-arm64`（静态链接、无依赖），`chmod +x` 后直接跑。首次注册后自动走 GitHub device flow 并尝试打开手机浏览器授权；TUI 向导用数字键选择（不用方向键）。可选 `pkg install git` 后能在仓库目录里自动识别仓库。

## 开发

```bash
go vet ./...
go test ./...
```

CI（`.github/workflows/build.yml`）在 push 时跑测试并交叉编译四个平台；推 `v*` tag 自动发 Release 附二进制和 SHA256SUMS。

## 致谢

交互终端基于 [owenthereal/action-upterm](https://github.com/owenthereal/action-upterm)（upterm），中继为自建 uptermd（见 `server/`）。

## License

[MIT](LICENSE) © 2026 鈴木
