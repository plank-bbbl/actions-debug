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
- 真要进 runner 看现场：`dispatch debug.yml -f debug=true`，job 里开一个**交互终端**（tmate SSH），你连进去像用自己机器一样查文件、跑命令、看环境变量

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

## 首次使用：注册账号

**首次运行需要注册账号**，之后才能用调试命令。账号是**本地账号**，只存在你自己机器的 `~/.actions-debug/` 里（密码 PBKDF2 哈希、文件权限 0600），不上传任何服务器，没有云端。

```bash
$ actions-debug
首次使用 Actions Debug，需要先注册一个本地账号（只存本机，不上传）。
用户名: suzuki
邮箱: you@example.com
密码（至少 8 位）: ********
再输一次密码: ********
注册成功，欢迎 suzuki。
```

也可以非交互注册 / 登录：

```bash
actions-debug register --username suzuki --email you@example.com --password '********'
actions-debug login
actions-debug whoami
actions-debug logout
```

### 绑定 GitHub

调试命令要调 GitHub API，二选一：

1. **已经装了 `gh` 并登录过** —— 什么都不用做，自动复用 `gh` 的登录。
2. **绑定 token** —— 建一个 [fine-grained PAT](https://github.com/settings/personal-access-tokens/new)，只给目标仓库 **Actions 读写**权限，然后：

```bash
actions-debug bind-github   # 粘贴 token，会先验证再存本机
```

token 只存本机 `~/.actions-debug/account.json`（0600），不进任何仓库。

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

REPL 命令：`repo` `runs` `watch` `jobs` `logs` `rerun` `cancel` `workflows` `dispatch` `init` `doctor` `whoami` `exit`。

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

```bash
actions-debug init     # 生成 .github/workflows/debug.yml，提交推送
```

把你真正要调试的构建/测试步骤填进生成文件的 TODO 处。平时它只是个普通的手动 workflow；需要进现场时：

```bash
actions-debug dispatch debug.yml -f debug=true
actions-debug watch <run-id>    # 或去网页看日志
```

job 跑到调试步骤会打印一行 tmate SSH 连接命令，用你自己 GitHub 账号的 SSH 密钥连进去，就是 runner 里的终端。调试完 `exit` 退出会话（或 `touch /tmp/continue`），job 继续往下走。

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
- tmate 限制只有触发者本人（`limit-access-to-actor`，认 GitHub SSH 密钥）能连
- 调试步骤硬超时 30 分钟，job 超时 45 分钟，忘了关也不会挂着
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

## 开发

```bash
go vet ./...
go test ./...
```

CI（`.github/workflows/build.yml`）在 push 时跑测试并交叉编译四个平台；推 `v*` tag 自动发 Release 附二进制和 SHA256SUMS。

## 致谢

交互终端基于 [mxschmitt/action-tmate](https://github.com/mxschmitt/action-tmate)（tmate）。

## License

[MIT](LICENSE) © 2026 鈴木
