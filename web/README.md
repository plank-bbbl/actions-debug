# Actions Debug 网页版

部署在 https://actions.plankhot.xyz/ ，腾讯日本服务器
`/opt/actions-debug-web/`（127.0.0.1:18083，systemd
`actions-debug-web.service`，用户 plankhot），80 端口前门
（free-jp-vpn api.py）按 Host `actions.plankhot.xyz` 分流到 18083，
Cloudflare 通配符橙云 + Flexible HTTPS。

和 CLI 版（https://github.com/plank-bbbl/actions-debug）同一套流程：

1. 首次注册本站账号（用户名/邮箱/密码，PBKDF2 哈希）
2. 登录 GitHub：自带 device flow 协议（不用装 gh、不用粘贴 token），
   也可手动绑 PAT；token 服务端加密存储
3. GUI 点选调试（默认，新手用）：下拉选仓库 → 点 workflow「触发运行」
   （可选分支/开调试终端）→ 点运行记录看 job/step、日志、重跑、取消，
   全程不用敲命令；接口 `/api/gui/*`
4. 模板向导：6 种预设，回答问题实时预览 YAML，
   可复制/下载/一键写入仓库 `.github/workflows/`

本地跑：`PORT=18083 python3 app.py`（纯标准库，无依赖）。

高级终端保留在第三个标签（runs/watch/logs 等命令）。

## 登录（2026-12-28）
新账号只能第三方登录创建（auth.plankhot.xyz OAuth：GitHub/Lark/B站），
入口先过自托管 Cap 人机验证（cap.plankhot.xyz，scope=actions）防秒注册；
密码注册已关闭。老账号密码登录保留（也要过 Cap），登录后可绑定第三方。
GitHub device flow 授权（拿 repo/workflow token）不变，第三方登录只是本站身份。
