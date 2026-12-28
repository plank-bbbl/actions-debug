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
3. 终端式调试：`repo / runs / watch / jobs / logs / rerun / cancel /
   workflows / dispatch / doctor / whoami`，watch 自动刷新
4. 模板向导（TUI 网页版）：6 种预设，回答问题实时预览 YAML，
   可复制/下载/一键写入仓库 `.github/workflows/`

本地跑：`PORT=18083 python3 app.py`（纯标准库，无依赖）。
