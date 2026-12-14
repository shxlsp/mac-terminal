# Mac Terminal 菜单栏审批应用

Mac 安全命令通道的本地窗口：菜单栏常驻，一键全启动整条桥接链
（Tailscale app + tailscale serve HTTPS 转发 + server.py），
主页双 tab（审批 + 指令日志），右下角齿轮进设置。

## 一键全启动

主页顶部三项状态（绿/红点+说明）：

- **Tailscale**：app 是否运行、是否已连接 tailnet
  （CLI `status --json` 的 BackendState，兜底查 utun 的
  100.64.0.0/10 地址），已连接显示本机 tailnet IP；
- **serve 转发**：`tailscale serve status` 是否含
  `proxy http://127.0.0.1:<port>`，显示 HTTPS 域名；
- **server.py**：运行中/已停止、pid、端口。

「一键全启动」按钮依次：① 启动 Tailscale app
（未装提示 tailscale.com/download/mac）并等待连接 tailnet
（最多约 60 秒，未登录会停在这步提示去 app 登录）；
② 确保 serve 转发（已配置跳过，幂等；未配置执行
`tailscale serve --bg --https=443 http://127.0.0.1:<port>`，
CLI 优先 `/Applications/Tailscale.app/Contents/MacOS/Tailscale`）；
③ 启动 server.py 并等端口监听。全程逐步状态消息，
失败停在哪步、什么原因直接显示。

app 启动时默认自动一键全启动，设置里可关
（「app 启动时一键全启动」开关）。配合登录项自启，
开机后桥接自动就绪。菜单栏盾牌：桥接三项全绿才显示
正常盾牌，否则 shield.slash；有待审批仍优先显示数量。

## 构建（the owner 本地，macOS 13+）

需要 Xcode Command Line Tools（`xcode-select --install`）：

```bash
cd ~/mac-terminal/app   # 同步后所在目录
./build.sh
open MacTerminal.app
```

`build.sh` 用 `swiftc` 编译单文件 `MacTerminalApp.swift`，
打包 `MacTerminal.app`（LSUIElement：无 Dock 图标、菜单栏常驻），
ad-hoc 签名（`codesign -s -`），本地运行足够。

## 服务自动管理

- app 启动时自动拉起服务：先探测端口（config 的 bind/port，
  默认 127.0.0.1:8931）+ pid 文件（`~/mac-terminal-server.pid`），
  已运行不重复启动（手动终端启动的也能识别，lsof 查 pid）。
  拉起方式：`python3 server.py --config config.json`，
  工作目录 = config 所在目录，stdout/stderr 追加到
  `~/mac-terminal-server.log`。
- 修改配置自动重启：设置页「保存并重启服务」自动杀旧拉新；
  外部编辑 config.json 也会被文件监听（DispatchSource，
  1 秒防抖，忽略 app 自己的保存）检测到并自动重启。
- 主页顶部展示启动状态：运行中/已停止、pid、端口、授权模式、
  启动时间，带启动/停止/重启按钮。停止 = SIGTERM，
  重启 5 秒未退出则 SIGKILL。
- app 退出默认**不杀服务**；设置里可开「退出时停止服务」。
  设置里也可关「app 启动时自动拉起服务」。

## 主页双 tab

- **审批**：待审批列表（轮询 `~/mac-terminal-confirm/*.json`，
  批准写 `<id>.ok`、拒绝写 `<id>.deny`，与 confirm.py 同机制
  可混用）。每项显示类型（核心操作/删除/覆盖/目录申请）、
  完整 cmd+参数或申请路径+理由、cwd、剩余确认时间倒计时。
  延迟模式下批准 = 立即执行、拒绝 = 取消。
- **指令日志**：读审计日志（config 的 `log_path`，默认
  `~/mac-terminal-audit.log`），倒序展示时间/decision/
  cmd+参数/cwd/exit。尾部分页读取（64KB 块向后扫描，
  不全量载入），滚动到底懒加载，每次最多 50 条；
  新日志到达自动刷新顶部。
- 有待审批默认展示审批 tab，新审批到达自动切到审批 tab；
  无审批默认日志 tab。左右分段控件手动切换。
- 新待审批发系统通知（首次运行请求通知权限，请允许；
  没允许也能用，只是没弹窗提醒）。菜单栏盾牌图标：
  有待审批变实心+数量，服务停止显示 shield.slash。

## 设置（右下角齿轮）

- 授权模式：strict 全确认 / standard 核心确认 /
  relaxed 弹窗延迟（删除/覆盖任何模式永远确认）；
- 确认超时、删除确认超时、延迟等待秒数；
- app 启动一键全启动 / 自动拉起服务 / 退出停止服务开关；
- config.json 路径（默认 `~/mac-terminal/config.json`，
  改后持久化在 UserDefaults）；roots 只读展示。
- 「保存并重启服务」写回 config.json（保留其他字段）
  并自动重启 server.py，无需手动重启。

## 开机自启（可选）

系统设置 → 通用 → 登录项 → 添加 `MacTerminal.app`。
或命令行：

```bash
osascript -e 'tell application "System Events" to make login item at end with properties {path:"~/mac-terminal/app/MacTerminal.app", hidden:true}'
```

配合自动拉起服务，开机后通道即就绪。

## 说明

- 未签名公证：首次打开若被 Gatekeeper 拦，右键 → 打开。
- 服务日志 `~/mac-terminal-server.log` 只追加不轮转，
  长期运行可手动清理。
