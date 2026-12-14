# mac-terminal

让远程 AI agent 安全地在你的 Mac 上执行命令的窄通道：白名单命令 + macOS Seatbelt 沙箱 + 本地审批 + 全量审计。不是通用终端、不是 SSH——agent 能做的事被锁死在你配置的目录和命令清单里，删除永远要你本地确认且只进废纸篓。

```
agent ──HTTPS (Tailscale serve)──> server.py (127.0.0.1:8931, 你的 Mac)
                                        │
                          白名单校验 → Seatbelt 沙箱 → 执行
                                        │
                          菜单栏 app 审批 / 审计日志
```

## 安全模型（三层防线）

1. **白名单命令 + argv 逐项校验，无 shell**：工作目录锁定在配置的 `roots` 内；`git reset`、`npm install`、force push 等永远不可达。
2. **Seatbelt 沙箱三档**（对齐 Claude Code 方案）：只读档不可写禁网、构建档只写构建产物子目录+缓存禁网、联网档只给参数锁死的 `git pull/clone/push`（clone 仅 github.com、push 无 force）。deny default，home 除 `.gitconfig` 外全关（含 `~/.ssh`）；敏感路径 deny 优先（`~/.ssh/.aws/.gnupg` 禁读、任意深度 `.git/hooks|config`、LaunchAgents/Daemons 禁写）。fail-closed：沙箱不可用则拒绝执行，绝不裸跑。
3. **核心操作本地审批 + 全量审计**：写文件、commit、联网、删除等核心操作弹窗提醒/确认；每条操作记 JSON 审计日志（`~/mac-terminal-audit.log`），令牌永不入日志。

### 删除策略（最高规格）

- 默认不真删，移入 `~/.Trash/mac-terminal-<时间戳>/` 可恢复；
- 永远强制本地确认（不受授权模式影响），弹窗列路径清单；
- 只允许删 roots 内构建产物子目录，源码/.git 直接拒绝；
- `cp/mv` 覆盖已有文件按删除级处理（旧文件先进废纸篓+强制确认）；
- 真删需配置 `deletion.permanent_delete=true` 显式开启（默认关）。

### 授权模式

`permission_mode` 三档：`strict` 全部命令本地确认 / `standard` 核心操作确认 / `relaxed` 核心操作弹窗+延迟取消。删除/覆盖在任何模式下永远确认。

### 目录访问申请

roots 外目录由 agent 申请（路径+理由必填），你本地确认后临时授权（默认 24h，重启失效）；敏感目录（home、密钥目录、系统目录）服务端直接拒绝不弹窗。

## 快速开始

```bash
git clone <this-repo> ~/mac-terminal && cd ~/mac-terminal
cp config.example.json config.json   # 改 roots 为你的项目目录
cp .env.example .env                 # 填 MAC_TERMINAL_HOST / TOKEN
openssl rand -hex 32 > ~/mac-terminal-token.txt && chmod 600 ~/mac-terminal-token.txt
python3 selfcheck.py --root ~/Documents/projects   # 沙箱自检，应全过
python3 server.py --config config.json
```

暴露给 tailnet（可选，推荐 Tailscale）：

```bash
tailscale serve --bg --https=443 http://127.0.0.1:8931
```

agent 侧用通用 MCP 客户端（`client.py`，或任何 MCP 客户端连 `https://your-mac.tailnet.ts.net/mcp`，Bearer 令牌）：

```bash
MAC_TERMINAL_HOST=your-mac.tailnet.ts.net MAC_TERMINAL_TOKEN=<token> \
  python3 client.py list-tools
```

工具：`run_command`、`request_directory_access`、`get_directory_access_request`、`list_directory_roots`。

## 菜单栏 app（可选，推荐）

原生 SwiftUI 菜单栏应用：待审批列表、右上角常驻审批弹窗、指令日志（懒加载）、设置页切授权模式、一键全启动（Tailscale + serve 转发 + server.py）。

```bash
cd app && ./build.sh && open MacTerminal.app   # 需 Xcode Command Line Tools
```

详见 [app/README.md](app/README.md)。

## 命令白名单（config.json 可收窄）

- git：status / log / diff / branch（只读）、pull（联网）、add / commit / checkout / stash / rm --cached（构建档）
- npm：只允许 `npm run <配置脚本>`，不带额外参数
- autoninja：`-C` 必须在 roots 内
- 只读查看：ls / stat / cat / head / tail / wc / grep
- 文件操作：mkdir / touch / cp / mv / rm（限 roots 内，见删除策略）

## 配置说明

见 `config.example.json` 内注释：`roots`（可访问目录）、`commands`（白名单，删掉即禁用）、`permission_mode`、`core_ops`（确认超时/延迟）、`deletion`（废纸篓/上限）、`sandbox`（构建可写子目录/缓存）、`deny`（追加禁读/禁写）。令牌优先级：环境变量 `MAC_TERMINAL_TOKEN` > config > `~/mac-terminal-token.txt`。个人部署值（host/token/config 路径）全部走环境变量或 gitignored 的 `.env`（见 `.env.example`），源码零个人信息；`config.json` 同样不进仓库。client 调用：`MAC_TERMINAL_HOST=your-mac.your-tailnet.ts.net python3 client.py list-tools`（或把 host 写进 `.env`）。

## 测试

```bash
python3 -m pytest tests/   # 或逐个 python3 tests/test_*.py
```

## License

MIT
