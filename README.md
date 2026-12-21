# Skydiving

**面向未修改官方 `Skydive.app` 的通用模型桥接/代理层与事务化路由管理工具。**

> 核心原则：**零二进制补丁（Zero Binary Patching）**——保留官方 `Skydive.app` 外壳不变，通过干净的代理/控制层替换后端 AI 模型，让你自由接入**任意自定义模型与提供商**（不绑定任何特定厂商或默认模型）。  
> 独立 MIT 开源项目，参考并改进了 [`OpenGCUA/SkyBridge`](https://github.com/OpenGCUA/SkyBridge) 的架构痛点。

## v0.3.12 文字操作与画面验证

安装桥接依赖后可选择语音模式 `off`，让主模型根据文字和截图操作。使用前请确认模型提供方可以接收当前屏幕内容。参见[视觉上下文说明](docs/visual-context.md)。

## 统一启动入口与控制面板（免提权打开，免手改 TOML / `.env`）

每个操作系统现在只需记住**一个主启动入口**——默认以**非特权模式**启动本地控制面板，不会在打开时弹管理员授权框；仅当你在控制面板中点击「启动流量接管」或「安装/信任本地 CA」时才按需提权：

- **macOS（主入口）**：双击 `scripts/Skydiving.command`
- **Windows（主入口）**：双击 `Skydiving.cmd`（或源码目录内的 `scripts\Skydiving.cmd`）
- **Linux / 命令行（主入口）**：
  ```bash
  export PYTHONPATH=src
  python3 -m skydiving          # 等同于 python3 -m skydiving ui
  ```
  自动初始化本地配置目录、启动 `127.0.0.1:8765` 控制面板（如已运行则直接复用）并打开浏览器 `http://127.0.0.1:8765/ui`，提供 3 个清晰分页：
  1. **文本模型**：切换服务商（OpenAI 兼容 / Anthropic / Gemini / DeepSeek / 通义千问 / Kimi / Ollama）、自动规范化 `Base URL`（自动补 `/v1` 或去重 `/chat/completions`）、以密码框写入本地 `.env`（POSIX 权限 `0600`，绝不回显明文、且阻止脱敏星号覆盖真密钥）、**在线拉取模型列表 + 可搜索下拉 + 手填自定义模型 ID**、可选双模型分工、**保存即热生效**与**一键测试文本模型**。
  2. **语音模型（Realtime / WebRTC / Live）**：小白 3 步引导 + 6 种预设（`OpenAI Realtime`、`OpenAI 兼容中转`、`Gemini Live`、`阿里云百炼 · 北京`、`阿里云百炼 · 新加坡`、`自定义端点`）、支持「复用主服务商密钥」或「独立配置语音密钥」、支持预设/在线拉取/手填语音模型、实时生成端点预览（保留 `?model=...` 不再误拼 `/realtime/sd`），以及与文本测试完全独立的**一键测试语音连接**（支持 HTTP WebRTC 探测与 RFC 6455 WebSocket 握手测试）。
  3. **状态与运维（`#ops`）**：首次引导本地 CA 信任、一键启停流量接管（按需提权）、查看运行指标、配置文件与 `.env` 路径、运行端到端健康检查、回滚 `hosts`、检查/一键更新。

### 可选系统托盘与兼容入口

- **macOS 菜单栏伴侣（可选）**：双击 `scripts/Skydiving_Tray.command`（或使用发行版 `Skydiving.app`），精简顶部菜单并动态指示连接状态；点击「打开控制面板…」或 `Cmd+,` 直达统一 Web 控制面板。
- **Windows 系统托盘伴侣（可选）**：双击 `scripts\Start_Tray.cmd`（后台异步状态探测，不阻塞托盘菜单，一键启动并接管仅需至多 1 次 UAC 授权；双击托盘图标直达统一 Web 控制面板）。
- **旧版脚本兼容包装（Deprecated）**：`scripts/Start_Skydiving.command` 与 `scripts/Start_Skydiving.cmd` 现作为薄兼容包装转发至 `Skydiving.command` / `Skydiving.cmd`；`scripts/Stop_Skydiving.command` 与 `scripts/Stop_Skydiving.cmd` 仍可用于紧急停止并回滚。
- **高级命令行运维**：
  ```bash
  export PYTHONPATH=src
  python3 -m skydiving up --dry-run   # 预览全部动作（不改动系统）
  python3 -m skydiving up --apply     # 一键恢复脏状态 + 准备本地 CA + 写入 hosts + 启动服务（退出/Ctrl+C 自动回滚）
  python3 -m skydiving down --apply   # 一键停止并字节级还原 hosts
  ```

> 说明：首次写入系统 `hosts` 或信任系统级 Root CA 时，macOS/Windows 仍会弹出系统自身的密码/UAC 授权框一次（任何应用都无法绕过系统安全机制；Windows `-CaScope user` 当前用户证书信任无需管理员权限）。

## 设计目标

- **官方原版外壳**：不修改 `Skydive.app` 二进制文件，仅在桥接/代理层替换后端 API。
- **提供商无关（Provider-Agnostic）**：没有强制绑定的默认模型或固定思考档位；只需填写你自己的 `base_url`、`api_key_env` 和 `model`。
- **可选双模型路由**：默认单模型直连 `primary`；如需分工，可将 `[dual_model].enabled = true` 启用可选的 `primary` + `secondary` 路由与失败自动升级。

## 内置可插拔适配器

| Provider 名称 | Adapter 类型 | 默认 `base_url` | API Key 环境变量 | 说明 |
| --- | --- | --- | --- | --- |
| `custom` | `openai_compatible` | `https://api.example.com/v1` | `SKYDIVING_API_KEY` | 默认占位模板，用于接入任意 OpenAI 兼容网关 |
| `openai` | `openai_compatible` | `https://api.openai.com/v1` | `OPENAI_API_KEY` | OpenAI / Chat Completions 兼容接口 |
| `anthropic` | `anthropic` | `https://api.anthropic.com/v1` | `ANTHROPIC_API_KEY` | Anthropic Messages API（`x-api-key`） |
| `gemini` | `gemini_interactions` | `https://generativelanguage.googleapis.com/v1beta` | `GEMINI_API_KEY` | Gemini Interactions / GenerateContent API |
| `deepseek` | `openai_compatible` | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` | DeepSeek API |
| `qwen` | `openai_compatible` | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `DASHSCOPE_API_KEY` | 通义千问 DashScope 兼容接口 |
| `kimi` | `openai_compatible` | `https://api.moonshot.cn/v1` | `MOONSHOT_API_KEY` | Moonshot Kimi API |
| `ollama` | `ollama` | `http://127.0.0.1:11434` | 无需 | 本地 Ollama 服务 |

## 相对 `OpenGCUA/SkyBridge` 的主要改进

1. **无硬编码模型绑定**：通过统一 TOML 配置与环境变量，随时切换任意 `base_url`、`api_key_env` 与 `model`。
2. **可选主/副双模型路由**：支持按任务类型路由，并在错误、低置信度或重试超限时自动升级至 `primary`。
3. **事务化路由与崩溃恢复（`routes.py`）**：写入前做 **SHA-256 原始快照** 与追加式 `route_journal.json`，支持 `plan` / `apply --dry-run` / `rollback` / `recover`。
4. **全局敏感信息脱敏（`redaction.py`）**：全局正则覆盖多段 `Bearer` / `Basic`、`AIza...`、`sk-...`、`ghp_...`、`github_pat_...`、`xox...` 及嵌套 JSON 敏感字段。
5. **统一诊断与健康检查（`skydiving doctor`）**：一键输出环境、Python 版本、模型与 API Key 配置状态（绝不明文回显）、路由日志状态与非 macOS 提示。
6. **零编译门槛的跨平台核心**：纯 Python 3.11+ 标准库核心，可在 Linux 工作站开发、调试与运行单元测试。

## 快速开始

```bash
export PYTHONPATH=src

# 1. 校验配置
python3 -m skydiving --config config/skydiving.example.toml config validate

# 2. 运行环境诊断
python3 -m skydiving --config config/skydiving.example.toml doctor

# 3. 预览路由决策（默认直连 primary；启用 dual_model 后按任务分工）
python3 -m skydiving --config config/skydiving.example.toml route-task planning
python3 -m skydiving --config config/skydiving.example.toml route-task code_edit

# 4. 预览事务化路由计划（默认 dry-run，不修改系统文件）
python3 -m skydiving --config config/skydiving.example.toml routes plan

# 5. 启动本地 HTTP 控制与健康检查服务
python3 -m skydiving --config config/skydiving.example.toml serve --host 127.0.0.1 --port 8765

# 6. 运行全部单元测试
python3 -m unittest discover -s tests -v
```

### 通过环境变量切换自定义模型

```bash
export SKYDIVING_PRIMARY_PROVIDER=openai
export SKYDIVING_PRIMARY_MODEL=your-model-id
# 可选副模型（当 dual_model.enabled = true 时生效）
export SKYDIVING_SECONDARY_PROVIDER=ollama
export SKYDIVING_SECONDARY_MODEL=your-local-model
```

## 语音 / Realtime 模型配置指南

打开 `http://127.0.0.1:8765/ui` → 切到「语音模型」分页，按 3 步完成：

1. **选择语音服务预设**：
   - **OpenAI Realtime**：支持 `WebRTC (https://api.openai.com/v1/realtime?model=...)` 与 `WebSocket (wss://api.openai.com/v1/realtime?model=...)`；Skydive 桌面端推荐 WebRTC。
   - **OpenAI 兼容中转**：填写中转站地址（如 `https://relay.example.com/v1`），自动生成 `/v1/realtime?model=...`。
   - **Gemini Live**：使用 WebSocket `wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent`（通过 `x-goog-api-key` 请求头鉴权，绝不把密钥拼进 URL）。
   - **阿里云百炼（北京 / 新加坡）**：只需填写业务空间 ID（如 `llm-xxx`）或完整 `*.maas.aliyuncs.com` 域名，自动生成 `/api/v1/webrtc/realtime?model=...`。
   - **自定义端点**：直接粘贴任意 `https://` / `http://` / `wss://` / `ws://` 地址，语音模型仍可自由选择或手填。
2. **选择密钥来源**：可明确选择「复用主服务商密钥」或「独立配置语音密钥」（写入本地 `.env` 的 `SKYDIVING_REALTIME_API_KEY`，避免覆盖文本主密钥）。
3. **点击「保存语音设置」与「测试语音连接」**：
   - HTTP WebRTC 端点返回 `2xx` 判定连通成功；返回 `400` 且提示缺少真实 SDP 判定「端点可达且鉴权已通过」；
   - WebSocket 端点会真实发起 RFC 6455 Upgrade 握手（`101 Switching Protocols` 判定连通成功）；
   - `401/403`（密钥或权限）、`404`（路径不存在或中转不支持语音）、`405`（协议不匹配）、TLS/DNS/超时均给出明确中文原因。

## HTTP 接口

- `GET /healthz` — 存活探针与当前模型/语音摘要
- `GET /readyz` — 就绪探针与配置告警
- `GET /skydiving/v1/config` — 脱敏后的生效配置（实时热重载）
- `GET /skydiving/v1/diagnostics` — 同 `skydiving doctor`
- `GET /skydiving/v1/models`、`GET /v1/models` — 当前生效模型列表
- `POST /skydiving/v1/chat/completions`、`POST /v1/chat/completions` — OpenAI 兼容实时文本转发（支持流式 SSE）
- `GET /skydiving/v1/trajectories` — 已记录的会话轨迹索引
- `POST /skydiving/v1/route-task` — 模型路由决策 API

## Windows 支持与安装指南

OpenAI 已于 **2026-12-18** 在 **Windows 版 ChatGPT 桌面应用**上线 Skydive（如同时安装了 `ChatGPT` 与 `ChatGPT Classic`，请打开新版 `ChatGPT`）。Skydiving 现通过 `src/skydiving/platform_ops.py` 提供 **macOS / Windows / Linux** 跨平台 OS 适配层，保持核心原则不变：**零修改官方桌面客户端 + 提供商无关可插拔后端**。

### Windows 关键能力（默认 Dry-Run 安全模式）

- **事务化 `hosts` 管理**：自动解析 `%SystemRoot%\System32\drivers\etc\hosts`，保留 **UTF-8 BOM** 与 **CRLF** 换行符，写入前清除只读属性、生成 SHA-256 快照与 `route_journal.json`，支持 `plan` / `apply` / `recover` / 精确回滚。
- **网络与证书命令计划**：自动生成 `ipconfig /flushdns`、`netsh interface portproxy`、`netsh advfirewall` 与 `certutil`（支持 `-user Root` 当前用户免提权与 `machine` 系统级选项）的 Apply / Rollback 命令计划，**绝不静默执行提权改动**。
- **跨平台诊断**：`skydiving doctor --platform win32` 检测管理员权限、`hosts` 读写状态、`%LOCALAPPDATA%\Skydiving` 目录、`ipconfig` / `netsh` / `certutil` 可用性及 ChatGPT 桌面应用安装提示。

### Windows PowerShell 脚本

```powershell
# 1. 环境诊断（只读）
.\scripts\doctor_windows.ps1

# 2. 预览安装计划（默认 dry-run，不修改系统文件）
.\scripts\install_windows.ps1

# 3. 仅初始化本地目录（%LOCALAPPDATA%\Skydiving\state|logs|certs）
.\scripts\install_windows.ps1 -Apply

# 4. 预览 / 执行回滚（仅还原 hosts 快照并提示清理命令）
.\scripts\uninstall_windows.ps1
.\scripts\uninstall_windows.ps1 -Apply
```

> 常见排查：修改 `hosts`、`netsh portproxy/firewall` 及系统级 `certutil -addstore Root` 需在**管理员 PowerShell** 中运行；仅使用当前用户证书信任（`-CaScope user`）无需管理员权限。

## 验证范围：已通过自动化验证 vs 需实机验证

- **已在 Linux（Memoh / Debian 13, Python 3.13.5）验证**：
  - 提供商无关配置加载、环境变量覆盖与可选双模型路由校验
  - 多提供商请求 payload 构造（OpenAI 兼容、Gemini Interactions API、Ollama）
  - 全局敏感信息脱敏与 Schema v2 JSONL 轨迹记录及过期清理
  - macOS / Linux 事务化路由 `plan` / `apply` / 幂等重入 / 崩溃恢复 `recover` / SHA-256 精确 `rollback`
  - **Windows 模拟测试**：`SystemRoot`/`LOCALAPPDATA`/`APPDATA` 路径解析、UTF-8 BOM 与 CRLF 保留、只读属性处理、`ipconfig`/`netsh`/`certutil` 命令计划生成、模拟 `win32` `doctor` 诊断与 PowerShell 脚本结构校验
  - 本地 HTTP 服务端点与 `skydiving doctor`
- **仍需真实 macOS / Windows + 官方 ChatGPT / Skydive 桌面应用实机验证**：
  - macOS：`pfctl` 内核规则加载与卸载、Keychain Root CA 信任、真实 `Skydive.app` 流量拦截与音视频流
  - Windows：UAC 提权执行、真实 `ChatGPT.exe` / Skydive 流量拦截、Windows Defender/SmartScreen 行为、真实 `certutil`/`netsh` 执行与 WebRTC/音频联动

## License

[MIT](LICENSE)
