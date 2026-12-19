# Skydiving

**面向未修改官方 `Skydive.app` 的通用模型桥接/代理层与事务化路由管理工具。**

> 核心原则：**零二进制补丁（Zero Binary Patching）**——保留官方 `Skydive.app` 外壳不变，通过干净的代理/控制层替换后端 AI 模型，让你自由接入**任意自定义模型与提供商**（不绑定任何特定厂商或默认模型）。  
> 独立 MIT 开源项目，参考并改进了 [`OpenGCUA/SkyBridge`](https://github.com/OpenGCUA/SkyBridge) 的架构痛点。

## 控制面板与状态栏小工具（免手改 TOML / `.env`）

- **跨平台本地设置面板（推荐，零依赖）**：
  ```bash
  export PYTHONPATH=src
  python3 -m skydiving ui
  ```
  自动启动本地 `127.0.0.1` 服务并打开浏览器 `http://127.0.0.1:8765/ui`，可直接切换提供商、编辑 `base_url` / 主副模型、以密码框写入 API Key（仅存入本地 `.env`，POSIX 权限 `0600`，永不回显明文），并一键运行诊断或回滚 `hosts`。
- **Windows 系统托盘图标**：双击 `scripts\Start_Tray.cmd`（基于内置 PowerShell `NotifyIcon`，无需安装依赖）。
- **macOS 菜单栏图标**：双击 `scripts/Skydiving_Tray.command`（自动用系统自带 `swiftc` 编译 `scripts/skydiving_menubar.swift`；无 `swiftc` 时自动回退到浏览器控制面板）。

## 一键启动 / 停止（双击即用）

不想手动逐条配置证书、`hosts` 和启动命令？直接双击对应平台启动器，或运行一条命令：

- **macOS**：双击 `scripts/Start_Skydiving.command` 启动，双击 `scripts/Stop_Skydiving.command` 停止并自动回滚
- **Windows**：双击 `scripts\Start_Skydiving.cmd` 启动，双击 `scripts\Stop_Skydiving.cmd` 停止并自动回滚
- **命令行**：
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
| `gemini` | `gemini_interactions` | `https://generativelanguage.googleapis.com/v1beta` | `GEMINI_API_KEY` | Gemini Interactions API |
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

## HTTP 接口

- `GET /healthz` — 存活探针与当前模型摘要
- `GET /readyz` — 就绪探针与配置告警
- `GET /skydiving/v1/config` — 脱敏后的生效配置
- `GET /skydiving/v1/diagnostics` — 同 `skydiving doctor`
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
