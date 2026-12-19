# Skydiving

**面向未修改官方 `Skydive.app` 的通用模型桥接/代理层与事务化路由管理工具。**

> 核心原则：**零二进制补丁（Zero Binary Patching）**——保留官方 `Skydive.app` 外壳不变，通过干净的代理/控制层替换后端 AI 模型，让你自由接入**任意自定义模型与提供商**（不绑定任何特定厂商或默认模型）。  
> 独立 MIT 开源项目，参考并改进了 [`OpenGCUA/SkyBridge`](https://github.com/OpenGCUA/SkyBridge) 的架构痛点。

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

## 已在 Linux 验证 vs 仍需 macOS 实机验证

- **已在 Linux 验证**：
  - 提供商无关配置加载、环境变量覆盖与可选双模型路由校验
  - 多提供商请求 payload 构造（OpenAI 兼容、Gemini Interactions API、Ollama）
  - 全局敏感信息脱敏与 Schema v2 JSONL 轨迹记录及过期清理
  - 事务化路由 `plan` / `apply` / 幂等重入 / 模拟崩溃 `recover` / SHA-256 精确 `rollback`
  - 本地 HTTP 服务端点与 `skydiving doctor`
- **仍需 macOS + 官方 `Skydive.app` 实机验证**：
  - macOS `pfctl` 内核规则加载与卸载
  - macOS Keychain 本地 Root CA 信任与吊销
  - 真实 `Skydive.app` 的 Split-TLS / SOCKS5 拦截与 WebRTC 音视频流联动

## License

[MIT](LICENSE)
