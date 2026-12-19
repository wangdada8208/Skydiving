# Skydiving

**面向未修改官方 `Skydive.app` 的双模型、多提供商桥接层与事务化路由管理工具。**

> 核心原则：**零二进制补丁（Zero Binary Patching）**，保留官方 `Skydive.app` 外壳不变，通过干净的代理/控制层替换后端 AI 模型与路由生命周期管理。  
> 独立 MIT 开源项目，参考并改进了 [`OpenGCUA/SkyBridge`](https://github.com/OpenGCUA/SkyBridge) 的架构痛点。

## 默认双模型架构（Primary + Secondary）

Skydiving 默认启用 **主模型 + 副模型** 协同路由，并支持通过配置或环境变量自由切换提供商：

| 角色 | 默认提供商 | 默认官方模型 ID | 默认 `thinking_level` | 可选档位 | 职责 |
| --- | --- | --- | --- | --- | --- |
| **Primary（主模型）** | `gemini` | `gemini-4-neon` | `high` | `low` / `medium` / `high` / `xhigh`（拒绝 `minimal`） | 高层规划、复杂推理、UI/屏幕策略、错误恢复与调试 |
| **Secondary（副模型）** | `gemini` | `gemini-helium` | `medium` | `minimal` / `low` / `medium` / `high` / `xhigh` | 快速动作执行、代码/文本编辑、常规工具调用、并行子任务 |

当副模型遇到错误、置信度低于阈值（默认 `0.65`）或重试超过 `max_secondary_retries`（默认 `1`）时，路由器会自动升级（escalate）至主模型。

> 已按 Google AI Studio / Google Cloud 官方文档校验：
> - `gemini-4-neon` 与 `gemini-helium` 均使用 1M 统一上下文窗口（`1,048,576` tokens），默认同步输出上限 `65,536` tokens。
> - 请求构建器会自动过滤旧版 `thinking_budget`、`temperature`、`top_p`、`top_k` 等不兼容字段，并拦截 `gemini-4-neon` 上的 `minimal` 配置，避免 HTTP 400。

## 相对 `OpenGCUA/SkyBridge` 的主要改进

1. **双模型路由替代硬编码单链路**：SkyBridge 的示例服务将 `Qwen3.8-Omni` + `DeepSeek-V4.1-Flash` 硬编码且校验死锁为 `OMNI_VOICE="Tina"`；Skydiving 通过统一 TOML 配置与 `DualModelRouter` 原生支持主/副模型分工与升级。
2. **多提供商插拔适配器**：内置 `gemini`、`openai`、`deepseek`、`qwen`（DashScope）、`kimi`（Moonshot）、`ollama` 本地模型配置模板，切换模型无需改动代码。
3. **事务化路由与崩溃恢复（`routes.py`）**：取代脆弱的 `sed -i.bak` 清理逻辑，写入前先做 **SHA-256 原始快照** 与追加式 `route_journal.json`，支持 `plan` / `apply --dry-run` / `rollback` / `recover` 原子替换与精确回滚。
4. **全局敏感信息脱敏（`redaction.py`）**：修复 SkyBridge 仅替换首个 `Bearer ` 的局限，全局正则覆盖多段 `Bearer` / `Basic`、`AIza...`、`sk-...`、`ghp_...`、`github_pat_...`、`xox...` 及嵌套 JSON 敏感字段。
5. **统一诊断与健康检查（`skydiving doctor`）**：一键输出环境、Python 版本、双模型 `thinking_level` 合规性、API Key 配置状态（绝不明文回显）、路由日志状态与非 macOS 提示。
6. **零编译门槛的跨平台核心**：纯 Python 3.11+ 标准库核心，无需 Cargo/Xcode 即可在 Linux 工作站开发、调试与运行单元测试。

## 快速开始

```bash
export PYTHONPATH=src

# 1. 校验配置与双模型 thinking_level 规则
python3 -m skydiving --config config/skydiving.example.toml config validate

# 2. 运行环境诊断
python3 -m skydiving --config config/skydiving.example.toml doctor

# 3. 预览双模型路由决策
python3 -m skydiving --config config/skydiving.example.toml route-task planning
python3 -m skydiving --config config/skydiving.example.toml route-task code_edit
python3 -m skydiving --config config/skydiving.example.toml route-task tool_call --previous-error "timeout"

# 4. 预览事务化路由计划（默认 dry-run，不修改系统文件）
python3 -m skydiving --config config/skydiving.example.toml routes plan

# 5. 启动本地 HTTP 控制与健康检查服务
python3 -m skydiving --config config/skydiving.example.toml serve --host 127.0.0.1 --port 8765

# 6. 运行全部单元测试
python3 -m unittest discover -s tests -v
```

### 通过环境变量覆盖模型或提供商

```bash
export SKYDIVING_PRIMARY_PROVIDER=openai
export SKYDIVING_PRIMARY_MODEL=gpt-4.1
export SKYDIVING_SECONDARY_PROVIDER=ollama
export SKYDIVING_SECONDARY_MODEL=qwen2.5vl:7b
```

## HTTP 接口

- `GET /healthz` — 存活探针与当前双模型摘要
- `GET /readyz` — 就绪探针与配置告警
- `GET /skydiving/v1/config` — 脱敏后的生效配置
- `GET /skydiving/v1/diagnostics` — 同 `skydiving doctor`
- `GET /skydiving/v1/trajectories` — 已记录的会话轨迹索引
- `POST /skydiving/v1/route-task` — 双模型路由决策 API

## 已在 Linux 验证 vs 仍需 macOS 实机验证

- **已在 Linux（Memoh / Debian 13, Python 3.13.5）验证**：
  - 配置加载、环境变量覆盖、双模型 `thinking_level` 规则校验（含 `gemini-4-neon` 拒绝 `minimal`/`thinking_budget`）
  - 主/副模型任务分类、错误升级、低置信度升级与提供商热切换
  - 多提供商请求 payload 构造（Gemini Interactions API、OpenAI 兼容接口、Ollama）
  - 全局敏感信息脱敏与 Schema v2 JSONL 轨迹记录及过期清理
  - 事务化路由 `plan` / `apply` / 幂等重入 / 模拟崩溃 `recover` / SHA-256 精确 `rollback`
  - 本地 HTTP 服务端点与 `skydiving doctor`
- **仍需 macOS + 官方 `Skydive.app` 实机验证**：
  - macOS `pfctl` 内核规则加载与卸载
  - macOS Keychain 本地 Root CA 信任与吊销
  - 真实 `Skydive.app` 的 Split-TLS / SOCKS5 拦截与 WebRTC 音视频流联动

## License

[MIT](LICENSE)
