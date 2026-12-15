# prajnaeye-scanner

AI 驱动的授权 Web 安全扫描器，用 Go 编写，零第三方依赖，只使用标准库。基于 LLM Agent 架构（支持 OpenAI 兼容端点与 Anthropic），对**已授权**目标执行从侦察到漏洞验证的完整扫描，输出带证据链的中文报告。

[comment]: <> (![PrajnaEye 项目展示]&#40;docs/images/prajnaeye.png&#41;)

> 仅对已获得明确测试许可的系统使用。`--scope` 是唯一授权边界，模型无法越界。

## 核心能力

| 能力 | 说明 |
|---|---|
| 授权范围守卫 | `--scope` 声明授权边界，URL 解析与实际拨号两层校验，防 DNS rebinding，重定向逐跳重验 |
| 两档扫描强度 | `recon`（默认，只读 GET/HEAD/OPTIONS，禁用 bash）/ `active`（无害 payload，高危操作需审批） |
| 录制即证据 | 所有请求经录制级 `http_request` 发出并全量记录到 `traffic.jsonl`（敏感头脱敏） |
| 证据链 finding | 每个发现必须引用真实存在的 `traffic_id`，报告可回放复现，拒绝捏造 |
| 审批门 | active 档命中危险模式时暂停等待确认；无终端或 `--yes` 时默认拒绝（fail-closed） |
| 扫描对比 | `--diff` 对比上次扫描，报告新增（🆕）/ 已修复（✅）/ 未变化 |
| Webhook 通知 | 扫描完成 POST JSON 摘要，可接钉钉/飞书/Slack |
| 认证扫描 | `-header` 注入认证头（自动脱敏、不入提示词），目标下发的会话 Cookie 自动维持 |
| 内置安全技能 | web-recon、api-recon、sqli-detection、xss-detection、finding-evidence、active-scan-safety |

## 快速开始

```bash
make build          # 编译到 ./prajnaeye
# 或: go build -o prajnaeye ./cmd/prajnaeye

# 配置模型（OpenAI / DeepSeek / Qwen / Ollama / vLLM / OpenRouter 等兼容端点，或 Anthropic）
export OPENAI_API_KEY=sk-...
# export ANTHROPIC_API_KEY=sk-ant-...  → ./prajnaeye scan --provider anthropic ...

# 本地靶机演示（examples/scan-target 是一个故意脆弱的本地服务）
go run ./examples/scan-target &
./prajnaeye scan --target http://127.0.0.1:8080 --tier active
```

## 安全扫描模式（prajnaeye scan）

```bash
# 只读侦察（默认）：GET/HEAD/OPTIONS
./prajnaeye scan --target https://example.com

# 主动测试：无害 payload（反射探针、SQL 报错/差分），禁破坏性操作
./prajnaeye scan --target https://example.com --tier active

# 显式授权范围 + 指定产物目录
./prajnaeye scan --target example.com --scope "example.com, *.example.com" --out ./scan-results

# 带认证：默认头（每个请求自动携带，值不入日志/提示词）+ Cookie 会话自动维持
./prajnaeye scan --target https://example.com --tier active \
  -header 'Authorization: Bearer eyJhbGc...' \
  -header 'X-Api-Key: ops-key'

# 对比上次扫描（新增/已修复/未变化），完成时 webhook 通知
./prajnaeye scan --target https://example.com --diff .prajnaeye/scans/scan-20260101-120000-ab12 \
  --webhook https://hooks.example.com/scan
```

### 工作原理

1. **范围守卫**：`--scope` 声明授权边界（`example.com`、`*.example.com`、`10.0.0.0/8`、`127.0.0.1:8080`）。所有 HTTP 请求在 URL 解析和实际拨号两层校验（解析后逐 IP 验证并钉住同一 IP，防 DNS rebinding）；重定向逐跳重新校验。云元数据地址、环回、私网默认全部拒绝——除非显式写进 scope。
2. **录制即证据**：每个请求经 `http_request` 工具发出，限速（默认每主机 500ms + 抖动，429/503 指数退避），全量记录到 `traffic.jsonl`（敏感头脱敏；`-header` 传入的认证头同样自动脱敏，且其值不进入提示词）。
3. **认证扫描**：`-header 'Name: value'`（可重复）注入默认认证头；目标下发的会话 Cookie 自动跨请求维持（登录后扫描鉴权页面）。
4. **证据链 finding**：`report_finding` 必须引用真实存在的 `traffic_id`，捏造 ID 直接拒绝。报告中的每个发现都可以回放复现。
5. **技能驱动**：内置 6 个技能约束扫描行为与判定标准——`web-recon`、`api-recon`、`xss-detection`、`sqli-detection`、`finding-evidence`（severity 分级与证据规则）、`active-scan-safety`（active 边界：禁破坏性 payload、禁爆破、禁数据外传）。
6. **产物**：`.prajnaeye/scans/scan-<id>/` 下的 `report.md`（中文报告）、`report.json`、`findings.json`、`traffic.jsonl`、`session.json`。

### tier 说明

| Tier | 允许 | Bash |
|---|---|---|
| `recon`（默认） | GET/HEAD/OPTIONS，只读发现 | 不注册 |
| `active` | 全部方法 + 无害 payload（反射探针、报错/差分 SQLi） | 可选（`scanner.active_tier_bash`，默认开，禁用出网命令，工作目录锁进扫描目录） |

配置节 `scanner`：`rate_limit_ms`（默认 500）、`request_timeout_seconds`（默认 20）、`max_retries`（默认 2）、`active_tier_bash`（默认 true）、`approval_gate`（默认 true）、`webhook_url`。

### 扫描对比与通知

- **`--diff <旧扫描目录>`**：按 title+asset 对比两次扫描的 findings，报告新增（🆕）/已修复（✅）/未变化，写入报告「与上次扫描对比」段落。
- **审批门**（active tier，默认开启）：请求命中危险模式（数据库写关键字、破坏性语句、命令执行链、路径穿越写、模板注入、云元数据 SSRF 探测）时暂停等待终端确认（yes/no）；无交互终端或 `--yes` 时**默认拒绝**（fail-closed）。误报率已调优：无害差分探针（`AND 1=1`）、标记字符串（`pzqx9k`）不触发。
- **`--webhook URL`**：扫描完成时 POST JSON 摘要（目标/tier/发现数/critical+high 计数/--diff 的新增项），可接钉钉/飞书/Slack 网关。通知失败只打警告，不影响扫描结果。

安全提示：LLM 的 provider 端点流量不经过 `http_request`，不要把 provider 域名写进 scope。

## 模型配置

配置按以下顺序查找，命中第一个即停止：

1. `--config` 指定路径
2. `./prajnaeye.json`
3. `./.prajnaeye/config.json`
4. `~/Library/Application Support/prajnaeye/config.json`（macOS）
5. `~/.prajnaeye/config.json`

环境变量：`PRAJNAEYE_API_KEY`、`PRAJNAEYE_MODEL`、`PRAJNAEYE_BASE_URL`、`PRAJNAEYE_PROVIDER`，以及各厂商标准变量 `OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`DEEPSEEK_API_KEY`。

## 服务化部署（prajnaeye serve）

`prajnaeye serve --config /absolute/path/to/server.json` 在前台运行；由 launchd 或 systemd 托管，不需要在命令后加 `&`。服务默认监听 `127.0.0.1:8080`；需要外部访问时，在服务前部署终止 TLS 的 HTTPS 反向代理，不要直接暴露服务。停止服务时由 supervisor 发送 SIGTERM，以便进程优雅退出。

启动前可用 `prajnaeye serve check --config /absolute/path/to/server.json` 校验配置，运行后可用 `prajnaeye serve status --config /absolute/path/to/server.json` 查看状态。入站认证使用 `server.key_env` 指定的环境变量（默认 `PRAJNAEYE_SERVER_KEY`），与上游模型密钥分开管理。不要将密钥放进命令、模板、版本库或日志。

- macOS：参考 [`io.prajnaeye.serve.plist`](examples/supervisor/io.prajnaeye.serve.plist)，`launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/io.prajnaeye.serve.plist"`。
- Linux：参考 [`prajnaeye.service`](examples/supervisor/prajnaeye.service)，放入 `~/.config/systemd/user/` 后 `systemctl --user start prajnaeye.service`。

## 验证

```bash
go build ./... && go vet ./... && go test ./...
```

## 合规声明

本工具仅用于已获得书面授权的安全测试（渗透测试、漏洞评估、安全研究）。使用者需自行确保遵守当地法律法规及目标系统的使用政策。详见各内置安全技能中的行为边界约束。
