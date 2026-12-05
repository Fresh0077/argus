# ARGUS 架构说明

> 本文描述**当前代码**的模块职责、数据流与边界。与旧版文档冲突时以代码为准。

## 1. 总体结构

```text
┌─────────────────────────── 浏览器 ───────────────────────────┐
│ React + TypeScript + Vite                                    │
│  ScanPage ──┬─ CodeInputPanel / ResultsPanel（按需加载）      │
│             └─ RequestAuditPage（按需加载）                   │
│  服务层：services/apiClient.ts（唯一发起请求的地方）          │
└───────────────────────────┬──────────────────────────────────┘
                            │ HTTP /api/v1（JSON、multipart）
┌───────────────────────────▼──────────────────────────────────┐
│ FastAPI（backend/app）                                       │
│  api/routes → services → analyzers → llm client              │
│  core：配置、错误、上传限制、Origin/Host 校验                │
│  schemas：Pydantic 契约（唯一来源）                          │
│  SQLite：扫描历史（不含源代码）                              │
└───────────────────────────┬──────────────────────────────────┘
                            │ 仅 LLM 模块出网
                     OpenAI-compatible /chat/completions
```

## 2. 后端分层

| 目录 | 职责 | 不做什么 |
|---|---|---|
| `app/api/routes/` | 解析请求、调用服务、组装错误 | 不写业务逻辑 |
| `app/services/` | 编排扫描、请求审计、历史、报告 | 不直接返回 HTTP 异常（业务错误交给路由） |
| `app/analyzers/` | 语言识别、特征提取、LLM 分析、修复、请求解析/脱敏/解码 | 不依赖 FastAPI；不执行被检测代码 |
| `app/llm/` | 唯一的出网客户端：超时、重试、响应上限 | 业务代码不直接调用 httpx |
| `app/schemas/` | 请求/响应/错误契约 | 不做 I/O |
| `app/core/` | 配置、错误处理、上传校验、来源与 Host 校验 | 不含分析逻辑 |

### 2.1 路由

| 路由 | 作用 |
|---|---|
| `GET /api/v1/health` | 健康检查；只表示 Web 服务可用 |
| `POST /api/v1/scan` | JSON 源码扫描 |
| `POST /api/v1/scan/upload` | 单文件上传扫描 |
| `GET /api/v1/history` | 历史列表（仅元数据） |
| `GET /api/v1/history/{id}` | 历史详情（发现与分析器状态） |
| `DELETE /api/v1/history/{id}` | 删除历史 |
| `GET /api/v1/history/{id}/report` | 导出 JSON / Markdown 报告 |
| `POST /api/v1/repair` | 为一条发现生成候选补丁 |
| `POST /api/v1/audit/request` | HTTP 请求包审计 |
| `GET /api/v1/audit/request/history` | 请求审计历史列表 |
| `GET /api/v1/audit/request/history/{id}` | 请求审计历史详情 |
| `DELETE /api/v1/audit/request/history/{id}` | 删除请求审计历史 |
| `GET /api/v1/audit/request/history/{id}/report` | 导出请求审计报告 |

## 3. 源码扫描数据流

```text
粘贴文本 / 上传文件
  → 输入校验（大小、字符上限、扩展名、编码、控制字符、文件名）
  → extract_features：语言识别 + 统计 + 结构（只作上下文）
  → plan_chunk_starts：按字符预算切分窗口（最多 8 块）
  → 逐块 detect_llm_findings：
       构造带行号提示词 → 调用模型 → 严格解析
       → 输出不合格时带错误反馈重试一次
  → 合并去重（类别 + 行号）→ 排序
  → 保存历史（可用时）→ ScanResponse
```

关键点：

- 特征提取**不判定安全性**；发现只来自 LLM。
- 分块保留原文行号；证据只能来自该块实际发送的行。
- `llm_input` 返回本次模型实际覆盖的行范围。
- 任一块失败时整次 LLM 报 `failed`，不把部分结果当成完整结果。
- `analyzer_status` 逐项报告语言识别、特征提取、LLM 的状态与原因。

## 4. HTTP 请求包审计数据流

```text
原始报文
  → parse_http_request：请求行、头部、Query、Cookie、Body；保留真实行号
  → 参数多层解码（URL / HTML 实体 / Unicode / Base64，最多 3 轮）
  → redact_http_request：敏感头部、参数、令牌脱敏；生成 SHA-256 指纹
  → 预览响应：解析摘要 + 脱敏全文 + 指纹（不调用 LLM）
  → 用户确认：confirm_send + preview_fingerprint（可附编辑稿）
  → 校验指纹（不一致 → 409）
  → 按字符预算分窗（最多 8 个窗口）
  → 逐窗调用 LLM：带行号报文 + 参数解码视图
  → 证据/行号校验 → 合并去重 → 返回发现
  → 写入请求审计历史（只存元数据与发现）→ 返回 history_status
```

关键点：

- 不重放请求、不访问目标、不分析响应。
- 原始报文不写入历史、数据库、日志或报告。
- 编辑稿以用户提交的 `redacted_request` 为准，但仍需指纹一致。
- 输出不合格时重试一次；仍失败报 `failed`。

## 5. 修复建议

```text
Finding + 源码/报文 + 语言
  → build_repair_context：目标行 ±10 行，受字符上限约束
  → 提示词要求只替换目标行
  → 模型输出严格校验（字段、空代码、未修改、行号前缀）
  → 输出不合格时重试一次
  → 服务端计算统一 diff
  → 返回 RepairSuggestion（只读，不写文件、不执行）
```

## 6. 历史与报告

- SQLite（WAL、连接即用即关、schema_version=2）保存两张表：
  - `scan_history`：扫描 ID、时间、文件名、语言、状态、摘要、发现、分析器状态；
  - `request_audit_history`：审计 ID、时间、方法、路径、状态、脱敏统计、发现、分析器状态。
- 两张表都**不保存源码/报文正文**。
- 写入前对发现文字做凭据遮挡；旧记录读取时也会过滤。
- 报告只从历史生成；JSON / Markdown 两种格式；文件名由服务端生成。
- 请求包审计有独立历史与报告，但不保存原始报文或完整脱敏报文。

## 7. 前端结构

| 位置 | 职责 |
|---|---|
| `pages/ScanPage.tsx` | 工作区切换（源码扫描 / 请求审计）、扫描请求与结果状态 |
| `pages/RequestAuditPage.tsx` | 请求审计两阶段流程 |
| `components/CodeInputPanel` | 粘贴/上传、语言选择、开始扫描 |
| `components/ResultsPanel` → `ScanResultView` | 概览、代码特征、候选发现、报告导出（按需加载） |
| `components/RequestAuditPanel` / `RequestAuditResultPanel` | 报文输入、预览、确认、结果 |
| `components/FindingExplorer` / `FindingDetail` | 筛选、列表、详情、证据、补丁入口 |
| `components/HistoryDrawer` | 历史列表与详情（按需加载） |
| `services/apiClient.ts` | 唯一发起请求的地方；统一错误结构 |

所有展示数据都来自后端响应，不存在前端伪造的扫描结果。

## 8. 配置与安全边界

- 配置集中在 `backend/app/core/config.py`，来源为环境变量或项目根 `.env`。
- LLM 只有一个总开关 `LLM_ENABLED`；请求体没有分析器开关。
- 公网 `LLM_BASE_URL` 必须使用 https；http 只允许本机/私有地址。
- 服务默认只监听 `127.0.0.1`，并校验 `Host`（`TRUSTED_HOSTS`）与写操作 `Origin`。
- 上传在读取过程中限制单文件与整个 multipart 的字节数；超限立即中止。
- 不执行、不编译、不导入被检测代码；不重放 HTTP 请求。

## 9. 部署形态

```text
本机浏览器 ── localhost:5173（Vite 开发服务器）
                 └─ 代理 → 127.0.0.1:8000（FastAPI）
```

生产/演示也可先 `npm run build`，由任意静态服务器提供 `dist/`，后端单独运行。
当前没有身份认证、速率限制与全量请求体上限；若要暴露到回环地址之外，
必须在反向代理层补认证、限流、TLS 与请求体限制。详见 `docs/limitations.md`。