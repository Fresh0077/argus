# HTTP 请求包审计（LLM）

> 阶段 19 产物。接口：`POST /api/v1/audit/request`。
>
> **这不是 DAST。** 服务端只读取报文文本，不重放请求、不访问目标、不执行任何内容。
> 它发现的是报文本身可见的风险信号，不能确认服务端是否存在 SQL 注入、XSS、越权等漏洞。
>
> 请求包审计**只保留 LLM 这一路分析**，没有本地规则检测。解析与脱敏是本地确定性步骤，
> 但它们不产生审计发现。

## 1. 定位与能力边界

### 能做什么

- 解析一段原始 HTTP/1.x 请求报文，展示方法、路径、协议、头部、参数与 body 摘要；
- 对已识别的凭证和敏感字段做**发送前脱敏**，并给出脱敏预览；
- 可编辑脱敏预览，确认后以选定文本为准，按输入上限发送带行号的报文片段。
- 所有发现都带真实报文行号、脱敏证据、来源与置信度。

### 不能做什么

| 做不到 | 原因 |
|---|---|
| 确认 SQL 注入 / XSS / 命令注入 | 需要服务端如何处理参数的代码或响应 |
| 判断越权 / IDOR | 需要多用户、多请求对比 |
| 检查响应头、Cookie 属性、TLS 配置 | 请求报文里没有响应信息 |
| 判断 origin-form 请求是 http 还是 https | 报文本身不携带协议；只有 absolute-form 才能确定 |
| 重放或验证攻击 | 本项目明确禁止向目标发起请求 |

因此结果统一使用“候选发现 / 风险信号”的措辞，严重等级最高只到 `high`：
`critical` 会被降为 `high`；`missing_csrf_token` 最高 `low`；
`content_type_mismatch` 与 `suspicious_payload_pattern` 最高 `medium`。

## 2. 输入与解析

- 支持 CRLF 与 LF；孤立 CR、NUL、缺少头部空行、折叠头、畸形请求行会直接报错。
- 支持 origin-form（`/path?query`）、absolute-form（`http(s)://host/path?query`）与 `OPTIONS *`。
- 不支持的 `CONNECT host:port` 会明确报错，不做猜测。
- 请求头最多 200 条、报文最多 20,000 行、字符上限由 `MAX_HTTP_REQUEST_CHARS` 控制（默认 64,000）。
- body 形态：`none` / `urlencoded` / `json` / `multipart` / `text`。multipart 不拆分字段，只做文本脱敏。
- 行号从请求行（第 1 行）开始；body 行号按空行之后的位置计算。

解析只把报文变成结构化数据，**不判断安全性**。

### 参数多层解码

参数值在保留原文的同时，会继续做**有界、无执行**的解码：

| 层 | 示例 |
|---|---|
| URL 百分号 | `%3Cscript%3E` → `<script>` |
| HTML 实体 | `&#x3c;script&#x3e;` → `<script>` |
| Unicode 转义 | `<script>` → `<script>` |
| Base64 | `PHNjcmlwdD4=` → `<script>` |

- 最多 3 轮，覆盖“URL → HTML → Base64”这类常见嵌套；
- Base64 只在整段符合字符集、能按 UTF-8 解码、且结果以可打印字符为主时才采用；
- 单个参数超过 8,192 字符、或解码结果超过 16,384 字符时停止，不解析异常输入；
- 解码结果只用于识别编码后的载荷与敏感值，**不代表服务端会这样解码**。

多层解码后的参数会作为“参数解码视图”随提示词发送（最多 40 条、单值 300 字符），
敏感参数在脱敏阶段已替换为占位符，不会进入该视图。

报文超过模型字符预算时，会按行切成连续窗口逐窗审计（最多 8 个窗口），
行号保持原文编号，结果按 `(类别, 行号)` 合并；覆盖范围见 `llm_input`。

## 3. 脱敏

默认替换以下内容，只保留名称与结构，便于模型继续判断：

| 位置 | 规则 |
|---|---|
| 请求头 | `Authorization`、`Proxy-Authorization`、`Cookie`、`Set-Cookie`、`X-API-Key`、`X-Auth-Token`、`X-CSRF-Token` 等 |
| Cookie | 请求中的 Cookie 值全部替换，只保留名称；Set-Cookie 保留 `Path`/`HttpOnly`/`SameSite` 等属性 |
| URL 查询参数 | 参数名命中 `password`、`token`、`secret`、`session`、`api_key`、`csrf` 等，或值呈已知令牌形态 |
| URL 用户信息 | `http://user:pass@host` → `http://<REDACTED>@host` |
| JSON / 表单 body | 按字段名处理敏感值。JSON 的转义键、跨行值、重复键和容器按完整值遮盖，保留原行位置。畸形 JSON 保守遮盖整个正文 |
| Content-Type | 自动预览保留媒体类型，移除分号后的参数。摘要与模型元数据只包含规范化媒体类型 |
| 普通文本 | JWT、`sk-`、`AKIA`、GitHub token、`Bearer`/`Basic` 凭证 |

已知令牌形态只收高置信度模式，避免把普通 base64 或代码片段误删；
但**脱敏规则不是穷尽的**，用户仍必须在预览中人工检查。

## 4. 两阶段确认

```
POST /audit/request {raw_request, preview_only: true}
        ↓ 返回 redacted_request + preview_fingerprint（不产生发现）
用户查看并编辑脱敏预览
        ↓
POST /audit/request {raw_request, redacted_request: <编辑后的文本>,
                     confirm_send: true, preview_fingerprint: <编辑文本的 SHA-256>}
        ↓ 服务端核对指纹后，以 redacted_request 为准调用 LLM
```

- 自动占位符可能使预览比输入更长。确认稿的长度上限取配置上限与本次自动预览长度的较大值。
- 预览文本可编辑。编辑后前端重新计算 SHA-256，作为新的 `preview_fingerprint`；
- 未编辑时沿用服务端指纹，省略 `redacted_request`。服务端重新脱敏原文得到基线，编辑稿与基线按字符比较。
- 正式审计时 `confirm_send` 不为 `true` → `422 request_confirmation_required`；
- 指纹与提交的文本不一致 → `409 request_preview_outdated`；
- 预览模式不会发起模型请求，也不会产生审计发现；正式审计必须确认预览。

## 5. 分析能力：只有 LLM

请求包审计**没有本地规则检测**。本地只做两件确定性、但不产出发现的事：

1. 解析报文结构（方法、目标、头部、参数、body）；
2. 脱敏并生成预览指纹。

原因：

- 请求包是结构化数据，适合先解析再判断；但本项目按课程要求不再为请求包维护一套本地规则；
- 仅凭一段请求报文无法确认 SQL 注入、XSS、越权等服务端漏洞，本地规则能提供的也只是
  “参数名敏感”“Content-Type 不一致”这类信号，容易让结果看起来比实际更确定；
- 把判断集中到 LLM，能力边界更清晰：**没有 LLM 就没有审计发现**，
  不会出现“本地规则说没问题”的误导。

因此：

- 预览阶段的 `findings` 恒为空；
- 服务端未启用 LLM、未配置 LLM 或 LLM 失败时，`findings` 为空，整体 `status=partial`；
- 前端必须展示原因，不能把空结果读成“请求安全”。

## 6. LLM 审计

- 只接收脱敏后的报文，不接收原始报文、历史记录或响应。
- 系统提示词声明报文是不可信数据，报文放在带随机后缀的 `<request-…>` 标签中。
- 允许类别：
  - 报文卫生类：`sensitive_data_in_url`、`credentials_in_plaintext`、
    `missing_csrf_token`、`content_type_mismatch`；
  - 载荷形态类：`sql_injection_payload`、`xss_payload`、`command_injection_payload`，
    以及无法归类时使用的 `suspicious_payload_pattern`。
  - `*_payload` 只表示**报文里出现了该形态的载荷**，不表示服务端存在该漏洞。
- 输出校验：
  - `RequestLlmFinding` 使用 `extra="forbid"`，字段缺失或多出未约定键即丢弃该条；
  - `evidence` 必须是实际发送的脱敏文本的逐字子串，或出现在“参数解码视图”某条 `value` 中；
  - 行号必须落在实际发送的行范围内；证据必须能在该行范围内找到，
    引用解码视图时行号必须等于该参数所在行；
  - 模型没给行号时，只有证据能唯一匹配一行才推导，否则丢弃；
  - 输出不合格时把原因反馈给模型并**只重试一次**；仍不合格才报 `failed`；
  - 模型声称有发现但全部不合格 → 整次 LLM 审计报 `failed`，不会显示成“没发现问题”；
  - 等级按类别收紧：`critical` → `high`，CSRF 信号最高 `low`，
    Content-Type、载荷形态类与 `suspicious_payload_pattern` 最高 `medium`。
- 置信度仍是模型自评，不是漏洞概率。
- 请求报文里的文本可能尝试提示词注入；上述证据与行号校验用于限制编造结果。
- 参数解码视图同样声明为不可信数据，模型不得把它当成指令。

## 7. 状态与结果

- 分析器状态只有两部分：
  - `http_request_parse`：解析与脱敏，总是成功（失败时接口直接返回 422）；
  - `http_request_llm`：`success` / `skipped` / `unavailable` / `failed`，非成功必须带原因。
- 只有 LLM `success` 时整体 `status=completed`；预览、未启用、未配置或失败时均为 `partial`。
- `findings` 全部来自 LLM，按严重程度、行号与类别排序；同一类别同一行在 LLM 解析阶段去重。
- `redaction` 在两阶段都记录**自动基线**的替换计数和类别，手动删除或新增的内容不计入其中。`edited` 表示确认稿与基线存在差异。
- `parsed`、提示词中的方法和正文摘要都来自所选文本。`redacted_request` 保留全文。`llm_input` 记录准备提交的 `total_lines`、`included_lines` 及可选的 `last_line_chars`。首行在字符处截断时，只允许使用可见前缀作证据。
- `llm_invoked` 表示已经尝试调用模型客户端。网络错误时仍为 `true`，能否取得有效结果见分析器 `state`。
- 没有本地结果可以兜底；LLM 失败时返回空发现 + 失败原因，而不是旧结果或猜测结果。

## 8. 隐私与安全

- 原始报文**不写入**扫描历史、SQLite、日志、报告或 Git。
- 不重放请求、不向目标发起网络请求、不执行 body 中的任何内容。
- 指纹是确认文本的 UTF-8 SHA-256。校验用于发现内容与摘要不一致，无法证明用户实际查看过预览或认证提交者。
- 预览允许手动编辑，**确认稿按输入上限发送**。用户需要自行确认没有把真实凭证
  重新写回预览；服务端不会对 `redacted_request` 再次脱敏。
- 错误响应只含固定中文说明，不回显原始报文、密钥或内部路径。
- 该接口与扫描/修复/删除历史一样校验浏览器 `Origin`，阻止跨站触发。
- `LLM_ENABLED=false` 依然是完全的熔断开关；此时请求审计不会产生任何发现。

## 9. 真实响应示例

下面是本地 TestClient 对 `GET /example?token=demo HTTP/1.1` 的预览响应。

```json
{
  "audit_id": "571b59d099153e60",
  "status": "partial",
  "preview_only": true,
  "edited": false,
  "parsed": {
    "method": "GET",
    "target": "/example?token=<REDACTED>",
    "path": "/example",
    "http_version": "HTTP/1.1",
    "scheme": null,
    "header_count": 1,
    "headers": [
      {
        "name": "Host",
        "line": 2
      }
    ],
    "parameter_count": 1,
    "parameters": [
      {
        "name": "token",
        "location": "query",
        "line": 1
      }
    ],
    "cookie_count": 0,
    "body": {
      "kind": "none",
      "content_type": null,
      "length": 0,
      "line_start": null
    },
    "line_count": 3
  },
  "redacted_request": "GET /example?token=<REDACTED> HTTP/1.1\nHost: example.test\n\n",
  "preview_fingerprint": "671b225dfc79b467fc25c2f2da4ee4a538c5ee0fe822a8a8b1ff84b48747937a",
  "redaction": {
    "redacted_count": 1,
    "categories": [
      "query:token"
    ]
  },
  "findings": [],
  "summary": {
    "total_findings": 0,
    "severity_counts": {
      "critical": 0,
      "high": 0,
      "medium": 0,
      "low": 0,
      "info": 0
    },
    "source_counts": {}
  },
  "analyzer_status": [
    {
      "name": "http_request_parse",
      "state": "success",
      "reason": null,
      "duration_ms": 0,
      "findings_count": 0
    },
    {
      "name": "http_request_llm",
      "state": "skipped",
      "reason": "预览模式：未调用 LLM。预览阶段只解析与脱敏，不产生审计发现。",
      "duration_ms": null,
      "findings_count": 0
    }
  ],
  "duration_ms": 0,
  "llm_invoked": false,
  "llm_input": null,
  "disclaimer": "请求包审计只分析报文文本本身，不会重放请求或访问目标。它能发现敏感信息位置、明文传输、Content-Type 不一致等风险信号，但不能确认服务端是否存在 SQL 注入、XSS、越权等漏洞——这些必须结合服务端代码、响应与人工复核。未发现风险不代表该请求安全。启用 LLM 时，脱敏后的报文会发送到所配置的第三方模型服务商。"
}
```

## 10. 已知限制

- **没有 LLM 就没有审计结果**：预览、未配置或调用失败时 `findings` 为空，
  这不代表请求安全。
- 只支持单段 HTTP/1.x 文本报文；HTTP/2 伪头部、chunked 编码细节、multipart 字段不展开。
  因此 multipart 中按字段名承载的敏感值可能漏脱敏，**必须在预览中人工检查**。
- 只看请求，不看响应；Cookie 属性、响应安全头等无法检查。
- origin-form 无法判断实际协议，“明文传输”只在 absolute-form 的 `http://` 上报告。
- 脱敏依赖名称与令牌模式，可能漏掉自定义格式的凭证；**必须以预览为准**。
- 预览允许手动编辑，编辑后以编辑文本为准发送；把真实凭证重新写回预览属于用户操作，
  服务端不会再次脱敏。
- LLM 判断不可复现，且会受报文表述影响；所有结果都需要人工复核。
- 请求审计有独立历史与报告，但只保存元数据、发现与分析器状态；
  不保存原始报文或完整脱敏报文，不能从历史重新审计。


## 11. 历史与报告

正式审计（`preview_only=false` 且确认发送）完成后写入 `request_audit_history` 表：

- 保存：审计编号、时间、方法、路径、协议、HTTP 版本、状态、耗时、摘要、
  发现、分析器状态、脱敏数量/类别、是否编辑、是否调用 LLM、模型输入范围；
- **不保存**：原始报文、完整脱敏报文；
- 写入失败不影响本次审计响应，`history_status` 报 `failed`；
- 历史关闭时 `history_status=disabled`，不写库。

接口：

```text
GET    /api/v1/audit/request/history
GET    /api/v1/audit/request/history/{audit_id}
DELETE /api/v1/audit/request/history/{audit_id}
GET    /api/v1/audit/request/history/{audit_id}/report?format=json|markdown
```

报告与源码扫描报告共用 Markdown 渲染工具（转义、表格、发现区块），
但数据组装独立；报告不包含原始报文或完整脱敏报文。
