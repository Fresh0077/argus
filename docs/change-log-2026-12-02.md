# ARGUS 项目修改记录与说明

> 本文是 2026-12-02 的历史记录。样例数量、测试基线与功能状态随后已变化，
> 当前状态以 `README.md`、`docs/evaluation.md` 和 `docs/limitations.md` 为准。

**记录日期**　2026-12-02　　**修复基线**　`main` 分支的 `afeeba7`

相对修复前的 `afeeba7`，本轮共修改 68 个文件、新增 5 个文件，合计 **73 个修复相关文件**。其中后端 43 个、前端 21 个、专题文档 7 个、根目录配置及开发说明 2 个。另新增本修改记录，计入后工作树共有 **74 个变更文件**。记录时这些改动均在本地，尚未提交或推送。

## 1. 使用者可见的变化

| 场景 | 原因与修复后的行为 |
|---|---|
| 粘贴代码或上传单文件 | 带 BOM 的上传内容原先可能绕过部分文本检查。现在各种受支持编码都在解码后校验。multipart 接收期间同时限制单文件和整个表单，默认单文件 1 MiB，表单额外允许 64 KiB。超限时立即停止读取并返回 413。上传未填写语言时，识别依据可以正确显示为文件扩展名。 |
| 扫描长文件或长报文 | 模型可能只看到前几行，甚至只能看到第一行的一部分。源码证据现在从可见文本提取，请求证据还必须逐字出现在所指的可见行中。实时页面展示本次输入范围，避免用户将局部结果解读为覆盖全文。 |
| 审计 HTTP 请求 | 多行 JSON、转义键、重复键以及对象或数组形式的敏感值按完整值遮盖，并保留物理行位置。非法 JSON 正文保守遮盖。自动预览移除 Content-Type 参数。预览、解析摘要和模型元数据使用同一份选定文本。 |
| 确认或重试请求审计 | 原样确认可沿用服务端指纹。编辑后对编辑稿的 UTF-8 文本重新计算 SHA-256。指纹失配返回 409，发送失败后仍可修改原编辑稿并重试。自动脱敏计数保留首次基线的结果。 |
| 区分模型未运行、失败与零发现 | 源码页明确标出仅提取本地特征的扫描。请求页区分未调用、已尝试但失败、成功返回三种情况。扫描总预算覆盖模型重试和退避，单次尝试仍受独立超时约束。 |
| 回看历史和导出 | 每次源码扫描返回历史保存结果。写入失败时实时结果仍可查看，界面提示无法导出。两个导出格式都沿用历史详情的凭据遮盖。历史抽屉在关闭和重新打开时处理未完成的请求。 |
| 生成候选补丁 | 有对应文本和可靠起始行时才能从当前发现进入补丁生成。界面按原文件或确认报文的行号显示差异，下载的是用于替换目标行的片段，例如 `views.fragment.py`。 |
| 本地部署与文档 | 默认接受回环主机，使用其他访问域名时可通过 `TRUSTED_HOSTS` 配置。受保护接口校验浏览器 Origin。Swagger UI、ReDoc 的脚本、样式和图标随依赖安装，由本机提供。 |
| 评估与前端加载 | 评估使用与源码扫描一致的特征上下文。F1 按 `2TP / (2TP + FP + FN)` 计算，只有分母为零时结果才未定义。前端按需载入请求工作区、扫描结果和历史抽屉。 |

## 2. 接口、数据与兼容性

| 字段或行为 | 使用说明 |
|---|---|
| `status` 与 `analyzer_status` | 源码扫描在语言识别、特征提取、LLM 三项均成功时返回 `completed`。请求审计在 LLM 结果通过校验后返回 `completed`。预览、跳过或模型不可用等情况可返回 `partial`，具体原因见对应分析器。 |
| `llm_input` | 源码扫描和请求审计均可返回 `total_lines`、`included_lines` 和 `last_line_chars`。最后一项通常为 `null`，首行超长时表示该行实际提供的原文字符数。已准备输入的失败调用也可以带此字段。 |
| `redacted_request`、`edited`、`redaction` | `redacted_request` 表示选定的完整预览或确认稿，模型读取的范围另见 `llm_input`。`edited` 按确认稿与自动基线的文本差异计算。`redaction` 记录自动替换的数量与类别。 |
| `confirm_send`、`preview_fingerprint`、`llm_invoked` | 正式审计要求确认并核对文本指纹。指纹可校验内容一致性，无法证明用户实际查看过页面。`llm_invoked=true` 表示尝试调用模型客户端，成功与否须结合分析器状态判断。编辑稿可能带入新的敏感内容。 |
| `history_status` | 源码扫描两个入口返回 `saved`、`disabled` 或 `failed`。它与分析是否完成分别记录。即时导出入口仅在 `saved` 时出现。 |
| 发现来源与历史数据 | 新扫描的发现来源为 `llm`。已有快照中的 `static_rule`、`heuristic`、`semgrep` 仍可读取和导出。语言识别的 `language_source=heuristic` 只说明推断语言所用的依据。 |

**旧历史数据的处理决定。** 新记录在写入前遮盖发现文字中可识别的凭据。旧记录在读取详情和导出时过滤，磁盘原件保留，因此既有 SQLite、WAL 和备份中仍可能含有原文。自动遮盖也可能漏掉自定义格式的凭据。请求审计继续使用单条报文作文本分析，结果仅在当前工作区展示，没有请求历史或报告。

## 3. 实际验证记录

下表沿用修复阶段保存的执行结果。编写本文档时未重跑测试、评估或构建。

| 执行目录 | 命令或检查 | 实际结果 |
|---|---|---|
| `backend` | `.\.venv\Scripts\python.exe -m pytest -q` | **598 passed，1 warning**。警告来自 Starlette TestClient 使用的 AnyIO 弃用别名。 |
| `frontend` | `npm run test` | **5 passed**。使用 Vitest、Testing Library 和 jsdom。 |
| `frontend` | `npm run typecheck` | 通过，类型检查包括新增组件测试。 |
| `frontend` | `npm run build` | 通过。首次测得入口脚本 1,148.87 kB，最终入口 295.58 kB，最大分块 399.69 kB。数值为 Vite 报告的压缩前文件大小，首屏还会加载共享分块。 |
| `frontend` | jsdom 加载本地 `dist`，使用模拟健康响应 | 源码扫描页渲染成功，并成功切换到请求审计工作区。 |
| `backend` | `.\.venv\Scripts\python.exe -m scripts.evaluate` | 读取 33 个样例，其中风险 18 个、安全 11 个、普通 4 个。LLM 为 `disabled`，未计算 precision、recall、F1。 |
| 项目根目录 | `git diff --check` | 通过。 |

真实模型调用、`scripts.evaluate --enable-llm`、启动服务后的浏览器联调均**未执行**。验证使用合成输入、假模型和临时数据库，未使用真实密钥、执行样例代码或重放 HTTP 请求。

文档交付时，使用 `git status --porcelain=v1 --untracked-files=all` 对照第 4 节的 73 条记录，逐项核对文件路径、变更类型和相对链接，全部匹配。`git diff --check HEAD` 返回 0，Git 另提示部分已跟踪文件的行尾将在后续操作时从 CRLF 转为 LF。

## 4. 逐文件修改清单

文件路径均相对于项目根目录。

### 4.1 源码扫描、上传与模型调用

| 文件 | 变更 | 具体说明 |
|---|---|---|
| [backend/app/core/source_text.py](../backend/app/core/source_text.py) | 新增 | 统一检查文本中的 NUL 和控制字符占比。粘贴输入与上传解码后使用同一判定。 |
| [backend/app/core/uploads.py](../backend/app/core/uploads.py) | 修改 | 将 UTF-8、带 BOM 的 UTF-8/UTF-16 和 GBK 的解码结果送入公共文本校验，并保留实际编码。 |
| [backend/app/core/upload_route.py](../backend/app/core/upload_route.py) | 新增 | 在 multipart 数据写入文件缓冲前按块累计字节数，分别检查单文件和整个表单的大小上限，结束或出错时关闭临时资源。 |
| [backend/app/api/routes/scan.py](../backend/app/api/routes/scan.py) | 修改 | 文本和上传入口共用扫描与历史保存流程。上传的同步分析及 SQLite 保存在线程池执行，自动推断语言时保留扩展名来源。 |
| [backend/app/schemas/scan.py](../backend/app/schemas/scan.py) | 修改 | 接入公共文本校验，定义 `ModelInputCoverage`，为实时扫描响应增加 `llm_input`、`history_status`。 |
| [backend/app/services/scan_service.py](../backend/app/services/scan_service.py) | 修改 | 向检测器分别传递单次超时和剩余总预算，在扫描响应中返回本次模型输入范围。 |
| [backend/app/analyzers/prompt_window.py](../backend/app/analyzers/prompt_window.py) | 新增 | 共用同一逻辑生成编号文本、实际可见行和覆盖统计。首行独自超过预算时保留可见前缀。 |
| [backend/app/analyzers/llm/prompt.py](../backend/app/analyzers/llm/prompt.py) | 修改 | 源码提示词改用公共窗口，写明整行或首行内的截断情况。 |
| [backend/app/analyzers/llm/detector.py](../backend/app/analyzers/llm/detector.py) | 修改 | 按实际输入窗口解析模型输出，保存覆盖信息，传入重试总预算。错误提示说明重试上限。 |
| [backend/app/analyzers/llm/parser.py](../backend/app/analyzers/llm/parser.py) | 修改 | 从模型可见的源码行取证，过滤越界行号。同类无行号发现按内容标识去重，保留不同发现。 |
| [backend/app/analyzers/common.py](../backend/app/analyzers/common.py) | 修改 | 清理旧本地规则和启发式线索遗留的正则常量，保留源码证据裁剪函数。 |
| [backend/app/llm/client.py](../backend/app/llm/client.py) | 修改 | 校验模型服务地址、端口和响应结构。扫描重试、退避和分块读取共用剩余时间，移除未使用的重试定义。 |

### 4.2 HTTP 请求审计

| 文件 | 变更 | 具体说明 |
|---|---|---|
| [backend/app/analyzers/http_request/parser.py](../backend/app/analyzers/http_request/parser.py) | 修改 | 限定 HTTP/1.x 文本请求和 `OPTIONS *`，规范化媒体类型，修正跨行表单参数定位，允许按本次基线长度检查确认稿目标。 |
| [backend/app/analyzers/http_request/redaction.py](../backend/app/analyzers/http_request/redaction.py) | 修改 | 按 JSON 完整值遮盖跨行、容器及重复敏感键，兼顾转义键和形似 JSON 的正文。统一查询串与表单脱敏，处理 Cookie、令牌形态名称与 Content-Type 参数。 |
| [backend/app/analyzers/http_request/prompt.py](../backend/app/analyzers/http_request/prompt.py) | 修改 | 复用编号文本窗口，提示模型实际提供的报文范围。 |
| [backend/app/analyzers/http_request/llm_parser.py](../backend/app/analyzers/http_request/llm_parser.py) | 修改 | 用实际可见报文核对证据及行号，覆盖首行内截断，拒绝只有终止行号的条目。 |
| [backend/app/analyzers/http_request/detector.py](../backend/app/analyzers/http_request/detector.py) | 修改 | 区分准备输入前的失败与实际尝试模型调用，保留尝试的输入范围，对客户端及输出异常给出可展示的原因。 |
| [backend/app/services/request_audit_service.py](../backend/app/services/request_audit_service.py) | 修改 | 重新生成自动脱敏基线，按文本比较计算 `edited`，核对指纹，从同一确认稿生成摘要和提示词元数据。保留基线统计并返回调用状态。 |
| [backend/app/schemas/http_request.py](../backend/app/schemas/http_request.py) | 修改 | 将输入长度校验与配置对齐，补充 `llm_input`，明确确认稿全文、解析摘要和审计状态的语义。 |
| [backend/app/api/routes/request_audit.py](../backend/app/api/routes/request_audit.py) | 修改 | 更新接口说明，写明确认稿指纹和模型输入上限的关系。 |

### 4.3 历史、报告、候选补丁与服务配置

| 文件 | 变更 | 具体说明 |
|---|---|---|
| [backend/app/core/history_privacy.py](../backend/app/core/history_privacy.py) | 新增 | 在发现的文字字段中遮盖可识别凭据、私钥块及完整源码的直接回显。写入时还利用本次源码识别模型说明中重复出现的凭据。 |
| [backend/app/services/history_service.py](../backend/app/services/history_service.py) | 修改 | 在写入和读取详情时保护发现文字。列表只查询元数据列，初始化数据库版本行时兼容并发插入。 |
| [backend/app/schemas/report.py](../backend/app/schemas/report.py) | 修改 | 报告的局限说明引用实际分析器状态和来源统计，并提示分享前复核历史证据中的敏感内容。 |
| [backend/app/analyzers/repair/detector.py](../backend/app/analyzers/repair/detector.py) | 修改 | 补丁请求失败时显示最多可重试的次数，避免把配置上限当作实际重试次数。 |
| [backend/app/api/routes/repair.py](../backend/app/api/routes/repair.py) | 修改 | 补齐意外异常的 `502 repair_failed` 响应，说明候选代码由模型生成，差异由服务端计算。 |
| [backend/app/core/config.py](../backend/app/core/config.py) | 修改 | 增加 `TRUSTED_HOSTS` 和有效主机集合，补充扫描总预算的定义。 |
| [backend/app/core/security.py](../backend/app/core/security.py) | 修改 | 全局校验 Host。受保护接口按协议、主机、有效端口核对 Origin，拒绝非法或重复的来源头。 |
| [backend/app/core/errors.py](../backend/app/core/errors.py) | 修改 | 未捕获异常的应用日志仅记录请求方法和异常类型，减少路径、输入或异常文本经日志泄露的机会。 |
| [backend/app/main.py](../backend/app/main.py) | 修改 | 接入可信主机中间件。Swagger UI 和 ReDoc 使用本地静态资源，并关闭 Swagger 外部校验器。 |
| [backend/requirements.txt](../backend/requirements.txt) | 修改 | 锁定 `fastapi-offline==1.7.7`，为交互式 API 文档提供随包安装的资源。 |
| [.env.example](../.env.example) | 修改 | 在公开模板中列出可信主机默认值，说明剩余扫描预算如何约束模型尝试和退避。 |

### 4.4 前端页面、组件与构建

| 文件 | 变更 | 具体说明 |
|---|---|---|
| [frontend/src/pages/ScanPage.tsx](../frontend/src/pages/ScanPage.tsx) | 修改 | 按需载入请求审计工作区。停止等待时提醒用户，已经提交的后端分析可能继续执行并写入历史。 |
| [frontend/src/components/CodeInputPanel.tsx](../frontend/src/components/CodeInputPanel.tsx) | 修改 | 将扫描中的按钮改为“停止等待”，使按钮名称与浏览器取消请求后的实际效果一致。 |
| [frontend/src/components/AppHeader.tsx](../frontend/src/components/AppHeader.tsx) | 修改 | 首次打开扫描历史时再加载抽屉，由顶栏管理打开状态。 |
| [frontend/src/components/HistoryDrawer.tsx](../frontend/src/components/HistoryDrawer.tsx) | 修改 | 关闭时取消列表和详情请求，重新打开时重置详情加载状态，防止迟到的响应覆盖当前视图。历史详情展示已保存的分析器状态。 |
| [frontend/src/components/ResultsPanel.tsx](../frontend/src/components/ResultsPanel.tsx) | 修改 | 按需加载扫描结果。根据历史保存结果显示导出按钮、保存失败提示或历史关闭提示。 |
| [frontend/src/components/ScanOverview.tsx](../frontend/src/components/ScanOverview.tsx) | 修改 | 在概览展示模型输入范围。只做本地提取时给出语言依据、统计和导入列表的查看入口说明。 |
| [frontend/src/components/NoFindingsNotice.tsx](../frontend/src/components/NoFindingsNotice.tsx) | 修改 | 分别展示模型完成后返回零条发现，以及本次没有可用模型结果的状态。 |
| [frontend/src/pages/RequestAuditPage.tsx](../frontend/src/pages/RequestAuditPage.tsx) | 修改 | 原样确认时复用服务端指纹，编辑后重新计算并提交。确认请求失败时保留编辑稿，可继续修改或重试。 |
| [frontend/src/components/RequestAuditResultPanel.tsx](../frontend/src/components/RequestAuditResultPanel.tsx) | 修改 | 展示初始预览或确认稿摘要、自动脱敏计数、编辑状态、调用结果和覆盖范围。只有审计完成时展示发现区。 |
| [frontend/src/components/FindingDetail.tsx](../frontend/src/components/FindingDetail.tsx) | 修改 | 统一使用“证据片段”标签，缺少修复上下文或可靠起始行号时将生成补丁入口置灰并提示原因。 |
| [frontend/src/components/RepairDiffView.tsx](../frontend/src/components/RepairDiffView.tsx) | 修改 | 将 unified diff 中相对片段的行号换算为原文行号。 |
| [frontend/src/components/RepairSuggestionModal.tsx](../frontend/src/components/RepairSuggestionModal.tsx) | 修改 | 向差异视图传入目标片段起始行，下载按钮标为“下载替换片段”，文件名使用 `.fragment`。 |
| [frontend/src/types/requestAudit.ts](../frontend/src/types/requestAudit.ts) | 修改 | 请求审计响应类型接入模型输入覆盖信息。 |
| [frontend/src/types/scan.ts](../frontend/src/types/scan.ts) | 修改 | 同步模型覆盖范围类型及历史保存状态，供页面使用与后端一致的字段。 |
| [frontend/src/utils/format.ts](../frontend/src/utils/format.ts) | 修改 | 统一格式化全部行、前若干行及末个可见行的字符数。 |
| [frontend/package.json](../frontend/package.json) | 修改 | 增加 `npm run test`，固定 Vitest、Testing Library、jsdom 和 Node 类型开发依赖。 |
| [frontend/package-lock.json](../frontend/package-lock.json) | 修改 | 记录上述测试依赖及其传递依赖的解析结果。 |
| [frontend/tsconfig.app.json](../frontend/tsconfig.app.json) | 修改 | 将前端测试目录纳入类型检查。 |
| [frontend/vite.config.ts](../frontend/vite.config.ts) | 修改 | 为 React 运行时和输入控件配置独立分块，与按需加载的功能视图配合。 |

### 4.5 评估与回归测试

| 文件 | 变更 | 具体说明 |
|---|---|---|
| [backend/scripts/argus_eval/matching.py](../backend/scripts/argus_eval/matching.py) | 修改 | F1 改用 TP、FP、FN 直接计算，正确区分零分和分母为零。 |
| [backend/scripts/argus_eval/runner.py](../backend/scripts/argus_eval/runner.py) | 修改 | 使用生产特征提取结果调用检测器，去除未被消费的逐样例发现缓存。 |
| [backend/scripts/evaluate.py](../backend/scripts/evaluate.py) | 修改 | 清理命令行匹配说明中关于旧线索类型的文字。 |
| [backend/tests/conftest.py](../backend/tests/conftest.py) | 修改 | 把进程内 TestClient 使用的 `testserver` 加入测试可信主机，沿用临时历史库隔离。 |
| [backend/tests/test_evaluation.py](../backend/tests/test_evaluation.py) | 修改 | 覆盖 F1 边界和评估检测器收到的生产特征上下文。 |
| [backend/tests/test_history.py](../backend/tests/test_history.py) | 修改 | 验证保存状态、写入隐私、旧记录在详情和两种报告中的展示，以及读取后原记录保持原值。 |
| [backend/tests/test_http_request_parser.py](../backend/tests/test_http_request_parser.py) | 修改 | 补充 HTTP/2.0 文本请求行的拒绝用例。 |
| [backend/tests/test_llm.py](../backend/tests/test_llm.py) | 修改 | 覆盖可见范围、无位置发现去重、无效模型地址、异常响应结构及剩余预算不足时停止重试。 |
| [backend/tests/test_request_audit.py](../backend/tests/test_request_audit.py) | 修改 | 用假模型核对完整预览和提示词。覆盖原样与编辑确认、非法 JSON、首行截断、模型异常、占位符扩长和无起始行号。 |
| [backend/tests/test_scan_api.py](../backend/tests/test_scan_api.py) | 修改 | 覆盖 BOM 上传与粘贴的共同校验、扩展名识别来源，以及超限后停止消费上传流。 |
| [backend/tests/test_scan_integration.py](../backend/tests/test_scan_integration.py) | 修改 | 分别断言单次模型超时和剩余扫描预算，覆盖预算充足与紧张两种情况。 |
| [backend/tests/test_security.py](../backend/tests/test_security.py) | 修改 | 覆盖读取接口的 Host 校验、Origin 的协议和有效端口，以及文档页面所引用静态资源的本地可用性。 |
| [frontend/tests/audit-ui.test.tsx](../frontend/tests/audit-ui.test.tsx) | 新增 | 五项组件测试覆盖发送授权与指纹、失败后重试编辑稿、历史详情竞态、差异行号和源码零发现文案。 |

### 4.6 开发与使用文档

| 文件 | 变更 | 具体说明 |
|---|---|---|
| [CLAUDE.md](../CLAUDE.md) | 修改 | 将请求审计的发送说明与确认稿、字符预算及覆盖范围对齐。 |
| [backend/README.md](../backend/README.md) | 修改 | 更新扫描示例、默认离线评估命令、可信主机配置、重试预算、模型输入和补丁下载说明。 |
| [frontend/README.md](../frontend/README.md) | 修改 | 更新工作区、历史导出、可用筛选项、懒加载和手工验收步骤。 |
| [docs/api.md](api.md) | 修改 | 更新接口字段、示例、上传限制、状态、指纹及输出校验。以本地 TestClient 生成当前源码扫描示例，将旧分析器来源放入兼容说明。 |
| [docs/request-audit.md](request-audit.md) | 修改 | 补齐脱敏规则、两种确认方式、计数与调用状态，换用本地生成的预览示例。 |
| [docs/analysis-design.md](analysis-design.md) | 修改 | 记录可见行与证据校验、无行号发现去重、历史保存结果和确认稿的使用方式。 |
| [docs/history.md](history.md) | 修改 | 说明写入结果、发现文字遮盖、旧 SQLite、WAL 和备份的隐私边界，标明旧记录示例。 |
| [docs/report.md](report.md) | 修改 | 更新导出入口、快照读取和分享前复核说明，标出旧历史报告示例。 |
| [docs/repair.md](repair.md) | 修改 | 说明模型收到的上下文、可靠行号前提、原文行号显示、片段下载命名与历史详情入口。 |
| [docs/evaluation.md](evaluation.md) | 修改 | 增加离线运行方式、生产特征上下文和计数形式的 F1 定义。 |
