# 样例集与 LLM 评估

> ARGUS 是代码安全分析的**辅助**工具。本文的 precision / recall / F1 只描述
> **这组最小样例上的 LLM 检测表现**，不是对真实项目检出率的估计，也不能证明代码安全。

## 1. 目的

评估回答一个问题：**在当前实现下，LLM 对已知类别的风险样例和安全写法分别表现如何？**

- 样例集位于 [`test_samples/`](../test_samples/)，按 `vulnerable` / `secure` / `benign`
  分类，覆盖 Python、JavaScript、PHP、Java、Go、Ruby、Vue 与 HTML。
- 样例**只被当作文本**读入分析器，不执行、不编译、不导入。
- 标签由人工按代码语义写入 `test_samples/manifest.json`，评估脚本不从分析结果反推标签。
- 当前只有 LLM 这一路分析；评估默认关闭 LLM，需显式传入 `--enable-llm`。

## 2. 样例集构成

代码样例共 **139 个**，覆盖 Python、JavaScript、TypeScript、PHP、Java、Go、Ruby、
HTML、Vue：

| 类型 | 数量 | 说明 |
|---|---:|---|
| 风险样例（vulnerable） | 61 | 五类风险，含提示词注入与超长文件 |
| 安全写法（secure） | 66 | 参数化、转义、白名单、受限反序列化等 |
| 普通代码（benign） | 12 | 没有刻意展示安全问题的 Web 代码 |

其中 **19 对**成对样例：同一段代码只改一处，形成 safe / unsafe 对照。

数据划分为：

| 划分 | 数量 | 用途 |
|---|---:|---|
| dev | 79 | 调提示词、看误报漏报 |
| test | 60 | 提示词冻结后运行，用于最终报告 |

test 集全部为后续新增样例，未参与前两轮提示词调整。

机器可读标签见 `test_samples/manifest.json`；每个样例的说明见
[`test_samples/README.md`](../test_samples/README.md)。

## 3. 标签与匹配

一条标签由 **漏洞类别 + 危险调用所在行号** 组成：

```json
{ "vulnerability_type": "sql_injection", "line": 20 }
```

- 行号指向真正执行危险操作的那一行。
- `secure` / `benign` 样例不声明标签，只可能贡献误报。
- 只评估五类：
  `sql_injection`、`command_injection`、`xss`、`unsafe_dynamic_execution`、
  `unsafe_deserialization`。
- 一条发现与一条标签匹配，当且仅当：
  - `vulnerability_type` 相同；且
  - `abs(发现行号 - 标签行号) <= line_tolerance`（当前为 **2**）。
- 同一类别、同一行号的重复发现先去重。
- 没有行号的预期标签无法可靠匹配，因此样例标签必须给出行号。

## 4. 指标

- **precision** = TP / (TP + FP)
- **recall** = TP / (TP + FN)
- **F1** = 2TP / (2TP + FP + FN)。仅当该分母为零时记为未定义。TP 为零且存在 FP 或 FN 时为 0。
- 安全/普通样例的误报计入 precision；
- LLM 未成功分析的样例**不进入分母**，不会被当成“没发现问题”。

## 5. 运行方式

```powershell
# 在 backend/ 目录下，默认只检查样例，不调用 LLM
.\.venv\Scripts\python.exe -m scripts.evaluate
.\.venv\Scripts\python.exe -m scripts.evaluate --split dev
.\.venv\Scripts\python.exe -m scripts.evaluate --split test

# 显式授权第三方模型后才使用下列命令
.\.venv\Scripts\python.exe -m scripts.evaluate --split test --enable-llm
.\.venv\Scripts\python.exe -m scripts.evaluate --split test --enable-llm --json result.json
```

⚠️ `--enable-llm` 会把样例代码发送到 `LLM_BASE_URL` 配置的第三方服务商。
未启用 LLM 或配置缺失时，脚本只报告 `disabled` / `unavailable`，不计算指标。

## 6. 当前结果

2026-12-06 使用本地配置的模型服务运行；test 集于 2026-12-07 运行。

### dev（79 个，用于调提示词）

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 37 / 3 / 0 |
| precision | 0.925 |
| recall | 1.000 |
| F1 | 0.961 |

3 条误报：

- `php-deserialization-hmac-hard-negative`：模型指出 HMAC 密钥可能为空；
- `py-command-list-pair-secure`：模型指出 `ping` 参数可能存在选项注入；
- `js-command-injection-vulnerable`：在命令注入样例上额外报了一条 XSS。

### test（60 个，提示词冻结后运行）

| 指标 | 数值 |
|---|---:|
| TP / FP / FN | 24 / 2 / 1 |
| precision | 0.923 |
| recall | 0.960 |
| F1 | 0.941 |

按类别：SQL 注入、命令注入均为 P=R=F1=1.000；XSS 与动态执行 P=0.833、R=1.000、F1=0.909；反序列化 P=1.000、R=0.800、F1=0.889。

2 个样例出现错误（合计 1 条 FN + 2 条 FP）：

- `python-yaml-loader-test-vulnerable`：模型报告 `unsafe_dynamic_execution@10`，标签是 `unsafe_deserialization@10`。危险位置找对了，但类别归错，计 1 条 FN + 1 条 FP。
- `ruby-marshal-test-vulnerable`：正确报告 `unsafe_deserialization`，但额外报告 `xss@6`（把 `inspect` 结果当作 HTML 响应），计 1 条 FP。

**说明：** 这 2 个样例的错误已经定位到类别边界；test 集中其他类别的正例都被命中，
没有漏报。`yaml.Loader` 类别归错和 `Marshal.load` 的额外 XSS 报告均保留，
未为提升指标修改样例或提示词。

**注意：** test 现有 60 个样例，仍不足以证明真实项目上的泛化能力；
模型输出不可复现，换模型或换提示词都会变化。

## 7. 局限

- 样例规模仍然有限：代码 dev 79、test 60；HTTP dev 35、test 32。单个样本仍会影响指标。
- 只覆盖五类风险；提示词注入、越权、业务逻辑漏洞等不在指标内。
- LLM 结果不可复现，同一输入在不同时间可能得到不同结果。
- 评估脚本不测试服务端实现，只测试“模型是否在正确行号报告正确类别”。
- 运行器与扫描共用语言识别、特征提取和提示词构造。样例标签仅供事后匹配。
- 运行 LLM 评估有费用与隐私成本；样例中不得包含真实凭证。

## 8. HTTP 请求包审计评估

`test_samples/http/` 是独立的请求报文样例集，共 **67 个**：

| 类型 | 数量 |
|---|---:|
| 风险样例 | 44 |
| 安全样例 | 8 |
| 普通样例 | 15 |

数据划分：dev 35、test 32；test 集为后续新增样例。

- 标签由 **类别 + 报文行号** 组成，例如 `{"vulnerability_type": "xss_payload", "line": 1}`。
- 类别使用请求审计自己的词表：四类报文卫生信号、三类载荷形态与一个兜底类别。
- 匹配规则与代码样例一致：类别相同且行号差 ≤ 2；同一类别同一行先去重；
  没有行号的发现计为误报。
- 安全/普通样例没有标签，任何受控类别的发现都计为误报。
- `*_payload` 只表示报文里出现该形态的载荷，不代表服务端存在漏洞。

### 运行方式

```powershell
.\.venv\Scripts\python.exe -m scripts.evaluate_http
.\.venv\Scripts\python.exe -m scripts.evaluate_http --split dev --enable-llm
.\.venv\Scripts\python.exe -m scripts.evaluate_http --split test --enable-llm
```

### 当前结果（dev 2026-12-06 / test 2026-12-07）

dev（35 个）：

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 24 / 1 / 0 |
| precision | 0.960 |
| recall | 1.000 |
| F1 | 0.980 |

唯一误报：合法 multipart 报文被判为 `content_type_mismatch`。

test（32 个）：

| 指标 | 数值 |
|---|---:|
| TP / FP / FN | 18 / 3 / 2 |
| precision | 0.857 |
| recall | 0.900 |
| F1 | 0.878 |

按类别：URL 敏感信息、明文凭证、SQL/XSS/命令载荷均为 P=R=F1=1.000；CSRF 与可疑载荷 P=0.667、R=1.000、F1=0.800；Content-Type 不一致 P=0.000、R=0.000、F1=0.000。

2 条漏报：

- `http-content-type-form-json-test-vulnerable`：表单编码的 body 声明为 JSON，模型没有报告 `content_type_mismatch`；
- `http-json-form-body-test-vulnerable`：同类问题，新增样例上仍未稳定报告。

3 条误报：

- `http-sqli-body-test-vulnerable`：在 SQL 注入载荷之外额外报告 `missing_csrf_token`；该样例本身没有 CSRF 令牌，属于样例未隔离其他类别；
- `http-multipart-correct-test-benign`：合法 multipart 报文被判为 `content_type_mismatch`；
- `http-command-normal-test-benign`：普通 `127.0.0.1` 主机参数被判为 `suspicious_payload_pattern`。

**说明：** 两条 Content-Type 漏报都是“声明 JSON、实际表单编码”；3 条误报分别来自
CSRF 弱信号、合法 multipart 判断和普通主机参数。这些错误均保留，未为提升指标
修改样例或提示词。

`--enable-llm` 会把脱敏后的样例发送到所配置的服务商；未启用或配置缺失时
脚本只报告原因，不计算指标。
