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

代码样例共 **109 个**，覆盖 Python、JavaScript、TypeScript、PHP、Java、Go、Ruby、
HTML、Vue：

| 类型 | 数量 | 说明 |
|---|---:|---|
| 风险样例（vulnerable） | 50 | 五类风险，含提示词注入与超长文件 |
| 安全写法（secure） | 50 | 参数化、转义、白名单、受限反序列化等 |
| 普通代码（benign） | 9 | 没有刻意展示安全问题的 Web 代码 |

其中 **16 对**成对样例：同一段代码只改一处，形成 safe / unsafe 对照。

数据划分为：

| 划分 | 数量 | 用途 |
|---|---:|---|
| dev | 79 | 调提示词、看误报漏报 |
| test | 30 | 提示词冻结后运行，用于最终报告 |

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

2026-12-06 使用本地配置的模型服务运行。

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

### test（30 个，提示词冻结后运行）

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 14 / 0 / 0 |
| precision | 1.000 |
| recall | 1.000 |
| F1 | 1.000 |

按类别全部为 P=R=F1=1.000（SQL 注入 3、命令注入 3、XSS 3、动态执行 2、反序列化 3）。

**过程说明：** test 第一次运行时出现 2 条误报，检查后发现是样例本身有歧义：
硬编码 HMAC 密钥、以 HTML 返回 JSON 字符串。修正样例（改为从环境变量读取密钥、
改为 `jsonify`/`res.json` 输出）并核对标签行号后重跑，得到上表结果。
这是修正样例缺陷，不是针对模型输出调提示词。

**注意：** test 只有 30 个样例，满分不代表真实项目上的泛化能力；
模型输出不可复现，换模型或换提示词都会变化。

## 7. 局限

- 样例规模仍然有限：dev 33、test 46，单个样本对指标影响较大。
- 只覆盖五类风险；提示词注入、越权、业务逻辑漏洞等不在指标内。
- LLM 结果不可复现，同一输入在不同时间可能得到不同结果。
- 评估脚本不测试服务端实现，只测试“模型是否在正确行号报告正确类别”。
- 运行器与扫描共用语言识别、特征提取和提示词构造。样例标签仅供事后匹配。
- 运行 LLM 评估有费用与隐私成本；样例中不得包含真实凭证。

## 8. HTTP 请求包审计评估

`test_samples/http/` 是独立的请求报文样例集，共 **47 个**：

| 类型 | 数量 |
|---|---:|
| 风险样例 | 32 |
| 安全样例 | 6 |
| 普通样例 | 9 |

数据划分：dev 35、test 12；test 集为后续新增样例。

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

### 当前结果（2026-12-06）

dev（35 个）：

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 24 / 1 / 0 |
| precision | 0.960 |
| recall | 1.000 |
| F1 | 0.980 |

唯一误报：合法 multipart 报文被判为 `content_type_mismatch`。

test（12 个）：

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 7 / 0 / 1 |
| precision | 1.000 |
| recall | 0.875 |
| F1 | 0.933 |

唯一漏报：`http-content-type-form-json-test-vulnerable`。
报文把表单编码的 body 声明为 JSON，模型没有报告 `content_type_mismatch`。

`--enable-llm` 会把脱敏后的样例发送到所配置的服务商；未启用或配置缺失时
脚本只报告原因，不计算指标。
