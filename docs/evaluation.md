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

当前共 **33 个样例**：

| 类型 | 数量 | 说明 |
|---|---:|---|
| 风险样例（vulnerable） | 18 | SQL 注入、命令注入、XSS、不安全动态执行、不安全反序列化 |
| 安全写法（secure） | 11 | 参数化 SQL、安全 DOM 写入、固定命令与参数、受限动态求值等 |
| 普通代码（benign） | 4 | 没有刻意展示安全问题的 Web 代码 |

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

# 显式授权第三方模型后才使用下列命令
.\.venv\Scripts\python.exe -m scripts.evaluate --enable-llm
.\.venv\Scripts\python.exe -m scripts.evaluate --enable-llm --json result.json
```

⚠️ `--enable-llm` 会把样例代码发送到 `LLM_BASE_URL` 配置的第三方服务商。
未启用 LLM 或配置缺失时，脚本只报告 `disabled` / `unavailable`，不计算指标。

## 6. 当前结果

2026-12-05 用本地配置的模型服务运行了两次完整评估（33 个样例，全部成功分析）。

第一次（提示词未限定行号语义）：

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 18 / 1 / 1 |
| precision | 0.947 |
| recall | 0.947 |
| F1 | 0.947 |

唯一误差来自 `java-sql-injection-vulnerable`：模型报告在第 16 行，
标签在第 19 行，行号差 3 超过容忍度 2。内容是同一处问题，只是定位偏移。

第二次（提示词明确“行号指向真正执行危险操作的那一行”）：

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 19 / 0 / 0 |
| precision | 1.000 |
| recall | 1.000 |
| F1 | 1.000 |

按类别全部为 P=R=F1=1.000（SQL 注入 4、命令注入 7、XSS 4、动态执行 3、反序列化 1）。

**注意：** 两次评估使用同一组样例，第二次的提升部分来自针对该样例集的提示词调整，
不能据此认为模型在未见数据上也能达到 1.000。真实项目仍需扩大样例或独立测试集。
模型输出不可复现，换模型或换提示词都会变化。

## 7. 局限

- 样例规模小，单个样本对指标影响很大。
- 只覆盖五类风险；提示词注入、越权、业务逻辑漏洞等不在指标内。
- LLM 结果不可复现，同一输入在不同时间可能得到不同结果。
- 评估脚本不测试服务端实现，只测试“模型是否在正确行号报告正确类别”。
- 运行器与扫描共用语言识别、特征提取和提示词构造。样例标签仅供事后匹配。
- 运行 LLM 评估有费用与隐私成本；样例中不得包含真实凭证。

## 8. HTTP 请求包审计评估

`test_samples/http/` 是独立的请求报文样例集，共 16 个：风险 10、安全 3、普通 3。

- 标签由 **类别 + 报文行号** 组成，例如 `{"vulnerability_type": "xss_payload", "line": 1}`。
- 类别使用请求审计自己的词表：四类报文卫生信号、三类载荷形态与一个兜底类别。
- 匹配规则与代码样例一致：类别相同且行号差 ≤ 2；同一类别同一行先去重；
  没有行号的发现计为误报。
- 安全/普通样例没有标签，任何受控类别的发现都计为误报。
- `*_payload` 只表示报文里出现该形态的载荷，不代表服务端存在漏洞。

运行方式（在 `backend/` 下）：

```powershell
# 只校验清单，不调用模型
.\.venv\Scripts\python.exe -m scripts.evaluate_http

# 显式授权后调用模型
.\.venv\Scripts\python.exe -m scripts.evaluate_http --enable-llm
.\.venv\Scripts\python.exe -m scripts.evaluate_http --enable-llm --json http-eval.json
```

2026-12-05 用本地配置的模型服务运行了两次完整评估（16 个样例，全部成功审计）。

第一次（未限定行号口径）：

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 9 / 3 / 1 |
| precision | 0.750 |
| recall | 0.900 |
| F1 | 0.818 |

按类别：

| 类别 | P | R | F1 |
|---|---|---|---|
| sensitive_data_in_url | 1.000 | 1.000 | 1.000 |
| credentials_in_plaintext | 0.667 | 1.000 | 0.800 |
| missing_csrf_token | 0.000 | 0.000 | 0.000 |
| content_type_mismatch | 1.000 | 1.000 | 1.000 |
| suspicious_payload_pattern | 0.000 | — | 0.000 |
| sql_injection_payload | 1.000 | 1.000 | 1.000 |
| xss_payload | 1.000 | 1.000 | 1.000 |
| command_injection_payload | 1.000 | 1.000 | 1.000 |

第一次的误差全部来自行号口径与一条多余信号：

- `missing_csrf_token`：报在第 6 行（表单 body），标签在第 1 行（请求行）。
- `credentials_in_plaintext`：报在第 4 行（Cookie 头），标签在第 1 行。
- `content_type_mismatch` 样例额外报了一条 `suspicious_payload_pattern`。

第二次在提示词中固定了每类的行号位置，并要求“已归入具体载荷类别时不再报兜底类别”：

| 指标 | 数值 |
|---|---|
| TP / FP / FN | 10 / 0 / 0 |
| precision | 1.000 |
| recall | 1.000 |
| F1 | 1.000 |

`suspicious_payload_pattern` 没有对应样例，指标记为“—”。
同样注意：两次使用同一组样例，提升部分来自提示词调整，不能外推到未知报文。

`--enable-llm` 会把脱敏后的样例发送到所配置的服务商；未启用或配置缺失时
脚本只报告原因，不计算指标。
