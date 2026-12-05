# 发布前验收记录

> 验收日期：2026-12-05。环境：Windows 11、Python 3.13.5、Node 24.12.0。
> 只记录**实际执行过**的检查；未执行的项标注“未执行”。

## 1. 环境与工作区

| 项目 | 结果 |
|---|---|
| Git 工作区 | 仅文档变更，无临时产物 |
| `.env` | 被 `.gitignore` 忽略，未进入版本控制 |
| 历史数据库 / `node_modules` / `dist` | 均被忽略 |
| 密钥扫描（`sk-` / `ghp_` / `AKIA`） | 在源码与测试样例中未发现真实密钥 |

## 2. 自动化检查

| 命令 | 结果 |
|---|---|
| `cd backend && .\.venv\Scripts\python.exe -m pytest -q` | **634 passed**，1 个 Starlette TestClient 弃用警告 |
| `cd frontend && npm run typecheck` | 通过 |
| `cd frontend && npm run test` | **5 passed** |
| `cd frontend && npm run build` | 通过；仅有 >500 kB chunk 警告 |

## 3. 评估

| 命令 | 结果 |
|---|---|
| `python -m scripts.evaluate` | 读取 109 个样例（dev 79 / test 30），LLM 未启用，不计算指标 |
| `python -m scripts.evaluate_http` | 读取 47 个样例（dev 35 / test 12），LLM 未启用，不计算指标 |
| `python -m scripts.evaluate --split test --enable-llm` | 30/30 成功；TP=14 FP=0 FN=0，P/R/F1 = 1.000 |
| `python -m scripts.evaluate_http --split test --enable-llm` | 12/12 成功；TP=7 FP=0 FN=1，P=1.000 / R=0.875 / F1=0.933 |

真实 LLM 指标已写入 `docs/evaluation.md`。评估会把样例发送到所配置的服务商。

## 4. 运行时检查

服务已启动（后端 8000、前端 5173）：

| 检查 | 结果 |
|---|---|
| `GET /api/v1/health` | 200，`status=ok` |
| `GET /docs` | 200，Swagger UI 使用本地静态资源 |
| `POST /api/v1/audit/request`（`preview_only=true`） | 200，返回解析摘要与脱敏预览，未调用模型 |
| `GET /api/v1/history` | 200 |
| `POST /api/v1/scan/upload`（小文件） | 200，`status=completed`、`history_status=saved`、`detected_language=python` |

修复建议与报告导出由自动化测试覆盖（`tests/test_repair.py`、`tests/test_report.py`）；
本轮验收**未手工点击**前端按钮，也未做浏览器端到端回归。

## 5. 功能对照

| 功能 | 状态 | 证据 |
|---|---|---|
| 粘贴代码扫描 | ✅ | 接口测试、运行时扫描 |
| 文件上传扫描 | ✅ | 运行时上传 |
| 语言识别与特征提取 | ✅ | 测试与扫描响应 |
| LLM 语义分析 | ✅ | 评估 33/33 成功 |
| 候选补丁 | ✅ | 接口测试；未手工验证 UI |
| 扫描历史 | ✅ | 运行时接口 + 测试 |
| 报告导出（JSON / Markdown） | ✅ | 测试；未手工下载 |
| HTTP 请求包审计 | ✅ | 运行时预览 + 评估 16/16 |
| 多层解码与载荷分类 | ✅ | 解码/审计测试与评估 |
| 请求审计历史 / 报告 | ❌ 未实现 | 当前定位只保留实时结果 |

## 6. 未解决与已知风险

- 没有身份认证、速率限制与 ASGI 级请求体上限；默认只监听回环地址。
- `npm audit` 在当前镜像不可用，Python 侧未安装 `pip-audit`：依赖漏洞审计未完成。
- 前端构建仍有 >500 kB chunk 警告。
- 请求包审计没有响应分析、没有历史与报告。
- LLM 结果不可复现；评估样例规模小。

详见 `docs/limitations.md`。

## 7. 结论

- 两条主链路（源码扫描、请求包审计）均可用，评估脚本可重复运行。
- 课程文档（README、架构、限制、API、分析设计、评估、验收记录）齐备。
- 满足课程实践验收条件；不具备直接暴露到公网的条件。
