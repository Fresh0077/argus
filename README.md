<div align="center">

<img src="frontend/src/assets/logo-mark.png" alt="ARGUS" width="96" />

# ARGUS

### 智能代码安全分析与 HTTP 请求审计平台

![React](https://img.shields.io/badge/React-18.3.1-61DAFB?logo=react&logoColor=000000)
![TypeScript](https://img.shields.io/badge/TypeScript-5.9.3-3178C6?logo=typescript&logoColor=ffffff)
![Vite](https://img.shields.io/badge/Vite-7.3.7-646CFF?logo=vite&logoColor=ffffff)
![Ant Design](https://img.shields.io/badge/Ant%20Design-5.29.3-1677FF?logo=antdesign&logoColor=ffffff)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115.14-009688?logo=fastapi&logoColor=ffffff)
![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=ffffff)
![SQLite](https://img.shields.io/badge/SQLite-3-003B57?logo=sqlite&logoColor=ffffff)
![License](https://img.shields.io/badge/License-MIT-yellow)
![CI](https://github.com/Fresh0077/argus/actions/workflows/ci.yml/badge.svg)
![Version](https://img.shields.io/badge/version-0.1.0-blue)

一个面向开发与安全学习场景的 Web 安全辅助工具：以 LLM 语义分析为核心，结合代码特征上下文，提供候选风险发现、HTTP 请求审计、修复建议和扫描报告管理。

</div>

---

## 项目简介

ARGUS 是一个前后端分离的代码安全分析平台，主要包含两个工作场景：

- **代码安全分析**：提交源码文本或上传单个代码文件，提取语言、行数及代码结构等特征；当服务端 `.env` 启用 LLM 后，调用兼容 OpenAI Chat Completions 接口的模型进行语义分析，返回结构化的候选风险发现。
- **HTTP 请求包审计**：解析用户提供的 HTTP/1.x 请求文本，对敏感字段进行脱敏，展示待发送给模型的预览；用户确认后，才会将确认后的脱敏内容交给 LLM 分析。

平台还提供候选修复建议、差异预览、扫描与请求审计历史，以及 JSON / Markdown 报告导出。

> **定位声明**：ARGUS 是安全分析辅助工具，不是安全证明工具。模型结果可能误报或漏报；未发现问题不代表代码绝对安全。HTTP 请求包审计只分析报文文本，不会重放请求或访问目标服务，因此不属于 DAST，也不能据此确认服务端漏洞。

<details>
<summary>目录</summary>

- [项目简介](#项目简介)
- [功能特性](#功能特性)
- [使用流程](#使用流程)
- [界面预览](#界面预览)
- [技术栈](#技术栈)
- [项目结构](#项目结构)
- [环境要求](#环境要求)
- [快速开始](#快速开始)
- [环境变量](#环境变量)
- [生产构建](#生产构建)
- [常见问题](#常见问题)
- [数据管理](#数据管理)
- [API 与开发文档](#api-与开发文档)
- [测试](#测试)
- [样例集与评估](#样例集与评估)
- [当前能力边界](#当前能力边界)
- [版本与路线](#版本与路线)
- [License](#license)

</details>

## 功能特性

### 1. 代码安全分析

- 支持粘贴源码文本或上传单个代码文件。
- 支持 Python、JavaScript、TypeScript、PHP、Java、Go、Ruby、HTML、Vue 等语言识别（具体上传扩展名以配置为准）。
- 提取代码行数、字符数、函数、类和导入等结构特征，为分析提供上下文；这些特征本身不判定代码是否安全。
- LLM 调用由服务端 `.env` 的 `LLM_ENABLED` 控制；前端不提供请求级开关。
- 当前只有 LLM 这一路语义分析，不再包含本地规则或 Semgrep。
- 对模型输出进行结构化校验、漏洞类别校验和行号范围校验；证据片段由服务端根据源码与有效行号提取。
- 前端支持按严重程度和漏洞类型筛选候选发现，并查看详情与代码证据。

### 2. HTTP 请求包审计

- 解析 HTTP/1.x 请求行、请求头、Query、Cookie 和请求 Body。
- 对 Authorization、Cookie、敏感参数及常见令牌形式进行脱敏。
- 对参数做多层解码（URL、HTML 实体、Unicode、Base64），把解码视图作为模型上下文。
- 采用“先预览、再确认”的两阶段流程：预览阶段不调用 LLM；确认阶段校验预览指纹后才发送用户确认的脱敏文本。
- 支持用户检查和编辑脱敏预览内容。
- 报告敏感信息进入 URL、明文传输凭证、未观察到 CSRF 令牌、Content-Type 不一致，以及疑似 SQL 注入 / XSS / 命令注入载荷。
- 只报告报文本身可观察的信号，不确认服务端漏洞，也不重放请求。
- 正式审计结果写入独立历史，可按时间回看并导出 JSON / Markdown 报告。
- 历史只保存元数据、发现与分析器状态，不保存原始报文或完整脱敏报文。

### 3. 候选修复建议

- 根据目标代码行附近的有限上下文请求 LLM 生成候选修复方案；请求审计结果基于确认后的脱敏报文生成候选修复。
- 校验模型返回结构及修复内容，生成统一 Diff 供用户审阅。
- **不会自动修改、覆盖或执行用户的源代码。**
- 历史记录没有原始源码或报文，因此不提供从历史生成补丁的入口。

### 4. 历史记录与报告

- 使用 SQLite 保存扫描与请求审计的元数据、分析状态和候选发现，两张表分别存放。
- 两个模块共用一套历史列表与详情界面，支持分页查询、详情查看和删除。
- 支持导出 JSON 与 Markdown 格式报告，文件名分别带扫描或请求审计前缀。
- 历史记录和报告不保存完整源代码或原始报文，仅保留必要的摘要与证据片段。

### 5. 安全与隐私设计

- LLM 默认关闭；是否调用完全由服务端 `.env` 的 `LLM_ENABLED` 决定，请求中不包含 LLM 开关。
- 启用 LLM 后，待分析代码或经确认的脱敏请求文本会发送到所配置的第三方模型服务商。请勿提交真实密钥、个人数据或未获授权的代码。
- 上传文件进行类型、大小和编码校验；服务不会执行、编译或导入待分析代码。
- 配置限制 CORS 来源；状态变更接口校验 Origin。
- 对模型输出进行字段、类别、置信度和行号校验；错误响应避免回显源码、密钥和内部异常栈。

## 使用流程

### 源码扫描

1. 粘贴代码或上传单个文件；语言可留空，由后端自动识别。
2. 点击「开始扫描」，查看概览与代码特征。
3. 在「候选发现」中按严重程度、漏洞类型筛选，阅读证据与分析器建议。
4. 需要时生成候选补丁，在差异视图中人工审阅。
5. 结果保存后，可从「扫描历史」回看或导出 JSON / Markdown 报告。

### HTTP 请求包审计

1. 粘贴 HTTP/1.x 请求报文。
2. 点击「预览脱敏结果」；预览阶段不会调用 LLM。
3. 检查并可按需编辑脱敏后的报文。
4. 点击「确认发送并审计」，后端校验预览指纹后调用模型。
5. 在审计结果中查看风险信号、严重程度与处置建议，或从历史导出报告。

## 界面预览

### 源码扫描结果

<img src="docs/screenshots/scan-result.png" alt="源码扫描结果：输入区、严重程度统计、候选发现列表与详情" width="880" />

### HTTP 请求包审计

<img src="docs/screenshots/request-audit-preview.png" alt="HTTP 请求审计：脱敏摘要、可编辑预览与发送确认" width="880" />

### 历史记录详情

<img src="docs/screenshots/history-detail.png" alt="历史记录详情：概要与候选发现" width="880" />

## 技术栈

| 层次 | 技术 | 用途 |
|---|---|---|
| 前端 | React 18、TypeScript、Vite | Web 应用与交互界面 |
| UI | Ant Design 5 | 组件与页面布局 |
| 后端 | Python、FastAPI、Uvicorn | REST API 与业务编排 |
| 数据校验 | Pydantic、pydantic-settings | 请求/响应模型与配置管理 |
| HTTP 客户端 | httpx | 调用 OpenAI-compatible LLM API |
| 数据存储 | SQLite | 本地扫描与请求审计历史 |
| 测试 | Pytest、HTTPX TestClient、Vitest | 后端单元/集成测试与前端组件测试 |

## 项目结构

```text
argus/
├── backend/
│   ├── app/
│   │   ├── analyzers/       # 代码特征、LLM、修复建议、HTTP 报文分析
│   │   ├── api/routes/      # FastAPI 路由
│   │   ├── core/            # 配置、异常处理、上传与安全约束
│   │   ├── llm/             # 统一的 LLM HTTP 客户端
│   │   ├── schemas/         # Pydantic 数据契约
│   │   └── services/        # 扫描、审计、历史与报告服务
│   ├── scripts/             # 样例集评估工具
│   ├── tests/               # 自动化测试
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/      # 页面组件与历史记录共用外壳
│   │   ├── pages/           # 代码扫描与请求审计页面
│   │   ├── services/        # API 客户端
│   │   ├── types/           # 前后端契约类型
│   │   └── utils/           # 过滤、格式化等工具
│   ├── tests/               # Vitest 组件测试
│   └── package.json
├── docs/                    # 架构、API、安全、评估等文档
├── scripts/                 # dev.ps1 / dev.sh 一键启动
├── test_samples/            # 代码与 HTTP 报文样例（dev / test 划分）
├── LICENSE                  # MIT 许可协议
├── .env.example             # 后端配置模板
└── README.md
```

## 环境要求

- Python 3.11 或更高版本（已验证 3.13.5）
- Node.js `^20.19.0` 或 `>=22.12.0`（已验证 24.12.0）
- npm 10 或更高版本（已验证 11.6.2）
- 现代浏览器：Chrome、Edge 或 Chromium
- 已验证环境：Windows 11

## 快速开始

### 最快启动

```bash
git clone https://github.com/Fresh0077/argus.git
cd argus
```

### 配置 LLM（推荐）

LLM 是产生候选发现的唯一分析路径。不配置也能启动，但只能看到界面与代码特征提取。

先复制配置模板：

```powershell
Copy-Item .env.example .env
```

Git Bash / macOS / Linux：

```bash
cp .env.example .env
```

编辑项目根目录的 `.env`：

```dotenv
LLM_ENABLED=true
LLM_BASE_URL=https://你的模型服务地址/v1
LLM_API_KEY=你的_API_Key
LLM_MODEL=你的模型名称
```

保存后无需在此步骤启动服务；下一步的启动脚本会读取该配置。前端没有 LLM 开关，是否调用只取决于 `.env`。

> 真实密钥只写在本地 `.env`，该文件已被 `.gitignore` 忽略；不要写进 README、源码或提交历史。

### 启动

Windows PowerShell：

```powershell
.\scripts\dev.ps1
```

如果 PowerShell 提示执行策略限制，可改用：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\dev.ps1
```

Git Bash / macOS / Linux：

```bash
bash scripts/dev.sh
```

脚本会自动完成：

1. 检查 Python、Node、npm
2. 首次运行创建 `backend/.venv` 并安装后端依赖
3. 不存在 `.env` 时从 `.env.example` 复制
4. 启动后端并等待健康检查
5. 首次运行安装前端依赖并启动 Vite

启动后访问 <http://localhost:5173>。首次运行需要下载依赖，耗时取决于网络；后续启动会跳过已安装的依赖。

如果 `.env` 里 `LLM_ENABLED=false`，脚本会提示：可以浏览界面与特征提取，但不会产生候选发现。需要完整演示时，按下方「启用 LLM」配置后重启。

### 手动启动（分终端）

以下以 Windows PowerShell 为例。后端和前端需要分别启动，并保持两个终端运行。

#### 1. 获取项目

```bash
git clone https://github.com/Fresh0077/argus.git
cd argus
```

#### 2. 配置并启动后端

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cd ..
Copy-Item .env.example .env
```

默认配置下 LLM 处于关闭状态，后端仍可启动并提供代码特征提取等功能。启动服务：

```powershell
python -m uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

#### 3. 启动前端

在另一个终端中执行：

```powershell
cd frontend
npm install
npm run dev
```

浏览器访问：

```text
http://127.0.0.1:5173
```

开发环境下，Vite 会将 `/api` 请求代理到本地后端 `http://127.0.0.1:8000`。

#### 4. 启用 LLM

编辑项目根目录的 `.env`，配置以下项目：

```dotenv
LLM_ENABLED=true
LLM_BASE_URL=https://你的模型服务地址/v1
LLM_API_KEY=你的_API_Key
LLM_MODEL=你的模型名称
```

保存后重启后端。前端不提供 LLM 开关；模型是否被调用只取决于该配置。

> **隐私提醒**：启用 LLM 后，代码内容会发送到你配置的第三方模型服务商；HTTP 请求审计则只会在用户确认脱敏预览后发送确认文本。请先确认数据授权与服务商的数据处理政策。不要将 `.env` 或 API Key 提交到 Git 仓库。

#### Git Bash 等价命令

```bash
# 终端 1：后端
cd backend
python -m venv .venv
source .venv/Scripts/activate     # macOS / Linux 使用 .venv/bin/activate
python -m pip install -r requirements.txt
cd ..
cp .env.example .env
python -m uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000

# 终端 2：前端
cd frontend
npm install
npm run dev
```

## 环境变量

完整模板见 [`.env.example`](.env.example)。常用配置：

| 变量 | 默认值 | 说明 |
|---|---|---|
| `APP_HOST` / `APP_PORT` | `127.0.0.1` / `8000` | 后端监听地址；默认只允许本机访问 |
| `CORS_ALLOW_ORIGINS` | Vite 两个本地地址 | 允许的前端来源，状态变更接口还会校验 Origin |
| `TRUSTED_HOSTS` | `localhost,127.0.0.1,::1` | 允许的 Host 头 |
| `MAX_UPLOAD_SIZE_BYTES` | `1048576` | 单个上传文件字节上限 |
| `MAX_SOURCE_CODE_CHARS` | `200000` | 直接提交代码的字符上限 |
| `MAX_HTTP_REQUEST_CHARS` | `64000` | 单段 HTTP 报文上限 |
| `SCAN_TIMEOUT_SECONDS` | `60` | 单次扫描的软预算 |
| `LLM_ENABLED` | `false` | LLM 总开关，也是唯一开关 |
| `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL` | 空 | OpenAI-compatible 服务配置 |
| `LLM_MAX_INPUT_CHARS` | `12000` | 发送给模型的代码字符上限 |
| `HISTORY_ENABLED` | `true` | 是否保存扫描与请求审计历史 |
| `HISTORY_DB_PATH` | 空 | 留空时使用 `<项目根>/data/argus_history.db` |
| `VITE_API_BASE_URL` | 空 | 前端 API 基地址；为空时走 Vite 代理 |

> `.env` 已被 `.gitignore` 忽略；不要提交真实密钥。

## 生产构建

```powershell
cd frontend
npm ci
npm run build
```

`frontend/dist` 为静态产物。后端仍以 `uvicorn app.main:app` 运行，建议由 Nginx 等反向代理同时提供静态文件并把 `/api` 转发到后端。

- 前后端同源部署：`VITE_API_BASE_URL` 留空，代理 `/api`。
- 前后端分离部署：构建前设置 `VITE_API_BASE_URL=https://你的后端地址`，并把前端域名加入 `CORS_ALLOW_ORIGINS`，同时按实际域名配置 `TRUSTED_HOSTS`。
- 本项目**没有身份认证、速率限制或公网级防护**，默认只监听回环地址；不要直接暴露到公网。

## 常见问题

| 现象 | 处理 |
|---|---|
| 扫描成功但没有发现 | 检查 `.env` 的 `LLM_ENABLED` 与三项 LLM 配置，重启后端；前端没有 LLM 开关 |
| `llm=unavailable` | 地址、密钥或模型名缺失，或配置格式不合法 |
| 历史详情返回 503 | `HISTORY_ENABLED=false`，或数据库不可写 |
| 上传被拒绝 | 检查扩展名白名单、文件大小与编码 |
| 状态变更返回 403 | 浏览器 Origin 不在 `CORS_ALLOW_ORIGINS` 中 |
| 端口被占用 | 修改 `APP_PORT` 或 Vite 端口，并同步代理配置 |

## 数据管理

- 历史数据库默认位于 `data/argus_history.db`，其中保存扫描与请求审计的元数据、发现和分析器状态；不保存完整源码、原始报文或完整脱敏报文。
- 关闭历史：在 `.env` 中设置 `HISTORY_ENABLED=false`，重启后端。扫描与审计本身不受影响，但不会再写入新记录。
- 清空历史：停止后端，删除 `data/argus_history.db` 以及同目录下的 `-wal` / `-shm` 文件，重新启动后端会自动创建空库。
- 备份：停止后端后复制整个数据库文件即可；运行中直接复制可能漏掉 WAL 中的数据。
- 历史是只读快照，不能从历史重新分析或生成补丁。

## API 与开发文档

后端启动后可访问：

| 地址 | 说明 |
|---|---|
| `http://127.0.0.1:8000/` | 服务信息 |
| `http://127.0.0.1:8000/api/v1/health` | 健康检查 |
| `http://127.0.0.1:8000/docs` | Swagger / OpenAPI 交互式文档 |

主要 API：

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/api/v1/scan` | 提交代码文本进行分析 |
| `POST` | `/api/v1/scan/upload` | 上传代码文件进行分析 |
| `POST` | `/api/v1/audit/request` | HTTP 请求包预览与审计 |
| `POST` | `/api/v1/repair` | 生成候选修复建议 |
| `GET` | `/api/v1/history` | 查询扫描历史 |
| `GET` | `/api/v1/history/{scan_id}` | 查询历史详情 |
| `DELETE` | `/api/v1/history/{scan_id}` | 删除历史记录 |
| `GET` | `/api/v1/history/{scan_id}/report` | 导出扫描报告 |
| `GET` | `/api/v1/audit/request/history` | 查询请求审计历史 |
| `GET` | `/api/v1/audit/request/history/{audit_id}` | 查询请求审计详情 |
| `DELETE` | `/api/v1/audit/request/history/{audit_id}` | 删除请求审计历史 |
| `GET` | `/api/v1/audit/request/history/{audit_id}/report` | 导出请求审计报告 |

更多细节见：

- [`docs/architecture.md`](docs/architecture.md) — 模块职责与数据流
- [`docs/api.md`](docs/api.md) — 接口契约与示例
- [`docs/analysis-design.md`](docs/analysis-design.md) — 分析设计
- [`docs/request-audit.md`](docs/request-audit.md) — HTTP 请求包审计
- [`docs/evaluation.md`](docs/evaluation.md) — 样例集与评估结果
- [`docs/limitations.md`](docs/limitations.md) — 已知限制
- [`docs/acceptance.md`](docs/acceptance.md) — 验收记录
- [`docs/history.md`](docs/history.md) — 历史记录数据与接口
- [`docs/report.md`](docs/report.md) — 报告导出
- [`docs/repair.md`](docs/repair.md) — 候选修复
- [`docs/security-review.md`](docs/security-review.md) — 安全审查

## 测试

在项目根目录执行后端测试：

```powershell
cd backend
python -m pip install -r requirements.txt
python -m pytest
```

项目包含针对配置、安全边界、文件上传、语言识别、特征提取、LLM 输出解析、HTTP 报文解析与脱敏、历史记录、修复建议及报告导出的测试。

前端检查：

```powershell
cd frontend
npm run typecheck
npm run test
npm run build
```

当前基线：后端 **645 passed**，前端组件测试 **6 passed**。

以上检查由 [GitHub Actions](.github/workflows/ci.yml) 在 push 和 Pull Request 时自动执行。

## 样例集与评估

`test_samples/` 提供人工标注的 `vulnerable`、`secure` 和 `benign` 样例：

- 代码样例 **139 个**（风险 61 / 安全 66 / 普通 12），分为 dev 79、test 60；含 19 对 safe/unsafe 成对样例
- HTTP 报文样例 **67 个**（风险 44 / 安全 8 / 普通 15），分为 dev 35、test 32
- 代码覆盖 9 种语言与五类风险；HTTP 覆盖敏感信息、凭证、CSRF、Content-Type 与三类载荷
- 标注口径、样例说明与评估匹配规则见 [`test_samples/README.md`](test_samples/README.md)

如需运行真实 LLM 评估，在完成 LLM 配置后执行：

```powershell
cd backend
python -m scripts.evaluate --split dev --enable-llm
python -m scripts.evaluate --split test --enable-llm
python -m scripts.evaluate_http --split test --enable-llm
```

评估会将样例发送到配置的模型服务商。以下是 2026-12-06 与 2026-12-07 在本地配置模型上的结果：

| 样例集 | 划分 | 数量 | P | R | F1 |
|---|---|---:|---:|---:|---:|
| 代码分析 | dev | 79 | 0.925 | 1.000 | 0.961 |
| 代码分析 | **test** | 60 | **0.923** | **0.960** | **0.941** |
| HTTP 请求包审计 | dev | 35 | 0.960 | 1.000 | 0.980 |
| HTTP 请求包审计 | **test** | 32 | **0.857** | **0.900** | **0.878** |

test 集是后续新增样例，未参与提示词调整。代码 test 的错误集中在类别边界：
`yaml.Loader` 被归为动态执行，`Marshal.load` 额外报告了 XSS。HTTP test 的
Content-Type 判断仍不稳定，另有 CSRF 弱信号、合法 multipart 与普通主机参数
造成的误报。这些结果保留在原样，没有为提升指标修改样例或提示词。

这些数字只描述这两组样例，不代表真实项目检出率；口径与误报分析见
[`docs/evaluation.md`](docs/evaluation.md)。

## 当前能力边界

- 代码分析以单份源码文本为输入，不提供跨文件、跨函数的数据流或污点追踪分析。
- 代码特征提取只提供上下文信息，不独立判断漏洞。
- 当前只有 LLM 这一路语义分析，没有本地规则、启发式线索或 Semgrep。
- LLM 结果具有不确定性，可能误报或漏报；`findings` 为空不等于代码安全。
- HTTP 审计只解析 HTTP/1.x 报文文本，不发送网络请求、不重放请求、不访问目标，也不执行请求 Body；载荷类发现只表示请求里出现该形态，不代表服务端存在漏洞。
- 历史记录是只读快照：不保存源码或原始报文，不能从历史重新分析或生成补丁。
- 候选修复仅供人工审阅，不自动应用补丁、不执行代码。
- 不提供安全评分，也不替代专业代码审计、渗透测试或上线前安全验证。

## 版本与路线

当前版本：**v0.1.0**

| 能力 | 状态 |
|---|---|
| 源码扫描、代码特征提取、LLM 语义分析 | 已完成 |
| HTTP 请求包审计、多层解码、脱敏预览与确认 | 已完成 |
| 候选修复与 Diff 审阅 | 已完成 |
| 扫描 / 请求审计历史与 JSON、Markdown 报告 | 已完成 |
| dev / test 样例评估（代码与 HTTP） | 已完成 |
| 身份认证、速率限制、公网级防护 | 未实现 |
| 跨文件 / 跨函数数据流分析 | 未实现 |
| 自动应用补丁 | 不计划 |

ARGUS 仍在持续开发中。当前重点是完善分析质量评估、补充更多真实且可复现的测试样例、改进前端可访问性与交互细节，以及持续维护安全边界与文档。功能状态以仓库当前代码为准。

## License

本项目采用 [MIT License](LICENSE)。

Copyright (c) 2026 Fresh0077

你可以在 MIT 许可范围内自由使用、修改、分发和再许可，但需保留版权声明与许可声明。
