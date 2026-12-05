"""扫描报告的契约模型。

报告的数据来源是**已保存的扫描历史**，不接受调用方直接提交扫描结果：
这样能保证"只导出实际存在的扫描结果"，也避免把 UI 中的示例数据写进报告。

报告刻意**不包含完整源代码**：历史里本来就没有存，报告只带发现的最小证据片段。
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field

from app.schemas.finding import Finding
from app.schemas.http_request import RequestAnalyzerStatus
from app.schemas.scan import (
    AnalyzerStatus,
    LanguageId,
    ModelInputCoverage,
    ScanStatus,
    ScanSummary,
)

#: 报告结构版本。字段变更时递增，便于调用方判断兼容性。
REPORT_VERSION = 1

#: 每份报告都会附带的局限说明。放在契约里，避免不同导出格式各写一份而漂移。
REPORT_LIMITATIONS: tuple[str, ...] = (
    "ARGUS 是代码安全分析的辅助工具，不是安全证明工具；未发现漏洞不代表代码绝对安全。",
    "参与本次扫描的分析器及其结果见分析器状态与来源统计。",
    "confidence 表示分析器对自身判断的估计，不是漏洞真实发生的概率，也不能跨来源比较或相加。",
    "历史快照保存发现文字和证据片段，已尽量遮盖可识别的凭据，分享前请复核。",
    "若有分析器被跳过、不可用或失败，其结果不代表“没有问题”，请结合分析器状态判断。",
    "LLM 配置与调用状态见本次扫描记录。",
    "修复建议是候选方案，未经编译、执行或测试，应用前必须人工审查并重新测试。",
)

#: 请求包审计报告的局限说明。
REQUEST_REPORT_LIMITATIONS: tuple[str, ...] = (
    "ARGUS 的请求包审计只分析报文文本，不重放请求、不访问目标，不能确认服务端漏洞。",
    "载荷形态类只表示报文里出现了该形态的载荷，不代表目标站点存在该漏洞。",
    "历史只保存元数据、摘要、候选发现与分析器状态，不保存原始报文或完整脱敏报文。",
    "证据片段已尽量遮盖可识别的凭据，分享报告前请人工复核。",
    "LLM 结果不可复现；未发现问题不代表请求安全。",
    "confidence 是模型对自身判断的估计，不是漏洞真实发生的概率。",
)

#: 报告的文件名前缀与扩展名由服务端固定生成，不接受用户输入。
REPORT_FILENAME_PREFIX = "argus-report-"

#: 请求包审计报告的文件名前缀。
REQUEST_REPORT_FILENAME_PREFIX = "argus-request-report-"


class ReportFormat(str, Enum):
    """支持的导出格式。"""

    JSON = "json"
    MARKDOWN = "markdown"

    @property
    def extension(self) -> str:
        return "json" if self is ReportFormat.JSON else "md"

    @property
    def media_type(self) -> str:
        if self is ReportFormat.JSON:
            return "application/json; charset=utf-8"
        return "text/markdown; charset=utf-8"


class ReportScan(BaseModel):
    """报告中的扫描信息。"""

    scan_id: str
    created_at: datetime
    filename: str | None = None
    language: LanguageId | None = None
    status: ScanStatus
    source_encoding: str | None = None
    duration_ms: int = Field(ge=0)
    summary: ScanSummary


class ScanReport(BaseModel):
    """一份完整的扫描报告。"""

    report_version: int = REPORT_VERSION
    kind: str = "code_scan"
    generated_at: datetime
    scan: ReportScan
    analyzer_status: list[AnalyzerStatus] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: list(REPORT_LIMITATIONS))


class ReportRequestAudit(BaseModel):
    """请求包审计报告中的审计信息。"""

    audit_id: str
    created_at: datetime
    method: str
    path: str
    scheme: str | None = None
    http_version: str
    status: ScanStatus
    duration_ms: int = Field(ge=0)
    summary: ScanSummary
    redaction_count: int = Field(ge=0)
    redaction_categories: list[str] = Field(default_factory=list)
    edited: bool = False
    llm_invoked: bool = False
    llm_input: ModelInputCoverage | None = None


class RequestAuditReport(BaseModel):
    """一份完整的请求包审计报告。"""

    report_version: int = REPORT_VERSION
    kind: str = "request_audit"
    generated_at: datetime
    audit: ReportRequestAudit
    analyzer_status: list[RequestAnalyzerStatus] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[str] = Field(
        default_factory=lambda: list(REQUEST_REPORT_LIMITATIONS)
    )
