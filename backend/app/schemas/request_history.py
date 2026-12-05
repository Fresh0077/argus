"""HTTP 请求包审计历史的 API 契约。

与源码扫描历史分开：请求审计的元数据是方法、路径、脱敏统计与模型调用状态，
没有文件名、语言与源码编码。

**历史只保存结果，不保存原始报文，也不保存完整脱敏报文。**
证据只以每条发现自带的 ``evidence`` 片段形式存在。
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, Field, StringConstraints

from app.schemas.enums import FindingSource, ScanStatus
from app.schemas.finding import Finding
from app.schemas.http_request import RequestAnalyzerStatus
from app.schemas.scan import ModelInputCoverage, SeverityCounts

AuditId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{16}$")]


class RequestHistoryItem(BaseModel):
    """列表中的一条请求审计历史（不含发现明细）。"""

    audit_id: AuditId
    created_at: datetime
    method: str
    path: str
    scheme: str | None = None
    http_version: str
    status: ScanStatus
    duration_ms: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    severity_counts: SeverityCounts
    source_counts: dict[FindingSource, int] = Field(default_factory=dict)
    redaction_count: int = Field(ge=0)
    redaction_categories: list[str] = Field(default_factory=list)
    edited: bool = False
    llm_invoked: bool = False
    llm_input: ModelInputCoverage | None = None


class RequestHistoryDetail(RequestHistoryItem):
    """一条请求审计历史的完整结果。"""

    findings: list[Finding] = Field(default_factory=list)
    analyzer_status: list[RequestAnalyzerStatus] = Field(default_factory=list)


class RequestHistoryListResponse(BaseModel):
    """分页后的请求审计历史。

    ``enabled`` 为 False 表示服务端关闭了历史功能。
    """

    enabled: bool
    items: list[RequestHistoryItem] = Field(default_factory=list)
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    total_pages: int = Field(ge=0)