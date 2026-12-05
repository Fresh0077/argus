"""HTTP 请求包审计历史的 SQLite 读写。

边界（与源码扫描历史一致）：

- 只保存元数据、摘要、发现与分析器状态；
- **不保存原始报文，也不保存完整脱敏报文**；
- 写入前对发现文字做凭据遮挡；
- 写入失败不影响本次审计响应。

与扫描历史共用同一个数据库文件、连接与版本管理（``schema_version=2``），
但使用独立表 ``request_audit_history``。
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError

from app.core.config import settings
from app.core.history_privacy import protect_findings
from app.schemas.enums import FindingSource
from app.schemas.finding import Finding
from app.schemas.history import HISTORY_PAGE_SIZE_MAX
from app.schemas.http_request import RequestAnalyzerStatus, RequestAuditResponse
from app.schemas.request_history import (
    RequestHistoryDetail,
    RequestHistoryItem,
    RequestHistoryListResponse,
)
from app.schemas.scan import SeverityCounts
from app.services.history_service import (
    HistoryDisabledError,
    HistoryNotFoundError,
    HistoryStoreError,
    history_connection,
)

logger = logging.getLogger(__name__)

_METADATA_COLUMNS = (
    "audit_id, created_at, method, path, scheme, http_version, status, "
    "duration_ms, total_findings, severity_counts_json, source_counts_json, "
    "redaction_count, redaction_categories_json, edited, llm_invoked, llm_input_json"
)
_COLUMNS = f"{_METADATA_COLUMNS}, findings_json, analyzer_status_json"


def save_request_audit(response: RequestAuditResponse) -> bool:
    """把一次正式审计写入历史。

    预览阶段没有发现，不写入；历史关闭或写入失败返回 False，不抛异常。
    """
    if not settings.history_enabled or response.preview_only:
        return False

    created_at = datetime.now(timezone.utc)
    params = (
        response.audit_id,
        created_at.isoformat(timespec="seconds"),
        response.parsed.method,
        response.parsed.path,
        response.parsed.scheme,
        response.parsed.http_version,
        response.status.value,
        response.duration_ms,
        response.summary.total_findings,
        json.dumps(
            response.summary.severity_counts.model_dump(mode="json"),
            ensure_ascii=False,
        ),
        json.dumps(
            {key.value: value for key, value in response.summary.source_counts.items()},
            ensure_ascii=False,
        ),
        response.redaction.redacted_count,
        json.dumps(response.redaction.categories, ensure_ascii=False),
        int(response.edited),
        int(response.llm_invoked),
        (
            json.dumps(response.llm_input.model_dump(mode="json"), ensure_ascii=False)
            if response.llm_input is not None
            else None
        ),
        json.dumps(
            [
                item.model_dump(mode="json")
                for item in protect_findings(response.findings)
            ],
            ensure_ascii=False,
        ),
        json.dumps(
            [item.model_dump(mode="json") for item in response.analyzer_status],
            ensure_ascii=False,
        ),
    )

    try:
        with history_connection() as connection:
            connection.execute(
                f"INSERT OR REPLACE INTO request_audit_history ({_COLUMNS}) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params,
            )
            connection.commit()
    except HistoryStoreError:
        return False
    return True


def list_request_history(page: int, page_size: int) -> RequestHistoryListResponse:
    """分页读取请求审计历史，按时间从新到旧。"""
    if page < 1:
        raise ValueError("page 必须大于等于 1")
    if not 1 <= page_size <= HISTORY_PAGE_SIZE_MAX:
        raise ValueError(f"page_size 必须在 1 到 {HISTORY_PAGE_SIZE_MAX} 之间")

    if not settings.history_enabled:
        return RequestHistoryListResponse(
            enabled=False,
            items=[],
            total=0,
            page=page,
            page_size=page_size,
            total_pages=0,
        )

    offset = (page - 1) * page_size
    with history_connection() as connection:
        total = int(
            connection.execute(
                "SELECT COUNT(*) AS total FROM request_audit_history"
            ).fetchone()["total"]
        )
        rows = connection.execute(
            f"SELECT {_METADATA_COLUMNS} FROM request_audit_history "
            "ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
            (page_size, offset),
        ).fetchall()

    items = [_row_to_item(row) for row in rows]
    total_pages = (total + page_size - 1) // page_size if total else 0
    return RequestHistoryListResponse(
        enabled=True,
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def get_request_history(audit_id: str) -> RequestHistoryDetail:
    """读取一条请求审计历史的完整结果。"""
    if not settings.history_enabled:
        raise HistoryDisabledError("请求审计历史功能未启用。")

    with history_connection() as connection:
        row = connection.execute(
            f"SELECT {_COLUMNS} FROM request_audit_history WHERE audit_id = ?",
            (audit_id,),
        ).fetchone()

    if row is None:
        raise HistoryNotFoundError("请求审计记录不存在。")
    return _row_to_detail(row)


def delete_request_history(audit_id: str) -> bool:
    """删除一条请求审计历史；返回是否确实删除。"""
    if not settings.history_enabled:
        raise HistoryDisabledError("请求审计历史功能未启用。")

    with history_connection() as connection:
        cursor = connection.execute(
            "DELETE FROM request_audit_history WHERE audit_id = ?", (audit_id,)
        )
        connection.commit()
        return cursor.rowcount > 0


def _row_to_item(row: sqlite3.Row) -> RequestHistoryItem:
    severity_counts, source_counts = _parse_summary(row)
    llm_input = _parse_llm_input(row["llm_input_json"])
    try:
        return RequestHistoryItem(
            audit_id=row["audit_id"],
            created_at=_parse_created_at(row["created_at"]),
            method=row["method"],
            path=row["path"],
            scheme=row["scheme"],
            http_version=row["http_version"],
            status=row["status"],
            duration_ms=row["duration_ms"],
            total_findings=row["total_findings"],
            severity_counts=severity_counts,
            source_counts=source_counts,
            redaction_count=row["redaction_count"],
            redaction_categories=json.loads(row["redaction_categories_json"]),
            edited=bool(row["edited"]),
            llm_invoked=bool(row["llm_invoked"]),
            llm_input=llm_input,
        )
    except (ValueError, TypeError, ValidationError) as exc:
        logger.warning("请求审计历史记录内容无法解析：%s", type(exc).__name__)
        raise HistoryStoreError("请求审计历史记录的内容无法读取，可能已损坏。") from exc


def _row_to_detail(row: sqlite3.Row) -> RequestHistoryDetail:
    item = _row_to_item(row)
    try:
        raw_findings: Any = json.loads(row["findings_json"])
        raw_status: Any = json.loads(row["analyzer_status_json"])
        findings = [Finding.model_validate(entry) for entry in raw_findings]
        analyzer_status = [
            RequestAnalyzerStatus.model_validate(entry) for entry in raw_status
        ]
    except (ValueError, TypeError, ValidationError) as exc:
        logger.warning("请求审计历史记录内容无法解析：%s", type(exc).__name__)
        raise HistoryStoreError("请求审计历史记录的内容无法读取，可能已损坏。") from exc

    return RequestHistoryDetail(
        **item.model_dump(),
        findings=protect_findings(findings),
        analyzer_status=analyzer_status,
    )


def _parse_summary(
    row: sqlite3.Row,
) -> tuple[SeverityCounts, dict[FindingSource, int]]:
    try:
        severity_counts = SeverityCounts.model_validate(
            json.loads(row["severity_counts_json"])
        )
        raw_sources = json.loads(row["source_counts_json"])
        source_counts = {
            FindingSource(key): int(value) for key, value in raw_sources.items()
        }
    except (ValueError, TypeError, AttributeError, ValidationError) as exc:
        logger.warning("请求审计历史摘要无法解析：%s", type(exc).__name__)
        raise HistoryStoreError("请求审计历史记录的内容无法读取，可能已损坏。") from exc
    return severity_counts, source_counts


def _parse_llm_input(raw: str | None) -> Any:
    if not raw:
        return None
    from app.schemas.scan import ModelInputCoverage

    try:
        return ModelInputCoverage.model_validate(json.loads(raw))
    except (ValueError, TypeError, ValidationError):
        # llm_input 只是展示用元数据，损坏时置空而不是让整条记录不可读。
        return None


def _parse_created_at(value: str) -> datetime:
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise HistoryStoreError("请求审计历史记录的时间信息无法读取。") from exc