"""HTTP 请求包审计历史与报告接口。

    GET    /api/v1/audit/request/history
    GET    /api/v1/audit/request/history/{audit_id}
    DELETE /api/v1/audit/request/history/{audit_id}
    GET    /api/v1/audit/request/history/{audit_id}/report?format=json|markdown

数据源固定为请求审计历史；历史不保存原始报文或完整脱敏报文。
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Path, Query, Response

from app.core.errors import ApiError
from app.schemas.enums import ErrorCode
from app.schemas.history import (
    HISTORY_PAGE_SIZE_DEFAULT,
    HISTORY_PAGE_SIZE_MAX,
)
from app.schemas.report import ReportFormat
from app.schemas.request_history import (
    RequestHistoryDetail,
    RequestHistoryListResponse,
)
from app.services import request_report_service, request_history_service
from app.services.history_service import (
    HistoryDisabledError,
    HistoryNotFoundError,
    HistoryStoreError,
)

router = APIRouter(tags=["request-history"])

AuditId = Annotated[
    str,
    Path(description="请求审计编号，16 位小写十六进制", pattern=r"^[0-9a-f]{16}$"),
]

_ERROR_RESPONSES: dict[int | str, dict[str, object]] = {
    404: {"description": "请求审计记录不存在"},
    422: {"description": "审计编号或分页参数不合法"},
    503: {"description": "历史功能未启用或数据库暂时不可用"},
}


@router.get(
    "/audit/request/history",
    response_model=RequestHistoryListResponse,
    summary="分页获取请求审计历史",
    description=(
        "只返回元数据，不含发现明细。历史不保存原始报文或完整脱敏报文。\n\n"
        "历史关闭时 `enabled=false`，`items` 为空，而不是“没有记录”。"
    ),
    responses=_ERROR_RESPONSES,
)
def list_request_audit_history(
    page: Annotated[int, Query(ge=1, description="页码，从 1 开始")] = 1,
    page_size: Annotated[
        int,
        Query(ge=1, le=HISTORY_PAGE_SIZE_MAX, description="每页条数"),
    ] = HISTORY_PAGE_SIZE_DEFAULT,
) -> RequestHistoryListResponse:
    try:
        return request_history_service.list_request_history(page, page_size)
    except HistoryStoreError as exc:
        raise ApiError(
            status_code=503,
            code=ErrorCode.HISTORY_UNAVAILABLE,
            message=str(exc),
        ) from exc


@router.get(
    "/audit/request/history/{audit_id}",
    response_model=RequestHistoryDetail,
    summary="读取请求审计历史详情",
    responses=_ERROR_RESPONSES,
)
def get_request_audit_history(audit_id: AuditId) -> RequestHistoryDetail:
    try:
        return request_history_service.get_request_history(audit_id)
    except HistoryDisabledError as exc:
        raise ApiError(
            status_code=503,
            code=ErrorCode.HISTORY_DISABLED,
            message=str(exc),
        ) from exc
    except HistoryNotFoundError as exc:
        raise ApiError(
            status_code=404,
            code=ErrorCode.HISTORY_NOT_FOUND,
            message=str(exc),
        ) from exc
    except HistoryStoreError as exc:
        raise ApiError(
            status_code=503,
            code=ErrorCode.HISTORY_UNAVAILABLE,
            message=str(exc),
        ) from exc


@router.delete(
    "/audit/request/history/{audit_id}",
    status_code=204,
    summary="删除请求审计历史",
    responses=_ERROR_RESPONSES,
)
def delete_request_audit_history(audit_id: AuditId) -> Response:
    try:
        deleted = request_history_service.delete_request_history(audit_id)
    except HistoryDisabledError as exc:
        raise ApiError(
            status_code=503,
            code=ErrorCode.HISTORY_DISABLED,
            message=str(exc),
        ) from exc
    except HistoryStoreError as exc:
        raise ApiError(
            status_code=503,
            code=ErrorCode.HISTORY_UNAVAILABLE,
            message=str(exc),
        ) from exc

    if not deleted:
        raise ApiError(
            status_code=404,
            code=ErrorCode.HISTORY_NOT_FOUND,
            message="请求审计记录不存在。",
        )
    return Response(status_code=204)


@router.get(
    "/audit/request/history/{audit_id}/report",
    summary="导出请求审计报告",
    response_class=Response,
    description=(
        "从请求审计历史生成报告，支持 `format=json`（默认）与 `format=markdown`。\n\n"
        "报告包含审计编号、时间、方法、路径、摘要、脱敏统计、分析器状态、"
        "候选发现与局限说明；**不包含原始报文或完整脱敏报文**。"
    ),
    responses=_ERROR_RESPONSES,
)
def export_request_audit_report(
    audit_id: AuditId,
    report_format: Annotated[
        Literal["json", "markdown"],
        Query(alias="format", description="报告格式：json 或 markdown"),
    ] = "json",
) -> Response:
    try:
        content, media_type, filename = request_report_service.export_request_report(
            audit_id, ReportFormat(report_format)
        )
    except HistoryDisabledError as exc:
        raise ApiError(
            status_code=503,
            code=ErrorCode.HISTORY_DISABLED,
            message=str(exc),
        ) from exc
    except HistoryNotFoundError as exc:
        raise ApiError(
            status_code=404,
            code=ErrorCode.HISTORY_NOT_FOUND,
            message=str(exc),
        ) from exc
    except HistoryStoreError as exc:
        raise ApiError(
            status_code=503,
            code=ErrorCode.HISTORY_UNAVAILABLE,
            message=str(exc),
        ) from exc

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )