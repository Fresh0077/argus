"""HTTP 请求包审计的编排层。

流程：

1. 解析原始报文（失败即拒绝，不做“尽量修一修”）；
2. 脱敏，得到可发送给 LLM 的文本与指纹；
3. 按需调用 LLM（必须已确认预览且指纹一致）；
4. 统计并返回带分析器状态的响应。

请求包审计只保留 LLM 这一路分析：预览阶段只做解析与脱敏，不产生发现。
本模块不做持久化：请求报文与审计结果都不写入历史或数据库。
"""

from __future__ import annotations

import hashlib
import secrets
import time

from app.analyzers.http_request.detector import (
    RequestLlmOutcome,
    detect_request_llm_findings,
)
from app.analyzers.http_request.parser import MAX_TARGET_LENGTH, RawHttpRequest, parse_http_request
from app.analyzers.http_request.redaction import redact_http_request
from app.analyzers.line_index import LineIndex
from app.core.config import settings
from app.schemas.enums import SEVERITY_RANK, AnalyzerState, RequestAnalyzerName
from app.schemas.finding import Finding
from app.schemas.http_request import (
    REDACTED_PLACEHOLDER,
    ParsedRequestSummary,
    RedactionSummary,
    RequestAnalyzerStatus,
    RequestAuditRequest,
    RequestAuditResponse,
    RequestBodySummary,
    RequestHeaderSummary,
    RequestParameterSummary,
)
from app.schemas.scan import ModelInputCoverage, ScanStatus, ScanSummary

#: 响应中最多列出的参数条数。完整数量由 ``parameter_count`` 给出，
#: 避免超长查询串把响应体撑大。
_MAX_SUMMARY_PARAMETERS = 200

#: 参数解码视图的条数与单值长度上限，避免把提示词撑大。
_MAX_DECODED_PARAMETERS = 40
_MAX_DECODED_CHARS = 300

#: 单条报文最多分几个窗口分析。请求报文通常远小于源码，这里只是兜底。
_MAX_REQUEST_WINDOWS = 8


class RequestAuditConfirmationError(ValueError):
    """启用 LLM 前缺少确认。"""


class RequestAuditPreviewOutdated(ValueError):
    """确认的预览指纹与当前报文不一致。"""


def audit_http_request(payload: RequestAuditRequest) -> RequestAuditResponse:
    """执行一次请求包审计。

    异常：
        RequestParseError：报文无法解析（路由层转 422）。
        RequestAuditConfirmationError：启用 LLM 但未确认预览（路由层转 422）。
        RequestAuditPreviewOutdated：指纹不一致（路由层转 409）。
    """
    start = time.perf_counter()

    original = parse_http_request(payload.raw_request, max_chars=settings.max_http_request_chars)
    baseline = redact_http_request(original)
    audit_text = payload.redacted_request if payload.redacted_request is not None else baseline.text
    edited = audit_text != baseline.text
    # 摘要与提示词的所有元数据都来自同一份确认文本。
    request = parse_http_request(
        audit_text,
        max_chars=max(settings.max_http_request_chars, len(baseline.text)),
        max_target_chars=max(MAX_TARGET_LENGTH, len(baseline.text.partition("\n")[0].split()[1])),
    )
    fingerprint = hashlib.sha256(audit_text.encode("utf-8")).hexdigest() if edited else baseline.fingerprint
    parsed_at = time.perf_counter()

    preview_only = payload.preview_only
    if preview_only:
        llm = RequestLlmOutcome(
            state=AnalyzerState.SKIPPED,
            reason="预览模式：未调用 LLM。预览阶段只解析与脱敏，不产生审计发现。",
        )
    else:
        if not payload.confirm_send:
            raise RequestAuditConfirmationError(
                "调用 LLM 前必须查看脱敏预览并确认发送。"
            )
        if payload.preview_fingerprint != fingerprint:
            raise RequestAuditPreviewOutdated(
                "脱敏预览与当前报文不一致（报文可能已被修改），请重新预览后再确认。"
            )
        try:
            llm = _run_request_llm(audit_text, request)
        except Exception:
            llm = RequestLlmOutcome(state=AnalyzerState.FAILED, reason="模型审计未能完成，请检查模型配置后重试。", attempted=False)

    after_llm = time.perf_counter()

    findings = _sort_findings(llm.findings)
    analyzer_status = _build_status(
        llm=llm,
        parse_ms=int((parsed_at - start) * 1000),
        llm_ms=int((after_llm - parsed_at) * 1000),
    )

    status = (
        ScanStatus.COMPLETED
        if llm.state == AnalyzerState.SUCCESS
        else ScanStatus.PARTIAL
    )

    return RequestAuditResponse(
        audit_id=secrets.token_hex(8),
        status=status,
        preview_only=preview_only,
        edited=edited,
        parsed=_build_parsed_summary(request, audit_text),
        redacted_request=audit_text,
        preview_fingerprint=fingerprint,
        redaction=RedactionSummary(
            redacted_count=baseline.redacted_count,
            categories=list(baseline.categories),
        ),
        findings=findings,
        summary=ScanSummary.from_findings(findings),
        analyzer_status=analyzer_status,
        duration_ms=int((after_llm - start) * 1000),
        llm_invoked=llm.attempted,
        llm_input=llm.coverage,
    )


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    """按严重等级、行号与类别稳定排序。"""
    return sorted(
        findings,
        key=lambda item: (
            SEVERITY_RANK[item.severity],
            item.line_start or 0,
            item.vulnerability_type,
        ),
    )


def _build_status(
    *,
    llm: RequestLlmOutcome,
    parse_ms: int,
    llm_ms: int,
) -> list[RequestAnalyzerStatus]:
    """构造解析与 LLM 两部分状态；非成功状态必须带原因。"""
    return [
        RequestAnalyzerStatus(
            name=RequestAnalyzerName.PARSE,
            state=AnalyzerState.SUCCESS,
            duration_ms=parse_ms,
            findings_count=0,
        ),
        RequestAnalyzerStatus(
            name=RequestAnalyzerName.LLM,
            state=llm.state,
            reason=llm.reason,
            duration_ms=(
                llm_ms
                if llm.state in {AnalyzerState.SUCCESS, AnalyzerState.FAILED}
                else None
            ),
            findings_count=len(llm.findings),
        ),
    ]


def _run_request_llm(audit_text: str, request: RawHttpRequest) -> RequestLlmOutcome:
    """按字符预算把报文切成连续窗口，逐窗审计并合并结果。

    请求报文的结构是整体的，但按行分窗仍然保留真实行号；
    每个窗口都携带方法、协议与 Content-Type 等元数据，避免丢失基本上下文。
    任一步失败即整次审计失败，不把部分结果当成完整结果。
    """
    index = LineIndex(audit_text)
    starts = _plan_request_windows(index, settings.llm_max_input_chars)
    decoded_all = _build_decoded_parameters(request)

    collected: list[Finding] = []
    last_covered = 0
    last_line_chars: int | None = None
    outcome: RequestLlmOutcome | None = None

    for position, start in enumerate(starts):
        end = starts[position + 1] - 1 if position + 1 < len(starts) else index.line_count
        outcome = detect_request_llm_findings(
            audit_text,
            method=request.method,
            http_version=request.http_version,
            scheme=request.scheme,
            content_type=request.body_content_type,
            body_kind=request.body_kind,
            decoded_parameters=_parameters_in_window(decoded_all, start, end),
            start_line=start,
        )
        if outcome.state is not AnalyzerState.SUCCESS or outcome.coverage is None:
            return outcome
        collected.extend(outcome.findings)
        last_covered = start + outcome.coverage.included_lines - 1
        last_line_chars = outcome.coverage.last_line_chars

    if outcome is None:
        return RequestLlmOutcome(state=AnalyzerState.SKIPPED, reason="报文为空，没有可分析的内容。")

    return RequestLlmOutcome(
        state=AnalyzerState.SUCCESS,
        findings=_dedupe_findings(collected),
        coverage=ModelInputCoverage(
            total_lines=index.line_count,
            included_lines=max(0, last_covered),
            last_line_chars=last_line_chars,
        ),
        attempted=True,
    )


def _plan_request_windows(index: LineIndex, max_chars: int) -> list[int]:
    """返回每个窗口的起始行号；窗口首尾相接、不重叠。"""
    if max_chars <= 0:
        raise ValueError("max_chars 必须为正数")

    total = index.line_count
    if total == 0:
        return [1]

    width = len(str(max(1, total)))
    starts: list[int] = []
    number = 1
    while number <= total and len(starts) < _MAX_REQUEST_WINDOWS:
        starts.append(number)
        remaining = max_chars
        first = True
        while number <= total:
            line = index.line_text(number)
            prefix = f"{number:>{width}}: "
            cost = len(prefix) + len(line) + (0 if first else 1)
            if cost > remaining:
                break
            remaining -= cost
            first = False
            number += 1
        if number == starts[-1]:
            number += 1
    return starts


def _parameters_in_window(
    parameters: list[dict[str, object]], start_line: int, end_line: int
) -> list[dict[str, object]]:
    """只保留落在本窗口行范围内的参数。"""
    return [
        item
        for item in parameters
        if isinstance(item.get("line"), int)
        and start_line <= item["line"] <= end_line
    ]


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """按 (类别, 起始行) 去重，避免窗口边界重复报告。"""
    seen: set[tuple[str, int | None]] = set()
    kept: list[Finding] = []
    for finding in findings:
        key = (finding.vulnerability_type, finding.line_start)
        if key in seen:
            continue
        seen.add(key)
        kept.append(finding)
    return kept


def _build_decoded_parameters(
    request: RawHttpRequest,
) -> list[dict[str, object]]:
    """构造“参数解码视图”：只保留多层解码后与原值不同的参数。

    值已经过脱敏；占位符本身没有分析价值，直接跳过。
    视图随提示词一起发送，行号仍指向参数所在报文行。
    """
    items: list[dict[str, object]] = []
    seen: set[tuple[str, str, str]] = set()

    for parameter in request.parameters:
        decoded = parameter.decoded_value
        if not decoded or decoded == parameter.value:
            continue
        if REDACTED_PLACEHOLDER in decoded or REDACTED_PLACEHOLDER in parameter.raw_value:
            continue
        cleaned = "".join(
            char
            for char in decoded
            if char >= " " and char != "" and not "" <= char <= ""
        )[:_MAX_DECODED_CHARS]
        if not cleaned:
            continue
        key = (parameter.location, parameter.name, cleaned)
        if key in seen:
            continue
        seen.add(key)
        items.append(
            {
                "location": parameter.location,
                "name": _safe_label(parameter.name, limit=120),
                "line": parameter.line,
                "value": cleaned,
            }
        )
        if len(items) >= _MAX_DECODED_PARAMETERS:
            break

    return items


def _safe_label(value: str, *, limit: int = 200) -> str:
    """去掉控制字符并截断，避免摘要里的名称破坏单行展示。"""
    cleaned = "".join(
        char
        for char in value
        if char >= " " and char != "\x7f" and not "\x80" <= char <= "\x9f"
    )
    return cleaned[:limit] or "unknown"


def _build_parsed_summary(
    request: RawHttpRequest, audit_text: str
) -> ParsedRequestSummary:
    """构造脱敏后的解析摘要。"""
    return ParsedRequestSummary(
        method=request.method,
        target=request.target,
        path=request.path,
        http_version=request.http_version,
        scheme=request.scheme,
        header_count=len(request.headers),
        headers=[
            RequestHeaderSummary(name=_safe_label(header.name), line=header.line)
            for header in request.headers
        ],
        parameter_count=len(request.parameters),
        parameters=[
            RequestParameterSummary(
                name=_safe_label(parameter.name),
                location=parameter.location,
                line=parameter.line,
            )
            for parameter in request.parameters[:_MAX_SUMMARY_PARAMETERS]
        ],
        cookie_count=len(request.cookies),
        body=RequestBodySummary(
            kind=request.body_kind,
            content_type=(
                request.body_content_type[:200]
                if request.body_content_type is not None
                else None
            ),
            length=len(request.body),
            line_start=request.body_start_line if request.body else None,
        ),
        # 用 LineIndex 的行数语义：末尾换行是行终止符，不额外算一行。
        line_count=LineIndex(audit_text).line_count,
    )
