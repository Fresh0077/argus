"""HTTP 请求包审计报告的生成与序列化。

与源码扫描报告共用 Markdown 渲染工具（转义、表格、发现区块），
但数据组装独立：审计信息、脱敏统计与模型调用状态只存在于本报告。

数据来源固定为请求审计历史；不包含原始报文或完整脱敏报文。
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from app.schemas.enums import RequestAnalyzerName, Severity
from app.schemas.report import (
    REQUEST_REPORT_FILENAME_PREFIX,
    REQUEST_REPORT_LIMITATIONS,
    ReportFormat,
    ReportRequestAudit,
    RequestAuditReport,
)
from app.schemas.request_history import RequestHistoryDetail
from app.schemas.scan import ScanSummary
from app.services.report_service import (
    analyzer_state_label,
    cell_text,
    escape_markdown,
    format_report_datetime,
    plain_text,
    render_finding_markdown,
    scan_status_label,
    severity_label,
)
from app.services.request_history_service import get_request_history

_ANALYZER_LABELS: dict[RequestAnalyzerName, str] = {
    RequestAnalyzerName.PARSE: "报文解析",
    RequestAnalyzerName.LLM: "LLM 审计",
}


def build_request_report(detail: RequestHistoryDetail) -> RequestAuditReport:
    """把一条请求审计历史转换成报告模型。"""
    return RequestAuditReport(
        generated_at=datetime.now(timezone.utc),
        audit=ReportRequestAudit(
            audit_id=detail.audit_id,
            created_at=detail.created_at,
            method=detail.method,
            path=detail.path,
            scheme=detail.scheme,
            http_version=detail.http_version,
            status=detail.status,
            duration_ms=detail.duration_ms,
            summary=ScanSummary(
                total_findings=detail.total_findings,
                severity_counts=detail.severity_counts,
                source_counts=detail.source_counts,
            ),
            redaction_count=detail.redaction_count,
            redaction_categories=list(detail.redaction_categories),
            edited=detail.edited,
            llm_invoked=detail.llm_invoked,
            llm_input=detail.llm_input,
        ),
        analyzer_status=detail.analyzer_status,
        findings=detail.findings,
        limitations=list(REQUEST_REPORT_LIMITATIONS),
    )


def export_request_report(
    audit_id: str, report_format: ReportFormat
) -> tuple[str, str, str]:
    """读取历史并生成请求审计报告。

    返回 ``(内容, media_type, 文件名)``；异常与历史接口一致。
    """
    detail = get_request_history(audit_id)
    report = build_request_report(detail)

    if report_format is ReportFormat.JSON:
        content = json.dumps(
            report.model_dump(mode="json"), ensure_ascii=False, indent=2
        )
    else:
        content = render_request_markdown(report)

    filename = (
        f"{REQUEST_REPORT_FILENAME_PREFIX}{detail.audit_id}.{report_format.extension}"
    )
    return content + "\n", report_format.media_type, filename


def render_request_markdown(report: RequestAuditReport) -> str:
    """把请求审计报告渲染成 Markdown。"""
    audit = report.audit
    llm_input = (
        "未记录"
        if audit.llm_input is None
        else (
            f"全部 {audit.llm_input.total_lines} 行"
            if audit.llm_input.included_lines == audit.llm_input.total_lines
            and audit.llm_input.last_line_chars is None
            else f"前 {audit.llm_input.included_lines} 行，共 {audit.llm_input.total_lines} 行"
        )
    )

    lines: list[str] = [
        "# ARGUS HTTP 请求包审计报告",
        "",
        "> 本报告由 ARGUS 自动生成，用于辅助人工复核，不是安全证明。",
        "",
        "## 审计信息",
        "",
        "| 字段 | 值 |",
        "|---|---|",
        f"| 审计编号 | `{audit.audit_id}` |",
        f"| 审计时间 | {plain_text(format_report_datetime(audit.created_at))} |",
        f"| 方法 | {plain_text(audit.method)} |",
        f"| 路径 | {cell_text(audit.path)} |",
        f"| 协议 | {plain_text(audit.scheme or '未知（非 absolute-form）')} |",
        f"| HTTP 版本 | {plain_text(audit.http_version)} |",
        f"| 审计状态 | {plain_text(scan_status_label(audit.status))} |",
        f"| 总耗时 | {audit.duration_ms} ms |",
        f"| 自动脱敏 | {audit.redaction_count} 处 |",
        f"| 脱敏类别 | {cell_text('，'.join(audit.redaction_categories) or '无')} |",
        f"| 手动编辑确认稿 | {'是' if audit.edited else '否'} |",
        f"| 是否调用 LLM | {'是' if audit.llm_invoked else '否'} |",
        f"| 模型输入范围 | {plain_text(llm_input)} |",
        f"| 报告生成时间 | {plain_text(format_report_datetime(report.generated_at))} |",
        "",
        "## 摘要",
        "",
        f"- 候选发现：{audit.summary.total_findings} 条",
        (
            "- 严重等级："
            + "，".join(
                f"{severity_label(severity)} "
                f"{getattr(audit.summary.severity_counts, severity.value)}"
                for severity in Severity
            )
        ),
        "",
        "## 分析器状态",
        "",
    ]

    if report.analyzer_status:
        lines.extend(
            [
                "| 分析器 | 状态 | 发现数 | 耗时 | 说明 |",
                "|---|---|---|---|---|",
            ]
        )
        for status in report.analyzer_status:
            duration = f"{status.duration_ms} ms" if status.duration_ms is not None else "—"
            lines.append(
                "| "
                + " | ".join(
                    [
                        plain_text(_ANALYZER_LABELS.get(status.name, status.name.value)),
                        plain_text(analyzer_state_label(status.state)),
                        str(status.findings_count),
                        duration,
                        cell_text(status.reason or "—"),
                    ]
                )
                + " |"
            )
    else:
        lines.append("未记录分析器状态。")

    lines.extend(["", "## 候选发现", ""])
    if report.findings:
        for index, finding in enumerate(report.findings, start=1):
            lines.extend(render_finding_markdown(index, finding))
    else:
        lines.extend(
            [
                "本次审计没有记录到候选发现。",
                "",
                "**没有发现不代表请求安全**，请结合分析器状态判断。",
                "",
            ]
        )

    lines.extend(["## 局限说明", ""])
    lines.extend(f"- {escape_markdown(item)}" for item in report.limitations)
    lines.append("")
    return "\n".join(lines)