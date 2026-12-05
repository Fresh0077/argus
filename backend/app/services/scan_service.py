"""扫描流程编排。

当前职责边界：

    语言识别 + 统计 + 结构提取（特征上下文）
    → LLM 语义分析
    → 统一响应组装

特征提取只提供上下文，不判定安全性；所有候选发现都来自 LLM。
LLM 未启用或失败时，``analyzer_status`` 必须如实说明，不能把空结果
读成“代码安全”。

单次扫描仍有总预算 ``SCAN_TIMEOUT_SECONDS``：用尽后不再启动 LLM，
调用时也会把超时收紧到剩余时间。
"""

from __future__ import annotations

import time
import uuid

from app.analyzers.extractor import extract_features
from app.analyzers.line_index import LineIndex
from app.analyzers.llm import LlmOutcome, detect_llm_findings
from app.analyzers.llm.chunking import plan_chunk_starts
from app.analyzers.llm.detector import Completer
from app.core.config import settings
from app.schemas.enums import SEVERITY_RANK, AnalyzerName, AnalyzerState, ScanStatus
from app.schemas.features import FeatureExtractionResult
from app.schemas.finding import Finding
from app.schemas.scan import (
    AnalyzerStatus,
    ModelInputCoverage,
    ScanRequest,
    ScanResponse,
    ScanSummary,
)


def run_scan(
    request: ScanRequest,
    *,
    source_encoding: str | None = None,
    llm_client: Completer | None = None,
) -> ScanResponse:
    """根据已校验的请求构造扫描响应。

    参数：
        request: 已经通过校验的扫描请求。两条入口（JSON 文本 / 文件上传）
            最终都会构造出同一个模型，因此本函数不需要知道输入来自哪里。
        source_encoding: 上传接口实际使用的解码方式；JSON 提交时为 ``None``。
        llm_client: 仅供测试注入的模型客户端；生产调用留 ``None``。

    返回：
        ``ScanResponse``。``duration_ms`` 由真实计时得到，
        ``summary`` 由 ``ScanSummary.from_findings`` 从真实结果计算。
    """
    started_at = time.perf_counter()
    deadline = started_at + settings.scan_timeout_seconds

    extraction_started = time.perf_counter()
    features = extract_features(
        request.source_code,
        filename=request.filename,
        declared_language=request.language,
    )
    extraction_ms = int((time.perf_counter() - extraction_started) * 1000)

    findings: list[Finding] = []
    llm_outcome: LlmOutcome | None = None
    llm_ms: int | None = None
    llm_error: str | None = None

    # 是否出网完全由服务端配置决定：LLM_ENABLED、地址、密钥与模型名齐全时
    # 才会真正发起请求；否则检测器返回 skipped / unavailable，不在这里猜测。
    llm_started = time.perf_counter()
    remaining = deadline - llm_started
    if remaining <= 0:
        llm_error = _deadline_reason("LLM")
    else:
        try:
            llm_outcome = _run_llm_chunks(
                request.source_code,
                features,
                llm_client=llm_client,
                deadline=deadline,
            )
        except Exception as exc:  # noqa: BLE001 - 分析器不得拖垮整次扫描
            llm_error = _unexpected_reason("LLM", exc)
    llm_ms = int((time.perf_counter() - llm_started) * 1000)
    if llm_outcome is not None:
        findings = _sorted_by_location(llm_outcome.findings)

    analyzer_status = [
        _language_status(features, extraction_ms),
        _feature_status(),
        _llm_status(llm_outcome, llm_ms, llm_error),
    ]

    status = (
        ScanStatus.COMPLETED
        if all(item.state == AnalyzerState.SUCCESS for item in analyzer_status)
        else ScanStatus.PARTIAL
    )

    return ScanResponse(
        scan_id=uuid.uuid4().hex,
        status=status,
        detected_language=features.language,
        findings=findings,
        summary=ScanSummary.from_findings(findings),
        duration_ms=int((time.perf_counter() - started_at) * 1000),
        analyzer_status=analyzer_status,
        source_encoding=source_encoding,
        features=features,
        llm_input=llm_outcome.coverage if llm_outcome else None,
    )


def _run_llm_chunks(
    source_code: str,
    features: FeatureExtractionResult,
    *,
    llm_client: Completer | None,
    deadline: float,
) -> LlmOutcome:
    """按字符预算分块分析源码，返回合并后的结果与整体覆盖范围。

    - 任一块失败即整次 LLM 分析失败（不把部分结果当成完整结果）；
    - 预算用尽时同样报失败，并说明是总时限；
    - 全部成功时覆盖范围等于总行数。
    """
    index = LineIndex(source_code)
    starts = plan_chunk_starts(index, settings.llm_max_input_chars)

    collected: list[Finding] = []
    last_covered = 0
    last_line_chars: int | None = None
    outcome: LlmOutcome | None = None

    for start in starts:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            return LlmOutcome(state=AnalyzerState.FAILED, reason=_deadline_reason("LLM"))
        outcome = detect_llm_findings(
            source_code,
            features.language,
            features=features,
            client=llm_client,
            timeout_seconds=min(settings.llm_timeout_seconds, remaining),
            total_timeout_seconds=remaining,
            start_line=start,
        )
        if outcome.state is not AnalyzerState.SUCCESS:
            return outcome
        collected.extend(outcome.findings)
        last_covered = start + outcome.coverage.included_lines - 1
        last_line_chars = outcome.coverage.last_line_chars

    if outcome is None:
        return LlmOutcome(state=AnalyzerState.SKIPPED, reason="没有可分析的代码行。")

    return LlmOutcome(
        state=AnalyzerState.SUCCESS,
        findings=_dedupe_findings(collected),
        coverage=ModelInputCoverage(
            total_lines=index.line_count,
            included_lines=max(0, last_covered),
            last_line_chars=last_line_chars,
        ),
    )


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """按 (类别, 起始行) 去重；分块边界重复报告同一问题时只保留一条。"""
    seen: set[tuple[str, int | None]] = set()
    kept: list[Finding] = []
    for finding in findings:
        key = (finding.vulnerability_type, finding.line_start)
        if key in seen:
            continue
        seen.add(key)
        kept.append(finding)
    return kept


def _sorted_by_location(findings: list[Finding]) -> list[Finding]:
    """按行号升序、同一行内按严重等级从高到低排列。"""
    return sorted(
        findings,
        key=lambda item: (
            item.line_start is None,
            item.line_start or 0,
            SEVERITY_RANK[item.severity],
            item.id,
        ),
    )


def _language_status(
    features: FeatureExtractionResult, duration_ms: int
) -> AnalyzerStatus:
    """语言识别的状态；无法识别时报 ``skipped`` 并带依据。"""
    if features.language is None:
        return AnalyzerStatus(
            name=AnalyzerName.LANGUAGE_DETECTION,
            state=AnalyzerState.SKIPPED,
            reason=features.language_evidence,
            duration_ms=duration_ms,
        )
    return AnalyzerStatus(
        name=AnalyzerName.LANGUAGE_DETECTION,
        state=AnalyzerState.SUCCESS,
        duration_ms=duration_ms,
    )


def _feature_status() -> AnalyzerStatus:
    """统计与结构提取的状态。

    它与语言识别共用一次调用，耗时已计入 ``language_detection``，
    这里不再重复记同一个数字。
    """
    return AnalyzerStatus(
        name=AnalyzerName.FEATURE_EXTRACTION,
        state=AnalyzerState.SUCCESS,
        duration_ms=None,
        findings_count=0,
    )


def _llm_status(
    outcome: LlmOutcome | None,
    duration_ms: int | None,
    error_reason: str | None = None,
) -> AnalyzerStatus:
    """LLM 分析的状态。

    服务端未启用或缺少配置时由检测器返回 skipped / unavailable，
    这里只如实转述；实际尝试过调用时记录耗时。
    """
    if error_reason is not None or outcome is None:
        return AnalyzerStatus(
            name=AnalyzerName.LLM,
            state=AnalyzerState.FAILED,
            reason=error_reason or "LLM 分析器没有返回结果，本次未采用其结果。",
            duration_ms=duration_ms,
            findings_count=0,
        )

    return AnalyzerStatus(
        name=AnalyzerName.LLM,
        state=outcome.state,
        reason=outcome.reason,
        duration_ms=duration_ms if outcome.state in {AnalyzerState.SUCCESS, AnalyzerState.FAILED} else None,
        findings_count=len(outcome.findings),
    )


def _deadline_reason(analyzer: str) -> str:
    """总预算用尽时，未启动分析器的原因。"""
    return (
        f"本次扫描已超过总时限（SCAN_TIMEOUT_SECONDS="
        f"{settings.scan_timeout_seconds:g} 秒），未启动 {analyzer} 分析。"
        "可缩小输入或调整该配置后重试。"
    )


def _unexpected_reason(analyzer: str, exc: Exception) -> str:
    """未预期异常的对外原因；不包含异常原文，避免泄漏内部细节。"""
    return f"{analyzer} 分析过程中出现未预期错误（{type(exc).__name__}）。"
