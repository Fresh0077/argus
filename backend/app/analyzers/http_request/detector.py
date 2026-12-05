"""请求包审计的 LLM 入口。

与源码 LLM 分析器一样，本模块只负责“可用性判断 → 构造提示词 → 调用模型
→ 校验输出 → 返回状态”，**不抛异常给调用方**：

- 未启用 / 未配置 → ``skipped`` / ``unavailable``；
- 调用失败或输出不合格 → ``failed`` 并说明原因；
- 无论哪种情况，本地解析与脱敏结果都不受影响。
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol

from app.analyzers.http_request.llm_parser import parse_request_llm_output
from app.analyzers.http_request.prompt import build_request_prompt
from app.analyzers.llm.parser import LlmOutputError
from app.core.config import Settings, settings as default_settings
from app.llm.client import LlmClient, missing_settings
from app.llm.errors import (
    LlmConfigurationError,
    LlmError,
    LlmNetworkError,
    LlmRateLimitError,
    LlmResponseFormatError,
    LlmResponseTooLargeError,
    LlmServerError,
    LlmTimeoutError,
)
from app.schemas.enums import AnalyzerState
from app.schemas.finding import Finding
from app.schemas.scan import ModelInputCoverage

_MAX_REASON_CHARS = 500


class Completer(Protocol):
    def complete(self, system: str, user: str) -> str: ...


@dataclass(frozen=True)
class RequestLlmOutcome:
    state: AnalyzerState
    findings: list[Finding] = field(default_factory=list)
    reason: str | None = None
    coverage: ModelInputCoverage | None = None
    attempted: bool = False


def detect_request_llm_findings(
    redacted_request: str,
    *,
    method: str,
    http_version: str,
    scheme: str | None,
    content_type: str | None,
    body_kind: str,
    decoded_parameters: Sequence[dict[str, object]] = (),
    client: Completer | None = None,
    config: Settings | None = None,
    timeout_seconds: float | None = None,
    start_line: int = 1,
) -> RequestLlmOutcome:
    """对脱敏后的请求报文调用模型，返回发现与状态。"""
    cfg = config or default_settings

    if not cfg.llm_enabled:
        return RequestLlmOutcome(
            state=AnalyzerState.SKIPPED,
            reason="服务端未启用 LLM 分析（LLM_ENABLED=false）。",
        )

    missing = missing_settings(
        base_url=cfg.llm_base_url, api_key=cfg.llm_api_key, model=cfg.llm_model
    )
    if missing:
        return RequestLlmOutcome(
            state=AnalyzerState.UNAVAILABLE,
            reason=_truncate(f"未配置 {', '.join(missing)}，LLM 审计不会执行。"),
        )

    request_timeout = cfg.llm_timeout_seconds
    if timeout_seconds is not None:
        request_timeout = max(0.1, min(cfg.llm_timeout_seconds, timeout_seconds))

    coverage = None
    owns_client = client is None
    active: Completer
    if client is None:
        try:
            active = LlmClient(
                base_url=cfg.llm_base_url,
                api_key=cfg.llm_api_key,
                model=cfg.llm_model,
                timeout_seconds=request_timeout,
                max_output_tokens=cfg.llm_max_output_tokens,
                max_retries=cfg.llm_max_retries,
            )
        except LlmConfigurationError as exc:
            return RequestLlmOutcome(
                state=AnalyzerState.UNAVAILABLE, reason=_truncate(str(exc))
            )
    else:
        active = client

    try:
        try:
            prompt = build_request_prompt(
                redacted_request=redacted_request,
                method=method,
                http_version=http_version,
                scheme=scheme,
                content_type=content_type,
                body_kind=body_kind,
                decoded_parameters=decoded_parameters,
                max_input_chars=cfg.llm_max_input_chars,
                start_line=start_line,
            )
        except ValueError as exc:
            return RequestLlmOutcome(
                state=AnalyzerState.UNAVAILABLE,
                reason=_truncate(f"LLM 配置不合法：{exc}"),
            )

        coverage = prompt.window.coverage
        # 用空行补齐前缀，让窗口内的行号与整份报文一致。
        visible_lines = ("",) * (prompt.window.first_line - 1) + prompt.window.lines
        raw = active.complete(prompt.system, prompt.user)
        try:
            parsed = parse_request_llm_output(
                raw,
                visible_text_lines=visible_lines,
                decoded_parameters=decoded_parameters,
            )
        except LlmOutputError as first_error:
            # 只给一次纠错机会，校验规则不变。
            raw = active.complete(
                prompt.system, _correction_prompt(prompt.user, str(first_error))
            )
            parsed = parse_request_llm_output(
                raw,
                visible_text_lines=visible_lines,
                decoded_parameters=decoded_parameters,
            )
        return RequestLlmOutcome(
            state=AnalyzerState.SUCCESS, findings=parsed.findings, coverage=coverage, attempted=True
        )
    except LlmOutputError as exc:
        # 包括请求审计自己的 RequestLlmOutputError（它是本类的子类）。
        return RequestLlmOutcome(
            state=AnalyzerState.FAILED,
            coverage=coverage,
            attempted=True,
            reason=_truncate(f"模型输出不可用：{exc}"),
        )
    except LlmError as exc:
        return RequestLlmOutcome(
            state=AnalyzerState.FAILED,
            coverage=coverage,
            attempted=True,
            reason=_truncate(_failure_reason(exc, cfg, request_timeout)),
        )
    except Exception:
        return RequestLlmOutcome(
            state=AnalyzerState.FAILED, coverage=coverage, attempted=coverage is not None,
            reason="模型审计未能完成，请检查模型配置后重试。",
        )
    finally:
        if owns_client and isinstance(active, LlmClient):
            active.close()


def _correction_prompt(user: str, error: str) -> str:
    """校验失败后的纠错提示：保留原始对话，追加明确的格式要求。"""
    return (
        f"{user}\n\n【上一次输出无法解析】\n原因：{error}\n"
        "请只输出一个符合要求的 JSON 对象，不要包含解释文字或 Markdown 代码块。"
    )


def _failure_reason(exc: LlmError, cfg: Settings, timeout_seconds: float) -> str:
    retry_note = (
        f"最多重试 {cfg.llm_max_retries} 次" if cfg.llm_max_retries > 0 else "未重试"
    )
    if isinstance(exc, LlmTimeoutError):
        return (
            f"调用模型服务超时（本次请求上限 {timeout_seconds:g} 秒），{retry_note}。"
            "可在配置中调整 LLM_TIMEOUT_SECONDS。"
        )
    if isinstance(exc, LlmRateLimitError):
        return f"模型服务返回 429（限流），{retry_note}。"
    if isinstance(exc, LlmServerError):
        return f"{exc}（服务端错误），{retry_note}。"
    if isinstance(exc, LlmNetworkError):
        return f"{exc}{retry_note}。"
    if isinstance(exc, (LlmResponseTooLargeError, LlmResponseFormatError)):
        return str(exc)
    return f"模型调用失败：{exc}"


def _truncate(text: str) -> str:
    if len(text) <= _MAX_REASON_CHARS:
        return text
    return text[: _MAX_REASON_CHARS - 1] + "…"
