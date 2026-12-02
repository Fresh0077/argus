"""历史快照的文本最小化，实时扫描结果不受影响。"""

from __future__ import annotations

import re
from collections.abc import Iterable

from app.analyzers.http_request.redaction import is_sensitive_name, redact_tokens
from app.schemas.finding import Finding

# 匹配源码字面量、环境配置和 HTTP 头中显式标记的凭据。
_ASSIGNMENT_NAME = re.compile(
    r"""(?<![\w.-])["']?([\w.-]{1,256})["']?[ \t]*[:=][ \t]*"""
)
_LITERAL = re.compile(
    r"""(?:"((?:\\.|[^"\\\r\n])*)"|'((?:\\.|[^'\\\r\n])*)'|([^\s,;}\]]+))"""
)
_PRIVATE_KEY = re.compile(r"-----BEGIN [\w ]*PRIVATE KEY-----[\s\S]*?(?:-----END [\w ]*PRIVATE KEY-----|$)")
_HIDDEN = "<REDACTED>"
_TEXT_FIELDS = {
    "title": 200, "evidence": 2000, "description": 4000, "recommendation": 4000,
    "vulnerability_type": 100, "rule_id": 120,
}


def sensitive_literals(texts: Iterable[str]) -> set[str]:
    values: set[str] = set()
    for text in texts:
        for name in _ASSIGNMENT_NAME.finditer(text):
            if not (is_sensitive_name(name[1]) or name[1].lower() == "cookie"):
                continue
            literal = _LITERAL.match(text, name.end())
            if literal:
                value = next((part for part in literal.groups() if part), "")
                if value and value != _HIDDEN:
                    values.add(value)
    return values


def protect_findings(findings: list[Finding], source_code: str | None = None) -> list[Finding]:
    if not findings:
        return []
    fields = [getattr(f, name) for f in findings for name in _TEXT_FIELDS]
    secrets = sensitive_literals([source_code or "", *(value for value in fields if value)])
    literals = sorted(secrets, key=lambda value: (-len(value), value))
    # 极多不同凭据时保守遮盖，不构造无界替换表达式。
    withhold = len(literals) > 128
    matcher = None
    if literals and not withhold:
        patterns = [
            re.escape(value) if len(value) > 3 else r"(?<!\w)" + re.escape(value) + r"(?!\w)"
            for value in literals
        ]
        matcher = re.compile("|".join([re.escape(_HIDDEN), *patterns]))
    whole_source = (source_code or "").strip()

    def protect(text: str) -> str:
        if withhold:
            return _HIDDEN
        if whole_source and whole_source in text:
            text = text.replace(whole_source, _HIDDEN)
        text = _PRIVATE_KEY.sub(_HIDDEN, text)
        text = redact_tokens(text)
        return matcher.sub(_HIDDEN, text) if matcher else text

    protected = []
    for finding in findings:
        updates = {}
        for name in _TEXT_FIELDS:
            value = getattr(finding, name)
            if value:
                cleaned = protect(value)
                # 替换标记可能比原字面量长，仍须符合字段契约。
                if cleaned != value:
                    updates[name] = cleaned[:_TEXT_FIELDS[name]]
        protected.append(finding.model_copy(update=updates))
    return protected
