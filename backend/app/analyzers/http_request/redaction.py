"""发送给 LLM 前的敏感信息脱敏。

请求报文里经常带有真实的 Cookie、Authorization、会话令牌与个人信息，
其敏感程度通常高于源码。这里的策略是**宁可多脱敏，不可漏脱敏**：

- 已知敏感头部（Authorization、Cookie、X-API-Key 等）的值整体替换；
- 参数名命中敏感词（password、token、secret、session 等）时替换值；
- 已知令牌形态（JWT、Bearer、sk-、AKIA、GitHub token）即使在普通位置也替换；
- Cookie 的值默认全部替换，只保留名称，便于模型判断“有会话凭证”。

脱敏只改变同一行内的文本，不改变行数，因此后续行号仍然可信。
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from app.analyzers.http_request.decoding import decode_layers
from app.analyzers.http_request.parser import RawHeader, RawHttpRequest
from app.schemas.http_request import REDACTED_PLACEHOLDER

#: 值需要整体替换的头部（名称不区分大小写）。
SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

#: Set-Cookie 中的属性名，不能当成“值”脱敏。
_COOKIE_ATTRIBUTES = frozenset(
    {
        "path",
        "domain",
        "expires",
        "max-age",
        "samesite",
        "secure",
        "httponly",
        "priority",
        "partitioned",
        "comment",
        "version",
    }
)

#: 参数名中一旦出现这些片段，就按敏感字段处理。
_SENSITIVE_NAME_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "privatekey",
    "client_secret",
    "credential",
    "sessionid",
    "session_id",
    "csrf",
    "xsrf",
)

_SENSITIVE_EXACT_NAMES = frozenset(
    {
        "pwd",
        "pass",
        "auth",
        "authorization",
        "authentication",
        "session",
        "jsessionid",
        "phpsessid",
        "otp",
    }
)

#: 已知令牌形态。只收高置信度模式，避免把普通 base64 或代码片段误当成密钥。
_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    # JWT
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    # OpenAI / 常见兼容服务商的 sk- 前缀
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    # AWS Access Key ID
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # GitHub token
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)

_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_BASIC_PATTERN = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}")

#: JSON 中的 ``"key": value`` 片段。值可以是字符串、数字、布尔或 null。
_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
_JSON_COLON = re.compile(r"\s*:\s*")


@dataclass(frozen=True)
class RedactionResult:
    """脱敏后的文本与统计。"""

    text: str
    fingerprint: str
    redacted_count: int
    categories: tuple[str, ...]


def is_sensitive_name(name: str) -> bool:
    """判断参数名/字段名是否可能承载凭证。"""
    normalized = unquote_plus(name).strip().strip("[]").lower()
    if not normalized:
        return False
    if normalized in _SENSITIVE_EXACT_NAMES:
        return True

    compact = normalized.replace("-", "_")
    if compact in _SENSITIVE_EXACT_NAMES:
        return True
    return any(part in compact for part in _SENSITIVE_NAME_PARTS)


def contains_token_like(text: str) -> bool:
    """判断文本中是否包含已知令牌形态。"""
    if not text:
        return False
    if _BEARER_PATTERN.search(text) or _BASIC_PATTERN.search(text):
        return True
    return any(pattern.search(text) for pattern in _TOKEN_PATTERNS)


def redact_http_request(request: RawHttpRequest) -> RedactionResult:
    """对整段报文脱敏，返回新文本与指纹。

    行数保持不变；同一行内的替换不会引入换行。
    """
    lines = list(request.lines)
    categories: list[str] = []
    count = 0

    # 请求行。
    redacted_target, target_count, target_categories = _redact_target(request)
    lines[0] = f"{request.method} {redacted_target} {request.http_version}"
    count += target_count
    categories.extend(target_categories)

    # 头部。
    for header in request.headers:
        index = header.line - 1
        if 0 <= index < len(lines):
            new_line, header_count, header_categories = _redact_header(header)
            lines[index] = new_line
            count += header_count
            categories.extend(header_categories)

    # body。
    body_start = request.body_start_line - 1
    if request.body_kind == "json" or request.body_looks_json:
        body, replaced, labels = _redact_json(request.body, valid=request.body_json_valid)
        lines[body_start:] = body.split("\n")
        count += replaced
        categories.extend(labels)
    else:
        for index in range(body_start, len(lines)):
            lines[index], replaced, labels = _redact_body_line(lines[index], request.body_kind)
            count += replaced
            categories.extend(labels)

    text = "\n".join(lines)
    fingerprint = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return RedactionResult(
        text=text,
        fingerprint=fingerprint,
        redacted_count=count,
        categories=tuple(sorted(set(categories))),
    )


def _redact_target(request: RawHttpRequest) -> tuple[str, int, list[str]]:
    """脱敏请求行中的目标部分。"""
    target = request.target
    if target == "*":
        return target, 0, []

    count = 0
    categories: list[str] = []

    if request.scheme and "://" in target:
        parsed = urlsplit(target)
        netloc = parsed.netloc
        if "@" in netloc:
            _, host = netloc.rsplit("@", 1)
            netloc = f"{REDACTED_PLACEHOLDER}@{host}"
            count += 1
            categories.append("url:userinfo")

        path, path_count, path_categories = _redact_text(parsed.path)
        count += path_count
        categories.extend(f"path:{item}" for item in path_categories)

        query, query_count, query_categories = _redact_pairs(parsed.query, "query")
        count += query_count
        categories.extend(query_categories)

        return (
            urlunsplit((parsed.scheme, netloc, path, query, "")),
            count,
            categories,
        )

    path_text, sep, query_text = target.partition("?")
    path, path_count, path_categories = _redact_text(path_text)
    count += path_count
    categories.extend(f"path:{item}" for item in path_categories)

    if sep:
        query, query_count, query_categories = _redact_pairs(query_text, "query")
        count += query_count
        categories.extend(query_categories)
        return f"{path}?{query}", count, categories

    return path, count, categories


def _redact_pairs(text: str, location: str) -> tuple[str, int, list[str]]:
    """查询串和表单共用形如 name=value 的脱敏规则，保留非敏感部分的编码。"""
    pieces = []
    categories = []
    count = 0
    for pair in text.split("&"):
        raw_name, sep, raw_value = pair.partition("=")
        name = unquote_plus(raw_name)
        if contains_token_like(name):
            raw_name = "redacted"
            name = "redacted"
            count += 1
            categories.append(f"{location}:name")
        decoded_value = decode_layers(raw_value) if sep else ""
        if sep and (
            is_sensitive_name(name)
            or contains_token_like(unquote_plus(raw_value))
            or contains_token_like(decoded_value)
        ):
            raw_value = REDACTED_PLACEHOLDER
            count += 1
            categories.append(f"{location}:{name or 'unknown'}")
        pieces.append(raw_name + sep + raw_value)
    return "&".join(pieces), count, categories


def _redact_header(header: RawHeader) -> tuple[str, int, list[str]]:
    """脱敏单条头部，返回 ``(新行, 替换数, 类别)``。"""
    lowered = header.name.lower()

    if contains_token_like(header.name):
        return f"X-Redacted: {REDACTED_PLACEHOLDER}", 1, ["header:token"]

    if lowered == "content-type" and ";" in header.value:
        media_type = header.value.partition(";")[0].strip()
        return f"{header.name}: {redact_tokens(media_type)}", 1, ["header:content-type-parameters"]

    if lowered == "cookie":
        value, count = _redact_cookie_pairs(header.value, redact_all=True)
        return f"{header.name}: {value}", count, ["header:cookie"] if count else []

    if lowered == "set-cookie":
        value, count = _redact_cookie_pairs(header.value, redact_all=False)
        return f"{header.name}: {value}", count, ["header:set-cookie"] if count else []

    if lowered in SENSITIVE_HEADERS:
        value = REDACTED_PLACEHOLDER
        if lowered in {"authorization", "proxy-authorization"}:
            value = _redact_authorization_value(header.value)
        return (
            f"{header.name}: {value}",
            1,
            [f"header:{lowered}"],
        )

    value, count, _ = _redact_text(header.value)
    categories = [f"header:{lowered}:token"] if count else []
    return f"{header.name}: {value}", count, categories


def _redact_cookie_pairs(value: str, *, redact_all: bool) -> tuple[str, int]:
    """脱敏 Cookie / Set-Cookie 的 name=value 对。

    ``redact_all=True`` 用于请求中的 Cookie：值全部替换，只保留名称。
    ``redact_all=False`` 用于 Set-Cookie：只替换值，跳过 Path/HttpOnly 等属性。
    """
    pieces: list[str] = []
    count = 0

    for index, raw_pair in enumerate(value.split(";")):
        piece = raw_pair.strip()
        if not piece:
            continue

        raw_name, sep, raw_value = piece.partition("=")
        name = raw_name.strip()
        lowered = name.lower()

        if redact_all or index == 0 or lowered not in _COOKIE_ATTRIBUTES:
            safe_name = redact_tokens(name)
            masked = f"{safe_name}={REDACTED_PLACEHOLDER}" if sep else REDACTED_PLACEHOLDER
        else:
            masked = redact_tokens(piece)
        pieces.append(masked)
        count += int(masked != piece)

    return "; ".join(pieces), count


def _redact_authorization_value(value: str) -> str:
    """保留 Authorization 的认证方案，只替换凭证。"""
    scheme, sep, credential = value.partition(" ")
    if sep and credential and scheme.lower() in {"basic", "bearer", "digest", "negotiate"}:
        return f"{scheme} {REDACTED_PLACEHOLDER}"
    return REDACTED_PLACEHOLDER


def _redact_body_line(line: str, kind: str) -> tuple[str, int, list[str]]:
    """脱敏 body 的一行。"""
    if kind == "urlencoded" and ("&" in line or "=" in line):
        return _redact_pairs(line, "body")
    return _redact_text(line)


def _redact_json(body: str, *, valid: bool | None) -> tuple[str, int, list[str]]:
    """按 JSON 的字符串与完整值定位替换区间，保留物理行号与重复键。"""
    if not valid:
        return REDACTED_PLACEHOLDER + "\n" * body.count("\n"), 1, ["body:invalid-json"]

    decoder = json.JSONDecoder()
    pieces: list[str] = []
    categories: list[str] = []
    cursor = 0
    count = 0
    while match := _JSON_STRING.search(body, cursor):
        value = json.loads(match.group())
        colon = _JSON_COLON.match(body, match.end())
        if colon and is_sensitive_name(value):
            start = colon.end()
            _, end = decoder.raw_decode(body, start)
            safe_name = redact_tokens(value)
            pieces.extend((body[cursor:match.start()],
                           match.group() if safe_name == value else json.dumps(safe_name),
                           body[match.end():start], json.dumps(REDACTED_PLACEHOLDER)))
            pieces.append("\n" * body.count("\n", start, end))
            cursor = end
            categories.append("body:" + safe_name)
            count += 1
            continue
        clean, replaced, _ = _redact_text(value)
        pieces.append(body[cursor:match.start()])
        pieces.append(json.dumps(clean, ensure_ascii=True) if replaced else match.group())
        if replaced:
            categories.append("body:token")
            count += replaced
        cursor = match.end()
    pieces.append(body[cursor:])
    return "".join(pieces), count, categories


def redact_tokens(text: str) -> str:
    """去除已知凭据形态，用于报文和历史快照。"""
    return _redact_text(text)[0]


def _redact_text(text: str) -> tuple[str, int, list[str]]:
    """替换文本中的已知令牌形态。"""
    if not text:
        return text, 0, []

    count = 0
    categories: list[str] = []

    def replace_bearer(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        categories.append("token:bearer")
        scheme = match.group(0).split(maxsplit=1)[0]
        return f"{scheme} {REDACTED_PLACEHOLDER}"

    updated = _BEARER_PATTERN.sub(replace_bearer, text)
    updated = _BASIC_PATTERN.sub(replace_bearer, updated)

    for pattern in _TOKEN_PATTERNS:
        matches = len(pattern.findall(updated))
        if matches:
            updated = pattern.sub(REDACTED_PLACEHOLDER, updated)
            count += matches
            categories.append("token")

    return updated, count, categories
