"""请求参数的多层解码。

报文里的载荷常常不止一层编码：``%253Cscript%253E``、``&#x3c;script&#x3e;``、
``\\u003cscript\\u003e``，甚至整段 Base64。只看原始字符串会漏掉这些形式。

这里只做**有界、无执行**的解码：

- 支持 URL 百分号、HTML 实体、Unicode 转义与 Base64；
- 最多 3 轮，避免构造出的“无限解码”输入；
- Base64 只在整段符合字符集、能按 UTF-8 解出、且结果以可打印字符为主时才采用；
- 任何一步失败都保留上一层结果，不抛异常给调用方。
"""

from __future__ import annotations

import base64
import binascii
import html
import re
from urllib.parse import unquote

#: 超过这个长度的值不再尝试解码：正常参数值远小于此，超长值更可能是攻击面而不是编码。
MAX_DECODE_INPUT_CHARS = 8_192

#: 单次解码结果的长度上限，防止压缩炸弹式的层层膨胀。
MAX_DECODE_OUTPUT_CHARS = 16_384

#: 最多解码几轮。真实报文里三层已经足够覆盖 URL → HTML → Base64 的常见组合。
MAX_DECODE_ROUNDS = 3

_UNICODE_ESCAPE = re.compile(
    r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|\\x([0-9a-fA-F]{2})"
)

_BASE64_CHARSET = re.compile(r"^[A-Za-z0-9+/=_-]+$")


def decode_layers(value: str) -> str:
    """对参数值做多层解码，返回最终文本。

    无法进一步解码时返回当前结果；输入过长或解码结果异常膨胀时提前停止。
    """
    if not value or len(value) > MAX_DECODE_INPUT_CHARS:
        return value

    current = value
    for _ in range(MAX_DECODE_ROUNDS):
        decoded = _decode_once(current)
        if decoded == current or len(decoded) > MAX_DECODE_OUTPUT_CHARS:
            break
        current = decoded
    return current


def _decode_once(value: str) -> str:
    """按 URL → HTML 实体 → Unicode 转义 → Base64 的顺序尝试一轮。"""
    result = value

    if "%" in result:
        result = unquote(result)

    if "&" in result:
        result = html.unescape(result)

    if "\\" in result:
        result = _UNICODE_ESCAPE.sub(_unicode_replacement, result)

    result = _try_base64(result)
    return result


def _unicode_replacement(match: re.Match[str]) -> str:
    code = match.group(1) or match.group(2) or match.group(3)
    try:
        number = int(code, 16)
    except ValueError:
        return match.group(0)
    if number < 0 or number > 0x10FFFF:
        return match.group(0)
    try:
        return chr(number)
    except ValueError:
        return match.group(0)


def _try_base64(value: str) -> str:
    """整段 Base64 解码；不满足高置信度条件时原样返回。"""
    stripped = value.strip()
    if len(stripped) < 8 or not _BASE64_CHARSET.fullmatch(stripped):
        return value

    padded = stripped
    if "-" in padded or "_" in padded:
        padded = padded.replace("-", "+").replace("_", "/")
    padding = (-len(padded)) % 4
    if padding:
        padded += "=" * padding

    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return value

    if not raw or b"\x00" in raw:
        return value

    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return value

    if not _mostly_printable(decoded):
        return value
    return decoded


def _mostly_printable(text: str) -> bool:
    """可打印字符（含常见空白）占比足够高时才认为这是一段被编码的文本。"""
    if not text:
        return False
    printable = sum(
        1 for char in text if char.isprintable() or char in "\r\n\t"
    )
    return printable / len(text) >= 0.9