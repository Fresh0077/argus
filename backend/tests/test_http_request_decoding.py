"""请求参数多层解码的测试。

重点：常见编码能被展开，普通文本不被误改，异常输入不会抛异常。
"""

from __future__ import annotations

import base64

import pytest

from app.analyzers.http_request.decoding import (
    MAX_DECODE_INPUT_CHARS,
    decode_layers,
)


def test_url_encoding_is_decoded_repeatedly() -> None:
    assert decode_layers("%3Cscript%3E") == "<script>"
    # 双重编码：一层解开后仍是编码形态，需要继续解。
    assert decode_layers("%253Cscript%253E") == "<script>"


def test_html_entities_are_decoded() -> None:
    assert decode_layers("&#x3c;script&#x3e;") == "<script>"
    assert decode_layers("&lt;img src=x&gt;") == "<img src=x>"


def test_unicode_escapes_are_decoded() -> None:
    assert decode_layers(r"<script>") == "<script>"
    assert decode_layers(r"\x3cscript\x3e") == "<script>"


def test_base64_payload_is_decoded() -> None:
    encoded = base64.b64encode(b"<script>alert(1)</script>").decode()
    assert decode_layers(encoded) == "<script>alert(1)</script>"


def test_nested_encodings_are_decoded_across_layers() -> None:
    inner = "%3Cscript%3E"
    encoded = base64.b64encode(inner.encode()).decode()
    assert decode_layers(encoded) == "<script>"


def test_plain_text_is_not_changed() -> None:
    assert decode_layers("hello") == "hello"
    assert decode_layers("alice@example.com") == "alice@example.com"
    assert decode_layers("a+b") == "a+b"


def test_invalid_base64_is_left_alone() -> None:
    assert decode_layers("not!!!base64") == "not!!!base64"
    # 长度足够但解码结果不是可打印文本时也不能改写。
    assert decode_layers("ABCDEFGHIJKLMNOP") == "ABCDEFGHIJKLMNOP"


def test_oversized_value_is_left_alone() -> None:
    value = "a" * (MAX_DECODE_INPUT_CHARS + 1)
    assert decode_layers(value) == value


@pytest.mark.parametrize("value", ["", "%", "&", "\\", "%ZZ", "=====", "&#xZZ;"])
def test_degenerate_input_never_raises(value: str) -> None:
    assert isinstance(decode_layers(value), str)