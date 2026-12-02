"""所有源码入口共用的文本内容检查。"""

_ALLOWED_WHITESPACE = frozenset("\t\n\r\f\v")


def validate_text_content(text: str) -> str:
    if "\x00" in text:
        raise ValueError("源码含有空字符（NUL），请提交文本文件。")
    controls = sum(
        ch not in _ALLOWED_WHITESPACE and (ch < " " or "\x7f" <= ch <= "\x9f")
        for ch in text
    )
    if controls > len(text) * 0.02:
        raise ValueError("源码中的控制字符过多，请提交文本文件。")
    return text
