"""候选发现的证据裁剪。"""

from __future__ import annotations

#: 证据片段的最大长度。证据只保留最小必要上下文，
#: 不把整行之外的内容、更不把整个文件塞进响应。
MAX_SNIPPET_CHARS = 300


def snippet_of(line: str) -> str:
    """把一行代码裁剪成适合展示的证据片段。

    超长行按字符截断并加省略号——证据只保留最小必要上下文，
    不能被一行几万字符的压缩代码把响应撑大。
    """
    stripped = line.strip()
    if len(stripped) <= MAX_SNIPPET_CHARS:
        return stripped
    return stripped[: MAX_SNIPPET_CHARS - 1] + "…"
