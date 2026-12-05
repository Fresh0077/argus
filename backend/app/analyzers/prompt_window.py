"""带行号的模型输入及其实际可见范围。"""

from __future__ import annotations

from dataclasses import dataclass

from app.analyzers.line_index import LineIndex
from app.schemas.scan import ModelInputCoverage


@dataclass(frozen=True)
class PromptWindow:
    numbered: str
    lines: tuple[str, ...]
    coverage: ModelInputCoverage
    #: 本窗口第一行在原文中的行号；单窗口分析时为 1。
    first_line: int = 1


@dataclass(frozen=True)
class PromptBuild:
    system: str
    user: str
    window: PromptWindow

    @property
    def total_lines(self) -> int:
        return self.window.coverage.total_lines

    @property
    def included_lines(self) -> int:
        return self.window.coverage.included_lines

    @property
    def truncated(self) -> bool:
        return self.window.coverage.truncated


def render_window(
    index: LineIndex, max_chars: int, start_line: int = 1
) -> PromptWindow:
    """从 ``start_line`` 开始渲染，行号保持原文编号。

    首行超长时只保留可见前缀，证据核对使用同一份字符。
    """
    if max_chars <= 0:
        raise ValueError("max_input_chars 必须为正数")
    if start_line < 1:
        raise ValueError("start_line 必须从 1 开始")

    width = len(str(max(1, index.line_count)))
    numbered: list[str] = []
    visible: list[str] = []
    remaining = max_chars
    last_line_chars = None
    for number, line in enumerate(index.lines(), 1):
        if number < start_line:
            continue
        prefix = f"{number:>{width}}: "
        cost = len(prefix) + len(line) + bool(numbered)
        if cost > remaining:
            if not numbered and remaining >= len(prefix):
                marker = "…（本行已截断）"
                room = remaining - len(prefix)
                last_line_chars = max(0, room - len(marker))
                visible.append(line[:last_line_chars])
                numbered.append(prefix + visible[-1] + marker[:room])
            break
        visible.append(line)
        numbered.append(prefix + line)
        remaining -= cost

    return PromptWindow(
        numbered="\n".join(numbered),
        lines=tuple(visible),
        coverage=ModelInputCoverage(
            total_lines=index.line_count,
            included_lines=len(visible),
            last_line_chars=last_line_chars,
        ),
        first_line=start_line if visible or last_line_chars is not None else index.line_count + 1,
    )
