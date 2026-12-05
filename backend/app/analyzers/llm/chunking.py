"""源码长文件的分块规划。

模型输入有字符上限。此前超过上限时只分析前若干行，后面的代码从未被看过。
这里按“带行号前缀后的字符成本”把源码切成连续的窗口，每个窗口仍使用
原文行号，因此最终结果可以按行号直接合并。
"""

from __future__ import annotations

from app.analyzers.line_index import LineIndex

#: 单次扫描最多分析多少块。上限用于控制费用与耗时；
#: 即使文件更大，也不会无限次调用模型。
MAX_CHUNKS = 8


def plan_chunk_starts(index: LineIndex, max_chars: int) -> list[int]:
    """返回每个窗口的起始行号（1 起），窗口连续且不重叠。

    超过 ``MAX_CHUNKS`` 或剩余行无法再放入一个窗口时停止；
    调用方通过返回的起点与总行数即可知道实际覆盖到哪一行。
    """
    if max_chars <= 0:
        raise ValueError("max_chars 必须为正数")

    total = index.line_count
    if total == 0:
        return [1]

    width = len(str(max(1, total)))
    starts: list[int] = []
    number = 1

    while number <= total and len(starts) < MAX_CHUNKS:
        starts.append(number)
        remaining = max_chars
        first = True
        while number <= total:
            line = index.line_text(number)
            prefix = f"{number:>{width}}: "
            cost = len(prefix) + len(line) + (0 if first else 1)
            if cost > remaining:
                break
            remaining -= cost
            first = False
            number += 1
        if number == starts[-1]:
            # 单行就超过上限：交给窗口渲染做行内截断，然后前进一行。
            number += 1

    return starts