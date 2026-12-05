"""HTTP 请求包审计的指标匹配。

与源码样例的区别：

- 类别是请求审计自己的词表（含载荷形态类）；
- 位置是报文行号，允许 ``line_tolerance`` 的偏差；
- 没有行号的发现无法与标签对齐，计为误报。
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from app.schemas.finding import Finding

from .http_manifest import HTTP_EVALUATED_TYPES


@dataclass(frozen=True)
class HttpExpectedItem:
    vulnerability_type: str
    line: int

    def describe(self) -> str:
        return f"{self.vulnerability_type}@{self.line}"


@dataclass(frozen=True)
class HttpPredictedItem:
    vulnerability_type: str
    line: int | None
    title: str = ""

    def describe(self) -> str:
        line = "未定位" if self.line is None else f"@{self.line}"
        return f"{self.vulnerability_type}{line}"


@dataclass(frozen=True)
class HttpSampleOutcome:
    sample_id: str
    expected: tuple[HttpExpectedItem, ...]
    predicted: tuple[HttpPredictedItem, ...]
    matched_expected: frozenset[int] = field(default_factory=frozenset)
    matched_predicted: frozenset[int] = field(default_factory=frozenset)

    @property
    def true_positives(self) -> int:
        return len(self.matched_expected)

    @property
    def false_positives(self) -> int:
        return len(self.predicted) - len(self.matched_predicted)

    @property
    def false_negatives(self) -> int:
        return len(self.expected) - len(self.matched_expected)

    @property
    def missed(self) -> list[HttpExpectedItem]:
        return [
            item
            for index, item in enumerate(self.expected)
            if index not in self.matched_expected
        ]

    @property
    def unexpected(self) -> list[HttpPredictedItem]:
        return [
            item
            for index, item in enumerate(self.predicted)
            if index not in self.matched_predicted
        ]


@dataclass(frozen=True)
class Counts:
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0

    def __add__(self, other: "Counts") -> "Counts":
        return Counts(
            self.true_positives + other.true_positives,
            self.false_positives + other.false_positives,
            self.false_negatives + other.false_negatives,
        )

    @property
    def precision(self) -> float | None:
        denominator = self.true_positives + self.false_positives
        return None if denominator == 0 else self.true_positives / denominator

    @property
    def recall(self) -> float | None:
        denominator = self.true_positives + self.false_negatives
        return None if denominator == 0 else self.true_positives / denominator

    @property
    def f1(self) -> float | None:
        numerator = 2 * self.true_positives
        denominator = numerator + self.false_positives + self.false_negatives
        return None if denominator == 0 else numerator / denominator


def evaluate_http_sample(
    sample_id: str,
    expected: Sequence[HttpExpectedItem],
    findings: Iterable[Finding],
    *,
    line_tolerance: int,
    allowed_types: Sequence[str] = HTTP_EVALUATED_TYPES,
) -> HttpSampleOutcome:
    """贪心一对一匹配；只接收受控类别中的发现。"""
    if line_tolerance < 0:
        raise ValueError("line_tolerance 不能为负数")

    allowed = set(allowed_types)
    predicted: list[HttpPredictedItem] = []
    seen: set[tuple[str, int | None]] = set()
    for finding in findings:
        if finding.vulnerability_type not in allowed:
            continue
        key = (finding.vulnerability_type, finding.line_start)
        if key in seen:
            continue
        seen.add(key)
        predicted.append(
            HttpPredictedItem(
                vulnerability_type=finding.vulnerability_type,
                line=finding.line_start,
                title=finding.title,
            )
        )

    matched_expected: set[int] = set()
    matched_predicted: set[int] = set()
    for expected_index, item in enumerate(expected):
        for predicted_index, candidate in enumerate(predicted):
            if predicted_index in matched_predicted:
                continue
            if candidate.vulnerability_type != item.vulnerability_type:
                continue
            if candidate.line is None:
                continue
            if abs(candidate.line - item.line) <= line_tolerance:
                matched_expected.add(expected_index)
                matched_predicted.add(predicted_index)
                break

    return HttpSampleOutcome(
        sample_id=sample_id,
        expected=tuple(expected),
        predicted=tuple(predicted),
        matched_expected=frozenset(matched_expected),
        matched_predicted=frozenset(matched_predicted),
    )


def aggregate(outcomes: Iterable[HttpSampleOutcome]) -> Counts:
    total = Counts()
    for outcome in outcomes:
        total = total + Counts(
            true_positives=outcome.true_positives,
            false_positives=outcome.false_positives,
            false_negatives=outcome.false_negatives,
        )
    return total


def aggregate_by_type(
    outcomes: Iterable[HttpSampleOutcome],
    types: Sequence[str] = HTTP_EVALUATED_TYPES,
) -> dict[str, Counts]:
    totals = {name: Counts() for name in types}
    for outcome in outcomes:
        for index, item in enumerate(outcome.expected):
            if index not in outcome.matched_expected:
                totals[item.vulnerability_type] = totals[
                    item.vulnerability_type
                ] + Counts(false_negatives=1)
        for index, item in enumerate(outcome.predicted):
            if index in outcome.matched_predicted:
                totals[item.vulnerability_type] = totals[
                    item.vulnerability_type
                ] + Counts(true_positives=1)
            else:
                totals[item.vulnerability_type] = totals[
                    item.vulnerability_type
                ] + Counts(false_positives=1)
    return totals