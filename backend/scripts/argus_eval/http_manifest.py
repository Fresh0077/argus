"""HTTP 请求包评估样例集的清单与加载。

与源码样例集分开维护：HTTP 样例的“位置”是报文行号，类别是请求审计
自己的词表（含载荷形态类）。这里只做结构校验，不调用任何分析器。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

#: 请求审计允许出现在标签里的类别。
HTTP_EVALUATED_TYPES: tuple[str, ...] = (
    "sensitive_data_in_url",
    "credentials_in_plaintext",
    "missing_csrf_token",
    "content_type_mismatch",
    "suspicious_payload_pattern",
    "sql_injection_payload",
    "xss_payload",
    "command_injection_payload",
)

SampleKind = Literal["vulnerable", "secure", "benign"]


class HttpManifestError(ValueError):
    """清单或样例文件不合法。"""


class ExpectedLabel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vulnerability_type: str
    line: int = Field(ge=1)

    @model_validator(mode="after")
    def _check_type(self) -> "ExpectedLabel":
        if self.vulnerability_type not in HTTP_EVALUATED_TYPES:
            raise ValueError(f"未知的 HTTP 风险类别：{self.vulnerability_type}")
        return self


class HttpSampleSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, StringConstraints(min_length=1, max_length=120)]
    path: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    kind: SampleKind
    category: str
    expected: list[ExpectedLabel] = Field(default_factory=list)
    description: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    risk_reason: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    expected_behavior: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    split: Literal["dev", "test"] = "dev"
    pair_id: str | None = None

    @model_validator(mode="after")
    def _check_consistency(self) -> "HttpSampleSpec":
        if ".." in Path(self.path).parts or Path(self.path).is_absolute():
            raise ValueError("path 必须是样例目录内的相对路径")
        if self.kind == "vulnerable" and not self.expected:
            raise ValueError("风险样例必须至少给出一条预期标签")
        if self.kind != "vulnerable" and self.expected:
            raise ValueError("安全/普通样例不应声明预期标签")
        if self.category not in HTTP_EVALUATED_TYPES:
            raise ValueError(f"未知的 HTTP 风险类别：{self.category}")
        return self


class HttpManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1)
    description: Annotated[str, StringConstraints(min_length=1, max_length=500)]
    line_tolerance: int = Field(ge=0, le=10)
    evaluated_types: list[str]
    samples: list[HttpSampleSpec]

    @model_validator(mode="after")
    def _check_manifest(self) -> "HttpManifest":
        if set(self.evaluated_types) != set(HTTP_EVALUATED_TYPES):
            raise ValueError("evaluated_types 必须与 HTTP 审计的受控类别一致")
        ids = [sample.id for sample in self.samples]
        if len(ids) != len(set(ids)):
            raise ValueError("样例 id 不能重复")
        return self


@dataclass(frozen=True)
class LoadedHttpSample:
    spec: HttpSampleSpec
    absolute_path: Path
    source_text: str
    line_count: int


def load_http_manifest(path: Path) -> HttpManifest:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise HttpManifestError(f"找不到清单文件：{path}") from exc
    except json.JSONDecodeError as exc:
        raise HttpManifestError(f"清单不是合法 JSON：{exc}") from exc
    try:
        return HttpManifest.model_validate(payload)
    except ValueError as exc:
        raise HttpManifestError(f"清单校验失败：{exc}") from exc


def load_http_samples(
    directory: Path, manifest: HttpManifest
) -> tuple[LoadedHttpSample, ...]:
    samples: list[LoadedHttpSample] = []
    for spec in manifest.samples:
        absolute = (directory / spec.path).resolve()
        if directory.resolve() not in absolute.parents and absolute.parent != directory.resolve():
            raise HttpManifestError(f"{spec.id} 的路径越出样例目录：{spec.path}")
        if not absolute.is_file():
            raise HttpManifestError(f"{spec.id} 指向的文件不存在：{spec.path}")
        try:
            text = absolute.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise HttpManifestError(f"{spec.id} 不是 UTF-8 文本：{exc}") from exc
        if not text.strip():
            raise HttpManifestError(f"{spec.id} 的内容为空：{spec.path}")

        line_count = len(text.replace("\r\n", "\n").split("\n"))
        for expected in spec.expected:
            if expected.line > line_count:
                raise HttpManifestError(
                    f"{spec.id} 的标签行号 {expected.line} 超出报文行数 {line_count}"
                )
        samples.append(
            LoadedHttpSample(
                spec=spec,
                absolute_path=absolute,
                source_text=text,
                line_count=line_count,
            )
        )
    return tuple(samples)