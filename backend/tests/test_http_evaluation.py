"""HTTP 请求包评估集的测试。

只校验清单、样例文件与匹配逻辑；不调用 LLM，也不发送任何报文。
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.schemas.enums import FindingSource, Severity
from app.schemas.finding import Finding
from scripts.argus_eval.http_manifest import (
    HTTP_EVALUATED_TYPES,
    HttpManifest,
    HttpManifestError,
    HttpSampleSpec,
    load_http_manifest,
    load_http_samples,
)
from scripts.argus_eval.http_matching import (
    HttpExpectedItem,
    aggregate,
    aggregate_by_type,
    evaluate_http_sample,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = PROJECT_ROOT / "test_samples" / "http"


def make_finding(
    vulnerability_type: str,
    line: int | None,
    *,
    title: str = "测试发现",
) -> Finding:
    return Finding(
        id=f"{vulnerability_type}-{line}",
        title=title,
        vulnerability_type=vulnerability_type,
        severity=Severity.MEDIUM,
        description="测试用描述",
        evidence="demo",
        line_start=line,
        recommendation="测试用建议",
        confidence=0.6,
        source=FindingSource.LLM,
    )


def test_manifest_and_samples_are_complete() -> None:
    manifest = load_http_manifest(SAMPLES_DIR / "manifest.json")
    samples = load_http_samples(SAMPLES_DIR, manifest)

    assert manifest.schema_version == 1
    assert manifest.line_tolerance == 2
    assert set(manifest.evaluated_types) == set(HTTP_EVALUATED_TYPES)
    assert len(samples) >= 30

    kinds = {kind: 0 for kind in ("vulnerable", "secure", "benign")}
    for sample in samples:
        kinds[sample.spec.kind] += 1
    assert kinds["vulnerable"] >= 20 and kinds["secure"] >= 3 and kinds["benign"] >= 3


def test_samples_do_not_contain_credential_material() -> None:
    manifest = load_http_manifest(SAMPLES_DIR / "manifest.json")
    samples = load_http_samples(SAMPLES_DIR, manifest)

    forbidden = ("BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY", "sk-", "AKIA")
    for sample in samples:
        for marker in forbidden:
            assert marker not in sample.source_text, f"{sample.spec.id} 含有疑似凭据"


def test_manifest_paths_and_lines_are_valid() -> None:
    manifest = load_http_manifest(SAMPLES_DIR / "manifest.json")
    samples = load_http_samples(SAMPLES_DIR, manifest)

    seen: set[str] = set()
    for sample in samples:
        assert sample.spec.id not in seen
        seen.add(sample.spec.id)
        assert sample.absolute_path.is_file()
        assert sample.line_count >= 1
        for expected in sample.spec.expected:
            assert 1 <= expected.line <= sample.line_count


def test_sample_spec_rejects_inconsistent_labels() -> None:
    base = {
        "id": "demo",
        "path": "vulnerable/demo.http",
        "kind": "vulnerable",
        "category": "xss_payload",
        "description": "说明",
        "risk_reason": "原因",
        "expected_behavior": "预期",
    }

    with pytest.raises(ValidationError):
        HttpSampleSpec.model_validate({**base, "expected": []})

    with pytest.raises(ValidationError):
        HttpSampleSpec.model_validate(
            {
                **base,
                "kind": "secure",
                "expected": [{"vulnerability_type": "xss_payload", "line": 1}],
            }
        )

    with pytest.raises(ValidationError):
        HttpSampleSpec.model_validate({**base, "path": "../outside.http"})

    with pytest.raises(ValidationError):
        HttpSampleSpec.model_validate(
            {
                **base,
                "expected": [{"vulnerability_type": "unknown_payload", "line": 1}],
            }
        )


def test_manifest_rejects_duplicate_ids() -> None:
    sample = {
        "id": "same-id",
        "path": "vulnerable/sqli_payload.http",
        "kind": "vulnerable",
        "category": "sql_injection_payload",
        "expected": [{"vulnerability_type": "sql_injection_payload", "line": 1}],
        "description": "说明",
        "risk_reason": "原因",
        "expected_behavior": "预期",
    }
    payload = {
        "schema_version": 1,
        "description": "测试",
        "line_tolerance": 2,
        "evaluated_types": list(HTTP_EVALUATED_TYPES),
        "samples": [sample, sample],
    }
    with pytest.raises(ValidationError):
        HttpManifest.model_validate(payload)


def test_missing_file_is_reported() -> None:
    manifest = load_http_manifest(SAMPLES_DIR / "manifest.json")
    broken = manifest.model_copy(
        update={
            "samples": [
                manifest.samples[0].model_copy(update={"path": "vulnerable/not-there.http"})
            ]
        }
    )
    with pytest.raises(HttpManifestError, match="不存在"):
        load_http_samples(SAMPLES_DIR, broken)


def test_matching_uses_category_and_line_tolerance() -> None:
    expected = [HttpExpectedItem("xss_payload", 1)]

    hit = evaluate_http_sample(
        "demo",
        expected,
        [make_finding("xss_payload", 3)],
        line_tolerance=2,
    )
    assert hit.true_positives == 1
    assert hit.false_positives == 0

    miss = evaluate_http_sample(
        "demo",
        expected,
        [make_finding("sql_injection_payload", 1)],
        line_tolerance=2,
    )
    assert miss.true_positives == 0
    assert miss.false_negatives == 1
    assert miss.false_positives == 1


def test_finding_without_line_counts_as_false_positive() -> None:
    outcome = evaluate_http_sample(
        "demo",
        [HttpExpectedItem("sensitive_data_in_url", 1)],
        [make_finding("sensitive_data_in_url", None)],
        line_tolerance=2,
    )
    assert outcome.false_positives == 1
    assert outcome.false_negatives == 1


def test_aggregate_by_type_covers_all_categories() -> None:
    outcome = evaluate_http_sample(
        "demo",
        [HttpExpectedItem("xss_payload", 1)],
        [make_finding("xss_payload", 1)],
        line_tolerance=2,
    )
    by_type = aggregate_by_type([outcome])
    assert set(by_type) == set(HTTP_EVALUATED_TYPES)
    assert by_type["xss_payload"].true_positives == 1
    assert aggregate([outcome]).f1 == 1.0

def test_http_dataset_has_dev_and_test_split() -> None:
    manifest = load_http_manifest(SAMPLES_DIR / "manifest.json")
    samples = load_http_samples(SAMPLES_DIR, manifest)

    dev = [sample for sample in samples if sample.spec.split == "dev"]
    test = [sample for sample in samples if sample.spec.split == "test"]
    assert len(dev) >= 10
    assert len(test) >= 10
