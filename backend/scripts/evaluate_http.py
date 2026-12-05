"""运行 HTTP 请求包审计的样例集评估。

用法（在 backend/ 下）：

    ./.venv/Scripts/python.exe -m scripts.evaluate_http
    ./.venv/Scripts/python.exe -m scripts.evaluate_http --enable-llm
    ./.venv/Scripts/python.exe -m scripts.evaluate_http --enable-llm --json result.json

样例只作为文本解析，绝不重放请求或访问目标。
默认不调用 LLM；`--enable-llm` 且配置齐全时，样例报文的脱敏文本会发送到
`LLM_BASE_URL` 所配置的第三方服务商。
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.llm.client import missing_settings  # noqa: E402
from app.schemas.http_request import RequestAuditRequest  # noqa: E402
from app.services.request_audit_service import audit_http_request  # noqa: E402
from scripts.argus_eval.http_manifest import (  # noqa: E402
    HTTP_EVALUATED_TYPES,
    HttpManifestError,
    load_http_manifest,
    load_http_samples,
)
from scripts.argus_eval.http_matching import (  # noqa: E402
    Counts,
    HttpExpectedItem,
    HttpSampleOutcome,
    aggregate,
    aggregate_by_type,
    evaluate_http_sample,
)

DEFAULT_SAMPLES_DIR = BACKEND_DIR.parent / "test_samples" / "http"


def _metric(value: float | None) -> str:
    return "—" if value is None else f"{value:.3f}"


def _counts_line(counts: Counts) -> str:
    return (
        f"TP={counts.true_positives}  FP={counts.false_positives}  "
        f"FN={counts.false_negatives}  |  "
        f"precision={_metric(counts.precision)}  "
        f"recall={_metric(counts.recall)}  "
        f"F1={_metric(counts.f1)}"
    )


def _outcome_json(outcome: HttpSampleOutcome) -> dict[str, object]:
    return {
        "sample_id": outcome.sample_id,
        "expected": [item.describe() for item in outcome.expected],
        "predicted": [item.describe() for item in outcome.predicted],
        "true_positives": outcome.true_positives,
        "false_positives": outcome.false_positives,
        "false_negatives": outcome.false_negatives,
        "missed": [item.describe() for item in outcome.missed],
        "unexpected": [item.describe() for item in outcome.unexpected],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="运行 ARGUS HTTP 请求包审计评估")
    parser.add_argument(
        "--samples-dir",
        type=Path,
        default=DEFAULT_SAMPLES_DIR,
        help="样例目录（默认：项目根目录下的 test_samples/http/）",
    )
    parser.add_argument(
        "--enable-llm",
        action="store_true",
        help="显式授权调用模型；脱敏后的样例报文会发送到所配置的服务商",
    )
    parser.add_argument(
        "--split",
        choices=("all", "dev", "test"),
        default="all",
        help="只评估指定划分；test 集应在提示词冻结后运行",
    )
    parser.add_argument(
        "--json",
        type=Path,
        default=None,
        help="把完整结果写入指定 JSON 文件",
    )
    args = parser.parse_args(argv)

    samples_dir: Path = args.samples_dir
    try:
        manifest = load_http_manifest(samples_dir / "manifest.json")
        samples = load_http_samples(samples_dir, manifest)
    except HttpManifestError as exc:
        print(f"样例集校验失败：{exc}", file=sys.stderr)
        return 2

    if args.split != "all":
        samples = tuple(
            sample for sample in samples if sample.spec.split == args.split
        )
        if not samples:
            print(f"划分 {args.split} 中没有样例。", file=sys.stderr)
            return 2

    kinds = {
        kind: sum(1 for sample in samples if sample.spec.kind == kind)
        for kind in ("vulnerable", "secure", "benign")
    }
    print("ARGUS HTTP 请求包审计评估")
    print(f"  样例目录：{samples_dir.resolve()}")
    print(f"  数据划分：{args.split}")
    print(
        f"  样例数量：{len(samples)}"
        f"（风险 {kinds['vulnerable']} / 安全 {kinds['secure']} / 普通 {kinds['benign']}）"
    )
    print(f"  评估类别：{', '.join(HTTP_EVALUATED_TYPES)}")
    print(f"  匹配规则：类别相同且行号差 ≤ {manifest.line_tolerance}")

    if not args.enable_llm:
        print(
            "\n未启用 LLM，不计算指标。"
            "请求包审计只依赖 LLM，传入 --enable-llm 且配置齐全后才会调用模型。"
        )
        return 0

    if not settings.llm_enabled:
        print("\n服务端 LLM_ENABLED=false，本次跳过评估。")
        return 0

    missing = missing_settings(
        base_url=settings.llm_base_url,
        api_key=settings.llm_api_key,
        model=settings.llm_model,
    )
    if missing:
        print(f"\n未配置 {', '.join(missing)}，本次跳过评估。")
        return 0

    print(
        "\n注意：已启用 LLM。脱敏后的样例报文会发送到 LLM_BASE_URL 所配置的服务商。"
    )

    outcomes: list[HttpSampleOutcome] = []
    not_evaluated: dict[str, str] = {}

    for index, sample in enumerate(samples, start=1):
        print(f"  [{index}/{len(samples)}] {sample.spec.id}", flush=True)
        try:
            preview = audit_http_request(
                RequestAuditRequest(raw_request=sample.source_text, preview_only=True)
            )
            result = audit_http_request(
                RequestAuditRequest(
                    raw_request=sample.source_text,
                    confirm_send=True,
                    preview_fingerprint=preview.preview_fingerprint,
                )
            )
        except Exception as exc:  # noqa: BLE001 - 单个样例失败不影响其余样例
            not_evaluated[sample.spec.id] = f"{type(exc).__name__}：{exc}"
            continue

        llm = next(
            (status for status in result.analyzer_status if status.name.value == "http_request_llm"),
            None,
        )
        if llm is None or llm.state.value != "success":
            reason = llm.reason if llm is not None else "未返回 LLM 状态"
            not_evaluated[sample.spec.id] = f"{llm.state.value if llm else 'unknown'}：{reason}"
            continue

        outcomes.append(
            evaluate_http_sample(
                sample.spec.id,
                [
                    HttpExpectedItem(
                        vulnerability_type=item.vulnerability_type, line=item.line
                    )
                    for item in sample.spec.expected
                ],
                result.findings,
                line_tolerance=manifest.line_tolerance,
            )
        )

    if not outcomes:
        print("\n没有成功审计任何样例，无法计算指标。")
        for sample_id, reason in sorted(not_evaluated.items()):
            print(f"  - {sample_id}: {reason}")
        return 1

    counts = aggregate(outcomes)
    print(f"\n总体：{_counts_line(counts)}")

    print("\n按类别：")
    by_type = aggregate_by_type(outcomes)
    for name in HTTP_EVALUATED_TYPES:
        item = by_type[name]
        print(
            f"  {name:<26} P={_metric(item.precision)} "
            f"R={_metric(item.recall)} F1={_metric(item.f1)}  "
            f"(TP={item.true_positives} FP={item.false_positives} FN={item.false_negatives})"
        )

    missed = [
        f"{outcome.sample_id}: {item.describe()}"
        for outcome in outcomes
        for item in outcome.missed
    ]
    unexpected = [
        f"{outcome.sample_id}: {item.describe()}"
        for outcome in outcomes
        for item in outcome.unexpected
    ]
    if missed:
        print("\n漏报：")
        for item in missed:
            print(f"  - {item}")
    if unexpected:
        print("\n误报：")
        for item in unexpected:
            print(f"  - {item}")
    if not missed and not unexpected:
        print("\n漏报/误报：无")

    if not_evaluated:
        print(f"\n未参与指标（{len(not_evaluated)} 个）：")
        for sample_id, reason in sorted(not_evaluated.items()):
            print(f"  - {sample_id}: {reason}")

    print("\n说明")
    print("  - 指标只反映这组最小样例，不代表真实流量上的检出率。")
    print("  - 请求包审计不能确认服务端漏洞；载荷类别只表示报文里出现该形态。")
    print("  - LLM 未成功审计的样例不进入分母，不等于“没发现问题”。")

    if args.json is not None:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "samples_dir": str(samples_dir.resolve()),
            "sample_count": len(samples),
            "kinds": kinds,
            "line_tolerance": manifest.line_tolerance,
            "evaluated_types": list(HTTP_EVALUATED_TYPES),
            "counts": {
                "true_positives": counts.true_positives,
                "false_positives": counts.false_positives,
                "false_negatives": counts.false_negatives,
            },
            "metrics": {
                "precision": counts.precision,
                "recall": counts.recall,
                "f1": counts.f1,
            },
            "by_type": {
                name: {
                    "true_positives": value.true_positives,
                    "false_positives": value.false_positives,
                    "false_negatives": value.false_negatives,
                    "precision": value.precision,
                    "recall": value.recall,
                    "f1": value.f1,
                }
                for name, value in by_type.items()
            },
            "samples": [_outcome_json(outcome) for outcome in outcomes],
            "not_evaluated": not_evaluated,
        }
        args.json.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"\nJSON 结果已写入：{args.json.resolve()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())