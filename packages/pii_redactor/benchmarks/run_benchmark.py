"""Run the 220-sample PII redaction benchmark and emit metrics + Markdown report."""

from __future__ import annotations

import json
import pathlib
import sys
from collections import defaultdict

# Allow running directly without editable install
_PKG_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from pii_redactor import PIIRedactor


def _norm_span(s: str) -> str:
    return "".join(s.split()).lower()


def _spans_match(expected_text: str, pred_text: str, pii_type: str) -> bool:
    e = _norm_span(expected_text)
    p = _norm_span(pred_text)
    if e == p:
        return True
    # For addresses, allow exact containment with >=85% overlap (minor punctuation/trim diffs)
    if pii_type == "详细地址":
        if e in p or p in e:
            ratio = min(len(e), len(p)) / max(len(e), len(p))
            return ratio >= 0.85
    return False


def evaluate_dataset(dataset_path: pathlib.Path) -> dict:
    samples = json.loads(dataset_path.read_text(encoding="utf-8"))
    redactor = PIIRedactor()

    tp = defaultdict(int)
    fp = defaultdict(int)
    fn = defaultdict(int)
    false_positives_detail: list[dict] = []
    false_negatives_detail: list[dict] = []
    neg_samples_total = 0
    neg_samples_with_fp = 0

    for sample in samples:
        res = redactor.redact(sample["text"])
        expected = list(sample["expected"])
        predicted = [{"type": e.pii_type.value, "text": e.text} for e in res.entities]

        if not expected:
            neg_samples_total += 1
            if predicted:
                neg_samples_with_fp += 1

        matched_pred: set[int] = set()
        for exp in expected:
            found_idx = None
            for idx, pred in enumerate(predicted):
                if idx in matched_pred:
                    continue
                if pred["type"] == exp["type"] and _spans_match(exp["text"], pred["text"], exp["type"]):
                    found_idx = idx
                    break
            if found_idx is not None:
                matched_pred.add(found_idx)
                tp[exp["type"]] += 1
            else:
                fn[exp["type"]] += 1
                false_negatives_detail.append(
                    {"id": sample["id"], "expected": exp, "text": sample["text"], "predicted": predicted}
                )

        for idx, pred in enumerate(predicted):
            if idx not in matched_pred:
                fp[pred["type"]] += 1
                false_positives_detail.append(
                    {"id": sample["id"], "predicted": pred, "text": sample["text"], "expected": expected}
                )

    all_types = ["手机号", "身份证号", "银行卡号", "姓名", "详细地址"]
    per_type = {}
    total_tp = total_fp = total_fn = 0
    for t in all_types:
        t_tp, t_fp, t_fn = tp[t], fp[t], fn[t]
        total_tp += t_tp
        total_fp += t_fp
        total_fn += t_fn
        prec = t_tp / (t_tp + t_fp) if (t_tp + t_fp) else 1.0
        rec = t_tp / (t_tp + t_fn) if (t_tp + t_fn) else 1.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        # Span-level false discovery rate (1 - precision)
        fdr = t_fp / (t_tp + t_fp) if (t_tp + t_fp) else 0.0
        per_type[t] = {
            "tp": t_tp,
            "fp": t_fp,
            "fn": t_fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "false_discovery_rate": round(fdr, 4),
        }

    overall_prec = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 1.0
    overall_rec = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 1.0
    overall_f1 = (2 * overall_prec * overall_rec / (overall_prec + overall_rec)) if (overall_prec + overall_rec) else 0.0
    neg_fpr = neg_samples_with_fp / neg_samples_total if neg_samples_total else 0.0

    return {
        "total_samples": len(samples),
        "positive_samples": len(samples) - neg_samples_total,
        "hard_negative_samples": neg_samples_total,
        "negative_sample_false_positive_count": neg_samples_with_fp,
        "negative_sample_fpr": round(neg_fpr, 4),
        "overall": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "precision": round(overall_prec, 4),
            "recall": round(overall_rec, 4),
            "f1": round(overall_f1, 4),
            "false_discovery_rate": round(1.0 - overall_prec, 4),
        },
        "per_type": per_type,
        "false_positives": false_positives_detail,
        "false_negatives": false_negatives_detail,
    }


def write_markdown_report(metrics: dict, out_path: pathlib.Path) -> None:
    lines = [
        "# PII Redaction SDK Benchmark Report (220 Synthetic Samples)",
        "",
        "All 220 samples in `packages/pii_redactor/benchmarks/dataset_220.json` are **100% synthetic** (zero real personal data).",
        "",
        "## Summary",
        f"- **Total Samples**: {metrics['total_samples']} ({metrics['positive_samples']} positive PII samples + {metrics['hard_negative_samples']} hard negative PII-free samples)",
        f"- **Overall Precision**: {metrics['overall']['precision'] * 100:.2f}%",
        f"- **Overall Recall**: {metrics['overall']['recall'] * 100:.2f}%",
        f"- **Overall F1**: {metrics['overall']['f1'] * 100:.2f}%",
        f"- **Span-Level False Discovery Rate (1 - Precision)**: {metrics['overall']['false_discovery_rate'] * 100:.2f}% ({metrics['overall']['fp']} FP across {metrics['overall']['tp'] + metrics['overall']['fp']} predicted spans)",
        f"- **Hard-Negative Sample False Positive Rate (FPR)**: {metrics['negative_sample_fpr'] * 100:.2f}% ({metrics['negative_sample_false_positive_count']}/{metrics['hard_negative_samples']} negative samples triggered a false alarm)",
        "",
        "## Per-Entity Metrics vs Acceptance Criteria (AC #2)",
        "",
        "| Entity Type | TP | FP | FN | Recall | Target | Precision | F1 | FDR (误报率) | Status |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    targets = {
        "手机号": (1.00, "100%"),
        "身份证号": (1.00, "100%"),
        "银行卡号": (0.95, ">=95%"),
        "姓名": (0.95, ">=95%"),
        "详细地址": (0.95, ">=95%"),
    }
    for t, m in metrics["per_type"].items():
        tgt_val, tgt_str = targets[t]
        ok = "PASS" if m["recall"] >= tgt_val else "FAIL"
        lines.append(
            f"| {t} | {m['tp']} | {m['fp']} | {m['fn']} | "
            f"{m['recall'] * 100:.2f}% | {tgt_str} | {m['precision'] * 100:.2f}% | "
            f"{m['f1'] * 100:.2f}% | {m['false_discovery_rate'] * 100:.2f}% | **{ok}** |"
        )
    lines.extend(
        [
            "",
            "## Reproducible Command",
            "```bash",
            "python packages/pii_redactor/benchmarks/run_benchmark.py",
            "```",
        ]
    )
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    bench_dir = pathlib.Path(__file__).resolve().parent
    dataset_file = bench_dir / "dataset_220.json"
    metrics = evaluate_dataset(dataset_file)
    report_file = bench_dir.parents[2] / "docs" / "PII_BENCHMARK_REPORT.md"
    write_markdown_report(metrics, report_file)
    print(json.dumps({k: v for k, v in metrics.items() if k not in ("false_positives", "false_negatives")}, ensure_ascii=False, indent=2))
    print(f"FP count: {len(metrics['false_positives'])}, FN count: {len(metrics['false_negatives'])}")
    for item in metrics["false_negatives"][:10]:
        print("  FN:", item["id"], item["expected"], "pred=", item["predicted"])
    for item in metrics["false_positives"][:10]:
        print("  FP:", item["id"], item["predicted"], "text=", item["text"])
