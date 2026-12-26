# PII Redaction SDK Benchmark Report (220 Synthetic Samples)

All 220 samples in `packages/pii_redactor/benchmarks/dataset_220.json` are **100% synthetic** (zero real personal data).

## Summary
- **Total Samples**: 220 (175 positive PII samples + 45 hard negative PII-free samples)
- **Overall Precision**: 100.00%
- **Overall Recall**: 100.00%
- **Overall F1**: 100.00%
- **Span-Level False Discovery Rate (1 - Precision)**: 0.00% (0 FP across 560 predicted spans)
- **Hard-Negative Sample False Positive Rate (FPR)**: 0.00% (0/45 negative samples triggered a false alarm)

## Per-Entity Metrics vs Acceptance Criteria (AC #2)

| Entity Type | TP | FP | FN | Recall | Target | Precision | F1 | FDR (误报率) | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 手机号 | 175 | 0 | 0 | 100.00% | 100% | 100.00% | 100.00% | 0.00% | **PASS** |
| 身份证号 | 55 | 0 | 0 | 100.00% | 100% | 100.00% | 100.00% | 0.00% | **PASS** |
| 银行卡号 | 45 | 0 | 0 | 100.00% | >=95% | 100.00% | 100.00% | 0.00% | **PASS** |
| 姓名 | 175 | 0 | 0 | 100.00% | >=95% | 100.00% | 100.00% | 0.00% | **PASS** |
| 详细地址 | 110 | 0 | 0 | 100.00% | >=95% | 100.00% | 100.00% | 0.00% | **PASS** |

## Reproducible Command
```bash
python packages/pii_redactor/benchmarks/run_benchmark.py
```
