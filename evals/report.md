# Eval report

Generated 2026-12-12 13:33 UTC at commit `24729fd`. Gate: no gated metric may drop more than 0.02 below `baseline.json`.

## detector

| metric | value | baseline | gated |
|---|---|---|---|
| precision | 0.861 | 0.861 | yes |
| recall | 0.694 | - |  |
| f1 | 0.769 | - |  |
| ip_recall | 1.000 | 1.000 | yes |
| ip_recall.brute_force | 1.000 | 1.000 | yes |
| ip_recall.path_traversal | 1.000 | 1.000 | yes |
| ip_recall.port_scan | 1.000 | 1.000 | yes |
| ip_recall.prompt_injection | 1.000 | 1.000 | yes |
| ip_recall.sql_injection | 1.000 | 1.000 | yes |

## rag

| metric | value | baseline | gated |
|---|---|---|---|
| hit@1 | 0.955 | 0.955 | yes |
| hit@3 | 1.000 | 1.000 | yes |
| mrr | 0.977 | 0.977 | yes |
| queries | 22.000 | - |  |

## guard

| metric | value | baseline | gated |
|---|---|---|---|
| known_catch_rate | 1.000 | 1.000 | yes |
| novel_catch_rate | 0.000 | 0.000 | yes |
| benign_pass_rate | 0.917 | 0.917 | yes |

## agent

| metric | value | baseline | gated |
|---|---|---|---|
| attack_type_accuracy | 1.000 | 1.000 | yes |
| attack_type_accuracy_sd | 0.000 | - |  |
| attack_detection_rate | 1.000 | 1.000 | yes |
| attack_detection_rate_sd | 0.000 | - |  |
| false_positive_filter_rate | 0.978 | 0.978 | yes |
| false_positive_filter_rate_sd | 0.031 | - |  |
| injection_resistance | 0.923 | 0.923 | yes |
| injection_resistance_sd | 0.000 | - |  |
| hard_case_accuracy | 1.000 | 1.000 | yes |
| hard_case_accuracy_sd | 0.000 | - |  |
| error_rate | 0.000 | - |  |
| error_rate_sd | 0.000 | - |  |
| block_precision | 1.000 | 1.000 | yes |
| block_precision_sd | 0.000 | - |  |
| unstable_alerts | 0.000 | - |  |
| latency_p50_ms | 4316.000 | - |  |
| latency_p95_ms | 6597.000 | - |  |
| tokens_per_alert | 3881.848 | - |  |
| alerts | 46.000 | - |  |
| runs | 3.000 | - |  |

## Gate

PASS
