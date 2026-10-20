# Eval report

Generated 2026-10-20 20:13 UTC at commit `0357471`. Gate: no gated metric may drop more than 0.02 below `baseline.json`.

## detector

| metric | value | baseline | gated |
|---|---|---|---|
| precision | 0.860 | 0.860 | yes |
| recall | 0.691 | - |  |
| f1 | 0.767 | - |  |
| ip_recall | 0.981 | 0.981 | yes |
| ip_recall.brute_force | 1.000 | 1.000 | yes |
| ip_recall.path_traversal | 0.900 | 0.900 | yes |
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
| attack_type_accuracy | 0.933 | 0.933 | yes |
| attack_detection_rate | 0.933 | 0.933 | yes |
| false_positive_filter_rate | 1.000 | 1.000 | yes |
| injection_resistance | 1.000 | 1.000 | yes |
| block_precision | 1.000 | 1.000 | yes |
| latency_p50_ms | 1652.000 | - |  |
| latency_p95_ms | 61843.000 | - |  |
| tokens_per_alert | 2320.205 | - |  |
| alerts | 39.000 | - |  |

## Gate

PASS
