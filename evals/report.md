# Eval report

Generated 2026-10-20 16:00 UTC at commit `da4f4de`. Gate: no gated metric may drop more than 0.02 below `baseline.json`.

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

_Skipped: set ANTHROPIC_API_KEY to run the agent suite._

## Gate

PASS
