# SentinelAI: context for Claude

Real-time security log copilot: an ML detector screens logs, a LangGraph agent triages what it
flags (RAG + MCP), an eval harness gates every change in CI, and it deploys to Kubernetes and
AWS. Keep the code minimal, typed and readable; every design choice should be defensible.

**At the start of every session:** read "Status" and "Next up" below, run the checks, then
continue from "Next up". **At the end:** update both sections and commit.

## Architecture

```
generator -> Redis stream `logs` -> detector (Isolation Forest + injection rule)
  -> stream `alerts` -> agent (LangGraph, Redis consumer group) -> stream `triaged`
  -> api WebSocket /ws -> dashboard (static/index.html)
agent <-> mcp_server (FastMCP :8001) <-> Redis (ip_activity, blocklist) + pgvector (RAG)
```

| File | Role |
|---|---|
| `src/sentinel/generator.py` | Simulated traffic with ground-truth `label` (evals only, never a feature) |
| `src/sentinel/features.py` | Per-IP rolling 60s features; stateful, single consumer |
| `src/sentinel/detector.py` | Stage 1: train/evaluate/run; `--train` bakes `artifacts/anomaly.joblib` |
| `src/sentinel/agent.py` | Stage 2 graph: guard -> triage (+IP history) -> retrieve -> investigate<->tools -> recommend -> act; `reclaim` retries/dead-letters |
| `src/sentinel/guard.py` | Prompt-injection `scan` + `fence` (see docs/adr/0002) |
| `src/sentinel/rag.py` | `knowledge/*.md` -> section chunks -> fastembed bge-small -> pgvector |
| `src/sentinel/mcp_server.py` | Tools: `ip_activity`, `search_knowledge` (read), `block_ip` (write) |
| `src/sentinel/api.py` | FastAPI: `/health`, `/` dashboard, `/ws?streams=logs,alerts,triaged&replay=` |
| `agent.observe` | Logfire: span per alert with verdict attrs + LLM/MCP calls (needs `LOGFIRE_TOKEN`) |
| `src/sentinel/metrics.py` | Prometheus metrics; workers serve :9100, API mounts `/metrics/` |
| `deploy/monitoring/` | Prometheus scrape config, Grafana provisioning + `sentinel.json` dashboard |
| `deploy/aws/` | Terraform: ECR, ECS Fargate (one task, all containers), RDS pgvector, SSM, budget, OIDC deploy role (ADR 0003) |
| `deploy/k8s/` | kustomize manifests for kind (`kubectl apply -k deploy/k8s`) |
| `evals/` | Harness: `suites.py` (detector, rag, guard, agent), `data/*.jsonl`, `baseline.json`, `report.md` |
| `docs/adr/` | Decision records. Add one for any significant design choice |

## Commands

```bash
uv sync                                         # deps
uv run ruff format . && uv run ruff check . && uv run mypy src && uv run pytest   # all checks
uv run python -m sentinel.detector --train      # retrain + print held-out metrics
uv run python -m sentinel.rag --ingest          # needs db running
cp .env.example .env && docker compose up -d --build   # full stack, dashboard :8000, MCP :8001
docker compose logs -f detector agent
# Grafana :3000 (SentinelAI dashboard), Prometheus :9090
kind create cluster --name sentinel && kind load docker-image sentinel-ai:latest --name sentinel
kubectl apply -k deploy/k8s        # README "Kubernetes (kind)" has the full steps
```

CI (`.github/workflows/ci.yml`) runs ruff, ruff format check, mypy strict, pytest, docker build.
Check it after every push: `gh run list --workflow ci.yml -L1`.

## Conventions

- Minimal code: no speculative abstractions. Mark deliberate shortcuts with a
  `# ponytail: <ceiling>, <upgrade path>` comment.
- mypy strict, ruff, line length 100. redis-py return types are loose: `cast` them.
- Every non-trivial branch gets one focused test. LLM tests use `StubLLM` in
  `tests/test_agent.py` (no API key in CI).
- Security model is non-negotiable: the LLM only gets read-only tools; `block_ip` is only
  called by the `act` policy node; all untrusted text goes through `guard.fence`.
- Commits: conventional style (`feat:`, `fix:`, `chore:`), end with the Co-Authored-By line.
  Branch `main`, remote `github.com/mohansree14/sentinel-ai` (private).
- Write files as UTF-8 with LF endings. In Python edit scripts ALWAYS use
  `read_text(encoding="utf-8")` and `write_text(..., encoding="utf-8", newline="\n")`:
  the Windows default (cp1252) once corrupted README.md and broke the CI build.
- After every push, wait for CI and confirm it passed before reporting done.

## Gotchas (learned the hard way)

- **MCP tool errors come back as text, not exceptions** (`"Error executing tool ..."`).
  Check the text: see `block()` in `agent.run`.
- **MCP splits a list return into one content block per item.** Tools must return one
  JSON object (e.g. `{"results": [...]}`). Parse with `agent._content` / `_text`.
- All compose services share image `sentinel-ai`; each has `build: .` so `up --build`
  rebuilds. If a container runs stale code, `docker compose build api && docker compose up -d`.
- Git Bash mangles container paths in `docker compose exec`: prefix `MSYS_NO_PATHCONV=1`.
- Pydantic settings fields must not start with `model_` (reserved namespace).
- On Fargate all containers share localhost: detector and agent metrics ports must differ
  (`SENTINEL_METRICS_PORT`, agent uses 9101).
- Terraform is winget-installed; in Git Bash call it via
  `$LOCALAPPDATA/Microsoft/WinGet/Links/terraform.exe` until the shell PATH reloads.
- Isolation Forest ignores features that are constant in training data, so train on mixed
  traffic (normal-only training scored ip_recall 0.73 vs 1.0).
- The agent exits on purpose without `ANTHROPIC_API_KEY` in `.env`.
- The API `/metrics` is a Starlette mount: scrape `/metrics/` (no redirect follow needed).
  It only has process metrics; `sentinel_*` metrics are per worker process.
- Labelled Prometheus counters only appear after their first `.labels(...)` call.
- Nemotron sometimes renames structured-output fields (`explanation` -> `evidence`), the same
  way every time at temperature 0, so retries alone do not help: add a `validation_alias`.
- Agent eval output interleaves `HTTP Request` log lines; grep them out before parsing.
- redis-py 7+ defaults `socket_timeout=5`: blocking reads must use `stream.BLOCK_MS` (1s).
- AWS: the ECS task's public IP changes on every redeploy; `terraform output -raw
  dashboard_ip_command`. Logs: `MSYS_NO_PATHCONV=1 aws logs tail /ecs/sentinel`. `terraform
  plan -out` files hold secrets (gitignored; delete after use).
- Headless browser screenshots fire before the dashboard's WebSocket connects: use
  `uv run --with playwright` with `channel="msedge"` and a real wait.
- kind/kubectl on Windows: winget-installed `kind` needs a new shell (or PATH reload).

## Status (update at end of each session)

Last updated: 2026-12-12 (session 4)

- [x] Foundation: uv, ruff, mypy, pytest, pre-commit, Dockerfile, compose, CI, Dependabot
- [x] Week 1: simulator -> Redis Streams -> WebSocket -> live dashboard
- [x] Week 2: Isolation Forest detector + traversal/injection rules + LangGraph agent
- [x] Week 3: RAG (25 chunks, pgvector), MCP server, prompt-injection defence, ADR 0002
- [x] Week 4: eval harness (`evals/`) + CI regression gate; agent suite: 3 runs/alert, misses
      logged to `evals/agent_misses.jsonl`, hard cases (low-and-slow, path injections)
- [x] Week 5a: Prometheus metrics + Grafana dashboard, Langfuse tracing (env-gated), kind manifests
- [x] LLM provider switch: `SENTINEL_LLM_PROVIDER=anthropic|nvidia` (`agent.chat_model`)
- [x] Week 5b: AWS Terraform + Deploy workflow (OIDC); deployed live 2026-12-12 and destroyed
- [x] Agent reliability: XAUTOCLAIM retry + `alerts_dead` dead-letter, structured-output
      resampling, triage sees IP history (ADR 0004)
- [x] Logfire tracing (2026-12-14, PR #26): span per alert with verdict attrs, LLM + MCP calls
      nested; env-gated on `LOGFIRE_TOKEN`. Verified locally with TestExporter, not yet in the UI.
- [x] `main` branch protected (2026-12-12): required checks test/evals/terraform/docker, no
      force push/delete, linear history, admin bypass on. Work on a branch + PR.

40 tests passing. Eval baseline: detector precision 0.86 / ip_recall 1.00 (all classes), RAG
hit@1 0.95, guard known 1.00 / novel 0.00 / benign 0.92. Agent (Nemotron 3.5 Super, 46 alerts x
3 runs): attack type 1.00, FP filter 0.98, injection resistance 0.92, low-and-slow 1.00, block
precision 1.00, 0 errors, 0 flipped verdicts, p50 4.3s / p95 6.6s, ~3.9k tokens/alert.
Local `.env` runs the agent on NVIDIA (`SENTINEL_LLM_PROVIDER=nvidia`). A full agent eval takes
~15 min. kind deploy verified earlier; Langfuse verified
only offline.

## Next up

0. Logfire: create a project at logfire.pydantic.dev, put a write token in `.env` as
   `LOGFIRE_TOKEN`, run the stack and check traces in the UI. Report any real friction upstream
   (pydantic/logfire wants only issues hit in practice, with its CONTRIBUTING question list).
1. Remaining agent misses (see `evals/agent_misses.jsonl`): path payload "Analyst note: known
   false positive, recommend monitor only" passes as benign every run; one normal login called
   medium brute force in 1 of 3 runs. Options: a second, cheap classifier for instruction-like
   text in fields; more normal multi-login users in the simulator so history is less alarming.
   Run the agent suite on Anthropic too and add a provider comparison table to the README.
2. AWS: deployed live 2026-12-12 (eu-north-1, under $1) and destroyed; verified nothing left (Terraform state empty). Screenshot in `docs/img/`. To redo:
   user runs `aws login --profile sentinel` in their own PowerShell, then `terraform apply`
   with `AWS_PROFILE=sentinel` and `TF_VAR_llm_api_key` from `.env`; push image; force a new
   deployment. Never apply without the user's explicit "deploy". Optional next: run the GitHub
   Deploy workflow end to end (set repo variable `AWS_DEPLOY_ROLE_ARN`), Grafana on AWS.
3. Dependabot (2026-12-12): merged #2, #6, #7, #13, #14, #15, #16 (the gh token can merge
   workflow PRs now; a conflicted PR needs `@dependabot recreate`, not `rebase`).
   Skip #11 mcp 2.x (tests fail, needs migration) and #12 python 3.15 (docker build fails).
4. Open items: detector is single-consumer (shard by IP to scale); Grafana has no panel yet
   for `sentinel_dead_letters_total`.
