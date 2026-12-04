# SentinelAI: context for Claude

Real-time security log copilot. Portfolio project for UK AI Engineer roles, built to close
three CV gaps: (1) LangChain / LangGraph / MCP, (2) cloud + ops (AWS, Kubernetes,
monitoring), (3) a repeatable evaluation harness. Code quality must read like an
experienced engineer wrote it: that is the point of the repo.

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
| `src/sentinel/agent.py` | Stage 2 graph: guard -> triage -> retrieve -> investigate<->tools -> recommend -> act |
| `src/sentinel/guard.py` | Prompt-injection `scan` + `fence` (see docs/adr/0002) |
| `src/sentinel/rag.py` | `knowledge/*.md` -> section chunks -> fastembed bge-small -> pgvector |
| `src/sentinel/mcp_server.py` | Tools: `ip_activity`, `search_knowledge` (read), `block_ip` (write) |
| `src/sentinel/api.py` | FastAPI: `/health`, `/` dashboard, `/ws?streams=logs,alerts,triaged&replay=` |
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
- kind/kubectl on Windows: winget-installed `kind` needs a new shell (or PATH reload).

## Status (update at end of each session)

Last updated: 2026-12-04 (session 3)

- [x] Foundation: uv, ruff, mypy, pytest, pre-commit, Dockerfile, compose, CI, Dependabot
- [x] Week 1: simulator -> Redis Streams -> WebSocket -> live dashboard
- [x] Week 2: Isolation Forest detector (precision 0.86, ip_recall 0.98) + LangGraph agent
- [x] Week 3: RAG (25 chunks, pgvector), MCP server, prompt-injection defence, ADR 0002
- [x] Week 4: eval harness (`evals/`) + CI regression gate (agent suite awaits API key)
- [x] Week 5a: Prometheus metrics + Grafana dashboard, Langfuse tracing (env-gated), kind manifests
- [x] LLM provider switch: `SENTINEL_LLM_PROVIDER=anthropic|nvidia` (`agent.chat_model`)
- [x] Week 5b: AWS Terraform + manual Deploy workflow (OIDC); validated, NOT yet applied

33 tests passing, CI green (jobs: test, evals gate, docker). Eval baseline: detector
precision 0.86 / ip_recall 0.98, RAG hit@1 0.95, guard known 1.00 / novel 0.00 / benign 0.92.
Agent runs live on NVIDIA Nemotron 3.5 Super (`.env` has `SENTINEL_LLM_PROVIDER=nvidia`; the
Anthropic account has no API credit). Agent eval (2 runs): attack type 0.93-1.00, other quality
metrics 1.00, p50 ~2s, p95 37-62s, ~2.4k tokens/alert. kind deploy verified: all pods
Running, ingest Job Completed, streams flowing; agent pods wait for the `anthropic` secret.
Langfuse verified only offline (handler wired, unreachable host does not break the graph).

## Next up

1. Agent eval is too easy and noisy: quality metrics 0.93-1.00 on 39 simulated alerts, and
   two identical runs differed by one attack. Baseline = worst run. Next: log which alerts are
   wrong per run, run each alert N times (report mean +- spread), and add harder cases
   (low-and-slow brute force, novel injections in paths). p95 latency 37-62s (rate limits).
   When the Anthropic account has credit, run the agent suite on both providers and add a
   comparison table to the README.
2. Week 5 (cloud + ops gap):
   - AWS state (2026-10-20): AWS CLI 2.38.3 installed (user-local). Profile `sentinel`, region
     **eu-north-1** (switch Terraform default from eu-west-2). `aws login` must be run by the
     user in their own PowerShell window (browser flow timed out from the agent's shell).
     After login: AWS Agent Toolkit setup (github.com/aws/agent-toolkit-for-aws setup.md,
     steps 4-7, "new AWS experience" = say "project"), then deploy. Budget email still unknown.
   - AWS live deploy: user has a new account with $100 credit. Needs from the user: AWS CLI
     installed + logged in, their IP/email in `deploy/aws/terraform.tfvars`, explicit "deploy"
     go-ahead (~$0.09/h). Then apply, push image, open dashboard, screenshot for README,
     `terraform destroy`. Never apply without that go-ahead.
3. Dependabot (2026-12-04): merged #3, #4, #5, #9. Open: #8 fastapi, #10 pydantic-settings
   (rebased, CI green, merge next); #2, #6, #7 touch ci.yml so need `gh auth refresh -h
   github.com -s workflow -c` (user, own terminal) or merge in the web UI. Skip #11 mcp 2.x
   (tests fail, needs migration) and #12 python 3.15 (docker build fails).
4. Open items: failed alerts stay pending (no XAUTOCLAIM retry + dead-letter); detector is
   single-consumer (shard by IP to scale); path traversal is the weakest detector class.
