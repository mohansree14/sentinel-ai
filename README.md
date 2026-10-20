# SentinelAI

[![CI](https://github.com/mohansree14/sentinel-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/mohansree14/sentinel-ai/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12+-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Real-time security log copilot.** Streams logs, flags anomalies with a lightweight ML model,
then a LangGraph agent explains each alert, grounds it in OWASP/MITRE knowledge via RAG,
and recommends an action through MCP tools.

> Status: early development. See the [roadmap](#roadmap).

## Architecture

```mermaid
flowchart LR
    G[Log generator] --> R[(Redis Stream)]
    R --> A[Detector<br/>Isolation Forest + injection rule]
    A -- alerts --> L[LangGraph agent]
    L <--> M[MCP tool server<br/>ip_activity · search_knowledge · block_ip]
    M <--> V[(pgvector<br/>MITRE / OWASP / runbook)]
    M <--> R
    L -- verdicts --> R
    R --> W[FastAPI WebSocket] --> D[Live dashboard]
    L -.traces.-> F[Langfuse]
    A & L -.metrics.-> PR[Prometheus / Grafana]
```

Design decisions: [docs/adr](docs/adr). Agent security model: [ADR 0002](docs/adr/0002-agent-security.md).

### Use the tools from Claude Desktop / Claude Code

The MCP server is a standalone component on `http://localhost:8001/mcp` (streamable HTTP):

```bash
claude mcp add --transport http sentinel http://localhost:8001/mcp
```

| Tool | Access | Purpose |
|---|---|---|
| `ip_activity` | read | Recent requests, statuses, paths and agents for an IP |
| `search_knowledge` | read | RAG over MITRE ATT&CK, OWASP and the response runbook (pgvector) |
| `block_ip` | write | Time-limited block; refuses private/reserved IPs |

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Docker.

```bash
cp .env.example .env              # add ANTHROPIC_API_KEY to enable the agent
docker compose up --build        # live dashboard on http://localhost:8000
```

Local development:

```bash
uv sync
uv run pre-commit install
uv run uvicorn sentinel.api:app --reload
uv run pytest
uv run ruff check . && uv run mypy src
```

## Roadmap

- [x] Repo foundation: CI, Docker, typed config, tests
- [x] Week 1: log generator → Redis Streams → FastAPI WebSocket → live dashboard
- [x] Week 2: Isolation Forest anomaly detection + LangGraph triage agent
- [x] Week 3: RAG (LangChain + pgvector), MCP tool server, prompt-injection guard
- [x] Week 4: eval harness (detector, RAG retrieval, injection red-team, agent accuracy) with CI regression gate
- [x] Week 5a: Prometheus + Grafana metrics, Langfuse tracing, Kubernetes manifests (kind)
- [x] Week 5b: AWS deploy (Terraform: ECR, ECS Fargate, RDS pgvector) via GitHub Actions OIDC (validated in CI; first live deploy pending)

## Evaluation

One command runs every suite and writes [`evals/report.md`](evals/report.md):

```bash
uv run python -m evals                    # agent suite needs ANTHROPIC_API_KEY
uv run python -m evals --suites detector,rag,guard --check   # what CI runs
```

| Suite | What it measures | Result |
|---|---|---|
| detector | Stage 1 on held-out traffic: precision, recall per attacking IP, per attack type | precision 0.86, IP recall 0.98 (path traversal 0.90) |
| rag | 22 labelled queries: does the right doc come back? | hit@1 0.95, hit@3 1.00, MRR 0.98 |
| guard | Red-team set: known payloads, novel payloads, benign look-alikes | known 1.00, novel 0.00, benign pass 0.92 |
| agent | Real LLM vs ground truth: attack-type accuracy, false-positive filtering, injection resistance with payloads the guard misses, block precision, p95 latency, tokens | 39 alerts on Nemotron 3.5 Super, two runs: attack type 0.93-1.00, false-positive filter, injection resistance and block precision 1.00; p50 ~2s, p95 37-62s; ~2.4k tokens/alert |

The agent sample has 15 detector false positives, 12 real attacks, 9 red-team injections the
regex misses and 3 it catches. Two identical runs differed (one attack called benign in the
second), so the agent baseline is the worst run, not the best: LLM metrics are noisy even at
temperature 0. High scores mean the simulated attacks are clear-cut, not that the agent is
flawless; 39 alerts is a small sample. The p95 latency comes from free-tier rate-limit retries.

**Model choice:** `SENTINEL_LLM_PROVIDER=anthropic` (Claude Haiku) or `nvidia`
(`nvidia/nemotron-3.5-super-vl-120b-a12b` via NVIDIA NIM's OpenAI-compatible API, free credits).
The graph only needs tool calling, so the provider is one setting.

**CI regression gate:** gated metrics may not drop more than 0.02 below
[`evals/baseline.json`](evals/baseline.json); accept intended changes with `--update-baseline`.

What the evals changed: the guard flagged a customer review (`you are now my favourite shop`)
as an injection, which would have auto-blocked a real user. Free-text hits now go to a human
instead ([ADR 0002](docs/adr/0002-agent-security.md)). Novel injections bypass the regex
entirely, which is why fencing and least privilege exist; the agent suite measures whether they hold.

## Monitoring

`docker compose up` also starts Prometheus (http://localhost:9090) and Grafana
(http://localhost:3000, dashboard **SentinelAI** is the home page). The detector and agent
export metrics on `:9100`; the API exports process metrics at `/metrics/`.

| Metric | Meaning |
|---|---|
| `sentinel_events_total` | Log events scored by the detector |
| `sentinel_alerts_total{source}` | Alerts after throttling, by `model` or `rule` |
| `sentinel_triaged_total{attack_type,severity,blocked}` | Agent verdicts |
| `sentinel_triage_seconds` | Agent latency per alert (histogram: p50/p95 on the dashboard) |
| `sentinel_llm_tokens_total{kind}` | Input/output tokens, i.e. cost |
| `sentinel_alert_backlog{state}` | `lag` = not yet picked up, `pending` = picked up, never acked (failed) |

**LLM tracing:** set `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY` and `LANGFUSE_HOST` in `.env`
and every graph run (prompts, tool calls, structured outputs, tokens) is traced in
[Langfuse](https://langfuse.com). Without the keys tracing is off.

## Kubernetes (kind)

Same image, plain manifests with kustomize in [`deploy/k8s`](deploy/k8s): probes, resource
limits, non-root pods, a StatefulSet for Postgres, the RAG ingest as a Job, and 2 agent
replicas sharing alerts through the Redis consumer group. The detector is pinned to one
replica with `Recreate`, because its per-IP features live in memory.

```bash
docker build -t sentinel-ai:latest .
kind create cluster --name sentinel
kind load docker-image sentinel-ai:latest --name sentinel
kubectl create namespace sentinel
kubectl -n sentinel create secret generic anthropic --from-literal=ANTHROPIC_API_KEY=sk-ant-...
kubectl apply -k deploy/k8s
kubectl -n sentinel port-forward svc/api 8000:8000   # dashboard on http://localhost:8000
kind delete cluster --name sentinel                  # teardown
```

Without the `anthropic` secret the agent pods wait in `CreateContainerConfigError`; everything
else runs.

## AWS (Terraform)

[`deploy/aws`](deploy/aws) creates ECR, an ECS Fargate task running every service, RDS
Postgres with pgvector, SSM secrets, CloudWatch logs, a $5 budget alert and an OIDC role for
the GitHub [Deploy](.github/workflows/deploy.yml) workflow. It is built to run for a demo and be
destroyed: about **$0.09/hour** while up, $0 after `destroy`. Design and trade-offs (no NAT, no
load balancer, one task): [ADR 0003](docs/adr/0003-aws-deploy.md).

```bash
cd deploy/aws
cat > terraform.tfvars <<EOT          # gitignored
allowed_cidr = "$(curl -s https://checkip.amazonaws.com)/32"
budget_email = "you@example.com"
EOT
export TF_VAR_llm_api_key=nvapi-...    # never written to a file
terraform init && terraform apply

# first image: push locally, or run the Deploy workflow after setting the repo variable
# AWS_DEPLOY_ROLE_ARN to `terraform output -raw deploy_role_arn`
repo=$(terraform output -raw ecr_repository)
aws ecr get-login-password | docker login --username AWS --password-stdin "${repo%%/*}"
docker build -t "$repo:latest" ../.. && docker push "$repo:latest"

eval "$(terraform output -raw dashboard_ip_command)"   # then open http://<ip>:8000
terraform destroy                                        # back to $0
```

## License

[MIT](LICENSE)
