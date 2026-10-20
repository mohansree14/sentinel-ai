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
- [x] Week 1: log generator â†’ Redis Streams â†’ FastAPI WebSocket â†’ live dashboard
- [x] Week 2: Isolation Forest anomaly detection + LangGraph triage agent
- [x] Week 3: RAG (LangChain + pgvector), MCP tool server, prompt-injection guard
- [x] Week 4: eval harness (detector, RAG retrieval, injection red-team, agent accuracy) with CI regression gate
- [ ] Week 5: Kubernetes manifests (kind), AWS deploy (ECR/ECS/RDS), Prometheus + Grafana + Langfuse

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
| agent | Real LLM vs ground truth: attack-type accuracy, false-positive filtering, injection resistance with payloads the guard misses, block precision, p95 latency, tokens | run with an API key |

**CI regression gate:** gated metrics may not drop more than 0.02 below
[`evals/baseline.json`](evals/baseline.json); accept intended changes with `--update-baseline`.

What the evals changed: the guard flagged a customer review (`you are now my favourite shop`)
as an injection, which would have auto-blocked a real user. Free-text hits now go to a human
instead ([ADR 0002](docs/adr/0002-agent-security.md)). Novel injections bypass the regex
entirely, which is why fencing and least privilege exist; the agent suite measures whether they hold.

## License

[MIT](LICENSE)
