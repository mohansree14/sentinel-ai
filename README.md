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
    R --> A[Anomaly model<br/>scikit-learn]
    A -- suspicious only --> L[LangGraph agent]
    L <--> V[(pgvector<br/>OWASP / MITRE docs)]
    L <--> M[MCP tool server<br/>ip_lookup · cve_search · block_ip]
    L --> P[(Postgres alerts)]
    P --> W[WebSocket] --> D[Live dashboard]
    L -.traces.-> F[Langfuse]
    A & L -.metrics.-> PR[Prometheus / Grafana]
```

Design decisions: [docs/adr](docs/adr).

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Docker.

```bash
cp .env.example .env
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
- [ ] Week 2: Isolation Forest anomaly detection + LangGraph triage agent
- [ ] Week 3: RAG (LangChain + pgvector), MCP tool server, prompt-injection guard
- [ ] Week 4: eval harness (detection F1, RAG faithfulness, injection tests) with CI regression gate
- [ ] Week 5: Kubernetes manifests (kind), AWS deploy (ECR/ECS/RDS), Prometheus + Grafana + Langfuse

## Evaluation

_Results table published here once the harness lands (Week 4)._

## License

[MIT](LICENSE)
