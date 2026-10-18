# ADR 0001: Core architecture

**Status:** Accepted, 2026-10-18

## Context
We need near-real-time triage of security logs with LLM explanations, while keeping
LLM cost bounded and results measurable.

## Decision
- **Redis Streams** as the event bus: simple, consumer groups, replayable. Kafka is overkill at this scale.
- **Two-stage detection:** a cheap scikit-learn anomaly model filters events, and only flagged
  events reach the LLM. This keeps cost roughly proportional to suspicious traffic, not total traffic.
- **LangGraph** for the agent: explicit state machine, testable nodes, conditional routing.
- **MCP** for tools (`ip_lookup`, `cve_search`, `block_ip`), so tools are reusable by any MCP client.
- **Postgres + pgvector** for both alerts and RAG embeddings: one database to run.
- **Eval harness in CI** with a regression gate on F1 / faithfulness.

## Consequences
- The anomaly model's recall caps overall recall, so it must be evaluated separately.
- Log content is untrusted input to the LLM, so a prompt-injection guard is mandatory.
