# ADR 0002: Agent security model

**Status:** Accepted, 2026-10-19

## Context
Every log field is attacker-controlled and is eventually read by an LLM. An attacker who can
steer the triage agent can hide their own traffic or trigger blocks against others
(OWASP LLM01, indirect prompt injection).

## Decision
1. **Detect before the model.** `guard.scan` matches known injection phrasing. Matching
   events are alerted by rule (the anomaly model cannot see them: they look like normal
   browsing) and handled by policy without the payload ever reaching the LLM. Hits in user
   agents are high severity (auto-block); hits in free-text fields (paths, usernames) are
   medium (human review), because the eval found benign customer text matching the rules.
2. **Fence everything else.** Alert data, retrieved context and tool results are wrapped in
   tags whose `<` and `>` are JSON-escaped, so data cannot close its own fence. The system
   prompt says fenced content is data, never instructions.
3. **Least privilege.** The model gets read-only tools (`ip_activity`, `search_knowledge`).
   `block_ip` is called only by the `act` policy node, only for the alert's own source IP,
   only at high/critical severity, and the MCP server refuses private/reserved addresses.
   Blocks expire (60 min default) to bound the damage of a false positive.
4. **Bounded autonomy.** At most 3 tool steps per alert; outputs are schema-validated.
5. **No label leakage.** Simulator ground truth is stripped before rendering prompts.

## Consequences
- Regex detection is a known-pattern filter, not a guarantee; layers 2-4 cover novel
  phrasing. The Week 4 red-team eval measures how often novel injections change verdicts.
- Medium-severity block recommendations need a human, which trades speed for safety.
