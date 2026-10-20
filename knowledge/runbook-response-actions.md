# SentinelAI runbook: choosing a response action
Source: internal (SentinelAI project policy)

## Actions
- none: benign or false positive. Close the alert.
- monitor: suspicious but low impact, such as light reconnaissance. Keep watching the IP.
- rate_limit: automated but low-severity abuse, such as scanning or a small number of failed
  logins. Slows the actor without risking blocking a shared legitimate IP.
- block_ip: clear malicious intent with potential impact: exploitation attempts (SQL
  injection, path traversal), credential attacks against privileged accounts, or prompt
  injection aimed at this system via machine-generated fields (user agents). Injection
  phrasing in free-text fields (paths, usernames) goes to a human: customers type text.

## Policy
- Only alerts triaged as high or critical are blocked automatically. Medium alerts that
  recommend block_ip are surfaced to a human.
- Blocks expire after 60 minutes by default, which limits damage from a false positive.
- Never block private, loopback or reserved addresses automatically.
- Prefer rate_limit over block_ip when the evidence is a single ambiguous request.
