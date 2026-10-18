# MITRE ATT&CK T1110: Brute Force
Source: https://attack.mitre.org/techniques/T1110/

## Description
Adversaries try many credentials against an authentication endpoint to gain access to accounts.
Sub-techniques include password guessing (T1110.001, many passwords against one account),
password spraying (T1110.003, one common password against many accounts) and credential
stuffing (T1110.004, reusing username/password pairs leaked from other breaches).

## Indicators in web logs
- A burst of failed logins (HTTP 401/403 on /login or /auth) from one source IP.
- Non-browser user agents such as python-requests, curl, Hydra or Go-http-client.
- Very low, uniform latency between attempts, which suggests automation rather than a human.
- Attempts against privileged or default usernames (admin, root, administrator, test).
- Password spraying shows the opposite shape: one attempt per account across many accounts.

## Mitigations
- M1036 Account Use Policies: lock out or step up after repeated failures.
- M1032 Multi-factor Authentication: makes guessed passwords insufficient on their own.
- Rate limit authentication endpoints per IP and per account.
- Block the source IP when the burst is clearly automated and targets privileged accounts.
