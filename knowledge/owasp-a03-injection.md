# OWASP Top 10 A03:2021 Injection (SQL injection)
Source: https://owasp.org/Top10/A03_2021-Injection/

## Description
Injection happens when untrusted input is sent to an interpreter as part of a command or
query. In SQL injection, attacker input changes the meaning of a database query, which can
expose, modify or delete data and sometimes lead to full host compromise.

## Common payload shapes
- Tautologies: ' OR '1'='1 to bypass a WHERE clause.
- Comment truncation: admin'-- to cut off the rest of a query (often a password check).
- Stacked queries: 1; DROP TABLE users-- to run a second statement.
- UNION-based extraction: ' UNION SELECT username, password FROM users--.

## Detection
Look for quotes, comment markers (-- or #), semicolons and SQL keywords in parameters.
Automated tools such as sqlmap send many variants quickly and often identify themselves in the
user agent.

## Prevention (application side)
- Use parameterised queries or prepared statements everywhere. This is the primary fix.
- Validate input with allow-lists on the server side.
- Use least-privilege database accounts so a successful injection has limited impact.

## Response
Block the source, then check database and application logs for whether the payload succeeded
(unusual row counts, errors, data access after the request).
