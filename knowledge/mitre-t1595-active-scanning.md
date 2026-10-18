# MITRE ATT&CK T1595: Active Scanning
Source: https://attack.mitre.org/techniques/T1595/

## Description
Reconnaissance in which the adversary probes infrastructure to find targets. T1595.003
(Wordlist Scanning) covers brute-forcing web paths to discover admin panels, backup files,
configuration files and exposed version control directories.

## Indicators in web logs
- Many requests from one IP to many distinct paths in a short window, mostly returning 404.
- Requests for well-known sensitive paths: /.env, /.git/config, /wp-login.php, /phpmyadmin,
  /actuator, /admin, /backup.zip.
- Scanner user agents: Nmap Scripting Engine, Nikto, gobuster, dirbuster, zgrab, masscan.
- Very short response latency because the requested resources do not exist.

## Assessment
Scanning alone is usually low to medium severity: it is reconnaissance, not compromise.
Severity rises if any probe returns 200 for a sensitive file (for example /.env), because that
indicates real exposure.

## Mitigations
- M1056 Pre-compromise: minimise exposed surface; never deploy .env or .git to web roots.
- Rate limit or temporarily block IPs that exceed a distinct-404 threshold.
