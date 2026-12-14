# Rule Pack — WAF & Web Application

> Part 13 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Log sources below are WAF logs, web server access logs, and application logs unless stated otherwise. A **WAF** (Web Application Firewall) sits in front of a website or API and inspects HTTP requests for attack patterns before they reach the application.

## 1. SQL injection attempts

- **Detects:** Requests containing SQL code in their parameters — quotes, `UNION SELECT`, `OR 1=1`, comments (`--`), and other fragments that try to make the database run the attacker's query.
- **Why it matters:** SQL injection is still one of the most damaging web attacks: a single crafted request can dump user tables, passwords, and payment data. The WAF sees the attempt before the application does.
- **Log source & key fields:** WAF logs (rule triggered, e.g. SQLi rule category), web access logs. Key fields: `uri`, `query_string` / request parameters, `source_ip`, the WAF rule ID, the matched pattern.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application.
- **False positives:** Legitimate users typing apostrophes in names or search boxes, and developers testing queries. Tune by requiring multiple SQL indicators in one request, not a single quote.

## 2. Cross-site scripting (XSS) attempts

- **Detects:** Requests containing script code meant to run in another user's browser — `<script>` tags, `javascript:` URLs, event handlers like `onerror=`, and encoded variants.
- **Why it matters:** Stored XSS lets an attacker run code in the browsers of everyone who visits a page — stealing sessions, defacing the site, or redirecting users. Reflected XSS does the same to a single victim who clicks a crafted link.
- **Log source & key fields:** WAF logs (XSS rule category), web access logs. Key fields: `uri`, request parameters, `source_ip`, the WAF rule ID, `User-Agent`.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application.
- **False positives:** Content-management systems, forums, and admin panels legitimately accept HTML and script-like input. Allowlist the affected endpoints and require the payload to appear in a parameter the application reflects.

## 3. Path traversal / local file inclusion

- **Detects:** Requests trying to escape the web root with `../` sequences (or encoded equivalents like `%2e%2e%2f`) to read files such as `/etc/passwd` or application configuration.
- **Why it matters:** A successful traversal exposes source code, credentials, and system files — often the first step toward a full compromise.
- **Log source & key fields:** WAF logs (traversal rule category), web access logs. Key fields: `uri`, `source_ip`, the requested path, the WAF rule ID.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application; T1083 — File and Directory Discovery.
- **False positives:** Some applications legitimately use `..` in paths, and file-download features use similar patterns. Allowlist the known endpoints and alert on traversal aimed at sensitive files.

## 4. Server-side request forgery (SSRF)

- **Detects:** Requests that make the server fetch a URL the attacker controls — typically a parameter containing `http://169.254.169.254` (the cloud metadata address), `localhost`, or an internal address.
- **Why it matters:** SSRF turns the web server into the attacker's proxy inside the network. Against the cloud metadata service it can yield temporary credentials for the whole cloud account.
- **Log source & key fields:** WAF logs and application logs. Key signals: URL parameters containing internal addresses or the metadata IP `169.254.169.254`, requests to `/latest/meta-data/`, and outbound connections from the web server to internal addresses.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application; T1552.005 — Credentials in Files: Cloud Instance Metadata API.
- **False positives:** Legitimate webhooks and URL-preview features fetch user-supplied URLs by design. Allowlist those features and block metadata addresses at the network level regardless.

## 5. Command injection

- **Detects:** Requests containing operating-system command syntax in parameters — `;`, `|`, `&&`, backticks, `$(...)`, or commands like `id`, `whoami`, `cat /etc/passwd`.
- **Why it matters:** Command injection gives the attacker a shell on the web server. It is usually the result of an application passing user input to the operating system without checking it.
- **Log source & key fields:** WAF logs (command-injection rule category), web access logs. Key fields: `uri`, request parameters, `source_ip`, the matched command fragment.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application; T1059.004 — Command and Scripting Interpreter: Unix Shell.
- **False positives:** Search boxes and text fields legitimately contain `;` and `|` characters. Require a command-like token (a known binary name or a shell operator followed by a command) rather than a single character.

## 6. XXE (XML external entity) injection

- **Detects:** XML payloads containing `<!ENTITY` declarations that reference local files or internal URLs — the signature of an XXE attack.
- **Why it matters:** XXE lets an attacker read files from the server and probe the internal network, using the application's own XML parser as the tool.
- **Log source & key fields:** WAF logs (XXE rule category), application logs for XML endpoints. Key signals: `<!ENTITY` in the request body, references to `file:///` or internal addresses.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application.
- **False positives:** Very few — legitimate XML rarely contains external entity declarations. A single `<!ENTITY` in a request body is usually worth an alert on its own.

## 7. Malicious file upload

- **Detects:** An upload whose filename, extension, or content indicates an executable or script — `.php`, `.jsp`, `.aspx`, `.sh`, double extensions like `image.jpg.php`, or a file whose content doesn't match its declared type.
- **Why it matters:** A uploaded web shell gives the attacker a permanent back door into the application server, runnable from a browser.
- **Log source & key fields:** WAF logs (upload rule category), web access logs, application logs. Key fields: `uri` of the upload endpoint, the filename, the declared content type, `source_ip`.
- **MITRE ATT&CK:** T1105 — Ingress Tool Transfer; T1204.002 — User Execution: Malicious File.
- **False positives:** Legitimate document and image uploads. Distinguish by extension and by content inspection (a real JPEG doesn't start with `<?php`); allowlist the file types the application actually needs.

## 8. Credential stuffing on login endpoints

- **Detects:** A high volume of login attempts from one source with many different usernames — stolen username/password pairs being tried against the application.
- **Why it matters:** Credential stuffing uses passwords leaked from other breaches. Unlike brute force, the passwords are often *correct*, so the attack succeeds quietly and at scale.
- **Log source & key fields:** WAF logs and application login logs. Group by `source_ip`, count distinct usernames and login attempts in a window (e.g. 50+ attempts in 5 minutes), and note the success rate — stuffing has a higher success rate than guessing.
- **MITRE ATT&CK:** T1110.004 — Brute Force: Credential Stuffing.
- **False positives:** Password managers and single sign-on flows generate bursts of logins. Distinguish by failure rate, by User-Agent diversity, and by whether the source is a known data-centre range rather than a residential network.

## 9. Automated scanning and probing

- **Detects:** Requests characteristic of vulnerability scanners and directory brute-forcing: known scanner User-Agents (`sqlmap`, `nikto`, `nmap`), rapid requests for many different paths, and probes for admin panels, backup files, and known-vulnerable endpoints.
- **Why it matters:** Scanning is reconnaissance. The attacker is mapping the application before choosing an attack — catching the scan buys time to close the holes.
- **Log source & key fields:** Web access logs, WAF logs. Key signals: User-Agent strings, request rate per source, the variety of paths requested (especially `.git`, `.env`, `/admin`, `/phpmyadmin`, `/wp-login.php`).
- **MITRE ATT&CK:** T1595.002 — Active Scanning: Vulnerability Scanning; T1595.003 — Active Scanning: Wordlist Scanning.
- **False positives:** Your own vulnerability scanner, uptime monitors, and search-engine crawlers. Allowlist them by address and User-Agent; everything else scanning is an alert.

## 10. API abuse (BOLA / broken object-level authorization)

- **Detects:** API requests that access objects belonging to other users — changing an ID in the URL or body to read or modify someone else's data (e.g. `/api/orders/1234` changed to `/api/orders/1235`).
- **Why it matters:** Broken object-level authorization is the most common API vulnerability. It needs no exploit — just a changed number — and it exposes other customers' data directly.
- **Log source & key fields:** API gateway logs and application logs. Key signals: a user accessing object IDs that don't belong to them (join with the application's ownership data), rapid enumeration of sequential IDs, and access to IDs outside the user's normal range.
- **MITRE ATT&CK:** T1005 — Data from Local System; T1190 — Exploit Public-Facing Application.
- **False positives:** Shared resources (public pages, team workspaces) legitimately cross ownership boundaries. The rule needs the application's ownership mapping — without it, this detection can't be written accurately.

## 11. Sensitive file probing

- **Detects:** Requests for files that should never be public: `.env`, `.git/config`, backup files (`.bak`, `.old`, `.zip`), configuration files, and database dumps.
- **Why it matters:** These files contain credentials, source code, and database contents. A single exposed `.env` file can hand an attacker the keys to the whole application.
- **Log source & key fields:** Web access logs, WAF logs. Key signals: `uri` matching sensitive filenames, repeated 404 responses for such paths from one source (indicating enumeration).
- **MITRE ATT&CK:** T1083 — File and Directory Discovery; T1005 — Data from Local System.
- **False positives:** Almost none — legitimate users don't request `.env` files. A single request for one of these paths is worth a low-severity alert; a burst from one source is high.

## 12. WAF rule disabled or switched to detection-only mode

- **Detects:** The WAF's blocking rules being turned off, switched from blocking to logging-only, or a specific rule being disabled.
- **Why it matters:** An attacker who can disable the WAF removes the application's shield. Even an innocent change leaves the application exposed until someone notices.
- **Log source & key fields:** WAF management/audit logs. Fields: the administrator account, the rule or mode changed, the old and new values, the source of the change.
- **MITRE ATT&CK:** T1686 — Disable or Modify System Firewall (a WAF is the web tier's firewall; disabling it or dropping it to detection-only impairs that control).
- **False positives:** Legitimate tuning during troubleshooting or a false-positive investigation. Require a change ticket; anything outside a change window is high severity, and the change should have an expiry time after which blocking is restored.

## 13. Development server exposed to an untrusted network

- **Detects:** A front-end or application development server (the kind that serves a work-in-progress build with hot reload) answering requests from outside the developer's own machine or trusted network — especially requests carrying encoded paths, traversal sequences, or module identifiers that break out of the files the server was meant to serve, followed by the dev-server process starting a shell or other child process.
- **Why it matters:** Dev servers are built for speed, not exposure, and they run on machines holding source code, cloud logins, and signing keys. In December 2026 attackers were observed exploiting network-exposed Vite dev servers (CVE-2026-140097, added to CISA's Known Exploited Vulnerabilities catalog on 11 December 2026) to read files and run code with no login, then installing a remote-access implant. Production sites were not the target — the exposed dev machine was.
- **Log source & key fields:** Web access logs from the dev server, firewall/flow logs showing who can reach it, and endpoint process logs. Fields: `destination_port`, `source_ip`, `uri`, `status_code`, `process_name`, `parent_process`, `command_line`. Alert on any non-local source reaching a known dev-server port, on request paths containing encoded traversal or virtual-module markers, and on the dev-server process spawning a shell, downloader, or other unexpected child.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application; T1059.007 — Command and Scripting Interpreter: JavaScript.
- **False positives:** Deliberate LAN testing on a phone or second device, and approved preview tunnels for sharing work in progress. Keep an inventory of approved exposures with an owner and an expiry; anything reachable from the internet, or still exposed after its expiry, is high severity.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: SQL Injection Pattern in Request
logsource: {category: webserver}
detection:
  sqli: {url|contains: ["' OR '1'='1", 'UNION SELECT', 'information_schema']}
  condition: sqli
level: high
```

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known scanners/service accounts by identity (not
by disabling the rule), and measure the true-positive rate monthly —
a rule nobody trusts is a rule nobody reads (Guide 08).
