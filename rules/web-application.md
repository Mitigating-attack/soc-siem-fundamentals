# Rule Pack — Web Application

> Part 14 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Log sources below are web server access logs, application logs, and API gateway logs unless stated otherwise. These rules focus on **application behaviour** (who does what inside the app) rather than the attack payloads the WAF pack covers — the two packs complement each other.

## 1. Multiple failed logins, then a success (account takeover)

- **Detects:** A burst of failed logins for one account, followed by a successful login — the same pattern as the Windows brute-force rule, applied to a web application.
- **Why it matters:** A success after a failure burst means the attacker guessed the password. In a web app the account often holds personal data, payment methods, or administrative power.
- **Log source & key fields:** Application login logs. Fields: `username`, `source_ip`, `result` (success/failure), `timestamp`. Threshold e.g. 10 failures in 5 minutes, success within 10.
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing.
- **False positives:** A user with a wrong saved password retrying, or a password manager filling stale credentials. Check the source's history and the account's usual login pattern.

## 2. Login from a new device or location

- **Detects:** A successful login from a device, browser, or location the account has never used before — especially for administrative accounts.
- **Why it matters:** Stolen credentials are used from the attacker's device, not the victim's. A first-seen device for a privileged account is one of the earliest account-takeover signals.
- **Log source & key fields:** Application login logs with device and location data. Fields: `username`, `source_ip`, `device_id` / `User-Agent`, `location`, `timestamp`. Compare against the account's login history.
- **MITRE ATT&CK:** T1078 — Valid Accounts.
- **False positives:** New phones, new browsers, travelling users. Risk-score the event (new device + new country + admin account = high; new device alone = low) rather than alerting on every first-seen login.

## 3. Password reset abuse

- **Detects:** A high volume of password-reset requests for one account, or reset requests for many accounts from one source — or a reset completed from a different address than the one that requested it.
- **Why it matters:** Password-reset flows are a common account-takeover path: attackers trigger resets, intercept the reset link (via a compromised mailbox), or abuse the flow to lock users out.
- **Log source & key fields:** Application logs for the reset flow. Fields: `username`, `source_ip`, the reset request and completion events, the reset token's use.
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing; T1078 — Valid Accounts.
- **False positives:** Users genuinely forgetting passwords, and help-desk staff triggering resets. Alert on bursts and on resets completed from a different source than the request.

## 4. Session hijacking indicators (session used from two places)

- **Detects:** One session identifier being used from two different IP addresses or locations at the same time, or a session continuing after the user's password was changed.
- **Why it matters:** A stolen session cookie gives the attacker the user's logged-in session without needing the password. Two concurrent uses of one session means one of them is not the user.
- **Log source & key fields:** Application session logs. Fields: `session_id`, `username`, `source_ip`, `timestamp`. Alert on the same session from two addresses within a short window, or on a session surviving a password change.
- **MITRE ATT&CK:** T1550.004 — Use Alternate Authentication Material: Web Session Cookie.
- **False positives:** Users switching networks (office Wi-Fi to mobile data) change IP addresses legitimately. Use a short window and require a location change, not just an IP change.

## 5. Admin panel accessed from an unusual source

- **Detects:** Access to administrative URLs (`/admin`, `/wp-admin`, `/manage`, `/console`) from an address, country, or time that is unusual for administrators.
- **Why it matters:** The admin panel is where the application's data and configuration live. An attacker who reaches it — especially from an unusual source — is close to full control.
- **Log source & key fields:** Web access logs. Fields: `uri` (admin paths), `source_ip`, `username`, `status_code`, `timestamp`.
- **MITRE ATT&CK:** T1078 — Valid Accounts.
- **False positives:** Administrators working from home or travelling. Allowlist the approved admin networks and VPN egress addresses; alert on everything else.

## 6. Excessive data access (one user reading far more than normal)

- **Detects:** A user account reading, downloading, or exporting far more records than its normal pattern — a sudden bulk read of customer data, documents, or reports.
- **Why it matters:** Data theft inside an application looks like normal use — the user is authenticated and authorised. Only the *volume* gives it away. This is how insider theft and compromised-account exfiltration usually appear.
- **Log source & key fields:** Application audit logs. Fields: `username`, the action (read/download/export), the number of records, `timestamp`. Compare against the user's baseline (records per day).
- **MITRE ATT&CK:** T1213 — Data from Information Repositories; T1005 — Data from Local System.
- **False positives:** Month-end reporting, audits, and data migrations generate bulk reads legitimately. Baseline per user and per role; alert on deviations, and require a reason for bulk exports.

## 7. Sensitive settings changed (security configuration)

- **Detects:** A change to the application's security settings — MFA requirements disabled, password policy weakened, a new administrator created, an API key generated, or an integration added.
- **Why it matters:** Changing security settings is how an attacker makes their access permanent and hides it. Disabling MFA requirements, for example, removes the protection for every user at once.
- **Log source & key fields:** Application audit logs. Fields: the setting changed, the old and new values, the actor, `timestamp`.
- **MITRE ATT&CK:** T1484 — Domain or Tenant Policy Modification.
- **False positives:** Legitimate configuration changes by administrators during change windows. Require a change ticket; anything outside a window is high severity.

## 8. API key or token created by a user

- **Detects:** A new API key, personal access token, or OAuth token being created — especially by an account that doesn't normally create them, or with broad permissions.
- **Why it matters:** API keys are long-lived credentials that don't expire with a password change. An attacker who creates one gets persistent, programmatic access to the application.
- **Log source & key fields:** Application audit logs. Fields: the token name, the permissions granted, the creator, `timestamp`.
- **MITRE ATT&CK:** T1098.001 — Account Manipulation: Additional Cloud Credentials.
- **False positives:** Developers create API keys routinely. Require the key's purpose to be recorded; alert on keys created by non-developers or with broad (admin-level) scopes.

## 9. Unusual API error rate (probing)

- **Detects:** A sharp rise in API errors (4xx responses) from one source or one account — the signature of someone probing the API for valid endpoints, valid IDs, and valid parameters.
- **Why it matters:** Probing precedes exploitation. A source generating hundreds of 404s and 403s is mapping the API, and the next step is usually an attempt to exploit what it found.
- **Log source & key fields:** API gateway logs. Fields: `source_ip`, `username`, `uri`, `status_code`, request rate. Alert on error rates far above the source's baseline.
- **MITRE ATT&CK:** T1595.002 — Active Scanning: Vulnerability Scanning.
- **False positives:** A misconfigured client or a buggy release generates errors legitimately. Distinguish by the *variety* of endpoints probed — a real client hits a few endpoints repeatedly; a prober hits many different ones.

## 10. Content or data modified in bulk

- **Detects:** A user or account making a large number of changes in a short time — mass deletion, mass updates, or mass publishing — outside the normal pattern.
- **Why it matters:** Bulk modification is the signature of ransomware inside an application, of a compromised account defacing content, or of an attacker destroying data before leaving.
- **Log source & key fields:** Application audit logs. Fields: `username`, the action (create/update/delete), the count, `timestamp`. Alert on counts far above the user's baseline.
- **MITRE ATT&CK:** T1565.001 — Data Manipulation: Stored Data Manipulation.
- **False positives:** Bulk imports, migrations, and content-management operations. Baseline per user and require a change ticket for bulk operations.

## 11. File download of sensitive reports by a new user

- **Detects:** A newly created account, or an account that has never downloaded reports before, downloading sensitive reports (financial, customer, or employee data).
- **Why it matters:** Attackers who get into an application head straight for the reports — they are the fastest way to steal a lot of data at once. A new account doing this is a strong signal.
- **Log source & key fields:** Application audit logs. Fields: `username`, the report name, `timestamp`, the account's creation date.
- **MITRE ATT&CK:** T1213 — Data from Information Repositories.
- **False positives:** New employees in finance or support roles legitimately download reports. Confirm the user's role and their manager's approval.

## 12. Payment or checkout anomalies

- **Detects:** Unusual payment behaviour — many failed payment attempts, rapid checkout attempts with different cards, or a sudden change in the account's payment details.
- **Why it matters:** Payment endpoints are tested by carding attacks (stolen card numbers tried in bulk) and are a target for fraud. A burst of failed payments from one source is almost never legitimate shopping.
- **Log source & key fields:** Application payment logs. Fields: `username`, `source_ip`, the payment result, the card's fingerprint (last four digits only — never store full card numbers in logs), `timestamp`.
- **MITRE ATT&CK:** T1110.004 — Brute Force: Credential Stuffing (the carding pattern is the same shape — many attempts, low success rate); T1005 — Data from Local System.
- **False positives:** A user retrying a declined card a few times. Alert on bursts (many attempts, many cards, one source), not on a handful of retries.

## 13. Account created, then immediately privileged

- **Detects:** A new account being created and then given administrative or elevated permissions within a short window — the web-application version of the AD rule.
- **Why it matters:** Attackers who can create accounts promote them immediately. The two events separately are common; together, they are one of the strongest compromise signals in any application.
- **Log source & key fields:** Application audit logs. Events: account creation followed by a role or permission change, joined on the account, within e.g. 1 hour.
- **MITRE ATT&CK:** T1136.001 — Create Account: Local Account; T1098 — Account Manipulation.
- **False positives:** Legitimate onboarding where a new administrator is created with privileges. Require a change ticket; alert on any new account promoted without one.

## 14. Application error logs showing exploitation attempts

- **Detects:** Application errors that indicate an attack is being attempted — database errors revealing query structure, stack traces leaking internal paths, or errors from malformed input that the WAF didn't catch.
- **Why it matters:** Error messages are the attacker's feedback loop: they show whether an injection worked and reveal the application's internals. A burst of database errors from one source means someone is actively testing an injection.
- **Log source & key fields:** Application error logs. Fields: the error type, the request that caused it, `source_ip`, `timestamp`. Key signals: SQL syntax errors, deserialization errors, and template errors.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application.
- **False positives:** Genuine bugs generate errors too. Distinguish by source (one external address generating many errors is probing; errors spread across many users are a bug) and by error type (SQL syntax errors are rarely a bug in production).

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: Credential Stuffing Against Login Endpoint
logsource: {category: webserver}
detection:
  login_fail: {url|contains: '/login', status: 401}
  condition: login_fail | count(distinct user) by src_ip > 30 in 10m
level: high
```

## 16. Mail-server web exploitation (OWA / Exchange-style attacks)

- **Detects:** Exploitation patterns against a mail server's web interface — requests to Outlook Web Access (OWA) or Exchange endpoints carrying traversal sequences, unexpected HTTP methods, or webshell-style parameters, especially from external sources that have never authenticated.
- **Why it matters:** Internet-facing Exchange servers are among the most exploited systems in the world; CISA's KEV catalog repeatedly lists Exchange flaws under active exploitation. A successful exploit gives the attacker mailbox access and a foothold inside the network.
- **Log source & key fields:** IIS / web access logs for the mail server, plus Exchange application logs. Fields: `uri` (`/owa/`, `/ecp/`, `/ews/`), `source_ip`, `user_agent`, `status_code`, request body indicators where logged. Alert on exploit-pattern URIs from unauthenticated external sources, and on any new file written under the web root.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application.
- **False positives:** Vulnerability scanners (allowlist your own scanner by identity), and legitimate EWS clients with unusual user agents. Baseline which user agents your mail clients use; alert on the rest.

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known scanners/service accounts by identity (not
by disabling the rule), and measure the true-positive rate monthly —
a rule nobody trusts is a rule nobody reads (Guide 08).
