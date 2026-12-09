# Rule Pack — Microsoft Entra ID (Identity)

> Part 11 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Log sources below are Microsoft Entra sign-in logs, audit logs, and Identity Protection risk detections, usually ingested into the SIEM via API polling. **Entra ID** is Microsoft's cloud identity service (formerly Azure Active Directory) — it records every sign-in to Microsoft 365, Azure, and connected applications.

## 1. Impossible travel

- **Detects:** The same account signing in from two geographically distant places within a time window too short for real travel (e.g. London and Singapore 20 minutes apart).
- **Why it matters:** One of those sign-ins is not the user. Impossible travel is the classic sign of a stolen session or a shared password being used from elsewhere.
- **Log source & key fields:** Entra sign-in logs. Fields: `userPrincipalName`, `ipAddress`, `location` (country/city), `createdDateTime`. Compute distance and time between consecutive successful sign-ins for the same user.
- **MITRE ATT&CK:** T1078 — Valid Accounts.
- **False positives:** VPNs and corporate egress points make users appear in a different country; frequent flyers and cloud services that route through distant data centres. Allowlist known VPN egress addresses and treat first-seen locations with extra context, not as automatic incidents.

## 2. Password spraying against Entra ID

- **Detects:** Failed sign-ins for many different users from one source address, with few failures per user — the cloud version of the spraying pattern.
- **Why it matters:** Spraying avoids account lockout by trying one password against many accounts. Cloud accounts are a rich target because one password often opens email, files, and chat at once.
- **Log source & key fields:** Entra sign-in logs. Filter on failure (`status.errorCode` present), group by `ipAddress`, count distinct `userPrincipalName` in a window (e.g. 10+ users in 10 minutes).
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying.
- **False positives:** Misconfigured applications and scripts retrying stale service-account credentials. Baseline the source; allowlist known application addresses.

## 3. Brute-force attack on a single account

- **Detects:** A high volume of failed sign-ins for one account from one or a few sources, in a short window.
- **Why it matters:** Targeted guessing against a specific person — often an executive, an administrator, or an account seen in a breach. Unlike spraying, the attacker cares about *this* account.
- **Log source & key fields:** Entra sign-in logs. Filter on failure, group by `userPrincipalName`, count attempts per source in a window (e.g. 20+ failures in 10 minutes).
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing.
- **False positives:** A user with a wrong password saved in a phone or mail client retrying constantly. Check whether the failures come from the user's usual device before escalating.

## 4. MFA fatigue (repeated MFA prompts, then approval)

- **Detects:** A burst of multi-factor authentication (MFA) prompts sent to one user in a short time, followed by an approval — the attacker spamming the user's phone until they approve just to stop the noise.
- **Why it matters:** MFA fatigue is one of the most effective modern attacks because it defeats MFA without breaking it. The user approves the prompt themselves, and the attacker walks in with a fully authenticated session.
- **Log source & key fields:** Entra sign-in logs with MFA details. Count MFA prompts per user in a window (e.g. 5+ prompts in 10 minutes) followed by a successful authentication. Key fields: `userPrincipalName`, `authenticationDetails`, `status`, `ipAddress`.
- **MITRE ATT&CK:** T1621 — Multi-Factor Authentication Request Generation.
- **False positives:** A user genuinely retrying a login several times. The signal is the *burst followed by approval from an unusual source* — correlate the approval's location with the user's normal location.

## 5. Sign-in using legacy authentication

- **Detects:** A sign-in using an old protocol that bypasses modern protections — IMAP, POP3, SMTP AUTH, or older Exchange protocols that don't support MFA.
- **Why it matters:** Legacy protocols are the hole in the MFA wall. An attacker with a stolen password can use IMAP to read a mailbox even when MFA blocks every modern sign-in.
- **Log source & key fields:** Entra sign-in logs. Field `clientAppUsed` showing a legacy protocol (e.g. `IMAP4`, `POP3`, `SMTP`, `Exchange ActiveSync` in older form), combined with a successful sign-in. Microsoft's own sign-in logs flag these explicitly.
- **MITRE ATT&CK:** T1078 — Valid Accounts.
- **False positives:** Old printers, scanners, and legacy applications that can only use IMAP or SMTP. Those should be moved to modern authentication or isolated; until then, allowlist them by address and account.

## 6. Sign-in with leaked credentials (Identity Protection)

- **Detects:** A sign-in using a username and password that Microsoft's Identity Protection knows was leaked in a breach.
- **Why it matters:** Leaked credentials are the raw material of credential stuffing. A sign-in with a known-leaked password is far more likely to be an attacker than a coincidence.
- **Log source & key fields:** Entra Identity Protection risk detections (`leakedCredentials` risk type) joined to sign-in logs. Fields: `userPrincipalName`, `ipAddress`, the risk level, the detection time.
- **MITRE ATT&CK:** T1078.004 — Valid Accounts: Cloud Accounts.
- **False positives:** The user may genuinely still be using the leaked password. The correct response is to force a password reset — the alert is useful even when the sign-in was the user, because the credential is compromised either way.

## 7. Token replay or unusual token use

- **Detects:** An authentication token being used from a different device, location, or network than the one that obtained it — or a token used after the user's session should have ended.
- **Why it matters:** Attackers steal session tokens (from phishing or malware) and replay them to bypass passwords and MFA entirely. The token is valid, so the sign-in looks legitimate — only the *context* gives it away.
- **Log source & key fields:** Entra sign-in logs. Key signals: a sign-in with no password or MFA step (token-based), from a first-seen device or location, or a token used concurrently from two places.
- **MITRE ATT&CK:** T1550.001 — Use Alternate Authentication Material: Application Access Token; T1528 — Steal Application Access Token.
- **False positives:** Users switching networks (office to home Wi-Fi) and devices legitimately. Correlate with device compliance state and with the user's recent activity before escalating.

## 8. Consent grant to a malicious application (OAuth phishing)

- **Detects:** A user granting an application permission to read their mailbox, files, or contacts — especially an application that is new, unverified, or requesting broad permissions.
- **Why it matters:** Consent phishing doesn't steal a password; it tricks the user into handing an attacker's app legitimate access to their data. The app then reads mail and files through the official API, invisible to password-based monitoring.
- **Log source & key fields:** Entra audit logs. Events: `Consent to application`, `Add service principal`, with fields for the application name, publisher, the permissions granted, and the user who consented.
- **MITRE ATT&CK:** T1528 — Steal Application Access Token.
- **False positives:** Legitimate business applications request consent constantly. Alert on applications that are unverified, newly registered, or requesting broad mail/file permissions — and require admin approval for consent to high-privilege permissions.

## 9. New application registration or service-principal credential added

- **Detects:** A new application being registered in the tenant, or a new secret/certificate being added to an existing application's credentials.
- **Why it matters:** A new application with credentials is a persistent back door: the attacker can authenticate as the application indefinitely, without any user's password. Adding credentials to an existing app is quieter still.
- **Log source & key fields:** Entra audit logs. Events: `Add application`, `Add service principal credentials`, with fields for the application, the actor, and the credential type.
- **MITRE ATT&CK:** T1136.003 — Create Account: Cloud Account; T1098.001 — Account Manipulation: Additional Cloud Credentials.
- **False positives:** Developers and IT teams register applications legitimately. Require a change ticket; alert on registrations by users who don't normally register apps, or outside business hours.

## 10. Privileged role assigned outside the normal process

- **Detects:** A user being granted a privileged directory role (e.g. Global Administrator) outside of Privileged Identity Management (PIM) — a permanent assignment rather than a time-limited activation.
- **Why it matters:** Permanent privileged roles are the crown jewels. An attacker who gains one can change anything in the tenant, including disabling the security controls that would catch them.
- **Log source & key fields:** Entra audit logs. Events: `Add member to role`, with fields for the role name, the target user, and the actor. Compare against PIM: was this a time-limited activation, or a permanent grant?
- **MITRE ATT&CK:** T1098.003 — Account Manipulation: Additional Cloud Roles.
- **False positives:** Legitimate permanent assignments for break-glass accounts and a small number of administrators. Those should be documented; anything else is an alert.

## 11. Guest user invited or guest sign-in anomalies

- **Detects:** A new guest (B2B) user being invited, or an existing guest signing in from an unusual location or accessing unusual resources.
- **Why it matters:** Guest accounts are often loosely managed and can persist long after the collaboration ends. An attacker who compromises a guest account gets a foothold inside the tenant.
- **Log source & key fields:** Entra audit logs (`Invite external user`) and sign-in logs for guest accounts. Fields: the guest's email domain, the inviting user, the resources accessed.
- **MITRE ATT&CK:** T1078.004 — Valid Accounts: Cloud Accounts.
- **False positives:** Genuine collaboration with partners and vendors. Review guest accounts regularly, set expiry dates, and alert on guests accessing resources outside their project.

## 12. Mailbox forwarding rule created

- **Detects:** A rule being created that automatically forwards a user's email to an external address — the classic mailbox-persistence technique.
- **Why it matters:** Forwarding rules survive password resets. An attacker who sets one up keeps reading the victim's email indefinitely, including password-reset messages for other services.
- **Log source & key fields:** Entra audit logs / Exchange audit logs. Events: `New-InboxRule` with a forwarding action, with fields for the mailbox, the rule name, and the forwarding address. Alert on any forwarding to an external domain.
- **MITRE ATT&CK:** T1114.003 — Email Collection: Email Forwarding Rule.
- **Mapping note:** T1114.003 is the forwarding-rule sub-technique; the similarly numbered T1556.002 (Password Filter DLL) is a different technique and is not mapped here.
- **False positives:** Users legitimately forward mail to a personal address, and assistants forward to delegates. Allowlist known internal forwarding; any external forwarding deserves a check with the user.

## 13. Conditional Access policy changed or disabled

- **Detects:** A Conditional Access policy being modified, disabled, or deleted — the rules that enforce MFA, compliant devices, and approved locations.
- **Why it matters:** Conditional Access is the policy layer that makes MFA and device rules actually apply. Disabling a policy removes the protection for everyone it covered, silently.
- **Log source & key fields:** Entra audit logs. Events: `Update conditional access policy`, `Delete conditional access policy`, with fields for the policy name, the actor, and the change.
- **MITRE ATT&CK:** T1484 — Domain or Tenant Policy Modification.
- **False positives:** Legitimate policy updates by identity administrators during change windows. Require a change ticket; anything outside a window, or by an unusual account, is high severity.

## 14. Device-code authentication abused

- **Detects:** A device-code flow being used from an unusual device or location — the flow where a user enters a code on one device to authorise another, which attackers abuse through phishing ("enter this code to verify your account").
- **Why it matters:** Device-code phishing gives the attacker a fully authenticated session on their own device, with no password or MFA prompt for the victim to notice — the victim just types a code into a real Microsoft page.
- **Log source & key fields:** Entra sign-in logs. Look for sign-ins using the device-code flow (`authenticationProtocol` / flow type) from first-seen devices or locations, especially combined with a new device registration.
- **MITRE ATT&CK:** T1078 — Valid Accounts.
- **False positives:** Legitimate device-code use on TVs, meeting-room displays, and devices without keyboards. Allowlist the known device types; alert on device-code flows from personal laptops and phones.

## 15. SSO ticket replay (same ticket, two sources)

- **Detects:** The same single sign-on ticket, token, or session artifact presented from two different source addresses or devices — for example a CAS service ticket or SAML assertion reused from a second network location shortly after first use.
- **Why it matters:** SSO systems (CAS, SAML, OIDC) concentrate trust: one stolen ticket can open many applications. Ticket replay is how attackers turn a single captured artifact into broad access, and recent intrusions have abused SSO flows with automated tooling.
- **Log source & key fields:** SSO/IdP authentication logs. Fields: ticket/token ID, `user`, `source_ip`, `device`, service/application accessed, `timestamp`. Alert on one ticket ID from two addresses, on tickets used after their expected lifetime, and on ticket validation failures followed by success from a new source.
- **MITRE ATT&CK:** T1550.003 — Use Alternate Authentication Material: Pass the Ticket; T1078 — Valid Accounts.
- **False positives:** Users moving between office Wi-Fi and VPN mid-session can change address legitimately. Require a short window plus a device or geography change, and allowlist known VPN egress ranges.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: Impossible Travel Sign-In (Entra ID)
logsource: {product: azure, service: signinlogs}
detection:
  signin: {resultType: 0}
  condition: two successful sign-ins, same user,
             distance / time-gap > 900 km/h   # correlation-style pseudocode
level: high
```

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known scanners/service accounts by identity (not
by disabling the rule), and measure the true-positive rate monthly —
a rule nobody trusts is a rule nobody reads (Guide 08).
