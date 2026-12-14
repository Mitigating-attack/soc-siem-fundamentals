# Rule Pack — Email & Phishing

> Part 18 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Log sources below are your secure email gateway (SEG), Microsoft 365 (Exchange message trace, Defender for Office 365, and the Unified Audit Log), and Google Workspace (Gmail logs and Admin Audit) unless stated otherwise. Email is still how most intrusions start, so these rules are written to be implementable from the description alone: every threshold below is a starting point to tune against your own baseline, not a magic number.

A note on vocabulary used in this pack. The **envelope sender** (`MAIL FROM`, also shown as Return-Path) is where bounces go; the **header From** is what the user sees. Attackers exploit the gap between the two. **SPF**, **DKIM**, and **DMARC** are the three authentication checks that tie a message to a domain: SPF asks "is this server allowed to send for this domain?", DKIM asks "was this message signed by the domain's key?", and DMARC asks "do SPF or DKIM *align* with the domain the user sees, and what should happen if not?" Rules 1–3 cover those checks; the rest of the pack assumes a message that passed — or never faced — them.

## 1. SPF hard fail on inbound mail

- **Detects:** An inbound message whose envelope sender domain fails SPF with a hard fail (`-all` in the sender's SPF record) — the sending server is explicitly *not* authorised to send for that domain.
- **Why it matters:** A hard fail is the sender domain itself saying "this server should never send my mail." Legitimate mail occasionally soft-fails (`~all`) during forwarding, but a hard fail on mail claiming to be from a bank, a supplier, or your own domain is a strong spoofing signal.
- **Log source & key fields:** Secure email gateway or Microsoft 365 message trace / Defender for Office 365 `EmailEvents`. Fields: `spf_result` (or `Authentication-Results` header value `spf=fail`), envelope sender domain, header From domain, sending IP, `recipient`, `message_id`. Alert on `spf=fail` where the header From domain is one you care about (your own domains, finance partners, executives' frequent correspondents); log-only for unknown domains until baselined.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading.
- **False positives:** Legitimate forwarding (mailing lists, alumni forwarders, CRM systems sending on a customer's behalf) breaks SPF because the forwarder's IP is not in the original domain's record. This is exactly why SPF alone should never quarantine mail — pair it with DMARC alignment (Rule 3) and check whether DKIM passed, since DKIM survives forwarding.

## 2. DKIM fail or signature misalignment

- **Detects:** A message whose DKIM signature fails verification, or whose DKIM signing domain (`d=`) does not match the header From domain the user sees.
- **Why it matters:** DKIM proves the message was signed by a key the signing domain published, and that the signed parts were not altered in transit. A fail means the message was modified after signing or the signature is forged. A *misaligned* signature — valid, but for a different domain than the visible From — is how attackers borrow a clean domain's reputation while displaying a trusted name.
- **Log source & key fields:** Gateway verdict fields or the `Authentication-Results` header. Fields: `dkim_result` (`pass` / `fail` / `none`), `dkim_domain` (the `d=` value), header From domain, `message_id`, sending IP. Two alert shapes: (a) `dkim=fail` on mail from a domain that normally signs; (b) `dkim=pass` but `dkim_domain != From domain` combined with any other suspicion in this pack.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading.
- **False positives:** Mailing lists that modify footers or subject tags break DKIM body hashes; some senders sign with a subdomain or a third-party service domain (newsletters sent via a marketing platform often sign as the platform). Baseline the normal signing domains for your top senders before alerting on misalignment alone.

## 3. DMARC fail — neither SPF nor DKIM aligns with the visible From

- **Detects:** A message that fails DMARC: neither an aligned SPF pass nor an aligned DKIM pass exists for the header From domain, so the message cannot prove it really comes from the domain displayed to the user.
- **Why it matters:** DMARC is the check that closes the envelope/header gap. When a message claiming to be from your own domain, your bank, or a key supplier fails DMARC, it is either misconfigured legitimate mail or a spoof — and for *your own* domain, you control the configuration, so a fail is almost always an attack or a shadow sender you need to know about.
- **Log source & key fields:** Gateway or Microsoft 365 authentication results. Fields: `dmarc_result` (`pass` / `fail` / `none`), header From domain, `spf_result` + SPF alignment, `dkim_result` + DKIM alignment, the From domain's published DMARC policy (`p=none` / `quarantine` / `reject`), `message_id`. Highest severity: DMARC fail where From domain = your own domain. Next: DMARC fail where the sender domain publishes `p=reject` (the domain owner has already told the world to refuse failures).
- **MITRE ATT&CK:** T1566 — Phishing; T1585.002 — Establish Accounts: Email Accounts (lookalike sender infrastructure).
- **False positives:** Legitimate third-party senders (payroll, ticketing, marketing platforms) that were never added to your SPF/DKIM setup will fail DMARC until onboarded properly. Treat DMARC-fail alerts for your own domain as a sender-inventory problem first and an attack second — but never ignore them, because attackers hide inside exactly that noise.

## 4. Lookalike sender domain

- **Detects:** Mail from a domain that visually resembles a trusted domain — one character changed, added, or swapped (e.g. a homoglyph or typosquat of your company, bank, or a major supplier), or the trusted name embedded as a subdomain of an unrelated domain.
- **Why it matters:** Lookalike domains pass SPF, DKIM, and DMARC perfectly — for *themselves*. Authentication cannot help; only resemblance to a domain the user trusts gives the game away. This is the standard infrastructure for invoice fraud and credential phishing.
- **Log source & key fields:** Gateway / message trace. Fields: header From domain, envelope sender domain, `recipient`, subject. Detection logic: maintain a watchlist of trusted domains (your own, top suppliers, banks, Microsoft/Google/Apple notification domains). Alert when an inbound From domain has a small edit distance (Levenshtein distance 1–2, or a known homoglyph substitution such as `rn`→`m`, `0`→`o`, `1`→`l`) to a watchlist domain, or when a watchlist name appears as a subdomain label of a different registered domain. Enrich with domain age (Rule 10) — lookalikes are usually new.
- **MITRE ATT&CK:** T1583.001 — Acquire Infrastructure: Domains; T1566 — Phishing.
- **False positives:** Legitimate regional or subsidiary domains, rebrands, and suppliers with genuinely similar names. Keep the watchlist curated: every confirmed-legitimate lookalike becomes an explicit allowlist entry with an owner and a review date, not a silent exception.

## 5. Display-name spoofing of an executive or colleague

- **Detects:** A message whose display name matches an executive, finance approver, or other internal person, but whose actual From address is external — or is an internal-looking name on a free-mail or lookalike domain.
- **Why it matters:** Most mail clients show the display name prominently and hide the address. "CEO Name <random123@freemail.example>" reads as the CEO at a glance, especially on a phone. This is the opening move of business email compromise (BEC).
- **Log source & key fields:** Gateway / Defender `EmailEvents` / Gmail logs. Fields: `sender_display_name`, `sender_address`, header From domain, `recipient`, subject. Logic: maintain a list of protected display names (executives, finance team, IT helpdesk). Alert when the display name matches (exact or near match) but the sender domain is not your own domain or a known legitimate sender for that person. Severity rises when the recipient is in finance/HR or the subject asks for action (see Rule 13).
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading; T1598.003 — Phishing for Information: Spearphishing via Service (reconnaissance variant).
- **False positives:** External people who genuinely share a name with an employee; personal mail from an executive's private account (rare, and itself a policy conversation); conference and webinar platforms sending "on behalf of" a named speaker. Allowlist by *address*, never by display name alone.

## 6. Reply-To mismatch

- **Detects:** A message where the `Reply-To` header points to a different domain than the From address — replies go somewhere other than the apparent sender.
- **Why it matters:** BEC and invoice-fraud messages often use a plausible From (or a compromised real account) but steer the conversation to an attacker-controlled Reply-To, so the victim's answers, bank-detail confirmations, and attachments never reach the real sender. The mismatch is invisible unless the user expands the headers.
- **Log source & key fields:** Gateway header inspection or Defender `EmailEvents` extended properties / message trace with full headers. Fields: header From address + domain, `reply_to` address + domain, `return_path` domain, `recipient`, subject. Alert when `reply_to` domain differs from From domain *and* the message is external-to-internal with any action content (payment, credential, attachment, link). A Reply-To on a free-mail domain replying to a corporate-looking From is high severity.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading.
- **False positives:** Legitimate helpdesk/ticketing systems, mailing lists, and "no-reply" senders that direct replies to a support address on another domain. These are consistent and baselinable: allowlist the specific From→Reply-To domain pairs your ticketing and newsletter systems use.

## 7. Dangerous attachment types

- **Detects:** An inbound attachment with a file type that has no legitimate business use in email and is heavily abused for initial access: executables and installers (`.exe`, `.msi`, `.scr`, `.com`), scripts (`.js`, `.jse`, `.vbs`, `.ps1`, `.bat`, `.cmd`, `.hta`), shortcut and disk-image tricks (`.lnk`, `.iso`, `.img`, `.vhd`), HTML smuggling carriers (`.html`, `.htm`, `.svg` with script), and double extensions (e.g. `invoice.pdf.exe`, `report.docx.js`).
- **Why it matters:** These types exist to run code or to look like a document while running code. A finance department may legitimately receive PDFs and spreadsheets all day; it essentially never needs to receive a `.scr` or an `.iso` by email. Blocking or quarantining by type removes whole malware families before content analysis even starts.
- **Log source & key fields:** Gateway attachment verdicts or Defender `EmailAttachmentInfo`. Fields: `attachment_name`, `attachment_extension` (and true file type from magic bytes where available — attackers rename files), `sha256`, sender, recipient, `message_id`, delivery action. Alert on delivery (not just arrival) of a listed type, and on any mismatch between extension and true type.
- **MITRE ATT&CK:** T1566.001 — Phishing: Spearphishing Attachment; T1204.002 — User Execution: Malicious File; T1036.007 — Masquerading: Double File Extension.
- **False positives:** IT departments occasionally send installers or scripts internally; some engineering workflows email disk images. Scope the rule to external senders first, and route internal exceptions through a managed file-transfer method rather than weakening the rule.

## 8. Macro-enabled Office attachment from an external sender

- **Detects:** An inbound macro-enabled Office file — `.docm`, `.xlsm`, `.pptm`, `.dotm`, `.xltm`, or a legacy `.doc`/`.xls` (OLE) file containing macros — especially from a first-time or external sender, and especially when the document urges the user to "enable content."
- **Why it matters:** Macros remain a top initial-access method because the file is a real document until the user clicks Enable Content, at which point it becomes a program. Macro-enabled formats are rare in legitimate external mail: most businesses send `.docx`/`.xlsx` or PDF, so the macro-enabled variant deserves scrutiny by default.
- **Log source & key fields:** Gateway attachment analysis or Defender `EmailAttachmentInfo` (file type + detonation verdict). Fields: `attachment_name`, true file type, `has_macros` / detonation result where available, sender domain + sender age/first-seen, recipient, `sha256`. Alert on external macro-enabled attachments delivered to users; raise severity when the sender is first-seen, the recipient is in finance/HR, or detonation shows suspicious macro behaviour (auto-open routines, shell/URL calls).
- **MITRE ATT&CK:** T1566.001 — Phishing: Spearphishing Attachment; T1204.002 — User Execution: Malicious File; T1059.005 — Command and Scripting Interpreter: Visual Basic.
- **False positives:** Finance and operations teams do exchange macro workbooks with banks, auditors, and partners. Handle this with a sender allowlist plus detonation, not a blanket exemption: allowlisted senders' macro files still get scanned, and the allowlist is reviewed when partners change.

## 9. Password-protected archive attachment

- **Detects:** An inbound password-protected archive (`.zip`, `.rar`, `.7z`) — the gateway cannot inspect its contents — particularly when the email body or subject supplies the password ("password is 1234", "open with the code below").
- **Why it matters:** Encrypting the archive blinds attachment scanning and sandboxing; putting the password in the same email is a deliberate trade — the *user* can open it, the *scanner* cannot. Legitimate encrypted archives exist, but the password-in-the-same-message pattern is overwhelmingly a malware-delivery technique.
- **Log source & key fields:** Gateway attachment analysis. Fields: `attachment_name`, `is_password_protected` (or "encrypted / unscannable" verdict), sender, recipient, subject/body keyword match for password phrasing, `sha256`, delivery action. Alert on unscannable encrypted archives delivered externally-to-internally; highest severity when password language appears in the same message or the sender is first-seen.
- **MITRE ATT&CK:** T1566.001 — Phishing: Spearphishing Attachment; T1027 — Obfuscated Files or Information; T1204.002 — User Execution: Malicious File.
- **False positives:** Banks, law firms, and payroll providers do send encrypted archives — usually with the password shared through a separate channel, which is precisely the behaviour this rule should *not* fire on. Tune on the password-in-message signal and on first-seen senders; offer legitimate senders a secure file-share route.

## 10. Link to a newly registered domain

- **Detects:** A URL in an inbound message pointing to a domain registered very recently (for example, under 30 days old; many teams alert under 7 days at higher severity).
- **Why it matters:** Phishing infrastructure is disposable: attackers register a domain, send a campaign, and abandon it. Legitimate businesses rarely email customers from a domain created last week. Domain age is one of the cheapest, most reliable phishing signals available — it needs no content analysis at all.
- **Log source & key fields:** Gateway URL analysis or Defender `EmailUrlInfo`. Fields: `url`, extracted registered domain, domain creation date (from WHOIS/RDAP enrichment in the SIEM or gateway), sender, recipient, `message_id`. Alert on delivered mail containing a URL whose domain age is below your threshold; combine with Rules 4 (lookalike) and 12 (credential-harvest indicators) for severity.
- **MITRE ATT&CK:** T1566.002 — Phishing: Spearphishing Link; T1583.001 — Acquire Infrastructure: Domains; T1204.001 — User Execution: Malicious Link.
- **False positives:** Genuine startups, new product launches, event microsites, and marketing campaigns on fresh domains. These senders are consistent once seen — allowlist by domain after verification, and keep the threshold low enough (days, not months) that legitimate senders age out of the rule quickly.

## 11. URL shortener or multi-hop redirect chain

- **Detects:** A link in inbound mail that uses a public URL shortener, or that redirects through multiple hops (especially across unrelated domains) before landing on the final page.
- **Why it matters:** Shorteners and redirect chains hide the real destination from both the user and simple URL filters. Attackers chain redirects — sometimes through reputable open-redirect endpoints — so the visible link looks clean while the final page is a credential harvester or malware download.
- **Log source & key fields:** Gateway URL rewriting/analysis logs or Defender `EmailUrlInfo` with click-time verdicts. Fields: original `url`, shortener domain match (maintain a list of known shortener domains), redirect chain (each hop's domain, hop count), final landing domain + its age (Rule 10), click events (`UrlClickEvents` in Defender) with user + timestamp. Alert on delivered mail with shortener links from external senders; alert at higher severity on any *click* whose final landing domain is new, lookalike, or previously unseen for that user.
- **MITRE ATT&CK:** T1566.002 — Phishing: Spearphishing Link; T1204.001 — User Execution: Malicious Link; T1027 — Obfuscated Files or Information.
- **False positives:** Marketing and social teams use shorteners constantly, and legitimate tracking links redirect by design. Distinguish by sender: allowlist your own marketing platform's tracking domains, and focus the rule on external senders and on click-time landing verdicts rather than the mere presence of a redirect.

## 12. Credential-harvest page indicators

- **Detects:** A delivered (or clicked) URL whose landing page shows credential-harvesting traits: a login form imitating a known brand (Microsoft, Google, bank, VPN portal) hosted on a domain that does not belong to that brand, password fields posting to an unrelated domain, or a page that closely copies a brand's login page structure/branding from a lookalike or new domain.
- **Why it matters:** This is the payoff stage of phishing — the page that steals the password (and often the MFA code in real time). Detecting the *page traits* rather than a known-bad URL list catches fresh campaigns that no reputation feed has seen yet.
- **Log source & key fields:** Gateway URL detonation verdicts, Defender `EmailUrlInfo` + `UrlClickEvents`, and web-proxy / DNS logs for the click. Fields: landing `url` + domain, brand impersonated (from detonation/ML verdict or page-title/logo match), `has_password_field`, form-action domain vs page domain mismatch, domain age, clicking user + device. Alert on delivery of a harvest-indicator URL; treat any *click* followed by a POST to the harvest domain as a credential-compromise incident until proven otherwise — force a password reset and revoke sessions.
- **MITRE ATT&CK:** T1566.002 — Phishing: Spearphishing Link; T1056.003 — Input Capture: Web Portal Capture; T1204.001 — User Execution: Malicious Link.
- **False positives:** Legitimate single-sign-on flows post credentials to identity-provider domains that differ from the page domain, and white-label portals mimic brand logins by design. Allowlist your identity provider's real domains and known partner portals; the rule should key on *brand/domain mismatch*, not on the mere presence of a password field.

## 13. BEC payment-request language

- **Detects:** An external (or lookalike/internal-spoofed) message asking for money movement or financial-data change: wire/ACH instructions, "updated bank details", gift-card purchases, urgent confidential payment requests, invoice remittance changes — especially with urgency, secrecy ("don't tell anyone", "handle this quietly"), or authority pressure ("per the CEO", "as discussed").
- **Why it matters:** Business email compromise steals money with words, not malware — there is often no attachment and no link for other rules to catch. The *language pattern* (payment + urgency + secrecy + authority) is the detection. Finance teams are the target, and a single success can cost more than a year of commodity malware.
- **Log source & key fields:** Gateway content analysis / Defender `EmailEvents` with subject + body keyword scoring (use your gateway's BEC/impersonation verdicts where available). Fields: sender + domain + first-seen status, display name (Rule 5), Reply-To (Rule 6), recipient (weight finance/HR/executive assistants), subject/body matches for payment terms + urgency/secrecy terms, thread context (is this a reply inside a real thread or a new thread impersonating one?). Alert when payment language co-occurs with any impersonation signal from Rules 4–6, or with a first-seen external sender writing to finance.
- **MITRE ATT&CK:** T1566 — Phishing; T1657 — Financial Theft; T1036 — Masquerading.
- **False positives:** Real invoices, real bank-detail changes, and real urgent payments happen daily. This rule must be a *verification prompt*, not an automatic block: the correct response is an out-of-band confirmation (call the known number, not the number in the email) before any payment detail changes. Tune keyword lists with your finance team so their normal vocabulary stops firing.

## 14. Mailbox forwarding rule created (Exchange / Entra)

- **Detects:** Creation or modification of a mailbox rule that forwards, redirects, or copies mail to an external address — including Exchange inbox rules with ForwardTo/RedirectTo actions, mailbox-level forwarding (`ForwardingAddress` / `ForwardingSmtpAddress` with `DeliverToMailboxAndForward`), and transport rules that copy mail externally.
- **Why it matters:** After compromising a mailbox, attackers set a quiet forwarding rule so they keep receiving the victim's mail — invoices, password resets, deal threads — even after the password is changed. It is persistence inside the mailbox, and it is also how BEC attackers watch a thread and strike at the payment moment. (The Entra ID pack covers the identity side of this; this rule is the mail-flow view.)
- **Log source & key fields:** Microsoft 365 Unified Audit Log. Operations: `New-InboxRule`, `Set-InboxRule`, `Set-Mailbox` (forwarding parameters), `New-TransportRule`, `Set-TransportRule`; fields: `UserId` (actor), target mailbox, rule parameters (forward/redirect target address), `ClientIP`, timestamp. Google Workspace equivalent: Admin Audit / Gmail settings changes for forwarding addresses and filters with forwarding actions. Alert on any forwarding to an external domain; highest severity when the actor's sign-in was unusual (join with Entra sign-in logs — new location, token replay, legacy auth) or the rule also deletes/marks mail as read to hide it.
- **MITRE ATT&CK:** T1114.003 — Email Collection: Email Forwarding Rule; T1098.002 — Account Manipulation: Additional Email Delegate Permissions.
- **False positives:** Users legitimately forward mail to personal accounts (often against policy — still worth visibility), helpdesks set forwarding for leavers and shared mailboxes, and migration tools create rules in bulk. Allowlist helpdesk service accounts and approved leaver processes; alert on *self-service* external forwarding by end users, which is rarely legitimate in a managed tenant.

## 15. Mass-mailing from a single account

- **Detects:** One internal account suddenly sending mail at a volume far above its baseline — for example, 50+ external recipients in 10 minutes, or 10× the account's normal hourly send rate — especially to first-seen recipients with similar subjects.
- **Why it matters:** A compromised mailbox is a trusted phishing platform: mail from a real internal account passes authentication and user scepticism alike. Attackers use it to phish colleagues, customers, and the victim's contacts ("thread hijacking" replies included). Volume anomaly is often the first visible sign of the compromise.
- **Log source & key fields:** Exchange message trace / Defender `EmailEvents` (outbound), Google Workspace Gmail logs. Fields: sender account, recipient count + distinct recipient domains, subject similarity, `message_id`, send timestamps, client IP / sign-in context for the sending session. Logic: baseline per-account send rates (median per hour over 30 days); alert on a burst exceeding both an absolute floor (e.g. 50 external recipients/10 min) and a multiple of baseline (e.g. 10×). Correlate with Rule 14 (new forwarding rule) and Entra sign-in anomalies for the same account.
- **MITRE ATT&CK:** T1586.002 — Compromise Accounts: Email Accounts; T1566 — Phishing; T1078.004 — Valid Accounts: Cloud Accounts.
- **False positives:** Marketing sends, HR announcements, application notifications, and mailing-list explosions. Exclude approved bulk-sending accounts and platforms explicitly, and baseline by account role — the rule is about *deviation from that account's own normal*, not about volume alone.

## 16. Email security gateway attacked through crafted message headers

- **Detects:** An inbound message whose headers are built to attack the gateway itself — oversized, duplicated, or control-character-bearing header fields, or header values carrying encoded command or script fragments — followed closely by the gateway's scanning engine crashing, restarting, spawning an unexpected process, or logging a system-level error.
- **Why it matters:** The gateway parses every message before anyone reads it, so a parsing flaw there needs no click and no account. In December 2026 a code-injection flaw in a major vendor's secure email gateway anti-spam engine (CVE-2026-131530, added to CISA's Known Exploited Vulnerabilities catalog on 9 December 2026) let one crafted email run commands with root privileges on the gateway, regardless of its configuration. The device bought to stop attacks became the entry point.
- **Log source & key fields:** Secure email gateway message and system logs, kept off the appliance where possible. Fields: `message_id`, `source_ip`, header names and sizes, `engine_version`, `action`, `timestamp`, plus gateway service restart and process events. Alert on anomalous header structure from a first-seen sender, and treat any scanning-engine crash, restart, or unexpected child process within minutes of such a message as high severity until cleared.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application.
- **False positives:** Broken bulk senders and mailing-list software can produce malformed headers, and engines restart during updates. The header anomaly alone is a low-severity hunt signal; it becomes an incident when it pairs with engine instability or a system change on the gateway, and update windows explain restarts only when a change ticket matches.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Email detections work best in combination. Authentication results
(Rules 1–3) rarely justify an alert alone, but they raise the severity
of everything else: a lookalike domain (Rule 4) with a DMARC fail
(Rule 3) writing payment language (Rule 13) to finance is one incident,
not three alerts. Build that correlation explicitly — group by
`message_id` first, then by sender domain and recipient over a rolling
window — so analysts see the campaign, not the fragments.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: External Mailbox Forwarding Rule Created (Microsoft 365)
logsource: {product: m365, service: audit}
detection:
  selection:
    Operation:
      - New-InboxRule
      - Set-InboxRule
      - Set-Mailbox
    Parameters|contains:
      - ForwardTo
      - RedirectTo
      - ForwardingSmtpAddress
  filter_internal:
    TargetAddress|endswith: '@your-domain.example'
  condition: selection and not filter_internal
level: high
```

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known senders by *address and domain pair* (never
by display name), and measure the true-positive rate monthly — a rule
nobody trusts is a rule nobody reads (Guide 08). For email specifically,
review the allowlists whenever a supplier changes its sending platform:
stale allowlists are where spoofed mail hides.
