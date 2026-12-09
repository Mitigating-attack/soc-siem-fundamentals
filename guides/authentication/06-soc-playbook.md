# SOC Playbook: Authentication Attacks

> Part of the SOC & SIEM Fundamentals series, in the Authentication section. The defensive capstone: the weakness → attack → successor chain that explains why each mechanism replaced the last, then twelve authentication attack patterns with their log signatures, detection ideas mapped to this repo's rule packs, and triage questions. Previous: [FIDO2, Passkeys and Modern Authentication](05-fido2-passkeys-modern.md).
>
> **Last verified: 2026-12.** Attack techniques map to MITRE ATT&CK (repo pins ATT&CK v20). Named incidents are cited to primary or reputable sources (CISA, Microsoft, vendor security updates, regulator findings); anything that could not be verified was dropped rather than repeated. Detection thresholds are starting points to tune, not universal constants.

**In one line:** every authentication mechanism was replaced because a named attack broke it in public — the SOC's job is to recognise each attack's log signature before the successor mechanism is even deployed.

## What you'll learn

- The full weakness → attack → successor chain, with the verified incident behind each link.
- Twelve attack patterns: what each looks like in logs, which fields carry signal, and which repo rule detects it.
- Triage questions per pattern, and the containment moves that actually end each attack (revoke sessions, rotate keys, reset `krbtgt` twice).
- How to sequence detections so the chain's weakest current link is covered first.

Running example: Meridian Pay (`meridianpay.example`) — the same estate as guides 00–05, now under attack.

## 1. The chain: weakness → attack → successor fix

**In one line:** authentication history is a chain of public failures; each successor mechanism exists because the previous link's weakness was exploited at scale.

| # | Mechanism | Weakness (highlighted) | Attacks that exploited it (verified example) | Successor fix | Successor's residual weakness |
|---|---|---|---|---|---|
| 1 | Passwords, fast/unsalted storage | **Reusable shared secret; leaked hashes crack in bulk** | Credential stuffing — 23andMe 2023: ~14,000 stuffed accounts exposed ~6.9M people (UK ICO £2.31m fine, 2025). Weak storage — LinkedIn 2012: unsalted SHA-1, 6.5M hashes leaked (167M surfaced 2016) | Salted slow KDFs + breached-password screening + MFA (guides 01–02) | MFA codes/pushes are relayable and fatigable |
| 2 | Password-only sign-in (no MFA) | **One guessed secret = full access** | Password spraying — Midnight Blizzard, Nov 2023: sprayed a legacy Microsoft test-tenant account with no MFA, reached senior-leadership mail (Microsoft disclosure, Jan 2024). Brute force (T1110.001) | MFA everywhere, incl. test/service accounts; smart lockout | Second factors that users type or tap can be proxied |
| 3 | SMS OTP | **Code travels over the PSTN; number can be stolen** | SIM swap — Twitter CEO account, 30 Aug 2019: number compromised via mobile-provider oversight (Twitter statement); SMS codes then go to the attacker | App TOTP / push; NIST restricts PSTN (SP 800-63B-4) | TOTP/push still relayable in real time |
| 4 | Push MFA (tap Approve) | **Blind approval: approver need not see the sign-in** | MFA fatigue — Uber, 15 Sep 2022: contractor's bought password + repeated Duo prompts until one was approved (Uber security update, 19 Sep 2022; Lapsus$) | Number matching + prompt context + rate limits | AiTM proxy can coach the number; session still stealable |
| 5 | OTP/push + session cookies | **Post-auth artefacts are bearer tokens** | AiTM session theft — Evilginx2 campaign targeting >10,000 organisations from Sep 2021: proxy relays MFA, steals session cookie, skips authentication (Microsoft Security Blog, 12 Jul 2022) | Phishing-resistant FIDO2/passkeys; token binding + CAE | Recovery and sync-fabric become the target |
| 6 | NTLM | **Hash is the credential; exchange is relayable, target-unbound** | Pass-the-hash; NTLM relay via coercion — PetitPotam (CVE-2021-36942, Jul 2021): DC coerced to authenticate, relayed to AD CS for a DC certificate (Microsoft ADV210003/KB5005413; CISA KEV) | Kerberos by default; SMB/LDAP signing + EPA; NTLM restriction | Kerberos tickets become the stolen artefact |
| 7 | Kerberos | **Tickets are bearer artefacts; service tickets crack offline; `krbtgt` key forges everything** | Kerberoasting (Tim Medin, DerbyCon Sep 2014); Golden Ticket (Delpy & Duckwell, Black Hat Aug 2014; Mimikatz) | AES-only, gMSA, pre-auth everywhere, `krbtgt` double-reset discipline | Federation moves trust to IdP signing keys |
| 8 | SAML federation | **One IdP signing key vouches for everyone** | Golden SAML — SolarWinds campaign 2020: SVR stole AD FS token-signing certificate, forged SAML assertions bypassing MFA (CISA AA20-352A) | Signing-key custody (HSM), issuance↔consumption reconciliation, OIDC + short tokens | OAuth tokens/consent become the abuse path |
| 9 | OAuth tokens & consent | **Bearer tokens replay anywhere; consent grants durable access** | Token replay; consent phishing; device-code phishing (Entra rules 7/8/14) | Short lifetimes, rotation + reuse detection, sender-constrained tokens, admin-consent policy | Endpoint/session compromise remains |
| 10 | Biometrics (server-checked) | **Probabilistic match; templates irrevocable; samples spoofable** | Spoofing — CCC (Starbug) defeated iPhone 5s Touch ID with a fake fingerprint (2013) and reproduced a minister's fingerprint from photos (2014). Template theft — BioStar 2/Suprema, Aug 2019: ~28M records incl. >1M fingerprints exposed mostly unencrypted (vpnMentor) | Biometrics as local UV unlocking hardware keys (passkeys) | Fallback/recovery paths get attacked instead |
| 11 | FIDO2 / device-bound passkeys | **Recovery is hard: lost key = lockout risk** | Social-engineered recovery/help-desk resets become the bypass | Synced passkeys + risk-based step-up | Sync account compromise = credential compromise |
| 12 | Synced passkeys + risk/continuous auth | **Sync fabric and signal quality are the new perimeter** | Sync-account takeover; risk-signal evasion (residential proxies) | Device trust, CAE revocation, enrolment/recovery monitoring (§6) | Endpoint malware rides live sessions — EDR + session binding |

Read the chain as a detection roadmap: whichever link your estate currently sits on, the attacks in its row are your priority detections. The patterns below operationalise each row.

## 2. Password-guessing patterns (chain links 1–2)

### 2.1 Brute force — T1110.001

- **Looks like:** many failures against one account, then (the alert that matters) a success. Windows 4625 bursts per account+source; Entra `errorCode` 50126 clusters; 4771 `0x18` on DCs.
- **Detection:** ≥10 failures/10 min per account+source → alert; any success after ≥5 failures → high severity. Repo: [Windows brute-force-then-success](../../rules/windows.md), [Entra ID rule 3](../../rules/entra-id.md).
- **Triage:** Is the source expected (VPN egress, NAT)? Did a success follow? Is the account privileged/service? Contain: force reset + revoke sessions on success-after-failures; throttle source.

### 2.2 Password spraying — T1110.003

- **Looks like:** 1–2 failures per account across many accounts, often distributed/residential-proxy sources, low-and-slow to evade lockout. 4771/4776 across accounts on DCs; Entra sign-in failures with diverse users per IP/ASN.
- **Detection:** per-source distinct-account count (≥20 accounts/hour/source ASN) and tenant-wide failure-rate anomaly; success-after-spray correlation. Repo: [Entra ID rule 2](../../rules/entra-id.md), [AD rule 11](../../rules/active-directory.md).
- **Triage:** Which accounts succeeded, ever, from spray sources in the last 7 days? Are test/service accounts in scope (Midnight Blizzard lesson: the account without MFA is the door)? Contain: MFA coverage audit, smart lockout, breached-password screening.

### 2.3 Credential stuffing — T1110.004

- **Looks like:** high-volume login attempts with a measurable success rate, bot fingerprints, pairs matching breach corpora. Consumer portals see it first (23andMe shape).
- **Detection:** success-rate anomaly per source cohort; breached-pair match at login (privacy-preserving screening); impossible data-access volume per account after login.
- **Triage:** How many successes, and what did each account touch (the data model decides blast radius)? Contain: forced reset + MFA enrolment for stuffed accounts, bot management, rate limiting.

## 3. MFA-bypass patterns (chain links 3–5)

### 3.1 MFA fatigue — T1621

- **Looks like:** password success → burst of push prompts (denied/expired) → one approval, odd hours, unusual ASN. Uber 2022 is the reference case.
- **Detection:** ≥3 denied/expired prompts then approval within 1 h per user. Repo: [Entra ID rule 4](../../rules/entra-id.md).
- **Triage:** Call the user: "Did you approve a prompt you didn't start?" Contain: revoke sessions, reset password, enforce number matching, check what the session touched.

### 3.2 SIM swap → SMS OTP takeover

- **Looks like:** number change/port events (carrier signals where available), SMS OTP success from new device/ASN shortly after, password-reset + MFA-change sequence.
- **Detection:** MFA method/number change followed within 24 h by sensitive action or new-device sign-in; SMS-OTP success with device-change signals.
- **Triage:** Verify with the user out-of-band (not via the possibly swapped number). Contain: revoke sessions, re-bind authenticators in person/verified flow, migrate user off SMS.

### 3.3 AiTM session theft — T1557 / T1539

- **Looks like:** genuine MFA completed, then session cookie used from a second IP/ASN/device within minutes; mailbox rules or BEC follow-on (Microsoft's 2022 Evilginx2 campaign: payment fraud within ~5 minutes of theft in one case).
- **Detection:** session/token use with IP/ASN/device discontinuity post-authentication; sign-in risk + token replay correlation. Repo: [Entra ID rule 7](../../rules/entra-id.md).
- **Triage:** Revoke sessions/tokens first, then hunt mailbox rules, forwarding, and sent mail. Contain: CAE revocation, passkey migration for targeted roles, token binding.

## 4. Kerberos and NTLM patterns (chain links 6–7)

### 4.1 Kerberoasting — T1558.003

- **Looks like:** 4769 with Ticket Encryption Type `0x17` (RC4), one requester, many SPNs/service accounts, no matching service use.
- **Detection:** RC4 service-ticket requests for user/service accounts on AES estates; distinct-SPN burst per requester. Repo: [AD rule 1](../../rules/active-directory.md).
- **Triage:** Which service accounts were targeted → rotate those passwords now (assume offline cracking), hunt 4624s as those accounts. Fix: AES-only, gMSA, long random service passwords.

### 4.2 AS-REP roasting — T1558.004

- **Looks like:** 4768 with Pre-Authentication Type `0` succeeding for a user account.
- **Detection:** any pre-auth-disabled user account; 4768 PreAuthType 0 + RC4. Repo: [AD rule 2](../../rules/active-directory.md).
- **Triage:** Why is pre-auth off? Enable it, rotate the password, hunt use of the account. Fix: pre-authentication required for all accounts, audited continuously.

### 4.3 Golden / silver ticket — T1558.001 / T1558.002

- **Looks like:** Kerberos 4624s with no preceding 4768 (golden) or service 4624 with no matching 4769 (silver); impossible ticket lifetimes; logons for disabled/non-existent users.
- **Detection:** DC-ticket ↔ host-logon joins on user+service+time; TGT lifetime anomalies. Repo: [AD rule 3](../../rules/active-directory.md).
- **Triage:** Treat as domain compromise. Contain: reset `krbtgt` **twice**, rotate privileged credentials, hunt DCSync (4662 replication) and DC compromise. A golden ticket means the KDC's master key is out — nothing less than full response is honest.

### 4.4 NTLM relay / coercion — T1557.002 / T1187

- **Looks like:** DC or server authenticating outbound to an unusual host (coercion), 4776 validations with odd workstation values, AD CS certificate issuance to machine accounts outside enrolment patterns (PetitPotam shape).
- **Detection:** NTLM where Kerberos is expected; DC-initiated SMB/LDAP to non-DC hosts; AD CS issuance anomalies. Repo: [AD rule 12](../../rules/active-directory.md).
- **Triage:** Which relay targets lack signing/EPA? Contain: patch coercion CVEs, enforce SMB signing + LDAP channel binding, disable spooler/EFS coercion paths on DCs, restrict NTLM.

## 5. Federation and token patterns (chain links 8–9)

### 5.1 Golden SAML / assertion forgery — T1606.002

- **Looks like:** SP-side SAML sign-ins with no matching IdP issuance; assertions for privileged users at impossible times; IdP signing-certificate access outside change control. SolarWinds 2020 (CISA AA20-352A) is the reference case.
- **Detection:** issuance↔consumption reconciliation per user/SP/time; token-signing key export/use alerts.
- **Triage:** Assume IdP key compromise: rotate token-signing certificates, revoke sessions, hunt federation-trust changes and new app credentials (the SolarWinds follow-on pattern).

### 5.2 Token theft and replay — T1550.001 / T1528

- **Looks like:** access-token use from new ASN/device mid-lifetime; refresh-token reuse (family-revocation event); impossible travel on token use rather than sign-in. Repo: [Entra ID rules 1, 7, 15](../../rules/entra-id.md).
- **Detection:** token-context discontinuity; refresh reuse = theft until proven otherwise.
- **Triage:** Revoke token family + sessions, hunt API actions under the token, check device compliance of the legitimate session.

### 5.3 Consent phishing and device-code phishing — T1528 / T1078

- **Looks like:** new app consent with sensitive scopes (`Mail.Read`, `offline_access`) by a standard user; device-code grants pairing an attacker client with a victim approval. Repo: [Entra ID rules 8, 14](../../rules/entra-id.md).
- **Detection:** consent-grant audit events scored by scope sensitivity + app age/reputation; device-code flow usage anomalies.
- **Triage:** Revoke grant + tokens, disable service principal, hunt data access by app ID. Fix: admin-consent workflows, app governance, restrict device-code flow.

## 6. Modern-era patterns (chain links 10–12)

### 6.1 Biometric spoofing and template theft

- **Looks like:** PAD failures clustered per user/device; fallback-to-PIN spikes; template re-enrolment bursts; (template theft itself is a breach event — BioStar 2 shape: central, weakly protected template stores).
- **Detection:** fallback-path analytics; enrolment-change alerts; template-store access monitoring.
- **Triage:** Is the biometric unlocking a hardware key (local UV — contained) or checked centrally (irrevocable exposure)? Fix: local-only matching, PAD-tested sensors, protected/cancellable templates, strong fallbacks.

### 6.2 Passkey enrolment and recovery abuse

- **Looks like:** new credential registration after password-only sessions or help-desk resets; credential deletion + re-registration; recovery-code use followed by sensitive changes.
- **Detection:** registration events joined to session assurance (was the enrolling session AAL2+?); recovery-then-change sequences.
- **Triage:** Verify with the user on a known channel; revoke the new credential if unverified. Fix: step-up before enrolment, notifications to existing devices, cooling-off periods.

### 6.3 Sync-account and risk-signal evasion

- **Looks like:** synced passkeys appearing on new devices after sync-account password resets; sign-ins that pass risk checks from residential proxies with correct device fingerprints.
- **Detection:** sync-account security events correlated with passkey sign-ins; risk-decision outcome monitoring (step-up/block/confirm-compromise rates per signal).
- **Triage:** Treat sync-account compromise as credential compromise: revoke sessions everywhere, re-enrol credentials. Fix: AAL2+ on sync accounts, device-bound keys for high-value roles, CAE.

## 7. Detection sequencing: cover your current link first

**In one line:** deploy detections in chain order for the mechanisms you actually run — password detections if you run passwords, token detections if you run federation, enrolment detections if you run passkeys.

| If your estate runs… | Deploy first | Repo rules |
|---|---|---|
| Passwords (anywhere) | Spray + stuffing + success-after-failures | Entra 2, 3 · AD 11 · Windows U1 |
| Push MFA | Fatigue (denials→approval) | Entra 4 |
| SMS OTP | Number-change + sensitive-action correlation | Entra 4, 6 (leaked creds) |
| AD/Kerberos | 4769-RC4, PreAuthType 0, ticket↔logon joins | AD 1, 2, 3, 12 |
| SAML/OIDC federation | Issuance↔consumption, consent, token-context | Entra 7, 8, 14, 15 |
| Passkeys | Enrolment/recovery monitoring, UV policy | Entra 9, 10 (app/role changes) + IdP audit |

**Worked example — Meridian Pay's quarter.** Week 1: spray detection fires on the portal (4771-shape in Entra logs) → MFA coverage audit finds 3 service accounts without MFA → fixed before a Midnight-Blizzard-shaped success. Week 4: 4769-RC4 burst from a contractor account → Kerberoasting contained, service passwords rotated, AES-only enforced. Week 7: consent grant to a new app with `Mail.Read` → revoked in 20 minutes, admin-consent policy shipped. Week 10: passkey registration at 03:00 after a help-desk reset → user confirms it was not them; credential revoked, help-desk re-proofing tightened. Each save came from the detection matched to the chain link under attack.

## Key takeaways

- The chain is the curriculum: passwords → stuffing/spraying (23andMe 2023; Midnight Blizzard 2023) → OTP/push → SIM swap (Dorsey 2019), fatigue (Uber 2022), AiTM (Evilginx2, 2021–22) → passkeys → recovery/sync risk. NTLM relay (PetitPotam 2021), Kerberos forgery (Mimikatz era, 2014), and Golden SAML (SolarWinds 2020) run in parallel on the enterprise track.
- Detect per pattern with the right aggregation: per-account, per-source, per-token, per-enrolment. Single-threshold logon alerts miss sprays, relays, and token replay by design.
- Containment is artefact-specific: revoke sessions/tokens, rotate targeted service passwords, reset `krbtgt` twice, rotate IdP signing certs, revoke consent grants. Password resets alone end none of the token/ticket attacks.
- Absence and discontinuity are first-class signals: logons without tickets, assertions without issuance, tokens without context continuity, enrolments without step-up.
- Sequence detections by your current chain link, then harden the successor migration (number matching → passkeys → device trust + CAE).

## Things that change

- **ATT&CK technique IDs.** This repo pins ATT&CK v20; technique/sub-technique IDs move between versions (e.g. log-clearing renumbered T1070.001 → T1685.005). Re-map on version bumps **(verify current)**.
- **IdP detection surfaces.** Sign-in risk, CAE coverage, and audit-event names differ per IdP release; validate field names against current vendor docs before shipping rules **(verify current)**.
- **Coercion/relay CVEs.** New authentication-coercion paths keep appearing after PetitPotam (CVE-2021-36942); patch cadence on DCs and AD CS hardening (EPA/signing) must track Microsoft advisories **(verify current)**.
- **Incident record.** Post-incident findings (regulator fines, court records) refine the public facts of named cases; cite the primary disclosure and date your claim **(verify current)**.

## Interview angles

**Q1. "A user approved an MFA prompt they didn't start. Your first three actions?"** Revoke sessions and refresh tokens immediately (the session is the prize), force password reset and re-verify MFA enrolment, then hunt what the session touched (mailbox rules, data access, further enrolments). Interview the user for timeline. This is the Uber 2022 shape: fatigue approval after a bought password — check breached-password exposure and enforce number matching.

**Q2. "How do you detect a golden ticket if the tickets are cryptographically valid?"** By absence and anomaly, not signature failure: Kerberos logons (4624) with no preceding 4768 TGT issuance from that source, TGT lifetimes beyond policy, tickets for disabled/non-existent users, PAC group anomalies. Join DC issuance logs to host logons. Confirmation means domain compromise: double `krbtgt` reset and full credential rotation.

**Q3. "Spraying vs brute force — detection difference?"** Brute force concentrates failures on one account (per-account thresholds catch it). Spraying spreads 1–2 attempts across many accounts to stay under lockouts (per-source distinct-account aggregation and tenant-wide failure-rate anomaly catch it). Midnight Blizzard's 2023 spray against Microsoft used residential proxies and a no-MFA test account — per-IP rules alone would have missed it.

**Q4. "Why doesn't a password reset end a token-theft incident?"** Access/refresh tokens and session cookies are post-authentication artefacts; many survive password changes unless explicitly revoked. AiTM and token-replay incidents end with session/token revocation (and CAE), consent-grant review, and mailbox-rule hunting — the reset is one step, not the containment.

## Further reading

Official and primary sources only:

- CISA AA20-352A, *APT Compromise of Government Agencies, Critical Infrastructure, and Private Sector Organizations* (Golden SAML) — https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a
- Microsoft Security Blog, *From cookie theft to BEC: AiTM phishing* (12 Jul 2022) — https://www.microsoft.com/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/
- Microsoft, *Midnight Blizzard: Guidance for responders* (Jan 2024) — https://www.microsoft.com/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/
- Uber, *Security update* (19 Sep 2022) — https://www.uber.com/newsroom/security-update/
- Microsoft, *ADV210003 / KB5005413: Mitigating NTLM relay attacks on AD CS* (PetitPotam) — https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36942
- UK ICO, *23andMe penalty notice* (2025) — https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/06/ico-fines-23andme-231m-for-failing-to-protect-uk-users-genetic-data/
- MITRE ATT&CK, *T1110 / T1558 / T1621 / T1606.002* — https://attack.mitre.org/
- NIST SP 800-63B-4 — https://csrc.nist.gov/pubs/sp/800/63/b/4/final
