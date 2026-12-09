# Kerberos and NTLM

> Part of the SOC & SIEM Fundamentals series, in the Authentication section. The two protocols that authenticate Windows domains: Kerberos (ticket-based, the default) and NTLM (challenge-response, the legacy fallback) — their flows step by step, their signature attacks, and the domain-controller logs that expose them. Previous: [MFA and Certificates](02-mfa-and-certificates.md). Next: [SAML, OAuth 2.0 and OpenID Connect](04-saml-oauth-oidc.md).
>
> **Last verified: 2026-12.** Standards and vendor sources cited inline — RFC 4120 (Kerberos), RFC 4556 (PKINIT), Microsoft MS-NLMP (NTLM) and Microsoft Learn event documentation. Event IDs and field meanings below follow Microsoft's auditing documentation; audit-policy prerequisites are stated where they matter. Anything tagged **(verify current)** is a moving detail (defaults, deprecation timelines) to re-check against Microsoft's current publications.

**In one line:** Kerberos proves identity with tickets so passwords never cross the network to every server; NTLM proves it with a challenge-response that can be relayed — and the domain controller logs both.

## What you'll learn

- The three Kerberos exchanges (AS, TGS, AP), what a TGT and a service ticket contain, and where the PAC carries group membership.
- Golden tickets, silver tickets, Kerberoasting, and AS-REP roasting — what each steals and which log betrays it.
- NTLM challenge-response, pass-the-hash, and relay attacks, and why NTLM persists.
- The AD authentication events — 4624/4625, 4740, 4768/4769/4770/4771/4776 — with the fields that carry signal and the audit policy that produces them.

Running example: Meridian Pay's domain `meridianpay.example` — DC01/DC02, file server SRV-FILE01, Priya's workstation WS-PRIYA01, service account `svc-backup`.

## 1. Kerberos: tickets instead of passwords

**In one line:** Kerberos (RFC 4120) lets a user prove identity once to a trusted Key Distribution Center (KDC), receive a ticket-granting ticket, and trade it for per-service tickets — the password is used only at the first step, on the client.

### The cast

- **Client** — Priya's workstation, acting for Priya.
- **KDC** — the Key Distribution Center, running on every domain controller. It has two logical services: the **Authentication Service (AS)** and the **Ticket Granting Service (TGS)**.
- **Service** — the thing Priya wants: file shares (CIFS/SRV-FILE01), SQL Server, HTTP apps. Each service instance has a **Service Principal Name (SPN)** and a long-term key derived from its account password.
- **krbtgt** — the KDC's own account; its key encrypts every TGT. The single most sensitive key in the domain (§2, golden ticket).

### The three exchanges

```
AS exchange (logon, once):
  Client -> KDC (AS):  AS-REQ  "Priya wants a TGT"
                       + pre-authentication: timestamp encrypted with
                         key derived from Priya's password
  KDC: derive same key from stored account data, decrypt timestamp,
       check freshness -> password proven without sending it
  KDC -> Client:       AS-REP  TGT (encrypted with krbtgt key:
                         Priya's identity, PAC with group SIDs, validity)
                       + session key (encrypted with Priya's key)
  DC log: 4768 (TGT requested) - success/failure + encryption type

TGS exchange (per service):
  Client -> KDC (TGS): TGS-REQ  TGT + authenticator (timestamp encrypted
                         with session key) + "ticket for CIFS/SRV-FILE01"
  KDC: decrypt TGT with krbtgt key, verify authenticator, check PAC
  KDC -> Client:       TGS-REP  service ticket (encrypted with the
                         SERVICE's key: Priya's identity + PAC + validity)
                       + service session key (encrypted with session key)
  DC log: 4769 (service ticket requested) - service name + encryption type

AP exchange (using the service):
  Client -> Service:   AP-REQ  service ticket + authenticator
                         (timestamp encrypted with service session key)
  Service: decrypt ticket with ITS key -> identity + PAC are trustworthy
           (only the KDC could have minted it), verify authenticator
           freshness -> build access token from PAC group SIDs
  Service log: 4624 type 3 (network logon), AuthenticationPackage = Kerberos
```

Three design facts explain every Kerberos attack:

1. **The service never talks to the KDC.** It trusts the ticket because only the KDC could encrypt it under the service's key. Whoever holds a service's key can mint tickets *for that service* (silver ticket); whoever holds the `krbtgt` key can mint TGTs for *anyone* (golden ticket).
2. **The PAC is the authorization payload.** Group SIDs inside the ticket become the user's access token at the service. Forged tickets carry forged PACs — Domain Admins membership included.
3. **Tickets are bearer artefacts with lifetimes.** A stolen TGT or service ticket works from another host until expiry (pass-the-ticket). TGT default lifetime in AD is 10 hours, renewable up to 7 days **(verify current policy)**.

**Pre-authentication** is the password proof in the AS exchange: the encrypted timestamp proves knowledge of the password-derived key. Accounts with pre-authentication *disabled* skip it — the KDC returns material encrypted under the account's key to anyone who asks, enabling AS-REP roasting (§2). Certificate pre-authentication (PKINIT, guide 02 §3) replaces the password proof with a smart-card signature; 4768 then carries certificate fields.

**Encryption types** matter forensically: `0x12` = AES-256, `0x11` = AES-128 (healthy), `0x17` = RC4-HMAC (legacy, crackable — the Kerberoasting tell), `0x1`/`0x3` = DES (should never appear). Modern estates run AES-only; an RC4 ticket request for a user/service account on an AES estate is a signal, not noise.

## 2. Kerberos attacks and their logs

**In one line:** every Kerberos attack steals or forges a ticket, or harvests ticket material to crack offline — and the KDC logs the harvest.

| Attack | Steals / forges | Prerequisite | Log signature | ATT&CK |
|---|---|---|---|---|
| Kerberoasting | Service tickets → crack service-account passwords offline | Any domain user can request service tickets | 4769 with encryption `0x17` (RC4), one account requesting tickets for many SPNs/service accounts in a burst | T1558.003 |
| AS-REP roasting | AS-REP material → crack the account password offline | Account has pre-authentication disabled | 4768 with Pre-Authentication Type `0` for a user account (and no 4771 — pre-auth off means no failure event) | T1558.004 |
| Golden ticket | Forged TGT (any user, any groups, long validity) | `krbtgt` key (via DCSync or DC compromise) | 4624s with no preceding 4768 from that source; TGT lifetime anomalies; tickets for non-existent/disabled users; RC4/DES oddities | T1558.001 |
| Silver ticket | Forged service ticket for one service | That service account's key/hash | 4624 on the service host with **no matching 4769** on any DC for that user/service/time | T1558.002 |
| Pass-the-ticket | Stolen live TGT/service ticket replayed | Ticket theft from memory (LSASS) | Same ticket used from two hosts/IPs; logon without AS exchange | T1550.003 |

The repo's detections: [Active Directory rules 1–3](../../rules/active-directory.md) (Kerberoasting, AS-REP roasting, golden ticket) and [Entra ID rule 15](../../rules/entra-id.md) for SSO ticket replay in hybrid estates.

**Worked example — Kerberoasting at Meridian Pay.** 02:10–02:13, DC01 logs 4769 × 47: account `j.temp` (a contractor) requests service tickets for 23 distinct SPNs, every one with Ticket Encryption Type `0x17`, including `MSSQLSvc/SQL01` and `svc-backup`'s SPNs. Legitimate clients on this AES estate produce `0x12`. Verdict: Kerberoasting — the attacker will crack the RC4-encrypted tickets offline against service-account passwords. Response: identify which service accounts were targeted, rotate those passwords (long, random, gMSA where possible), review `j.temp`'s activity for the preceding days, and hunt for 4624 type 3 logons as those service accounts. Prevention shipped: AES-only Kerberos encryption policy, gMSA migration for service accounts, 4769-RC4 alerting.

**Golden-ticket defence is `krbtgt` hygiene:** the `krbtgt` password must be reset **twice** (the KDC accepts current and previous keys, so one reset leaves forged tickets valid) after any suspected DC compromise, and on a schedule. Detection leans on absence: successful Kerberos logons (4624, Kerberos package) with no corresponding 4768/TGT issuance, impossible ticket lifetimes, and PAC anomalies. A golden ticket is a domain-compromise verdict, not an alert to tune.

## 3. NTLM: challenge-response and its relay problem

**In one line:** NTLM (MS-NLMP) proves password knowledge by answering a server challenge with a hash-based response — a proof that can be forwarded live to another server, because nothing binds it to the intended target.

### The flow

```
1. Client -> Server:  NEGOTIATE (capabilities)
2. Server -> Client:  CHALLENGE (8-byte random nonce)
3. Client:           response = HMAC/NTLMv2 computation over
                      (challenge, server name, timestamp, client nonce)
                      keyed by NT hash of the user's password
   Client -> Server:  AUTHENTICATE (username, domain, response)
4. Server -> DC:      pass-through validation (Netlogon secure channel)
   DC logs 4776 (credential validation) with status code
5. DC -> Server:      success/failure -> Server logs 4624 (NTLM) or 4625
```

NTLMv2 (the only acceptable version; NTLMv1 and LM are broken and must be disabled) binds the response to the server name and a timestamp, which limits *replay* — but the classic attacks survive:

- **Pass-the-hash (T1550.002):** the NT hash *is* the credential for NTLM. Steal the hash from LSASS/SAM/NTDS and authenticate without knowing the password. No cracking required.
- **Relay (T1557.002):** trick a victim (LLMNR/NBT-NS poisoning, coerced authentication via PetitPotam-style triggers, WebDAV) into authenticating to the attacker's machine, then forward the live challenge-response to a target server (SMB, LDAP, AD CS web enrolment). The target sees a valid authentication from the victim. Defences: SMB signing, LDAP signing + channel binding (EPA), disable LLMNR/NBT-NS, restrict NTLM where Kerberos works, and AD CS hardening.
- **Downgrade:** where Kerberos fails (IP-address access, SPN missing), Windows falls back to NTLM — attackers engineer the fallback. NTLM where Kerberos is expected is itself a detection.

Microsoft's direction is NTLM deprecation in favour of Kerberos and modern protocols; audit modes (event 8004 in the NTLM operational log) exist to find remaining NTLM use before restricting it **(verify current timelines)**. The repo's detection: [Active Directory rule 12](../../rules/active-directory.md) (NTLM relay indicators).

> **SOC angle:** 4776 is where NTLM sprays and pass-the-hash land. Read the Status code (`0xC000006A` bad password, `0xC0000064` unknown user, `0xC0000234` locked out), the Workstation field (client-supplied — can be empty or forged), and the account pattern. A privileged account validating via NTLM from a workstation that normally uses Kerberos is a downgrade/relay hunt, not a logon to file away.

## 4. The AD authentication event map

**In one line:** six event IDs answer almost every domain authentication question — if the audit policy is on.

Prerequisite: Advanced Audit Policy on domain controllers — *Credential Validation*, *Kerberos Authentication Service*, *Kerberos Service Ticket Operations* (Success + Failure), and *Logon* on member servers. Without the subcategory, the event never exists.

| ID | Where | Means | Fields that carry signal | Hunt |
|---|---|---|---|---|
| 4624 | Target host | Successful logon | LogonType (2 interactive, 3 network, 10 RDP), IpAddress, AuthenticationPackageName (Kerberos/NTLM), WorkstationName | Success after failures; type 3 from unusual sources |
| 4625 | Target host | Failed logon | Status/SubStatus (`0xC000006A` bad password, `0xC0000064` no such user, `0xC0000234` locked), LogonType, IpAddress | Brute force; spray shape across hosts |
| 4740 | DC (PDC emulator) | Account locked out | Target account, caller computer | Spray/brute-force confirmation; stale-credential storms |
| 4768 | DC | TGT requested (AS) | PreAuthType (0 = none → roasting), TicketEncryptionType, Client Address, Result Code (`0x6` unknown user, `0x12` revoked/locked) | AS-REP roasting; enumeration; PKINIT cert fields |
| 4769 | DC | Service ticket requested (TGS) | ServiceName (SPN account), TicketEncryptionType (`0x17` RC4), Failure Code, Client Address | Kerberoasting; unusual service access |
| 4770 | DC | Service ticket renewed | Account, service, client address | Abnormal renewal/long-lived forged tickets |
| 4771 | DC | Kerberos pre-auth failed | Failure Code `0x18` (bad password), `0x12` (locked/disabled), Client Address | Kerberos spraying (many accounts, one source) |
| 4776 | DC (domain acct) / host (local) | NTLM credential validation | Status codes as 4625, Workstation (forgeable) | NTLM spray, pass-the-hash, downgrade |

**Logon types (4624/4625) the SOC actually uses:**

| Type | Name | Typical source | SOC note |
|---|---|---|---|
| 2 | Interactive | Console/keyboard | Admin at a server console |
| 3 | Network | SMB, WinRM, lateral movement | Most common; pass-the-hash/relay land here |
| 4 | Batch | Scheduled task | Persistence mechanism |
| 5 | Service | Service start | New service accounts |
| 7 | Unlock | Workstation unlock | Usually benign |
| 8 | NetworkCleartext | Basic-auth style logons | Password sent in cleartext to the host |
| 9 | NewCredentials | `runas /netonly` | Suspicious on workstations |
| 10 | RemoteInteractive | RDP | RDP from unusual sources |
| 11 | CachedInteractive | Offline laptop logon | Normal off-network |

Common 4625 SubStatus codes: `0xC000006A` wrong password · `0xC0000064` user does not exist · `0xC0000234` locked out · `0xC0000072` account disabled · `0xC0000071` password expired · `0xC0000133` clock skew too great. The generic Status `0xC000006D` means "read the SubStatus."

Reading rules that prevent classic mistakes:

- **4625 is logged on the targeted machine; domain sprays over Kerberos show as 4771 on DCs and over NTLM as 4776.** Collect all three or sprays hide in the gaps.
- **4769 without a following 4624** is ticket harvesting (roasting) or reconnaissance; **4624 (Kerberos) without a preceding 4769** is the silver-ticket shape. Join DC ticket events to host logons on user + service + time.
- **LogonType separates stories:** type 2 = at the keyboard, type 3 = network (SMB, WinRM), type 10 = RDP. A service account with type 2 logons is wrong by definition.
- **Clocks are a Kerberos dependency:** >5 min skew (default tolerance) fails authentication. Time-sync drift is both an outage cause and a forensic confounder — NTP discipline is detection infrastructure.

**Worked example — one spray, three logs.** 03:00–03:20: 4771 × 210 on DC01 (failure `0x18`, 140 distinct accounts, source 203.0.113.9 via VPN gateway), 4776 × 60 (NTLM fallback from the same source), then one 4768 success + 4624 type 10 (RDP) for `svc-backup` at 03:21. Verdict: password spraying (T1110.003) with one success — treat as compromise: disable `svc-backup`, revoke sessions, hunt the RDP session's actions, rotate the service password. Detections: AD rule 11 + Windows brute-force-then-success.

## 5. Kerberos vs NTLM vs modern (choosing)

| | Kerberos | NTLM | Modern (OIDC/passkeys, guides 04–05) |
|---|---|---|---|
| Password on wire | Never (pre-auth proof only) | Never (hash response) — but hash = credential | Never |
| Mutual authentication | Yes (service proves itself via ticket) | No | Yes (TLS + origin binding) |
| Relay resistance | Tickets bound to service | Weak without signing/EPA | Strong (origin/channel binding) |
| Delegation | Constrained delegation, S4U | None safe | OAuth scopes, token exchange |
| Works with | Domain-joined, SPN-resolvable | IP access, workgroups, legacy | Web/cloud, any device |
| SOC posture | Monitor tickets (4768/4769) | Restrict + audit (4776/8004) | Monitor tokens (guide 04) |

Migration direction: Kerberos everywhere in-domain (fix SPNs, AES-only, gMSA), NTLM audited then restricted, and cloud/web authentication on OIDC with phishing-resistant MFA. Every NTLM validation that remains should be explainable by name.

## Weakness → Attack → Successor (this guide's chain links)

| Mechanism | Weakness | Attack (verified example) | Successor fix | Residual weakness |
|---|---|---|---|---|
| NTLM | NT hash is a usable credential; live exchange relayable to other targets | Pass-the-hash (mainstream since 2007–08 toolkits); coercion + relay: PetitPotam (CVE-2021-36942, Jul 2021) forced a DC to authenticate and relayed it to AD CS for a DC certificate (Microsoft ADV210003; CISA KEV) | Kerberos default; SMB signing, LDAP signing + EPA; NTLM restriction | Kerberos tickets become the prize |
| Kerberos service tickets | Any user may request tickets; RC4 tickets crack offline | Kerberoasting (Tim Medin, DerbyCon Sep 2014) | AES-only encryption, gMSA/long random service passwords, 4769-RC4 detection | TGT forgery if `krbtgt` falls |
| Kerberos TGT (`krbtgt` key) | One key mints identity for anyone | Golden Ticket (Delpy & Duckwell, Black Hat Aug 2014; Mimikatz) — forged TGTs with arbitrary groups | `krbtgt` custody + double-reset discipline; ticket↔logon anomaly detection | Federation signing keys become the equivalent target (guide 04) |

## Key takeaways

- Kerberos: AS gets the TGT, TGS trades it for service tickets, AP presents the ticket. The service trusts the ticket because only the KDC could encrypt it — so key theft (service key → silver, `krbtgt` → golden) is ticket forgery.
- Kerberoasting and AS-REP roasting harvest crackable material; 4769-RC4 (`0x17`) and 4768-PreAuthType-0 are the tells. AES-only + gMSA + pre-auth everywhere closes them.
- NTLM's NT hash is a usable credential (pass-the-hash) and its live exchange can be relayed. Signing, channel binding, and NTLM restriction are the defences; 4776 is the log.
- Six events run domain auth monitoring: 4624/4625 (host), 4740 (lockout), 4768/4769/4771 (Kerberos), 4776 (NTLM) — with audit policy on, and DC tickets joined to host logons.
- Absence is evidence: 4624 without 4769 (silver), Kerberos logon without 4768 (golden), NTLM where Kerberos belongs (downgrade/relay).

## Things that change

- **NTLM deprecation.** Microsoft is progressively restricting NTLM defaults and shipping audit tooling toward elimination; exact defaults per Windows version move — check current Microsoft guidance before planning restrictions **(verify current)**.
- **Kerberos hardening defaults.** AES enforcement, RC4 disablement timelines, and PAC/signature requirements (e.g. KB5020805 lineage) change with updates; test ticket encryption types after patching **(verify current)**.
- **Certificate-mapping rules.** PKINIT strong-mapping enforcement affects smart-card logons (guide 02); weak mappings become failures on current builds **(verify current)**.
- **Audit recommendations.** Microsoft's Appendix L event-monitoring guidance is revised; re-validate subcategories and SACLs against the current version **(verify current)**.

## Interview angles

**Q1. "Walk me through Kerberos logon."** AS exchange: client proves password knowledge via pre-authentication (encrypted timestamp), KDC returns a TGT (encrypted under `krbtgt`, containing identity + PAC) and a session key. TGS exchange: client presents TGT + authenticator, KDC returns a service ticket encrypted under the service's key. AP exchange: client presents the ticket to the service, which decrypts it locally — no KDC call — and builds the access token from the PAC. Password used once, at the client; DC logs 4768 then 4769; service logs 4624.

**Q2. "Golden vs silver ticket?"** Golden: forged TGT signed with the stolen `krbtgt` key — any user, any groups, any service, domain-wide; remediation is double `krbtgt` reset plus full domain-compromise response. Silver: forged service ticket signed with one service account's key — one service only, and it never touches a DC, so detection is a 4624 on the service with no matching 4769. Golden is T1558.001, silver T1558.002.

**Q3. "Why is pass-the-hash possible with NTLM but not Kerberos?"** NTLM authentication is computed from the NT hash itself, so possessing the hash is possessing the credential. Kerberos pre-authentication also derives keys from the password (pass-the-key/overpass-the-hash exists for AES/RC4 keys), but the ticket system adds KDC-issued, time-bound artefacts and service-side validation; the practical difference is that NTLM accepts the raw hash in a relayable, reusable exchange from any host, with no ticket lifetime or KDC visibility beyond 4776.

**Q4. "You see 4769 events with encryption type 0x17. Action?"** Treat as probable Kerberoasting on an AES estate: identify requesting account and targeted SPNs, check whether tickets were used (join to 4624), rotate targeted service-account passwords (gMSA, long random), enforce AES-only, and hunt the requester's broader activity. RC4 service tickets for service accounts are crackable offline — assume targeted passwords are being cracked and act before the crack finishes.

## Further reading

Official sources only:

- IETF RFC 4120, *The Kerberos Network Authentication Service (V5)* — https://www.rfc-editor.org/rfc/rfc4120
- IETF RFC 4556, *PKINIT* — https://www.rfc-editor.org/rfc/rfc4556
- Microsoft Learn, *Kerberos authentication overview* — https://learn.microsoft.com/windows-server/security/kerberos/kerberos-authentication-overview
- Microsoft Learn, *Event 4768 / 4769 / 4771 / 4776* (Windows Security auditing) — https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4768
- Microsoft Learn, *Appendix L: Events to monitor* — https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-l--events-to-monitor
- Microsoft, *MS-NLMP (NTLM)* — https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/
- MITRE ATT&CK, *T1558 Steal or Forge Kerberos Tickets* — https://attack.mitre.org/techniques/T1558/
