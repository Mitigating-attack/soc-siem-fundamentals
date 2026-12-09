# SOC Playbook: Encryption Attacks and Encrypted-Traffic Defence

> Part of the SOC & SIEM Fundamentals series, in the Encryption section. Attackers use encryption three ways: hide inside it (C2 over TLS), break around it (key theft, oracles, downgrades), and weaponise it (ransomware). This playbook turns every residual weakness in guides 00–05 into telemetry, detections, and triage steps mapped to this repo's rule packs.
>
> **Last verified: 2026-12.** Detections are vendor-neutral detection ideas; map field names to your SIEM. Rule-pack links point to this repo's packs; thresholds must be baselined locally.

**In one line:** you cannot decrypt your way to visibility — you detect around encryption: metadata, fingerprints, key-use telemetry, certificate signals, and endpoint behaviour, while treating every key event as a potential incident.

## What you'll learn

- The telemetry map for encryption: TLS/network, PKI, KMS/HSM, endpoint, and database sources.
- Detections per abuse pattern, mapped to this repo's rule packs.
- TLS inspection trade-offs: where decryption helps, where it breaks (pinning, ECH, privacy), and the alternatives.
- Ransomware encryption abuse: pre-encryption behaviours, key handling by malware, and recovery posture.
- A triage runbook for "key possibly exposed" and a hardening scorecard.

## 1. Telemetry map: what to collect before you need it

**In one line:** encryption incidents are scoped from metadata and key-use logs — collect them centrally, retain them long enough, and alert on their absence.

| Source | Fields that matter | Answers |
|---|---|---|
| TLS/network (Zeek `ssl.log`, Suricata TLS, flow) | SNI, ALPN, version, suite, JA3/JA4, cert fingerprint/issuer/validity, bytes/timing | Legacy crypto census, C2 fingerprinting, beaconing, exfiltration volume |
| PKI (CA audit, CT monitoring) | Issuance (template, requester, SANs), revocation, expiry inventory | Rogue certs, AD CS abuse, expiry outages |
| KMS/HSM audit | Key ID, operation (Decrypt/GenerateDataKey/Sign), principal, source, success/failure | Key theft/use abuse, oracle probing, shredding events |
| Endpoint (EDR) | Process→connection mapping, crypto API use, mass file rename/entropy, shadow-copy deletion | Ransomware pre-encryption, malware TLS stacks |
| Database/app | TDE status, field-decrypt calls, detokenisation, export events | App-layer decryption abuse, bulk exfiltration |
| Identity | Cert-based logons, mTLS client certs, VPN tunnel auth | Stolen client certs/keys in use |

**Retention guidance:** KMS/PKI audit ≥1 year (key incidents surface late); TLS metadata ≥90 days hot. **Clock discipline** matters: certificate validity, OCSP, and token windows all assume synchronised time — NTP anomalies are encryption telemetry too.

## 2. Detections per abuse pattern

**In one line:** each residual from guides 01–05 becomes a detection — downgrade attempts, oracle probing, nonce/key misuse signals, certificate anomalies, and bulk decryption.

| Abuse pattern | Detection idea | Repo rule pack |
|---|---|---|
| TLS downgrade / legacy crypto | TLS <1.2 or non-AEAD suites from any asset; SSLv2/v3 probes; fallback SCSV anomalies | [Firewall & Network](../../rules/firewall-network.md) |
| Padding-oracle / Bleichenbacher probing | Bursts of TLS handshake failures / decryption errors from one source; repeated malformed ClientKeyExchange | [WAF](../../rules/waf-web-application.md), [Firewall & Network](../../rules/firewall-network.md) |
| C2 over TLS | Rare JA4 + rare SNI/ASN, periodic beaconing (low jitter), long-lived low-byte flows, cert anomalies (self-signed, mismatched SAN, fresh domain) | [Firewall & Network](../../rules/firewall-network.md) |
| Certificate abuse | CT log issuance for your domains you didn't request; AD CS issuance to DCs/computers (4887), ESC-pattern templates | [Active Directory](../../rules/active-directory.md) |
| Key-use abuse (KMS oracle) | Decrypt-call spikes, new principal decrypting, decrypts outside app baseline, cross-region key use | [Azure](../../rules/azure.md) / cloud audit (map locally) |
| Bulk decryption / exfiltration prep | Detokenisation spikes, TDE disable events, backup-key export attempts, mass field-decrypts | [EDR & Ransomware](../../rules/edr-ransomware.md), [Windows](../../rules/windows.md) |
| Ransomware encryption | Shadow-copy deletion (vssadmin/bcdedit), mass rename + entropy jump, crypto-API bursts, ransom-note drops | [EDR & Ransomware](../../rules/edr-ransomware.md) |
| Weak-key / RNG failure | Weak-key blacklists (Debian-style), duplicate SSH/TLS host keys across assets, low-entropy cert keys (factorable RSA via shared primes) | [Linux](../../rules/linux.md), [Windows](../../rules/windows.md) |
| VPN abuse | Tunnel auth failures → success from new ASN, impossible-travel tunnels, legacy IKEv1/PSK use | [Firewall & Network](../../rules/firewall-network.md), [Entra ID](../../rules/entra-id.md) |

**Tuning notes:** baseline per-asset TLS fingerprints before alerting on rarity; handshake-failure detections need server-side error telemetry (client-only views miss oracles); KMS detections are high-fidelity — page on them. Every detection above maps to a chain residual: downgrade (04 §6), oracles (01/02 §6), RNG (04 §6), key custody (04 §6), WEP-era wireless (05 §6 — alert on WEP/WPA-TKIP SSIDs in wireless surveys).

## 3. Encrypted-traffic visibility and TLS inspection trade-offs

**In one line:** TLS inspection (MITM decryption at a proxy) buys content visibility at the cost of breakage, privacy, and a new high-value key target — deploy it selectively, and build detections that survive without it.

| Approach | Gains | Costs / breaks |
|---|---|---|
| Full TLS inspection (enterprise CA on endpoints) | DLP, malware payload inspection, URL categorisation | Breaks pinning/ECH apps; privacy/legal exposure; inspection keys = crown jewels; performance; attacker learns to mimic inspected stacks |
| Selective inspection (categories, unmanaged devices) | Most gains, fewer breaks | Policy complexity; bypass categories become attacker channels |
| No inspection: metadata + endpoint | ECH-proof; privacy-preserving; EDR sees plaintext at endpoint | No network payload view; relies on endpoint coverage |

**Decision guidance:** inspect where you own endpoints and law/policy allow (managed fleet, regulated DLP), bypass finance/health/pinned apps by category, and never let inspection become the only control: EDR process telemetry, DNS governance (DoH policy), JA4/flow analytics, and KMS/PKI auditing work with or without decryption. Protect inspection CA keys like root keys (HSM, dual control) — an inspection-CA compromise is a universal MITM. ECH progressively removes SNI; plan category policy around IP/ASN + endpoint signals **(verify current)** ECH deployment.

**Worked stance (Meridian Pay):** managed laptops: selective inspection (malware/DLP categories; bypass banking/health/pinned). Servers: no inspection (mTLS + EDR + flow). SOC detections in §2 run inspection-independent; inspection adds payload confirmation for triage, not primary detection.

## 4. Ransomware encryption abuse

**In one line:** ransomware is encryption as a weapon — hybrid encryption (attacker DEK per file, wrapped to attacker public key) with keys you cannot recover; defence is pre-encryption detection, segmented backups, and key hygiene, never payment-dependent recovery.

**Mechanics defenders must know:** modern families generate per-file/per-host symmetric keys (AES/ChaCha), wrap them with an attacker RSA/ECC public key, delete shadow copies, and exfiltrate before encrypting (double extortion). Intermittent/partial encryption (encrypting file portions) speeds impact and evades entropy heuristics. Because wrapping uses the attacker's private key, decryption without the key is infeasible — brute force is not a recovery plan (guide 01 §6 arithmetic).

**Detection windows (pre-encryption is the win):** discovery (share enumeration), defence impairment (shadow-copy deletion, AV tampering, backup-agent kills), staging (archiving, exfiltration flows), then encryption (mass file modification, entropy spikes, rename patterns, ransom notes). Repo pack: [EDR & Ransomware](../../rules/edr-ransomware.md). **Recovery posture:** immutable/offline backups with separate backup KEKs (guide 05 §1), tested restores, segmented backup networks, and crypto-shredding discipline for retired media. Key-management tie-in: ransomware actors target backup consoles and KMS access to destroy recovery — alert on backup-key operations (§2).

## 5. Triage runbook: "a key may be exposed"

**In one line:** scope by key type and forward secrecy first — what the key decrypts, what was recorded, what must rotate — then hunt for use, not just exposure.

**Worked triage — TLS private key found in a public repo (Meridian Pay, 02:14 alert):**

1. **Identify:** which key/cert (fingerprint, SANs, validity, issuer)? Confirm private key (not just cert — guide 03 §5). Start clock: exposure window = commit time → revocation.
2. **Forward-secrecy check:** TLS 1.3/ECDHE-only? Recorded traffic stays protected; risk = active MITM/impersonation during window. Static RSA anywhere? Assume recorded sessions decryptable; expand scope.
3. **Contain:** revoke certificate (OCSP/CRL), rotate key+cert everywhere the key was deployed (inventory, guide 04 §3), invalidate sessions/tickets issued under it.
4. **Hunt:** CT logs for certs you didn't issue; TLS telemetry for MITM indicators (cert fingerprint changes for your domains, JA4/ASN anomalies); KMS/HSM logs for export/sign anomalies; IdP logs for cert-based logons.
5. **Eradicate/verify:** purge key from repos/history (assume copied), reissue from HSM/KMS generation, verify new fingerprint in CT + scanners, close with lessons (secret-scanning, pre-commit hooks, short-lived certs).

**Variants:** DEK/KEK exposure → rotate KEK, re-wrap DEKs, assess data scope by key ID in audit logs; signing-key exposure → revoke, timestamp-check signatures in window, re-sign; backup-key exposure → treat backups as plaintext-equivalent, rotate + re-encrypt. In all variants: **rotate first, investigate second** — investigation with a live compromised key extends the window.

## 6. Chain link: every residual becomes a detection

**Weakness:** successors leave residuals — nonce discipline (01), OAEP implementation care (02), hash-transition stragglers (03), legacy TLS + silent entropy failure + KMS-plane value (04), WPA2-PSK/KRACK patching + HNDL (05).

**Attack:** attackers live in residuals: downgrade probes, oracle probing, C2 in TLS, KMS-oracle abuse, ransomware's legitimate-crypto abuse.

**Successor:** this playbook — metadata/fingerprint analytics, key-use auditing, selective inspection, pre-encryption ransomware detection, rotate-first triage.

**Residual:** encrypted everything + ECH + E2E messaging shrink network visibility permanently; endpoint + identity + key-use telemetry must carry detection. That is the honest end-state: *detection is the last link in the encryption chain too.*

## Hardening scorecard (audit-ready)

| # | Control | Target |
|---|---|---|
| 1 | TLS versions/suites | 1.3 preferred; 1.2 ECDHE+AEAD only; <1.2 disabled |
| 2 | AEAD everywhere | No ECB; CBC only encrypt-then-MAC with migration date |
| 3 | Nonce discipline | Library-managed or counter nonces; GCM key rotation before 2^32 msgs |
| 4 | Password storage | Argon2id/bcrypt, unique salts, pepper in HSM |
| 5 | Hashes/signatures | SHA-256+; MD5/SHA-1 signature uses eliminated |
| 6 | Key custody | KMS/HSM envelope encryption; no keys in code/config/DB beside data |
| 7 | Lifecycle | Inventory + owners + rotation schedule + tested crypto-shredding |
| 8 | PKI | CT monitoring, OCSP stapling, short-lived certs, AD CS template audit |
| 9 | Data states | XTS/TDE + field AEAD for sensitive fields; tokenisation where fit |
| 10 | Wireless/VPN | WPA3 (or WPA2-AES + 802.1X); IKEv2/WireGuard, legacy modes off |
| 11 | PQC readiness | Hybrid X25519MLKEM768 on external TLS/VPN; HNDL inventory |
| 12 | Detection | §2 detections baselined; KMS/PKI audit paging; ransomware pre-encryption rules tested |

## Interview angles

- "Traffic is TLS 1.3 + ECH. How do you detect C2?" — Flow/beacon analytics, JA4, ASN/domain rarity, EDR process mapping, DNS governance — content inspection is not the only visibility.
- "TLS key leaked; what do you do first?" — Revoke + rotate (contain), forward-secrecy scoping, hunt MITM/use in window, verify via CT/scanners.
- "Why can't we just decrypt ransomware files?" — Per-file keys wrapped to attacker private key; recovery = backups/keys from the attacker, not cryptanalysis.

## Key takeaways

- Detect around encryption: metadata, JA4, flows, certificates, KMS/PKI audit, endpoint behaviour. Key-use logs are Tier-1 telemetry.
- TLS inspection is a selective tool with real costs (pinning/ECH breakage, privacy, crown-jewel keys) — never the only control.
- Ransomware abuses legitimate hybrid encryption; win pre-encryption (impairment/staging detections) and with immutable, separately-keyed backups.
- Key-exposure triage: identify → forward-secrecy scope → revoke/rotate → hunt use → verify. Rotate first.
- Every chain residual in guides 00–05 maps to a detection in §2. Detection is the last link.

## Deep dive: hunting encryption abuse with numbers

**In one line:** three quantitative hunts catch most encryption abuse early — TLS census drift, KMS decrypt baselines, and beaconing periodicity — each baselined per asset class, never on global averages.

**Hunt 1 — TLS census drift (weekly):** enumerate (asset, TLS version, suite, JA4, cert issuer/validity) from passive telemetry; diff against last week. Alert: new legacy suite, new self-signed issuer, cert validity <14 days without renewal ticket, PQ-hybrid share dropping (downgrade or middlebox change). Output is a count with owners: "3 assets negotiated TLS 1.0 this week (was 0)" beats any narrative.

**Hunt 2 — KMS decrypt baseline (daily):** per (principal, key ID): decrypt count, distinct source IPs, failure rate. Alert: >3σ volume, first-seen principal-key pair, failure bursts (oracle probing or misconfiguration), decrypts from backup/restore windows outside change records. KMS logs are low-volume, high-fidelity — the cheapest paging detection in this playbook.

**Hunt 3 — Beaconing periodicity (continuous):** per (src, dst, JA4): inter-arrival regularity (low coefficient of variation over ≥20 connections), byte-count symmetry, off-hours persistence. TLS C2 hides content, not rhythm. Combine with domain age/rarity and EDR process attribution before paging — CDN health checks beacon too; allowlist by process+destination, not by destination alone.

**Metrics to report monthly (numbers first):** % external TLS 1.3, % PQ-hybrid handshakes, legacy-suite asset count, certs expiring <30 days, KMS decrypt anomalies paged/closed, ransomware pre-encryption detections (impairment-stage) vs encryption-stage. Trend lines, not snapshots — encryption posture is a migration programme (guide 04 §5), and the SOC owns its measurement.
