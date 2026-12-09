# Thales Products Section: Design Spec (CipherTrust Manager + Luna HSM)

> Written 2026-12-09
> Scope: a new guide section, `guides/thales/`, that teaches key management and hardware security modules (HSMs). It starts from cryptography fundamentals and works up to Thales CipherTrust Manager (CTM) and the Luna HSM family: concepts, use cases, implementation, SIEM monitoring and interview prep. Two slide decks come with it (decks 08 and 09 in the presentation series).
> Audience: the repo's audience. That means SOC analysts, security engineers, and people preparing for SOC/security-engineering interviews. Most readers have never touched an HSM.
>
> **The one rule that overrides everything below:** a Thales product claim (model, version, limit, default, licence, log format, CLI command, field name) goes into a guide only after someone has checked it against an official Thales source (thalesdocs.com, cpl.thalesgroup.com, the Thales data-sheet library, or the NIST CMVP certificate record) and recorded it in the §7 accuracy register with its URL. If the claim can't be verified, write it generically ("the HSM's audit log") or cut it. Never invent a spec.
>
> **Status of research:** this design was written **without live web access**. Every Thales-specific statement in this file is **UNVERIFIED** and is a lead to check, not a fact to copy. The §7 register lists each one with the page to check it against. Step 0 of the build (§6) is the research pass.

---

## 0. Why this section exists, and what it is not

**Why:** SOC teams increasingly own the monitoring of key-management infrastructure. That means alerts on HSM login failures, key exports and policy changes, plus incident questions like "was the TLS key exposed?" or "can we still decrypt the backups?". Interviewers for security-engineering roles ask about HSMs, BYOK and TDE often. Few free resources explain these from first principles.

**What it is:**
- A **fundamentals-first** course: you can't understand an HSM without understanding keys, and you can't understand CTM without understanding the key lifecycle.
- **Vendor-specific where it helps** (Thales CTM and Luna are the worked products) and **vendor-neutral where it matters** (crypto, PKCS#11, KMIP and FIPS 140-3 are standards, not Thales features).
- **SOC-angled throughout:** each guide answers "what would I monitor, and what does the alert look like?"

**What it is not:**
- Not a replacement for Thales documentation or training. We link to the official docs for every procedure.
- Not a product endorsement or comparison. "Describe, don't rank" (house rule) applies. Other vendors appear only where a sentence needs it (e.g. "cloud KMS services such as AWS KMS or Azure Key Vault"), never in rankings.
- Not a CLI reference. We show command *shapes* only where verified, and always label the version.
- Not an attack guide. Key-theft techniques appear only as detection targets.

**Style constraints (house rules):**
- Neutral wording; no AI tool names anywhere in repo content.
- No personal names or emails in content or file metadata.
- Documentation IPs (RFC 5737) and `.example` domains only.
- "Last verified: YYYY-MM" header and a **Things that change** section in every guide, as in the SIEM Platforms guides.

---

## 1. Section architecture

```
guides/thales/
├── DESIGN.md                             ← this file (not linked from the learning path)
├── README.md                             ← section index, learning path, glossary, Rosetta table
├── 00-cryptography-foundations.md        ← the "fundamentals first" layer (vendor-neutral)
├── 01-hsm-fundamentals.md                ← what an HSM is; Luna family positioning
├── 02-ciphertrust-manager.md             ← CTM architecture, concepts, connectors
├── 03-use-cases.md                       ← 9 use cases, each: problem → pattern → Thales fit → SOC angle
├── 04-implementation.md                  ← deploy, HA, backup, migration, monitoring + SIEM detections
└── 05-troubleshooting-and-interview.md   ← failure modes, runbooks, interview Q&A bank
```

Numbering matches the series convention (`00-` = foundations, as in `siem-platforms/00-common-concepts.md`). File names are lowercase and hyphenated, with no product version in the name, so links don't rot.

### 1.1 README.md (section index), ~1,200–1,500 words

| Block | Content |
|---|---|
| Intro blockquote | "Part N of the SOC & SIEM Fundamentals series" (N decided at build: next free part number after the SIEM Platforms guides; check `start-here.md`). One-paragraph promise. **Last verified** line. |
| Who this is for | 3 personas: L1/L2 analyst (monitoring), security engineer (deploying), interviewee (concepts + stories). Each gets a reading route. |
| Learning path | Table: guide → "you'll be able to…" → time to read → prerequisite. Ladder: 00 → 01 → 02 → 03 → 04 → 05. Fast route for interviewees: 00 §key ideas → 01 → 03 → 05. |
| Rosetta table | "Same idea, different names": key manager / KMS / EKM; HSM partition / slot / token; Crypto Officer / key custodian; KEK / wrapping key / master key; BYOK / HYOK / HYOK-EKM. Neutral first column, Thales term in the second, cloud-KMS term in the third (cloud terms marked †). |
| Product map | One table, Thales portfolio as **families** (not SKUs): CipherTrust Manager (key manager), CipherTrust connectors (CTE, CCKM, application/database/tokenization), Luna HSMs (network/PCIe/USB-backup/cloud), payment HSM (payShield), with one-line roles. Every row is †. |
| Glossary | ~40 terms, one line each, linked to the guide section that teaches them. |
| Cross-links | SIEM Platforms section, `06-syslog.md`, `05-log-sources-and-integration.md`, `RULES_INDEX.md`, `rules/azure.md` (SOC-AZ-002 Key Vault, the cloud cousin of our HSM detections). |
| Presentations | Links to decks 08 and 09. |

### 1.2 Per-guide outlines

Every guide uses the same **pedagogical frame** (§2): *In one line* → *What you'll learn* → sections → *Key takeaways* → *Things that change* → *Interview angles* → *Further reading (official)*.

The **running example** across all six guides is a fictional mid-size payments company, **Meridian Pay** (`meridianpay.example`). It has:
- an Oracle and a SQL Server database holding cardholder data (TDE use case)
- a customer-facing web tier with TLS (`www.meridianpay.example`, 203.0.113.20)
- an internal PKI with an offline root CA
- a mobile app it code-signs
- workloads in one public cloud (BYOK use case)
- a nightly backup to `SRV-BACKUP01` (10.0.5.23)
- a card-issuing team that needs PIN processing (payment-HSM use case)

The company is introduced in 00 and gains one piece of infrastructure per guide. By 04 the reader has "built" its whole key-management estate. Using `SRV-BACKUP01` deliberately links to the repo's canonical **Night Shift** incident (§5 of guide 04).

---

#### 00-cryptography-foundations.md: target 4,500–5,000 words (the longest; it carries the section)

**In one line:** cryptography is the maths of keeping secrets and proving identity. In practice, every hard problem in it is a *key-management* problem.

| § | Section | Teaches (concept by concept) | Running example | Callouts |
|---|---|---|---|---|
| 1 | Why a SOC analyst needs crypto | Confidentiality / integrity / authenticity / non-repudiation; "the algorithm is public, the key is the secret" (Kerckhoffs) | Meridian Pay's card database | — |
| 2 | Symmetric encryption | One shared key; AES (128/256); block vs stream; modes in plain English (why ECB is bad, why GCM is common: AEAD); the key-distribution problem | Encrypting the DB file | Interview: "AES-128 vs AES-256?" |
| 3 | Asymmetric encryption | Key pairs; RSA and ECC at a conceptual level; why asymmetric is slow and is used to move symmetric keys (hybrid encryption) | Sending a key to the backup site | — |
| 4 | Hashing | Fixed-size fingerprint; pre-image/collision resistance; SHA-2/SHA-3; MD5/SHA-1 retired; hash ≠ encryption; salts/KDFs for passwords (bcrypt/scrypt/Argon2/PBKDF2 named only) | File integrity of backups | SOC angle: hashes in IOCs |
| 5 | MACs and digital signatures | HMAC (shared key) vs signature (private key signs, public key verifies); what signing really proves | Code-signing the mobile app | — |
| 6 | Certificates & PKI | X.509 fields; CA hierarchy (offline root → issuing CA → leaf); chain of trust; CRL/OCSP; why the root key is the crown jewel | Meridian's internal PKI | Interview: "What happens if the root CA key leaks?" |
| 7 | TLS in one handshake | Walk through TLS 1.3 at concept level: key exchange (ECDHE), server cert, signature over the handshake, session keys; forward secrecy; **where the private key is used** (only to sign → this is what an HSM protects) | `www.meridianpay.example` | SOC angle: expired/mismatched cert alerts |
| 8 | Randomness & entropy | Why weak RNG breaks everything; DRBGs; hardware entropy sources | Key generation | — |
| 9 | Key hierarchy & envelope encryption | DEK → KEK → master/root key; why wrapping lets you rotate cheaply; "keys protecting keys" diagram (text table) | DB TDE master key | **Core concept for 01–03; give it room** |
| 10 | The key lifecycle | Generate → register/distribute → use → rotate → suspend/revoke → archive → destroy; key states (NIST SP 800-57 terminology: pre-activation, active, suspended, deactivated, compromised, destroyed); cryptoperiods; separation of duties; split knowledge / dual control (M-of-N) | A year in the life of one key | SOC angle: each transition is an auditable event |
| 11 | Standards you'll hear | FIPS 140-3 (the four security levels in plain English; Level 3 = identity-based auth + tamper response), FIPS 140-2 → 140-3 transition (†date), Common Criteria, PCI DSS / PCI PIN, NIST SP 800-57, PKCS#11, KMIP, post-quantum (FIPS 203/204/205 named; ML-KEM/ML-DSA) | — | Interview: "What does FIPS 140-3 Level 3 mean?" |
| 12 | Key takeaways / Things that change / Interview angles | — | — | — |

Accuracy note: everything in 00 is standards-based. Cite NIST (FIPS 197, 180-4, 186-5, 140-3, SP 800-57 Pt 1, SP 800-90A, FIPS 203/204/205), RFC 8446 (TLS 1.3) and RFC 5280 (X.509). No Thales claims in 00 except the closing "where Thales fits" paragraph.

---

#### 01-hsm-fundamentals.md: target 4,000–4,500 words

**In one line:** an HSM is a tamper-resistant computer whose only job is to generate, hold and use keys, so that the keys never exist in plaintext anywhere else.

| § | Section | Teaches | Callouts |
|---|---|---|---|
| 1 | The problem HSMs solve | Keys in files/memory can be copied (memory scraping, backups, admins); "use, don't hold" model | Running example: the TLS key sitting in a `.pem` on the web server |
| 2 | What makes it "hardware security" | Tamper evidence vs resistance vs response (zeroization); secure boundary; certified RNG; FIPS 140-3 Level 3 as the common target | Interview: "Why not just encrypt the key file?" |
| 3 | How applications talk to an HSM | PKCS#11 (sessions, slots/tokens, object handles, mechanisms), plus JCA/JCE, Microsoft CNG/KSP, OpenSSL provider; "the key handle leaves the HSM, the key doesn't" | Text sequence diagram: app → library → network → HSM → result |
| 4 | Roles and authentication | Security Officer vs Crypto Officer vs Crypto User vs Auditor (generic first, Luna names second †); password vs multi-factor/quorum (M-of-N) auth; separation of duties | SOC angle: which role's login failures matter most |
| 5 | Partitions / multi-tenancy | Logical HSMs; per-partition policies; why one app per partition | — |
| 6 | Key export, wrapping, cloning, backup | Non-extractable keys; wrap-to-export under policy; HSM-to-HSM cloning for HA/backup; backup HSMs; **policy settings that allow export are high-value monitoring targets** | SOC angle → detection D2 (§4) |
| 7 | High availability | HA groups (client-side load balancing/failover across HSMs with cloned partitions †); what HA does *not* give you (it's not a backup) | — |
| 8 | Form factors | Network-attached appliance, PCIe card, USB/backup device, cloud HSM service; general-purpose vs payment HSM (payment HSMs speak a host command set, not PKCS#11 †) | — |
| 9 | The Thales Luna family (positioning only) | Luna Network HSM 7, Luna PCIe HSM 7, Luna Backup HSM, Luna Cloud HSM (Data Protection on Demand) †; password vs multi-factor (PED) authentication variants †; payShield as the payment line †. **Every model name, certification level and firmware version comes from §7.** | Big caution badge |
| 10 | Audit on an HSM | Tamper-evident audit log (signed/chained †), auditor-only access, appliance syslog vs secure audit log (two different streams †) | Feeds 04 §monitoring |
| 11 | Key takeaways / Things that change / Interview angles | | |

---

#### 02-ciphertrust-manager.md: target 4,500–5,000 words

**In one line:** CipherTrust Manager is the central control plane that creates, stores, policies and audits keys for many systems (databases, file servers, clouds, apps). It anchors its own root of trust in hardware.

| § | Section | Teaches | Callouts |
|---|---|---|---|
| 1 | Key manager vs HSM | The key-manager tier (policy, lifecycle, inventory, many clients) vs the HSM tier (root of trust, crypto operations); they're complementary. Text "stack" table: apps → connectors → CTM → HSM root of trust | Interview: "Do I need both?" |
| 2 | Lineage, briefly | CTM as successor platform to SafeNet KeySecure and Vormetric DSM † (relevant because many estates still run them, and migration is a real interview topic) | † |
| 3 | Architecture | Appliance node; cluster of nodes; interfaces (web UI, REST API, CLI `ksctl` †, KMIP, NAE-XML †); internal root of trust vs external HSM root of trust (Luna / Luna Cloud HSM / others †) | Text architecture table + mermaid (house style) |
| 4 | Form factors | Physical appliances, virtual appliance, cloud marketplace images, free Community Edition †. **Model names (e.g. k170v/k470/k570) only from §7.** | Lab note: Community Edition is the home-lab path if still offered † |
| 5 | Core objects | Keys (symmetric/asymmetric, versions), certificates, secrets/opaque objects; key attributes (usage mask, exportability, owner, state); key versions and rotation | Running example: the Oracle TDE master key as a CTM key |
| 6 | Identity, domains, access | Users/groups, domains and sub-domains (multi-tenancy) †, admin roles vs key users, client registration (registration tokens †), external auth (LDAP/AD, OIDC †) | SOC angle: domain admin changes = D3 |
| 7 | Policies | Key policies (who can use which key for what), access policies (CTE), rotation schedules, quorum/approval for sensitive ops † | — |
| 8 | KMIP | What KMIP is (OASIS standard); operations (Create, Get, Locate, Activate, Revoke, Destroy); typical KMIP clients (storage arrays, VMware encryption, DBs, tape) †; mutual TLS client auth | Interview: "PKCS#11 vs KMIP?" (the comparison table lives here) |
| 9 | Connectors (the product map) | One sub-section each, same 4-line template (what it protects · how it hooks in · key held where · what it logs): **CipherTrust Transparent Encryption** (file/volume agent + access policies + Live Data Transformation †); **CipherTrust Cloud Key Manager** (BYOK/HYOK for cloud KMSs and SaaS †); **database/TDE** (Key Agent / EKM providers for SQL Server and Oracle †); **application data protection & tokenization** †; **secrets management** †; **data discovery & classification** † | Every connector name is † |
| 10 | Clustering, HA, backup | Active-active cluster replication †; backups and backup-key handling (lose the backup key, lose the backup †); quorum loss behaviour † | Feeds 04 |
| 11 | Logging | Record types (audit, server, client records †); forwarding to syslog / other log forwarders †, transport and format options † | Feeds 04 §monitoring |
| 12 | Licensing (mechanics only, never prices) | Platform vs per-connector/per-client licensing †; trial/Community limits †. Mark **(verify current)** on every line | House rule: no prices |
| 13 | Key takeaways / Things that change / Interview angles | | |

---

#### 03-use-cases.md: target 4,500–5,000 words

**In one line:** nine everyday problems and how a key manager plus HSM solves each, with what the SOC should watch.

Each use case uses an **identical 6-part card** so that readers (and slides) can compare them:
1. **The problem** (Meridian Pay story, 2–3 sentences)
2. **The pattern** (vendor-neutral architecture, text table/mermaid)
3. **Where the keys live** (DEK / KEK / root: which tier holds what)
4. **How Thales fits** (connector + HSM/CTM role, †)
5. **SOC angle** (what to monitor; which detection D1–D3 or which existing rule applies)
6. **Pitfalls** (the 2–3 ways it goes wrong)

| # | Use case | Pattern core | SOC angle highlight |
|---|---|---|---|
| UC1 | Database TDE key management (Oracle, SQL Server) | TDE DEK in DB, master key external (PKCS#11 / EKM to CTM or HSM) | Master-key access by an unexpected DB host; key-unavailable = outage |
| UC2 | TLS private-key protection | Web/LB uses HSM-resident key via PKCS#11/OpenSSL provider | Signing-volume anomalies; key-object creation outside change windows |
| UC3 | Code signing | Signing key in HSM, quorum/approval to sign, timestamping | Signing outside the pipeline identity = possible supply-chain abuse |
| UC4 | PKI root & issuing CA protection | Offline root in HSM with M-of-N; issuing CA online in network HSM | Any root-partition activity outside a ceremony is critical |
| UC5 | Cloud BYOK / HYOK | BYOK: you generate in HSM/CTM and import; HYOK/external key: the cloud calls out to your key (†per provider) | Cloud KMS key-import/disable events + CTM side; tie to `rules/azure.md` SOC-AZ-002 |
| UC6 | File/volume encryption with access policy (CTE-style) | Agent encrypts below the app; policy decides which process/user sees cleartext | Policy-denied access spikes = ransomware/insider signal |
| UC7 | Secrets management | Central secret store vs hard-coded credentials | Bulk secret reads by one identity |
| UC8 | Payments (PIN, card issuance, key ceremonies) | Payment HSM + key blocks (TR-31 named) + dual control | Ceremony logging; PCI PIN evidence |
| UC9 | Backup encryption | Backup software via KMIP to CTM; keys outlive backups | **Night Shift tie-in:** backups on `SRV-BACKUP01` stay recoverable because keys aren't on the host |

Closing section: **choosing the pattern**, a decision table (data at rest in DB? → UC1; need to prove identity? → UC2/3/4; in cloud? → UC5…). Plus "use cases we deliberately skipped" (e.g. Kubernetes secrets encryption providers, PQC migration) with a sentence each on why. They're candidates for v2.

---

#### 04-implementation.md: target 4,500–5,000 words

**In one line:** how a key-management estate is deployed, kept alive, and watched, and how its logs become SOC detections.

| § | Section | Teaches |
|---|---|---|
| 1 | Phase 0 decisions | Physical vs virtual vs cloud vs service; root-of-trust choice; FIPS level required by which regulation; who are the SO / Crypto Officer / Auditor (separation of duties *before* install); naming conventions for keys/partitions |
| 2 | Reference architecture for Meridian Pay | Two CTM nodes clustered across two sites, two network HSMs in an HA group, one backup HSM offline; text table of every component and what it holds; mermaid |
| 3 | Deployment phases | Phase 0–4 over ~8 weeks (house roadmap shape): 0 decisions → 1 HSM init + partitions + ceremony → 2 CTM cluster + HSM root of trust + auth integration → 3 first connector (UC1 TDE) in shadow → 4 monitoring, DR test, go-live. Each phase has exit criteria |
| 4 | Key ceremonies | What a ceremony is, roles, script, witnesses, evidence pack; a **generic** ceremony checklist (no vendor commands) |
| 5 | HA, backup, restore, DR | HA ≠ backup; backup HSM/cloning; CTM backup + backup key; **DR test as a quarterly control**; "restore drill or it didn't happen" |
| 6 | Migration | From legacy key managers (KeySecure / Vormetric DSM †) or from software keystores; dual-run; re-key vs re-wrap; rollback plan |
| 7 | Upgrades & change management | Generic upgrade discipline: read release notes, check connector/client compatibility matrix †, snapshot/backup first, one cluster node at a time, verify replication, roll back criteria. Permission pitfalls *generically*: service accounts losing key-use rights after upgrade or policy migration; expired client certificates; clock skew breaking mTLS |
| 8 | **Monitoring & SIEM integration** | (a) Log sources: CTM records, HSM appliance syslog, HSM secure audit log, connector/client logs, cloud KMS logs. (b) Transport: syslog over TCP+TLS, with a pointer to `06-syslog.md`; buffer sizing via the common-concepts formula. (c) Parsing/normalization: field mapping table (actor, source IP, object/key ID, operation, result, domain/partition) with a pointer to `03-parsing.md` and `04-normalization.md`. Field names in the table are **placeholders** until verified samples exist (§7). (d) Silence monitoring: an HSM that stops logging is a blind spot (pattern of SOC-FW-012). (e) **Detections D1–D3** (§4 below). (f) Per-SIEM notes: one paragraph each for Google SecOps / QRadar / FortiSIEM / Wazuh on *how* you'd onboard (parser/DSM/device type/decoder, whether a built-in parser exists †), linking to the platform guide. Splunk: via Sigma conversion (`sigma/README.md`), since the repo has no Splunk guide |
| 9 | **Night Shift epilogue: the key-management view** | Uses canonical Night Shift values only (section README). The attacker deleted shadow copies on `SRV-BACKUP01` (02:17). The question the incident commander asks the key team: "are backup encryption keys on that host?" Answer pattern: keys in CTM via KMIP, so (1) revoke/suspend the host's client registration, (2) confirm no key-export events in the window, (3) restore from off-host backups with keys intact. **No new times or IPs.** |
| 10 | Key takeaways / Things that change / Interview angles | |

---

#### 05-troubleshooting-and-interview.md: target 3,500–4,500 words

**In one line:** the dozen ways key management breaks, how to tell them apart, and how to talk about all of it in an interview.

Part A, **failure modes** (generic first, product note second †). Format: symptom → likely causes (ordered) → how to confirm → fix → SOC signal.

| # | Failure mode |
|---|---|
| F1 | Application can't reach the HSM / key manager (network, TLS, client cert expiry, NTP skew) |
| F2 | "Key not found" / object handle errors after HA failover (unsynced partitions) |
| F3 | Permission denied after an upgrade or policy migration (service account lost key-use rights; role remapping) |
| F4 | Database won't open after restart (TDE wallet/EKM can't reach external master key) |
| F5 | Cluster node out of sync / replication lag |
| F6 | HSM locked out after repeated failed logins (and why that's a security feature) |
| F7 | Backup restore fails (missing backup key / wrong domain / version mismatch) |
| F8 | Performance: signing latency / throughput limits under load |
| F9 | Certificates expire on the key manager's own interfaces |
| F10 | Audit log stops arriving in the SIEM (ties to silence monitoring) |
| F11 | Tamper event / zeroization (recovery from backup HSM; why it's not "just reboot") |
| F12 | Clock drift breaking mTLS and log correlation |

Part B is the **interview bank**: 30 questions in 3 tiers (fundamentals / HSM & CTM / scenario). Each has a 3–5 sentence model answer and a "what the interviewer is really testing" line. Examples: "Explain envelope encryption to a non-technical manager"; "BYOK vs HYOK?"; "Why can't you just store the TLS key encrypted on disk?"; "An HSM fires 50 login failures at 03:00. Walk me through it"; "How do you rotate a TDE master key without downtime?"; "What's in a key-ceremony evidence pack?". Model answers stay generic unless a product fact is verified.

Part C is **"Tell it as a story"**: two STAR-format stories built from the Meridian Pay example and labelled as practice scenarios, not real experience (house honesty rule from the interview playbook).

---

## 2. Pedagogy (applies to every guide)

1. **"In one line" first.** Every guide and every major section opens with a one-sentence definition a manager would understand.
2. **Concept ladder.** Never use a term before it's taught. Each section ends with a one-line "you now know X, which lets us talk about Y". Guide 00 is written so that 01–05 never have to stop and define a crypto term.
3. **Running example.** Meridian Pay grows one piece per guide (§1.2). Every abstract idea gets a concrete Meridian sentence within three paragraphs.
4. **Diagrams as text.** Tables and indented "flow" blocks first, with mermaid only where the SIEM guides already use it (architecture, key hierarchy, request flow). Every diagram also gets a one-sentence prose description, for accessibility and for readers on mobile GitHub.
5. **Callout types** (blockquote with bold label, consistent with the existing guides):
   - `> **SOC angle:**` what to monitor, which log, what the alert says, what you'd do first.
   - `> **Interview angle:**` a question and a 2–3 sentence answer gist.
   - `> **Common misconception:**` e.g. "HA is a backup", "hashing is encryption", "BYOK means the cloud can't see my key".
   - `> **(verify current)**`: the house caution tag on any product-specific detail.
6. **Simplified, not dumbed down.** Analogies are allowed once per concept and then dropped (e.g. "the HSM is a notary that never lets you hold the stamp"). Correct terms are always introduced alongside.
7. **Depth budget.** Each section ≤ ~600 words. If it grows, split it or move detail to "Further reading".
8. **Standards over vendor speak.** Explain the PKCS#11/KMIP/FIPS concept, then say how Thales names it.
9. **Every guide ends with** Key takeaways (5–7 bullets), Things that change (the accuracy register for that guide), Interview angles (3–5 Q), Further reading (official Thales + NIST/RFC links only).

---

## 3. Accuracy rules

| Claim type | Rule |
|---|---|
| Crypto/standards (00) | Cite the standard (NIST FIPS/SP, RFC, OASIS). No vendor sources needed. |
| Thales product names, models, form factors | Only from thalesdocs.com / cpl.thalesgroup.com product pages or data sheets, recorded in §7. Mark † / (verify current). |
| Versions (CTM 2.x, Luna 7.x firmware/client) | State as "at verification (2026-12): x.y" with the docs URL. Never "latest". |
| Certifications (FIPS 140-2/140-3 level, CC) | **Only from the NIST CMVP certificate record** (certificate number recorded), not from marketing pages. If the cert is 140-2 and in the historical list, say so. |
| Licensing | Mechanics only, never prices; every line (verify current). |
| CLI commands / API paths | Only if copied from current official docs, with the version stated. Otherwise describe the action in words ("enable remote syslog on the appliance"). |
| Log formats & field names | Only from official docs **or** a sanitized real sample. Until then, detection field names are clearly marked placeholders (`<actor>`, `<operation>`). |
| SIEM built-in support (a QRadar DSM, a SecOps parser, a FortiSIEM device type, Wazuh decoders for Thales) | Verify in each SIEM vendor's supported-sources list. If unverified, write "custom parser likely required (verify current)". |
| ATT&CK IDs | Pin v20 like the rest of the repo; check every ID against v20 at build time, because v20 renumbered the defense-impairment family. |

Fallback when a claim can't be verified: generalise it ("Thales offers a free edition for evaluation (verify current)") or cut it. Uncertainty stays visible in the text; it never gets silently resolved.

---

## 4. SIEM tie-in: three example detections

These detections live in **04-implementation.md §8(e)** in the repo's generic rule format (same five fields as `rules/*.md`). Decision for v1: they are **worked examples inside the guide, not yet a rule pack**. That keeps the headline count at **137 + 44** (required by `presentations/DESIGN.md` §0, which forbids other counts) until a deliberate decision to add a pack. Proposed future pack: `rules/key-management-hsm.md`, ID prefix `SOC-KMS-NNN`. Adding it changes the headline to 140/11 packs and must update `RULES_INDEX.md`, README, CHANGELOG and the decks' fact table in one PR.

Draft text (field names are placeholders until §7 verification):

### D1. Repeated HSM / key-manager authentication failures
- **Detects:** ≥5 failed logins to an HSM role (SO, Crypto Officer, Crypto User) or a key-manager admin/API account from one source within 10 minutes, *or* any HSM lockout event.
- **Why it matters:** HSM credentials gate every key in the partition. Bursts of failures mean credential guessing, a misconfigured application hammering with a stale password (the outage precursor to F6), or an insider probing. A lockout on a production partition is itself an availability incident.
- **Log source & key fields:** HSM appliance/audit log and CTM audit records †: `<timestamp>`, `<actor/role>`, `<source_ip>`, `<partition/domain>`, `<result>`. Thresholds are examples; tune per role (privileged roles alert at a lower count).
- **MITRE ATT&CK:** T1110 (Brute Force); T1078 if followed by success (pair with a "failures then success" variant, as SOC-WIN-001 does). *Verify against ATT&CK v20.*
- **False positives:** applications retrying after a password rotation; monitoring probes using wrong credentials; HA client reconnect storms after failover. Check whether the source is a registered client host.

### D2. Key export, wrap-out or extractability change
- **Detects:** any operation that moves key material out of protected storage, or that makes it possible to: key export/wrap of a private or master key, a change to a key's exportable attribute, enabling a cloning/export-related partition or key policy †, or a download of a key-manager backup.
- **Why it matters:** non-extractability is the reason you bought the HSM. An export outside a documented ceremony is the closest thing in key management to "data exfiltration of the crown jewels". Policy changes that *allow* export are the preparation step, and often the earlier and better signal.
- **Log source & key fields:** CTM audit records †, HSM secure audit log †: `<operation>` (export/wrap/attribute-change/policy-change/backup), `<key_id/label>`, `<actor>`, `<source_ip>`, `<change_ticket>` (if your process stamps one). Correlate against the change calendar / ceremony schedule (lookup table).
- **MITRE ATT&CK:** T1552.004 (Unsecured Credentials: Private Keys); T1588.004 context for stolen certificates. *Verify against ATT&CK v20.*
- **False positives:** scheduled backups (exclude by known backup identity + schedule); planned migrations and key ceremonies (suppress only with a ticket reference, never by blanket allowlist).

### D3. Key-manager administrative or policy change outside change control
- **Detects:** creation of admin users, role/group membership changes, domain creation/deletion, authentication-source changes (LDAP/OIDC), changes to logging/syslog forwarding, disabling of audit, key deletion/destroy, or key-policy changes, made outside an approved window or by an identity that isn't in the key-admin group.
- **Why it matters:** an attacker with key-manager admin rights doesn't need to steal keys. They can grant their own identity key-use, or destroy keys to cause irrecoverable data loss (ransomware without encryption). Disabling log forwarding is the classic blind-the-SOC step (same idea as SOC-WIN-013 and SOC-FW-012).
- **Log source & key fields:** CTM audit records †: `<actor>`, `<operation>`, `<target_object>`, `<old_value>/<new_value>` (if logged), `<domain>`, `<source_ip>`.
- **MITRE ATT&CK:** T1098 (Account Manipulation) for role changes; T1484 (Domain or Tenant Policy Modification) for policy changes; T1485 (Data Destruction) for key destroy; the v20 defense-impairment ID (T1685 family) for logging disabled. *Verify every ID against ATT&CK v20.*
- **False positives:** planned admin work. Require the change-ticket correlation used in D2. Key destroy at the end of a cryptoperiod is expected; it should match the retention schedule.

**Dialect packs later.** After verified log samples exist, add D1–D3 implementations to the four dialect packs (YARA-L, QRadar, FortiSIEM, Wazuh) and Sigma, plus `tests/wazuh/` fixtures built from **sanitized** samples. Until then the guide states: "Implementation per SIEM: see the platform guides for how to onboard a custom source. Dialect versions are planned."

---

## 5. Presentations: decks 08 and 09

Both follow `presentations/DESIGN.md` exactly: §3 design system (dark navy `#0B1220`, single teal accent, amber only for caution badges, 16:9, Calibri/Consolas, contrast check), §4 content rules (numbers from guides only, notes 60–150 words ending `Source: <file> §<section>`, verify-current → caution badge, standard closing slide), §5 build mechanics (`extract.py` pulls tables/code from guides by heading). Footer short names: "08 · Thales Foundations" and "09 · CipherTrust in Practice". `subject` core property: "Key Management & HSM".

**Gate:** decks are built only after guides 00–04 are merged and §7 is fully resolved, because slides may say only what the guides say.

### Deck 08: Thales Foundations: Crypto + HSM (22 slides)
Promise: *"In 25 minutes you'll understand the crypto every key-management conversation assumes, and why the safest key is one that never leaves hardware."* Sources: guides 00, 01.

| # | Title | Content gist | Component |
|---|---|---|---|
| 1 | Thales Foundations: Crypto + HSM | subtitle, last verified | `title` |
| 2 | Why a SOC cares about keys | 3 incident questions ("was the key exposed?", "can we decrypt backups?", "who signed this?") | `quote` + 3 cards |
| 3 | Meet Meridian Pay | Running example estate | `card-grid` |
| 4 | Divider: Part 1, Crypto in 15 minutes | | `divider` |
| 5 | Four security goals | CIA + non-repudiation → which primitive gives which | `table` |
| 6 | Symmetric vs asymmetric | side by side; hybrid encryption | `two-col` |
| 7 | Hashing ≠ encryption | properties; retired algorithms | `bullets` + `callout` |
| 8 | Signatures vs MACs | who holds what key | `table` |
| 9 | PKI chain of trust | root → issuing → leaf | `flow-diagram` |
| 10 | TLS 1.3: where the private key is used | handshake steps, key use highlighted | `flow-diagram` |
| 11 | Keys protecting keys | DEK → KEK → root | `flow-diagram` (vertical) |
| 12 | The key lifecycle | 7 stages + states | `phase-chevrons` |
| 13 | FIPS 140-3 in one table | 4 levels, plain English | `table` + `caution-badge` (transition date) |
| 14 | Divider: Part 2, HSMs | | `divider` |
| 15 | Use, don't hold | key-in-file vs key-in-HSM | `two-col` |
| 16 | Tamper evidence, resistance, response | | `card-grid` (3) |
| 17 | How apps talk to an HSM | PKCS#11 / JCE / CNG / OpenSSL provider | `flow-diagram` |
| 18 | Roles and quorum | SO / CO / CU / Auditor; M-of-N | `table` |
| 19 | Export, cloning, HA, backup | "HA is not a backup" | `two-col` + `callout` |
| 20 | The Luna family at a glance | form factors only, all † | `card-grid` + `caution-badge` |
| 21 | SOC angle + interview angles | what to monitor; 2 QA cards | `qa-cards` |
| 22 | Closing | standard 4 blocks; next deck 09 | `closing` |

### Deck 09: CipherTrust Manager in Practice: Architecture, Use Cases, Implementation (26 slides)
Promise: *"You'll see how a central key manager plus an HSM root of trust protects databases, TLS, PKI, cloud and backups, and how to deploy and monitor one."* Sources: guides 02, 03, 04, 05.

| # | Title | Content gist | Component |
|---|---|---|---|
| 1 | CipherTrust Manager in Practice | | `title` |
| 2 | Key manager vs HSM | two tiers, complementary | `two-col` |
| 3 | Agenda: Platform · Use cases · Implementation · Monitoring · Operate | | `agenda` |
| 4 | Divider: Part 1, Platform | | `divider` |
| 5 | Architecture | nodes, cluster, interfaces, root of trust | `flow-diagram` |
| 6 | Core objects & policies | keys, versions, attributes, domains | `table` |
| 7 | PKCS#11 vs KMIP | comparison | `table` |
| 8 | Connector map | 6 families, one line each, all † | `card-grid` + `caution-badge` |
| 9 | Licensing mechanics | no prices | `bullets` + `caution-badge` |
| 10 | Divider: Part 2, Use cases | | `divider` |
| 11 | UC1 Database TDE | pattern + where keys live | `flow-diagram` |
| 12 | UC2 TLS + UC3 code signing | | `two-col` |
| 13 | UC4 PKI root protection | ceremony + M-of-N | `flow-diagram` |
| 14 | UC5 BYOK vs HYOK | | `two-col` + `callout` (misconception) |
| 15 | UC6–UC9 in one view | file/volume, secrets, payments, backup | `table` |
| 16 | Choosing a pattern | decision table | `table` |
| 17 | Divider: Part 3, Implementation | | `divider` |
| 18 | Reference architecture | Meridian Pay 2 sites | `flow-diagram` |
| 19 | Roadmap Phases 0–4 | 8 weeks + exit criteria | `phase-chevrons` |
| 20 | Ceremonies, backup, DR | restore drill or it didn't happen | `numbered-steps` |
| 21 | Upgrades & migration discipline | generic checklist | `numbered-steps` |
| 22 | Divider: Part 4, Monitoring | | `divider` |
| 23 | Log sources → SIEM | 5 sources, transport, field map | `table` |
| 24 | Three detections | D1/D2/D3 cards (detects · why · FP) | `card-grid` (3) |
| 25 | Night Shift: the key-management view + top failure modes | canonical values only; F1/F3/F4/F10 | `timeline` (story beats) + `table` |
| 26 | Interview angles + Closing | 2 QA cards → closing | `qa-cards` → `closing` |

Deck-file stems: `08-thales-foundations-crypto-hsm`, `09-ciphertrust-manager-in-practice`. Add both to `presentations/README.md` and the presentations DESIGN deck table (series total becomes 10 decks, ~246 slides). **Not part of the v1.2.0 release asset** unless Rizwan says otherwise. Suggest v1.3.0.

---

## 6. Build order, word targets, cross-links

### 6.1 Build order (each step reviewed before the next)

| Step | Deliverable | Words | Gate to pass |
|---|---|---|---|
| 0 | **Research pass**: resolve every §7 row with URL + date; collect sanitized log samples (CTM audit record, HSM syslog) or record "no sample" | — | §7 has no "UNVERIFIED" rows left (each is verified, generalised, or cut) |
| 1 | `00-cryptography-foundations.md` | 4,500–5,000 | Standards citations checked; no undefined terms used later |
| 2 | `01-hsm-fundamentals.md` | 4,000–4,500 | Luna rows match §7 |
| 3 | `02-ciphertrust-manager.md` | 4,500–5,000 | Connector names/form factors match §7 |
| 4 | `03-use-cases.md` | 4,500–5,000 | Every UC uses the 6-part card |
| 5 | `04-implementation.md` (incl. D1–D3, Night Shift epilogue) | 4,500–5,000 | Night Shift values match section README exactly; ATT&CK IDs checked vs v20 |
| 6 | `05-troubleshooting-and-interview.md` | 3,500–4,500 | 30 Qs, 12 failure modes |
| 7 | `README.md` (written last so it describes what exists) | 1,200–1,500 | All links resolve (`tools/` link checker if present) |
| 8 | Repo wiring: root README row, `start-here.md` path, CHANGELOG (Unreleased), `presentations/DESIGN.md` deck table | — | Counts still 137 + 44 |
| 9 | Decks 08 then 09 | 22 + 26 slides | presentations DESIGN §5.3 checks pass |

Total: about 27,000–30,500 words across 7 files. One PR per 1–2 guides (branch → PR → merge), as with the SIEM section.

### 6.2 Cross-links (must exist)

| From | To | Why |
|---|---|---|
| README (section) | `../siem-platforms/README.md`, `../start-here.md` | Section navigation |
| 00 §7 TLS | `../06-syslog.md` (TLS transport) | Reuse |
| 01 §10, 02 §11 | `04-implementation.md` §8 | Logging → monitoring |
| 03 UC5 | `../../rules/azure.md` (SOC-AZ-002) | Cloud KMS cousin detection |
| 04 §8 | `../05-log-sources-and-integration.md`, `../03-parsing.md`, `../04-normalization.md`, `../07-detection-rules-explained.md`, `../siem-platforms/00-common-concepts.md` (buffer formula, lifecycle) | Onboarding a new source |
| 04 §8(f) | each `../siem-platforms/<platform>.md` §3 (integration) and §4 (parsing); `../../sigma/README.md` for Splunk/other via Sigma | Per-SIEM onboarding |
| 04 §8(e) | `../../RULES_INDEX.md`, SOC-WIN-001, SOC-WIN-013, SOC-FW-012 | Detection patterns reused |
| 04 §9 | `../siem-platforms/README.md` (Night Shift canonical facts) | Single source of truth |
| 05 Part B | `https://github.com/Mitigating-attack/soc-interview-playbook` | Sister repo |

---

## 7. Accuracy register (research checklist for Step 0)

All rows are **UNVERIFIED** as of 2026-12-09. Each row's content came from background knowledge, not a checked source. Verify, then fill in Source URL + date, or generalise/cut.

| # | Claim to verify | Check against | Status |
|---|---|---|---|
| A1 | Current CipherTrust Manager version (2.x line) and release-notes date | thalesdocs.com/ctp/cm/latest/ (release notes) | UNVERIFIED |
| A2 | CTM form factors and model names (physical appliances, e.g. k470/k570; virtual k170v; cloud images; Community Edition still offered and its limits) | CTM docs "Deployment" + cpl.thalesgroup.com product/data sheets | UNVERIFIED |
| A3 | CTM interfaces: web UI, REST API, `ksctl` CLI, KMIP, NAE-XML | CTM docs | UNVERIFIED |
| A4 | CTM root-of-trust options (internal; Luna Network HSM; Luna Cloud HSM; any third-party HSMs supported) | CTM docs "HSM" / root of trust | UNVERIFIED |
| A5 | Domains/sub-domains model and admin role names | CTM admin docs | UNVERIFIED |
| A6 | CTM clustering model (active-active, node limits, quorum behaviour) and backup-key behaviour | CTM docs "Clusters", "Backups" | UNVERIFIED |
| A7 | CTM record types (audit/server/client) and log forwarding: syslog transports (UDP/TCP/TLS), formats (RFC5424 / CEF / LEEF / plain?), other forwarders | CTM docs "Records", "Syslog connections / Log forwarders" | UNVERIFIED |
| A8 | Connector names and scope: CTE (incl. Live Data Transformation, Kubernetes), CCKM (which clouds/SaaS; BYOK vs HYOK support per provider), database Key Agents/EKM for SQL Server and Oracle TDE, application data protection, tokenization, secrets management, data discovery & classification | CTM connector docs + product pages | UNVERIFIED |
| A9 | CTM licensing mechanics (platform vs connector/client licences; trial) | CTM docs "Licensing" | UNVERIFIED |
| A10 | Lineage: CTM as successor to KeySecure and Vormetric DSM; migration paths/tools | Thales migration docs | UNVERIFIED |
| B1 | Luna family current members: Network HSM 7 (model variants by auth type and performance), PCIe HSM 7, Backup HSM, Luna Cloud HSM / Data Protection on Demand naming | thalesdocs.com/gphsm/luna/7/ + product pages | UNVERIFIED |
| B2 | Luna firmware/client current versions | Luna 7 docs release notes | UNVERIFIED |
| B3 | Luna FIPS validation: 140-2 vs 140-3, level, certificate numbers, which firmware | **NIST CMVP search** | UNVERIFIED |
| B4 | Luna roles (HSM SO, Partition SO, Crypto Officer, Crypto User, Auditor) and auth modes (password vs PED / multi-factor quorum) | Luna 7 docs "Roles" | UNVERIFIED |
| B5 | Luna HSM/partition policies governing key export, wrapping, cloning (names/numbers) | Luna 7 docs "Partition policies" | UNVERIFIED |
| B6 | Luna HA groups (client-side, LunaCM) and cloning requirements | Luna 7 docs "High Availability" | UNVERIFIED |
| B7 | Luna logging: appliance syslog (remote host config) vs secure audit log (auditor role, integrity protection, export) | Luna 7 docs "Audit logging" / "Syslog" | UNVERIFIED |
| B8 | Luna PQC algorithm support (ML-KEM / ML-DSA) and from which firmware | Luna docs / release notes | UNVERIFIED |
| C1 | payShield as Thales payment HSM line; current model; host command interface; PCI HSM certification | cpl.thalesgroup.com payShield pages; PCI SSC listing | UNVERIFIED |
| D1 | FIPS 140-2 → 140-3 transition: 140-2 certificates moved to the historical list (expected 2026-09-21) | NIST CMVP announcements | UNVERIFIED |
| D2 | FIPS 140-3 level definitions wording | FIPS 140-3 / ISO/IEC 19790 summary on csrc.nist.gov | UNVERIFIED |
| D3 | FIPS 203/204/205 publication (Aug 2024) and names | csrc.nist.gov | UNVERIFIED |
| E1 | Built-in SIEM support for Thales sources: QRadar DSM list, Google SecOps supported log types, FortiSIEM supported devices, Wazuh rulesets | Each SIEM vendor's supported-sources page | UNVERIFIED |
| E2 | ATT&CK v20 IDs for D1–D3 (T1110, T1078, T1552.004, T1588.004, T1098, T1484, T1485, T1685 family) | attack.mitre.org (v20) | UNVERIFIED |

---

## 8. Open decisions for Rizwan

1. **Rule pack or guide-only for D1–D3?** Recommended: guide-only for v1, so the 137 + 44 headline holds. Make it a `SOC-KMS` pack later.
2. **Release:** recommended that decks 08–09 ship in v1.3.0, not the pending v1.2.0.
3. **Section placement:** `guides/thales/` as requested. Consider a neutral parent such as `guides/key-management/thales/` if other vendors might be added later. Recommended: keep `guides/thales/` now; a rename is cheap before external links exist.

---

## 9. Relay to Rizwan (3 lines)

1. The Thales section design is ready: 6 guides (crypto foundations → HSM → CipherTrust Manager → 9 use cases → implementation with SIEM monitoring and a Night Shift epilogue → troubleshooting + 30-question interview bank), ~28k words, built around one running example (Meridian Pay), plus two decks (08 Foundations, 22 slides; 09 CTM in Practice, 26 slides) in the existing presentation system.
2. Every Thales-specific fact (models, versions, FIPS certs, connectors, log formats, licensing) is marked UNVERIFIED. The design session had no web access, so Step 0 of the build is a research pass against thalesdocs.com / CMVP, tracked row by row in §7, before any guide is written.
3. Three decisions for you: keep the 3 new detections guide-only so the 137 + 44 headline stays intact (recommended), ship the Thales decks in v1.3.0 rather than v1.2.0, and keep the `guides/thales/` path or use a vendor-neutral parent folder.
