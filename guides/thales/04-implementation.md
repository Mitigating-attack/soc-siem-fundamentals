# Implementation: Deploying, Operating and Monitoring a Key-Management Estate

> Part 13 of the SOC & SIEM Fundamentals series, in the [Thales](README.md) section. This guide turns the concepts from [Cryptography Foundations](00-cryptography-foundations.md), [HSM Fundamentals](01-hsm-fundamentals.md), [CipherTrust Manager](02-ciphertrust-manager.md) and [Use Cases](03-use-cases.md) into a deployed, monitored system, using Meridian Pay (`meridianpay.example`) as the worked example throughout.
>
> **Last verified: 2026-12.** Product details tagged **(verify current)** — versions, licensing mechanics, interface names and log formats — must be checked against the current vendor documentation before you build on them. The full list is in [Things that change](#things-that-change) at the end.

**In one line:** implementation is where key management stops being a diagram and becomes an operational discipline — decisions first, hardware second, monitoring from day one, and a restore drill you have actually performed.

## What you'll learn

- Phase 0 decisions that cannot be retrofitted cheaply.
- Meridian Pay's two-site reference architecture and an eight-week phased deployment with exit criteria.
- Key ceremonies, HA versus backup/restore/DR, migration (re-key vs re-wrap), and upgrade pitfalls.
- SIEM onboarding: five log sources, transport, field mapping, silence monitoring, detections D1–D3.
- The Night Shift incident from the key team's chair.

## 1. Phase 0 decisions: decide before you install

In one line: the expensive mistakes in key management are made on paper, before any hardware is racked.

Phase 0 is a short, formal decision phase. Its output is a one-page architecture decision record, not a purchase order. Six questions:

**Form factor: physical, virtual, cloud, or service?** (verify current). The choice follows where keys must be usable and who operates patching. Meridian Pay's cardholder databases are on premises, so its control plane starts on premises; its one public-cloud workload is served later through cloud key management.

**Root of trust: internal or external hardware?** Anchoring the key manager's master keys in an external HSM (supported options verify current) makes them inherit the HSM's tamper response and FIPS boundary. Meridian Pay chooses an external HSM root of trust, consolidating its PKI and payment hardware needs onto one audited tier.

**Which FIPS level does which regulation require?** FIPS 140-3 Level 3 (identity-based authentication plus tamper response) is the common target for payment and PKI estates. Trace the requirement to a specific obligation (PCI DSS/PIN, PKI policy), and record the CMVP certificate number for the exact firmware you will run.

**Who holds which duty?** Name the Security Officer, Crypto Officer(s), Crypto Users and Auditor before installation. No single person should create a key, grant themselves its use, and erase the evidence; split knowledge and dual control (M-of-N) govern the most sensitive operations. This is an organisational decision with names and deputies, not a settings page.

> **SOC angle:** the Phase 0 duty roster is a detection input. Your SIEM rules in §8 need to know which identities are legitimate key administrators, because "admin action by an identity outside the key-admin group" is half of detection D3.

**Naming conventions.** Decide key labels, partition and domain names before the first key exists. Encode owner, purpose, environment and version (`prod-tde-oracle-master-v3`) — six months later the label is all an analyst sees in an alert.

**Cryptoperiods and rotation policy.** Per key class: how long a version may be used, what triggers rotation, how long retired versions are kept for decryption. These feed monitoring: a key destroy matching the retention schedule is routine; one that does not is an incident.

> **Common misconception:** "We will sort out roles and naming after the pilot." Pilots have a habit of becoming production. Retrofitting separation of duties onto live keys means re-issuing credentials and re-granting rights under time pressure — exactly the conditions that produce the permission failures in guide 05.

## 2. Reference architecture for Meridian Pay

In one line: two sites, clustered control plane, hardware root of trust in an HA group, and one offline backup device that never touches the network except during a ceremony.

Meridian Pay's estate: Oracle and SQL Server databases with cardholder data; web tier at `www.meridianpay.example` (203.0.113.20); internal PKI with offline root CA; a code-signed mobile app; one public cloud; nightly backups to `SRV-BACKUP01` (10.0.5.23); a PIN-processing team. Its key-management layer:

| Component | Placement | Holds | Never holds |
|---|---|---|---|
| Key-manager node (CipherTrust Manager) | 2, one per site, clustered | Key metadata, policies, domains, wrapped keys, audit records | Plaintext DEKs (they live wrapped, with the data) |
| Network HSM (Luna family) | 2, one per site, one HA group | Root-of-trust, issuing-CA, TLS and code-signing keys (per partition) | Application data |
| Backup HSM | 1, offline in a safe | Cloned partitions for restore | A network connection (except controlled restore) |
| Database connectors / EKM providers | Each database host | Config + credentials to reach the key manager | TDE master key in plaintext |
| Web-tier HSM clients | Web/LB hosts | PKCS#11 config + client certificate | TLS private key as a file |
| Cloud key-management connector | Control plane → cloud KMS | BYOK material in transit (wrapped), cloud key inventory | Plaintext cloud keys outside the KMS |
| Backup client | `SRV-BACKUP01` (10.0.5.23) | KMIP registration + certificate | Backup encryption keys |
| SIEM collectors | Per site | Buffered log queues | — |

```mermaid
flowchart LR
    subgraph SiteA["Site A"]
        CTMA["Key-manager node A"]
        HSMA["Network HSM A"]
        DBA["Oracle / SQL Server"]
        WEBA["Web tier 203.0.113.20"]
    end
    subgraph SiteB["Site B"]
        CTMB["Key-manager node B"]
        HSMB["Network HSM B"]
        BKPB["SRV-BACKUP01 10.0.5.23"]
    end
    CTMA <-->|cluster replication| CTMB
    CTMA --> HSMA
    CTMB --> HSMB
    HSMA <-->|HA group: cloned partitions| HSMB
    DBA -->|EKM / PKCS#11| CTMA
    WEBA -->|PKCS#11| HSMA
    BKPB -->|KMIP| CTMB
    CTMA --> SIEM["SIEM collectors"]
    CTMB --> SIEM
    HSMA --> SIEM
    HSMB --> SIEM
```

In prose: each site has one key-manager node and one HSM; nodes cluster-replicate, HSMs form an HA group with cloned partitions. Databases get TDE master keys from the nearest node; the web tier uses the HSM directly for TLS signing; the backup server requests keys over KMIP; everything forwards logs to the SIEM. The backup HSM appears only during ceremonies and restores.

Two emphases. **Partitions separate duties:** issuing CA, TLS, code-signing and root-of-trust keys sit in different partitions under different Crypto Officers, so one compromised credential cannot reach every key class. **PIN processing is not on these HSMs:** it uses a payment HSM with its own host interface and PCI HSM requirements (verify current), keeping two audit scopes apart.

> **Interview angle:** "Walk me through a key-management architecture for a payments company." — Answer with tiers, not products: data-encryption keys with the data, key-encryption keys in a clustered key manager, root of trust in an HSM HA group, offline backup device, per-purpose partitions, and every tier forwarding audit logs to the SIEM. Then name the products that fill each tier.

## 3. Deployment phases 0–4 over ~8 weeks

In one line: five phases, each with an exit criterion you can test, so "deployed" never means "installed and hoped".

| Phase | Weeks | Work | Exit criterion |
|---|---|---|---|
| 0 — Decisions | 1 | §1 decision record; duty roster; naming/cryptoperiod policy; FIPS cert pinned to firmware | Signed record; officers + deputies named |
| 1 — HSM foundation | 2–3 | Install HSMs; partitions; first ceremony (§4); HA cloning; offline backup | Failover test passes (kill one HSM path, clients continue); backup sealed, evidence filed |
| 2 — Key-manager cluster | 3–5 | Install nodes; cluster; HSM root of trust; directory auth (LDAP/OIDC, verify current); domains; first clients | Node shutdown survived; test key from node A usable via B; directory logins work |
| 3 — First connector, shadow | 5–7 | Non-prod TDE end to end, then production Oracle in shadow; one rotation rehearsal | DB restarts against external master key; rotation needs no app change |
| 4 — Monitoring, DR, go-live | 7–8 | Forward all sources (§8); build D1–D3; first restore drill (§5); Night Shift tabletop (§9) | Drill evidence signed; detections fire on tests; silence monitoring live |

Three habits make this survivable. **Shadow before switch:** the new key path runs non-exclusively first, so rollback is a configuration change. **Test the failure:** every exit criterion includes a deliberate break (node shutdown, HSM path kill, restore). **Monitoring is a phase:** forwarding starts in Phase 2; detections are Phase 4 acceptance criteria.

> **SOC angle:** join from Phase 2. Onboarding logs while engineers and change windows are open is cheap; retrofitting forwarding later costs another window and leaves an evidence gap.

## 4. Key ceremonies

In one line: a key ceremony is a scripted, witnessed procedure that creates or activates high-value keys, producing evidence an auditor can re-perform.

The most sensitive moments in a key's life — root-key generation, partition activation, cloning to a backup device, destruction — cannot be "an admin clicked a button". A ceremony makes them observable: officers with defined roles, a written script, non-operator witnesses, and an evidence pack (annotated script, attendance, log extracts, seal numbers).

Generic checklist (product-neutral; follow your vendor's procedure for commands):

1. **Purpose and scope.** Which key/partition, which operation, which change record authorises it.
2. **People.** Quorum present, each officer with their own credential/token; witnesses named; nobody holds two roles.
3. **Environment.** Controlled room access; recording rules stated; unrelated network connections removed; device serials read aloud against the script.
4. **Pre-checks.** Device health and firmware verified; audit log exported and hashed so ceremony events can be isolated later.
5. **Scripted execution.** Steps read aloud, executed, initialled one at a time. Any deviation stops the ceremony and is recorded.
6. **Verification.** Prove the key usable harmlessly (sign and verify a test value); record fingerprints/public components.
7. **Backup and sealing.** Backup material sealed in tamper-evident packaging; seal numbers, location and custodians recorded.
8. **Close-out.** Audit log re-exported and hashed; evidence pack signed; the SIEM team confirms the events arrived (§8) — a ceremony the SOC cannot see is a monitoring gap.

> **Common misconception:** "Ceremonies are theatre for auditors." The evidence pack is the least important output; the real one is that nobody can create, copy or destroy a crown-jewel key alone and unobserved.

> **SOC angle:** ceremonies are D2's best false-positive control — an export matching a ceremony record is expected, one without is an incident. Keep the ceremony calendar as a SIEM lookup.

## 5. HA, backup, restore and disaster recovery

In one line: high availability keeps you running through a failure; backup brings you back after a loss; they are different controls and you need both.

**HA** has two layers here: the HSM HA group (cloned partitions, client failover) and the key-manager cluster (replicated configuration and key metadata; model and node limits verify current). HA covers device failure, site power loss and maintenance. It does not cover logical damage: delete a key and replication deletes it everywhere; corrupt a policy and both nodes enforce it. HA is availability, not recoverability.

> **Common misconception:** "We have HA, so we have backup." HA replicates mistakes at line speed. Backup is a point-in-time copy, ideally offline, that replication cannot reach. An estate with HA and no tested backup is one bad change away from permanent key loss — and permanent key loss usually means permanent data loss.

**Backup** exists at both tiers. HSM partitions are cloned to the offline backup HSM under ceremony (§4), which then returns to the safe. Key-manager backups capture configuration, policies and wrapped keys, protected by a backup key escrowed under dual control, separately from the backup files (mechanics verify current). Backups are encrypted, integrity-checked and copied off-site.

**Restore** is a drill, not a hope. Meridian Pay runs a **quarterly restore drill**: restore the key-manager backup onto an isolated node, restore an HSM partition into a test partition, prove a wrapped database key unwraps, and prove a backup file on `SRV-BACKUP01` (10.0.5.23) decrypts — with timed evidence. "Restore drill or it didn't happen": an untested backup is a hypothesis.

**Disaster recovery** is whole-site loss. The surviving site carries production (HA); the DR plan rebuilds the lost site — hardware initialised under ceremony, partitions restored from the backup device, cluster re-formed, clients re-registered. The quarterly drill is where you learn whether the recovery-time objective is honest.

> **Interview angle:** "HA versus backup — what's the difference?" — HA keeps service running through component failure by replicating live state, including mistakes. Backup is a point-in-time, preferably offline copy that lets you return to a known-good state after logical damage or total loss. You need HA for availability and backup for recoverability, and only a restore drill proves the second.

## 6. Migration: legacy key managers and software keystores

In one line: migration is a controlled change of custody for keys, and the safest migrations re-wrap first and re-key on schedule.

Most estates do not start greenfield. The realistic starting points: a legacy key manager (SafeNet KeySecure or Vormetric DSM estates are CipherTrust Manager's common predecessors — migration paths verify current), or software keystores: key files on servers, protected by filesystem permissions and optimism.

**Dual-run is the pattern.** Build the new estate (§3) alongside the old; move workloads one at a time, each with a shadow period and rollback path. The old system stays authoritative until the shadow exit criterion passes. Never migrate the key manager and the workload's cryptography in the same window.

**Re-wrap versus re-key** is the central technical choice:

| Approach | What changes | Cost | When to choose it |
|---|---|---|---|
| Re-wrap | The key-encryption key wrapping existing data-encryption keys; data itself untouched | Low: metadata operation, no bulk re-encryption | Custody change (new manager/HSM) with no suspicion of compromise |
| Re-key | The data-encryption keys themselves; data re-encrypted under new keys | High: bulk data processing, downtime planning | Suspected compromise, algorithm change, or end of cryptoperiod |

Re-wrapping moves custody quickly: TDE master keys are wrapped under the new root of trust, databases keep running, re-keying follows on the rotation schedule. Re-keying is for when old keys cannot be trusted — e.g. keys that lived as files on a possibly exposed server. Treating every migration as a re-key stalls migrations for years; treating a compromised key as a re-wrap repeats incidents.

**Software-keystore migration** adds inventory: key files hide in config directories and old backup images. Each found key is either imported under policy (accepting it was once exportable, replacement scheduled) or replaced by a fresh HSM-resident key with dependents re-issued. For TLS keys, re-issue beats import: a key that lived as a file should be retired, not promoted.

> **SOC angle:** migration spikes legitimate exports/imports. Correlate D2 against the migration plan and tickets — agree expected key IDs and windows in advance — never blanket-suppress.

## 7. Upgrades and change management

In one line: upgrade discipline is generic — release notes, compatibility, backup, one node at a time — but key management adds permission pitfalls that generic discipline alone will not catch.

**The generic discipline.** Read release notes for behaviour changes. Check the connector/client compatibility matrix first (verify current). Fresh backup taken, backup key confirmed. One cluster node at a time; verify replication before proceeding. Define rollback criteria in advance, and keep the previous version's installers until the new version survives a full business cycle (database restart, backup run).

**The permission pitfalls.** Three patterns recur after upgrades and policy migrations, all looking like "the upgrade broke encryption" while actually being identity drift:

1. **Service accounts lose key-use rights.** Role/group remapping drops a database account's grant; the database then fails to open (guide 05, F4). Prevention: export effective permissions per production key before the change, diff after, smoke-test each workload in the window.
2. **Expired client certificates.** Clients authenticate by certificate (registration mandatory in current releases; mechanics verify current), expiring on their own schedule. Prevention: inventory every certificate, alert at 30/14/7 days, renew in change windows.
3. **Clock skew breaking mutual TLS.** Drift beyond tolerance mimics credential failure (F12). Prevention: authenticated NTP everywhere, drift alerting, pre-upgrade clock checks.

> **Common misconception:** "The upgrade passed its tests, so production is safe." Platform tests prove the platform runs; only workload smoke tests prove each account can still use each key. Authorisation is the product.

Every key-policy change, client registration and certificate renewal rides a change record, and the change calendar is exported to the SIEM. That export lets D3 distinguish approved from unapproved admin changes; without it, D3 is noisy or blind.

You now know how to change the estate safely. The remaining question is how the SOC sees any of it.

## 8. Monitoring and SIEM integration

In one line: a key-management estate you cannot see is a vault with no alarm — this section wires its five log sources into the SIEM and turns them into three detections.

### 8(a). Log sources

| Source | Tells you | Notes |
|---|---|---|
| Key-manager records (audit/server/client — taxonomy verify current) | Admin actions, key lifecycle, client key-use, policy changes | Primary source for D2/D3 |
| HSM appliance syslog | Device health, service and authentication events | Volume varies with verbosity (verify current) |
| HSM secure audit log | Tamper-evident security operations, auditor-controlled | Authoritative for HSM-side D1/D2 (mechanics verify current) |
| Connector/client logs | EKM/PKCS#11 errors, signing failures, backup key requests | First sign of app impact; F1/F4 triage |
| Cloud KMS logs | Cloud key import, disable, deletion, use | Cloud half of BYOK/HYOK; pair with SOC-AZ-002 |

Collect all five: incidents need correlation (key manager: a key was used; connector log: by which database; cloud log: was the cloud copy touched?).

### 8(b). Transport: syslog over TCP+TLS

Forward logs over syslog on TCP with TLS to a collector tier per site — the discipline of [Syslog](../06-syslog.md): TCP for delivery feedback, TLS for confidentiality and peer authentication, persistent collector queues so outages fill disk instead of dropping events. Size queues with the formula in [Common Concepts](../siem-platforms/00-common-concepts.md) (peak EPS × event size × outage seconds × 1.5); alert at 50% queue use. Where formats or forwarders offer a choice (verify current), prefer what your SIEM parses natively and record it — format drift after upgrades silently breaks parsing (guide 05, F10). General method: [Log Sources and Integration](../05-log-sources-and-integration.md).

### 8(c). Parsing and field mapping

Parse first, normalize second — the repo's standing order ([Parsing](../03-parsing.md), then [Normalization](../04-normalization.md)). Until you hold verified sample logs from your own estate, treat every field name below as a placeholder in angle brackets, to be replaced from real samples during onboarding:

| Normalized field | Meaning | Placeholder source fields |
|---|---|---|
| `<timestamp>` | Event time (source clock; check skew, F12) | `<event_time>` |
| `<actor>` | Identity or HSM role that acted | `<user>`, `<role>`, `<client_id>` |
| `<source_ip>` | Where the action came from | `<src_ip>`, `<client_address>` |
| `<key_id>` | Key or object acted on | `<key_label>`, `<object_id>`, `<key_uuid>` |
| `<operation>` | What was done (login, export, policy change…) | `<action>`, `<operation_type>` |
| `<result>` | Success or failure, with reason | `<status>`, `<result_code>` |
| `<domain_partition>` | Key-manager domain or HSM partition | `<domain>`, `<partition>` |

The mapping is the contract detections depend on: no `<result>` on failures, no D1; no `<key_id>` on exports, no D2. Validate it against D1–D3 before declaring onboarding complete, and re-validate after every upgrade (§7).

### 8(d). Silence monitoring

An HSM that stops logging is a blind spot, not a quiet day. Apply the SOC-FW-012 pattern: per source in §8(a), alert when no events arrive within a window tuned to its cadence — minutes for busy audit streams, longer for the sparse secure audit log (which must still never be absent across a ceremony). First triage question: "did logging stop, or did someone stop it?" — hence logging-config changes are a D3 trigger.

> **SOC angle:** silence monitoring protects the other detections — every §8(e) rule assumes events arrive. Deploy it before D1–D3 and test by pausing a forwarder.

### 8(e). Three worked detections: D1–D3

These are **worked examples inside this guide** in the repo's generic format ([Detection Rules Explained](../07-detection-rules-explained.md), [Rules Index](../../RULES_INDEX.md)) — deliberately **not** a new rule pack: headline counts stay at **137 detections + 44 implementations**. Dialect versions (YARA-L, QRadar, FortiSIEM, Wazuh, Sigma) are planned once verified samples exist. Fields are §8(c) placeholders; ATT&CK pins **v20**.

#### D1. Repeated HSM / key-manager authentication failures

- **Detects:** ≥5 failed logins to an HSM role (Security Officer, Crypto Officer, Crypto User) or a key-manager admin/API account from one source within 10 minutes, *or* any HSM lockout event.
- **Why it matters:** HSM credentials gate every key in the partition. Failure bursts mean guessing, a stale-password application hammering (precursor to guide 05's F6), or insider probing; a production lockout is itself an availability incident.
- **Log source & key fields:** HSM syslog + secure audit log, key-manager audit: `<timestamp>`, `<actor>`, `<source_ip>`, `<domain_partition>`, `<result>`. Tune per role — privileged roles alert lower.
- **MITRE ATT&CK (v20):** T1110 (Brute Force); T1078 (Valid Accounts) if failures are followed by a success — pair with a "failures then success" variant, as SOC-WIN-001 does for Windows logons.
- **False positives:** applications retrying after a password rotation; monitoring probes with stale credentials; HA client reconnect storms after failover. First check: is the source a registered client host, and did a credential rotation just occur?

#### D2. Key export, wrap-out or extractability change

- **Detects:** any operation that moves key material out of protected storage, or makes it possible to: export or wrap-out of a private or master key, a change to a key's exportable attribute, enabling a cloning/export-related partition or key policy (policy names verify current), or download of a key-manager backup.
- **Why it matters:** non-extractability is why the HSM exists; an export outside a ceremony is exfiltration of the crown jewels. Policy changes that *allow* export are the preparation step — the earlier, better signal.
- **Log source & key fields:** key-manager audit, HSM secure audit log: `<operation>`, `<key_id>`, `<actor>`, `<source_ip>`, `<change_ticket>` where stamped. Correlate with change-calendar and ceremony lookups.
- **MITRE ATT&CK (v20):** T1552.004 (Unsecured Credentials: Private Keys); T1588.004 (Obtain Capabilities: Digital Certificates) as context for stolen-certificate follow-on activity.
- **False positives:** scheduled backups (exclude by known backup identity plus schedule, never by identity alone); planned migrations and ceremonies (suppress only with a matching ticket or ceremony reference, never by blanket allowlist).

#### D3. Key-manager administrative or policy change outside change control

- **Detects:** creation of admin users, role/group membership changes, domain creation or deletion, authentication-source changes (LDAP/OIDC), changes to logging or syslog forwarding, disabling of audit, key deletion/destroy, or key-policy changes — made outside an approved window or by an identity outside the key-admin group.
- **Why it matters:** with admin rights an attacker need not steal keys — they can grant themselves key-use, or destroy keys for irrecoverable data loss (ransomware without encryption). Disabling forwarding is the blind-the-SOC step (cf. SOC-WIN-013, SOC-FW-012).
- **Log source & key fields:** key-manager audit: `<actor>`, `<operation>`, `<key_id>`/target, `<old_value>`/`<new_value>`, `<domain_partition>`, `<source_ip>`.
- **MITRE ATT&CK (v20):** T1098 (Account Manipulation) for role changes; T1484 (Domain or Tenant Policy Modification) for policy changes; T1485 (Data Destruction) for key destroy; the T1685 family (Impair Defenses) for logging disabled.
- **False positives:** planned admin work — require the change-ticket correlation used in D2. Key destroy at end of cryptoperiod is expected and should match the retention schedule from §1.

> **SOC angle:** D1 = knocking, D2 = carrying keys out, D3 = rearranging the locks. Tune and review them as a set.

### 8(f). Per-SIEM onboarding notes

**Google SecOps.** Forward syslog to the forwarder tier over TCP+TLS, one log type per source. Built-in parser support is not assumed — custom parser likely required (verify current); map §8(c) fields into UDM (principal = `<actor>`/`<source_ip>`, target = `<key_id>`/`<domain_partition>`) and express D1 as a YARA-L threshold rule. See [Google SecOps](../siem-platforms/google-secops.md) §3–§4.

**IBM QRadar.** One syslog log source per component, TCP+TLS listeners. Built-in DSM support is not assumed — custom parser likely required (verify current); build a DSM with QID mapping for the §8(c) operations, then D1–D3 as CRE rules with a change-calendar reference set. See [IBM QRadar](../siem-platforms/ibm-qradar.md) §3–§4.

**FortiSIEM.** Register nodes and HSMs as devices so CMDB enrichment attaches to events; collectors take TCP+TLS syslog. Built-in device-type support is not assumed — custom parser likely required (verify current); define event types for §8(c) operations and build D1–D3 as subpattern rules with ceremony-calendar watch lists. See [FortiSIEM](../siem-platforms/fortisiem.md) §3–§4.

**Wazuh.** Syslog to the manager (agents on connector hosts for client logs); write decoders for both formats. Built-in decoders are not assumed — custom parser likely required (verify current); D1 as frequency rules, D2/D3 as field-matched rules with CDB lists for change windows. See [Wazuh](../siem-platforms/wazuh.md) §3–§4.

**Splunk and others via Sigma.** No Splunk guide exists in this repo; write D1–D3 as Sigma rules over the §8(c) fields and convert via the [Sigma pack](../../sigma/README.md). Sigma versions are planned with the other dialects once verified samples fix the placeholders.

## 9. Night Shift epilogue: the key-management view

In one line: when the backup server is compromised, the key team's job is to prove the keys were never on it — and to make recovery possible.

The repo's canonical Night Shift incident (see the [SIEM Platforms section](../siem-platforms/README.md) for the single source of truth) runs as follows. The attacker at 203.0.113.9 makes 14 failed logons against `SRV-BACKUP01` (10.0.5.23) between 02:10 and 02:13, succeeds at 02:13, triggers the U1 detection at 02:14, accesses LSASS at 02:16, deletes shadow copies (U2) at 02:17, and generates U3 threat-intelligence egress at 02:19 toward a domain resolving to 203.0.113.66.

The incident commander asks the key team: **"Are the backup encryption keys on that host?"** In Meridian Pay's architecture (§2) the answer is a procedure:

1. **Keys are not on the host.** `SRV-BACKUP01` holds only a KMIP registration and certificate; keys live in the key manager/HSM. The 02:17 shadow-copy deletion cannot destroy keys that were never local.
2. **Revoke the host's client registration** and certificate, so replayed credentials cannot request keys. A D3-class action — under incident change control, itself logged.
3. **Check for key-export events.** Run D2 over 02:10–02:19 and surrounding hours. Clean = data access without key custody. A hit = rotate keys and re-encrypt backups before restoring.
4. **Restore with keys intact.** Rebuild the server, re-register under a fresh certificate, restore from off-host backups — a path the quarterly drill (§5) has already timed.

> **SOC angle:** U1–U3 describe the intrusion; D1–D3 describe recovery blast radius. A review that cannot answer "were keys exported?" has an open question at its centre.

> **Interview angle:** "Ransomware hits your backup server. What do you ask the key team?" — Were encryption keys stored on the host or held externally? Can the host's key access be revoked immediately? Is there evidence of key export in the window? And when was the last successful restore drill? Those four questions separate a bad night from an unrecoverable one.

## 10. Key takeaways

- Phase 0 decisions (form factor, root of trust, FIPS target, duties, naming, cryptoperiods) are the cheapest controls and hardest to retrofit.
- Reference shape = tiers: DEKs with the data, clustered key manager, HSM HA group as root of trust, offline backup device.
- Deploy in phases with failure-tested exit criteria; monitoring is an acceptance criterion.
- Ceremonies make crown-jewel operations multi-person and evidenced — and anchor D2 false-positive control.
- HA keeps you running; backup brings you back; only quarterly restore drills prove the second.
- Migrate by dual-run: re-wrap for custody, re-key when keys cannot be trusted.
- Upgrades break production via identity drift (lost rights, expired certs, clock skew), not cryptography.
- Monitor five sources over TCP+TLS, map fields first, watch for silence, run D1–D3 as a set.
- Externally held keys make incident recovery a procedure: revoke registration, check exports, restore.

## Things that change

- **Versions:** CipherTrust Manager 2.x (docs to 2.11 at verification), Luna 7 firmware/client; KMIP port 5696, TLS 1.2 minimum (verify current). Never write "latest".
- **Client registration:** mandatory (2.2.0+ at verification); mechanics change between releases.
- **Certifications:** Luna 7 FIPS 140-3 Level 3 (CMVP #4684) is firmware-specific; password (A700/A750/A790) vs PED (S700/S750/S790) variants and HA/cloning behaviour vary by model (verify current).
- **Licensing:** platform vs per-connector/client mechanics (verify current); no prices stated.
- **Log formats/fields:** §8 names are placeholders until verified against real samples.
- **SIEM support:** built-in parsers/DSMs/decoders (verify current); §8(f) assumes custom parsing.
- **ATT&CK:** pinned to v20.

## Interview angles

> **Interview angle:** "How would you deploy a key-management estate from scratch?" — Phase 0 decisions first (duties, FIPS target, naming), then HSM foundation with a ceremony, clustered key manager anchored in the HSM, first connector in shadow, and monitoring plus a restore drill as go-live criteria. Name an exit criterion per phase.

> **Interview angle:** "What would you monitor on an HSM?" — Authentication failures and lockouts (D1), key export or extractability changes (D2), admin and policy changes outside change control (D3), plus silence monitoring so a logging outage cannot hide the other three.

> **Interview angle:** "Re-key or re-wrap during migration?" — Re-wrap to change custody cheaply when keys are trusted; re-key when the keys themselves may be compromised or are at end of cryptoperiod. Migration speed comes from re-wrapping first and re-keying on schedule.

> **Interview angle:** "Your database won't open after a key-manager upgrade. First checks?" — Can the service account still use the master key (permission drift), is the client certificate valid, and do the clocks agree for mutual TLS? Then check key availability and cluster health. (Full runbook: guide 05, F3/F4.)

## Further reading (official)

- Thales CipherTrust Manager documentation: <https://thalesdocs.com/ctp/cm/latest/> — deployment, clustering, records and log forwarding (verify current).
- Thales Luna HSM 7 documentation: <https://thalesdocs.com/gphsm/luna/7/> — HA groups, cloning, audit logging, roles (verify current).
- NIST CMVP validated modules search: <https://csrc.nist.gov/projects/cryptographic-module-validation-program> — certificate records for FIPS 140-3 claims.
- NIST SP 800-57 Part 1, *Recommendation for Key Management* — lifecycle and cryptoperiod guidance behind §1 and §6.
- OASIS KMIP specification — the protocol behind the backup client's key requests in §2 and §9.
- This repo: [Syslog](../06-syslog.md) · [Log Sources and Integration](../05-log-sources-and-integration.md) · [Parsing](../03-parsing.md) · [Normalization](../04-normalization.md) · [Detection Rules Explained](../07-detection-rules-explained.md) · [Common Concepts](../siem-platforms/00-common-concepts.md) · [Rules Index](../../RULES_INDEX.md) · [Sigma pack](../../sigma/README.md)
