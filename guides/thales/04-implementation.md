# Implementation: Deploying, Operating and Monitoring a Key-Management Estate

> Part 24 of the SOC & SIEM Fundamentals series, in the [Thales](README.md) section. This guide turns the concepts from [Cryptography Foundations](00-cryptography-foundations.md), [HSM Fundamentals](01-hsm-fundamentals.md), [CipherTrust Manager](02-ciphertrust-manager.md) and [Use Cases](03-use-cases.md) into a deployed, monitored system, using Meridian Pay (`meridianpay.example`) as the worked example throughout.
>
> **Last verified: 2026-12.** Product details tagged **(verify current)** — versions, licensing mechanics, interface names and log formats — must be checked against the current vendor documentation before you build on them. The full list is in [Things that change](#things-that-change) at the end.

**In one line:** implementation is where key management stops being a diagram and becomes an operational discipline — decisions first, hardware second, monitoring from day one, and a restore drill you have actually performed.

## What you'll learn

- Phase 0 decisions that cannot be retrofitted cheaply.
- Meridian Pay's two-site reference architecture and an eight-week phased deployment with exit criteria.
- Key ceremonies, HA versus backup/restore/DR, migration (re-key vs re-wrap), and upgrade pitfalls.
- Implementing both products step by step (HSM first, then the key manager, then the first connector), with a network-ports table.
- Upgrading both products safely: staged cluster upgrades, HSM firmware/client pairing, rollback decisions and a post-upgrade verification checklist.
- SIEM onboarding: five log sources, transport, field mapping, silence monitoring, detections D1–D3.
- The Night Shift incident from the key team's chair.

## 1. Phase 0 decisions: decide before you install

In one line: the expensive mistakes in key management are made on paper, before any hardware is racked.

Phase 0 is a short, formal decision phase. Its output is a one-page architecture decision record, not a purchase order. Six questions:

**Form factor: physical, virtual, cloud, or service?** (verify current). The choice follows where keys must be usable and who operates patching. Meridian Pay's cardholder databases are on premises, so its control plane starts on premises; its one public-cloud workload is served later through cloud key management.

**Root of trust: internal or external hardware?** Anchoring the key manager's master keys in an external HSM (supported options verify current) makes them inherit the HSM's tamper response and FIPS boundary. Meridian Pay chooses an external HSM root of trust for its key manager and general-purpose PKI. Payment processing is **not** consolidated onto that tier: PIN and card processing stay on a separate payment HSM with its own host interface and audit scope (see §2). Keep two different "roots" separate in your head from here on:

| Root | Where it lives | Used how often |
|---|---|---|
| Key-manager root of trust (master-key hierarchy anchor, `ctm-root`) | Online HSM partition | Every second — it anchors daily key operations |
| PKI root CA key (`pki-root`) | Offline HSM, powered off in a safe | A few times a year, in ceremonies only (§2) |

**Which FIPS level does which regulation require?** FIPS 140-3 Level 3 (identity-based authentication plus tamper response) is the common target for payment and PKI estates. Trace the requirement to a specific obligation (PCI DSS/PIN, PKI policy), and record the CMVP certificate number for the exact firmware you will run.

**Who holds which duty?** Name the Security Officer, Crypto Officer(s), Crypto Users and Auditor before installation. No single person should create a key, grant themselves its use, and erase the evidence; split knowledge and dual control (M-of-N) govern the most sensitive operations. This is an organisational decision with names and deputies, not a settings page.

> **SOC angle:** the Phase 0 duty roster is a detection input. Your SIEM rules in §8 need to know which identities are legitimate key administrators, because "admin action by an identity outside the key-admin group" is half of detection D3.

**Naming conventions.** Decide key labels, partition and domain names before the first key exists. Encode owner, purpose and environment, and keep the name stable across versions — version is an attribute of the key object, not part of its name (`meridian-tde-master`, currently at material version 3, written `meridian-tde-master-v3` in log samples where the version is shown). One exception: where a database-driven TDE rekey creates a *new key object* rather than a new version (guide 02 §5), the new object gets its own label and the version suffix records that lineage — six months later the label is all an analyst sees in an alert.

**Cryptoperiods and rotation policy.** Per key class: how long a version may be used, what triggers rotation, how long retired versions are kept for decryption. These feed monitoring: a key destroy matching the retention schedule is routine; one that does not is an incident.

> **Common misconception:** "We will sort out roles and naming after the pilot." Pilots have a habit of becoming production. Retrofitting separation of duties onto live keys means re-issuing credentials and re-granting rights under time pressure — exactly the conditions that produce the permission failures in guide 05.

## 2. Reference architecture for Meridian Pay

In one line: two sites, clustered control plane, the key manager's root of trust anchored in an online HSM HA group, a separate offline root HSM for the PKI root CA key that is **not** in the HA group, and one offline backup device that never touches the network except during a ceremony.

Meridian Pay's estate: Oracle and SQL Server databases with cardholder data; web tier behind TLS-terminating load balancers at `www.meridianpay.example` (203.0.113.20); internal PKI with offline root CA; a code-signed mobile app; one public cloud; nightly backups to `SRV-BACKUP01` (10.0.5.23); a PIN-processing team. Its key-management layer:

| Component | Placement | Holds | Never holds |
|---|---|---|---|
| Key-manager node (CipherTrust Manager) | 2 today, one per site, clustered (target: 3 — see cluster note below) | Key metadata, policies, domains, audit records; managed key material stored encrypted under the HSM-anchored master-key hierarchy; wrapped data-plane DEKs | Plaintext data-plane DEKs at rest (they live wrapped, with the data). Note the distinction: keys the manager itself holds exist in plaintext in service memory during operations such as a KMIP `Get` that returns material to a client |
| Network HSM (Luna family, S790 tier — see sizing) | 2, one per site, one HA group | Online partitions only: `ctm-root` (key-manager root of trust), `pki-issuing`, `tls-web`, `codesign`, `pay-sign` (payment-file signing) | Application data; the PKI root CA key (offline, next row) |
| Offline root HSM (general-purpose, dedicated) | 1, powered off in a safe | `pki-root` partition: the PKI root CA key only. **Not in the HA group, never cloned to the online pair** | A network connection outside a ceremony; any daily workload |
| Backup HSM | 1, offline in a safe | Cloned partitions for restore | A network connection (except controlled restore) |
| Database connectors / EKM providers | Each database host | Config + credentials to reach the key manager | TDE master key in plaintext |
| TLS-tier HSM clients | Load-balancer hosts — the TLS termination point for `www.meridianpay.example` (203.0.113.20); web servers behind the balancers hold no HSM session | PKCS#11 config + client certificate | TLS private key as a file |
| Cloud key-management connector | Control plane → cloud KMS | BYOK material in transit (wrapped), cloud key inventory | Plaintext cloud keys outside the KMS |
| Backup client | `SRV-BACKUP01` (10.0.5.23) | KMIP registration + certificate; a per-job DEK in host memory **only while a backup job runs** (backup software encrypts locally, so the DEK must be present in memory during the job) | Backup encryption keys stored at rest on the host |
| SIEM collectors | Per site | Buffered log queues | — |

```mermaid
flowchart LR
    subgraph SiteA["Site A"]
        CTMA["Key-manager node A"]
        HSMA["Network HSM A"]
        DBA["Oracle / SQL Server"]
        WEBA["LB / TLS tier 203.0.113.20"]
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
    ROOT["Offline root HSM: pki-root (powered off, NOT in HA group)"]
    CTMA --> SIEM["SIEM collectors"]
    CTMB --> SIEM
    HSMA --> SIEM
    HSMB --> SIEM
```

In prose: each site has one key-manager node and one online HSM; nodes cluster-replicate, online HSMs form an HA group with cloned partitions. Databases get TDE master keys from the nearest node; the load-balancer tier uses the HSM directly for TLS signing; the backup server requests keys over KMIP; everything forwards logs to the SIEM. The offline root HSM and the backup HSM appear only during ceremonies and restores.

**Cluster-size note (honest architecture).** Cluster quorum designs generally prefer an odd node count so a partitioned cluster can still reach majority (quorum model and tie-break options verify current). Meridian Pay's two-node cluster is therefore a starting point, not the target: the target is three nodes (a second node at the primary site), and until it lands, the two-node quorum/tie-break configuration is a recorded open risk with a vendor-supported setting (verify current), not an assumption that two nodes are ideal.

**Partition map (one naming record for the whole estate).**

| Partition | Where | Holds | In HA group? |
|---|---|---|---|
| `ctm-root` | Online HSM pair | Key-manager root of trust (master-key hierarchy anchor) | Yes — cloned |
| `tls-web` | Online HSM pair | TLS private keys for the LB tier | Yes — cloned |
| `pki-issuing` | Online HSM pair | Issuing-CA key | Yes — cloned |
| `codesign` | Online HSM pair | Code-signing key | Yes — cloned |
| `pki-root` | Offline root HSM only | PKI root CA key | **No** — powered off; backed up only to the backup HSM under ceremony |

Two names you will *not* find as HSM partitions here, deliberately: there is no `db-tde` partition, because TDE master keys (e.g. `meridian-tde-master`, material version 3) live in the key manager under its HSM-anchored hierarchy (`ctm-root`) and are served to databases through their EKM/PKCS#11 paths; and there is no nightly-backup partition, because backup keys are served by the key manager over KMIP. The *backup HSM* is a restore device, not a partition the backup job talks to. One more name *does* belong here: `pay-sign` is an online partition on this pair, because signing payment *files* is a general-purpose HSM job. What never belongs here is PIN cryptography — card PIN processing and PIN-block translation live on the separate payment HSM (guide 01 §10), a different device class.

**Who manages what (avoid a common overclaim).** Luna-resident keys (TLS, issuing-CA, code-signing) have their lifecycle managed through Luna tooling and partition roles — the key manager does not manage those keys' lifecycles. The key manager manages its own keys, clients and policies; its built-in local CA exists to issue client-registration certificates, and is not the enterprise PKI's manager. The enterprise PKI's root and issuing keys live in the HSM partitions above under PKI ceremonies (§4).

Two emphases. **Partitions separate duties:** issuing-CA, TLS, code-signing and key-manager-root keys sit in different online partitions under different Crypto Officers, so one compromised credential cannot reach every key class — and the PKI root CA key is not online at all. **PIN processing is not on these HSMs:** it uses a payment HSM with its own host interface and PCI HSM requirements (verify current), keeping two audit scopes apart.

> **Interview angle:** "Walk me through a key-management architecture for a payments company." — Answer with tiers, not products: data-encryption keys with the data, key-encryption keys in a clustered key manager, the key manager's root of trust in an HSM HA group with the PKI root CA key on a separate offline HSM outside that group, offline backup device, per-purpose partitions, and every tier forwarding audit logs to the SIEM. Then name the products that fill each tier.

### Worked sizing example: how many HSMs does the web tier need?

In one line: size on peak operations per second with headroom and one device down — not on average load with everything healthy.

Meridian Pay's TLS-terminating load-balancer tier at `www.meridianpay.example` (203.0.113.20) peaks at **2,000 new TLS connections per second**. State the assumptions before the arithmetic, because the conclusion depends on them: **(a) certificate key type ECDSA P-256** (an RSA certificate key would change the picture entirely), and **(b) HSM tier S790** (the top general-purpose tier; vendor-claimed P-256 signing throughput by tier at verification: S790 ≈ 22,000 ops/s, S750 ≈ 10,000 ops/s, S700 ≈ 2,000 ops/s — vendor claims for specific model, firmware, curve and session conditions, not guarantees; verify current and load-test with your key sizes). This example uses a conservative 20,000 ops/s for the S790. In TLS 1.3 each *full* handshake requires one ECDSA signature by the server's certificate key, so the worst case is 2,000 HSM sign operations per second. One assumption softens that: **session resumption** (TLS 1.3 PSK resumption / session tickets) lets returning clients skip the certificate signature, and the estate assumes 60% of peak connections resume.

| Step | Arithmetic | Result |
|---|---|---|
| Gross peak demand (no resumption credit) | 2,000 handshakes/s × 1 sign each | 2,000 ops/s |
| Expected demand with resumption | 2,000 × (1 − 0.60) | 800 ops/s |
| Design demand (conservative: no resumption credit, +30% safety margin) | 2,000 × 1.30 | 2,600 ops/s |
| Utilisation of one HSM at design demand | 2,600 ÷ 20,000 | 13% |
| HA check — one of two HSMs down, survivor carries all | 2,600 ops/s on 1 HSM | 13% — still meets peak |
| Normal HA split (both up) | 2,600 ÷ 2 per HSM | 1,300 ops/s each (6.5%) |
| Tier check — same design demand on an S700 | 2,600 ÷ 2,000 (vendor-claimed S700 P-256 rate) | **130% — fails**: design demand exceeds one S700's total claimed capacity, so the tier choice is load-bearing, not a detail |

**Conclusion:** two HSMs suffice — throughput headroom is roughly **7.7×** (20,000 ÷ 2,600) even with one device down, so the pair is sized by availability (N+1), not by operations. A third HSM is a growth and maintenance decision: it lets one device be patched while N+1 still holds, absorbs a site loss plus a concurrent failure, and covers CA/code-signing bursts that share the tier. Caveats: the arithmetic is tier- and curve-sensitive (on an S750 the same design demand is 26% of one device — workable, thinner; P-384 costs more than P-256; RSA signing would change the picture entirely), averages hide queueing latency at bursts, and network round-trips to a remote HSM can dominate handshake time long before ops/s does. Re-run the table with measured resumption rates after go-live.

## 3. Deployment phases 0–4 over ~8 weeks

In one line: five phases, each with an exit criterion you can test, so "deployed" never means "installed and hoped".

| Phase | Weeks | Work | Exit criterion |
|---|---|---|---|
| 0 — Decisions | 1 | §1 decision record; duty roster; naming/cryptoperiod policy; FIPS cert pinned to firmware | Signed record; officers + deputies named |
| 1 — HSM foundation | 2–3 | Install online HSM pair + offline root HSM; online partitions; first ceremonies (§4) incl. offline `pki-root` creation; HA cloning of online partitions only; offline backup | Failover test passes (kill one HSM path, clients continue); `pki-root` verified absent from the HA pair; backup sealed, evidence filed |
| 2 — Key-manager cluster | 3–5 | Install nodes; cluster; HSM root of trust; directory auth (LDAP/OIDC, verify current); domains; first clients | Node shutdown survived; test key from node A usable via B; directory logins work |
| 3 — First connector, shadow | 5–7 | Non-prod TDE end to end, then production Oracle in shadow; one rotation rehearsal | DB restarts against external master key; rotation needs no app change |
| 4 — Monitoring, DR, go-live | 7–8 | Forward all sources (§8); build D1–D3; first restore drill (§5); Night Shift tabletop (§9) | Drill evidence signed; detections fire on tests; silence monitoring live |

Three habits make this survivable. **Shadow before switch:** the new key path runs non-exclusively first, so rollback is a configuration change. **Test the failure:** every exit criterion includes a deliberate break (node shutdown, HSM path kill, restore). **Monitoring is a phase:** forwarding starts in Phase 2; detections are Phase 4 acceptance criteria.

### Worked deployment: building the HA pair (Phase 1 detail)

The Phase 1 exit criterion — "failover test passes" — is earned by this sequence (generic steps; vendor commands verify current):

1. **Rack and network.** Install both HSMs, assign management/client addresses, confirm NTP and syslog forwarding. *Exit:* both devices reachable, clocks within tolerance, logs arriving in the SIEM.
2. **Initialise HSM-A under ceremony.** Security Officer initialisation with the §4 script and witnesses; set SO credentials under dual control. *Exit:* signed ceremony record; SO login verified; audit export hashed.
3. **Create the online partitions.** Create `ctm-root`, `tls-web`, `pki-issuing`, `codesign` and `pay-sign`, each with its own Crypto Officer/User credentials and policy. In a **separate offline ceremony**, create `pki-root` on the offline root HSM; it is never cloned to HSM-B and the device returns to the safe powered off. *Exit:* partition inventory matches the §2 partition map; a test sign/verify succeeds in each online partition; `pki-root` exists only on the offline device.
4. **Clone the online partitions to HSM-B.** Establish the cloning domain (cloning keys generated and backed up under ceremony) and clone `ctm-root`, `tls-web`, `pki-issuing`, `codesign` and `pay-sign` to HSM-B — not `pki-root`. *Exit:* partition fingerprints/inventories match on A and B for the five online partitions; cloned test key signs on B.
5. **Configure the client HA group.** Register web-tier clients against the HA group (not a single device), with load-balancing/failover settings per vendor guidance (verify current). *Exit:* clients list both members; operations succeed via each member.
6. **Test failover.** Pull HSM-A's network connection during a synthetic handshake load. Expect the in-flight operation to fail and the client/handshake to retry on HSM-B — failover is retry with a timeout budget, not an invisible mid-operation handover. *Exit:* handshakes complete within the agreed retry/timeout budget; the SIEM shows the state change; measured failover time is recorded against the budget.
7. **Verify application continuity.** Run the full TLS smoke test at `www.meridianpay.example` (203.0.113.20) and a code-signing test on the surviving member, then restore HSM-A and confirm re-synchronisation. *Exit:* both tests pass; re-sync verified; no key exists only on one member.
8. **Document.** Record serials, firmware, partition inventory, cloning-domain custodians and failover timings in the runbook. *Exit:* an engineer who was not present could repeat the failover from the document alone.

> **SOC angle:** join from Phase 2. Onboarding logs while engineers and change windows are open is cheap; retrofitting forwarding later costs another window and leaves an evidence gap.

### Hands-on: Luna client, HA group, and proving "never left the HSM"

Commands below are the shape of the work; exact subcommands are **verify current** against your Luna client version — pin the version you verified against in your build record ("commands verified against Luna client X.Y on <date>") and re-check on client upgrades.

1. **NTLS trust exchange.** Copy the HSM server certificate to the client and register the client with the HSM (`vtl` / `lunacm` / lunash `client register` and `client assignPartition` family — verify current), assigning it to the partitions it may use.
2. **See both members.** `lunacm slot list` (verify current) shows the HA members as slots.
3. **Create the HA group** and add both members (`hagroup` subcommands — verify current), then synchronise so cloned partitions match.
4. **Prove custody with attributes.** Generate a test key in a partition and inspect it:
   `pkcs11-tool --module <Luna PKCS#11 library> --list-objects` — look for `never extractable`, `sensitive` and `local` flags on the generated key. Those three attributes, plus the ceremony record and a wrap-free audit log, are the evidence for "this key never left the HSM" (guide 05, interview bank).
5. **Demonstrate per-host revocation.** Deregister one test client (or unassign its partition) and confirm that host loses access while the other keeps working — the per-host cut-off of guide 01 §2, shown rather than asserted.

## 3A. Implementing both products, step by step

In one line: build the HSM first, then the key manager anchored in it, then connect them, then onboard the first workload — never the other way round, because every later step depends on the root of trust already existing.

Plain-words version of the order: the HSM is the safe; the key manager is the office that keeps the inventory and hands out keys under policy. You install the safe and decide who holds its combinations before you open the office. Each step below has an exit criterion — a test you can run — so "done" means proven, not installed.

| Step | Do this | Exit criterion |
|---|---|---|
| 1. Prepare | Phase 0 record signed (§1); rack space, network addresses, authenticated NTP, syslog forwarding to collectors, firewall rules from the ports table below; duty roster named | Officers and deputies named; clocks in tolerance; test syslog event visible in the SIEM |
| 2. Initialise the Luna HSMs | Install HSM-A and HSM-B; record serials and firmware and check the firmware against the CMVP certificate (§1, Things that change); Security Officer initialisation under ceremony (§4); set SO credentials under dual control (PED quorum on S-series, password variant mechanics verify current) | Signed ceremony record; SO login verified on both devices; audit export hashed |
| 3. Create partitions | Create the five online partitions (`ctm-root`, `tls-web`, `pki-issuing`, `codesign`, `pay-sign`) with separate Crypto Officers/Users; create `pki-root` on the offline root HSM in its own ceremony | Partition inventory matches §2 map; test sign/verify passes per online partition; `pki-root` absent from the online pair |
| 4. Build the HA group | Establish the cloning domain under ceremony; clone the four online partitions A → B; configure clients against the HA group, not a single device | Inventories match on A and B; test key signs via each member; failover test (§3) passes within retry budget |
| 5. Register HSM clients | Register the first Luna clients (load-balancer hosts for `tls-web`); install client software at the version paired with your firmware (verify current pairing); least-privilege partition access per client | Each client lists both HA members; a TLS handshake test at `www.meridianpay.example` (203.0.113.20) succeeds through each member |
| 6. Deploy CipherTrust Manager | Deploy node A (appliance or virtual form factor — options verify current); initial setup: admin account under dual control, NTP, syslog forwarding, interface certificates | Admin login works; audit records arriving in the SIEM; certificate expiry dates in the inventory with 30/14/7-day alerts |
| 7. Choose the root of trust | Decide internal vs external (HSM) root of trust at initial setup — this choice is made once, early, and is painful to change later (mechanics verify current). Meridian Pay chooses Luna as the external root: the `ctm-root` partition | Decision recorded in the Phase 0 record with the partition named; root-of-trust status shown healthy in the manager (wording verify current) |
| 8. Connect CTM to the HSM | Register the key manager as a Luna client of the `ctm-root` partition (connection mechanics verify current); generate/anchor the master-key hierarchy under ceremony oversight | A test key created in CTM is usable, and its protection chain traces to `ctm-root`; HSM audit log shows the manager's operations |
| 9. Cluster the second node | Deploy node B at the second site; join the cluster; verify replication with a canary key (create on A, use via B); record the two-node quorum setting as an open risk until the third node lands (§2) | Node A shutdown survived in test; canary key usable via B; replication status healthy on both nodes |
| 10. Configure domains, users, policies | Directory authentication (LDAP/OIDC, verify current); domains and roles per the duty roster; key policies (cryptoperiods, exportability defaults = non-exportable) | Directory logins work; a test user with no grant is denied key use (negative test passes); D3 test event fires on a role change |
| 11. First connector, in shadow | Register the first client (a non-production database TDE connector, then production Oracle in shadow — §3 Phase 3); issue its client certificate; test database restart against the external master key and one rotation rehearsal | Database restarts and opens against `meridian-tde-master-v1`; rotation needs no application change; rollback path (shadow config) proven |
| 12. Backup, monitoring, go-live gate | First full CTM backup with the backup key escrowed under dual control; clone online partitions to the backup HSM; D1–D3 live (§8); first restore drill (§5) | Restore drill evidence signed; detections fire on test events; silence monitoring live. Only then does the first production workload depend on the estate |

**Network ports (open only these, only between the named tiers).** KMIP port **5696** is the one port pre-verified in this guide set (the KMIP standard port, confirmed in vendor documentation at verification). Every other port below is marked **(verify current)** — confirm it against the official documentation for your exact version before writing firewall rules, because interface layouts change between releases.

| Flow | Port | Notes |
|---|---|---|
| KMIP clients (backup, storage) → CTM KMIP interface | 5696 | Pre-verified (see above); mutual TLS with registered client certificates |
| Admin browsers / REST API clients / `ksctl` CLI → CTM web interface | 443 (verify current) | The web interface serves the GUI and the REST API together; `ksctl` rides the same interface (verify current). Restrict to admin networks |
| Admin SSH → CTM | 22 (verify current) | An administrative interface — restrict to the admin jump host and monitor it under D3 |
| NAE clients → CTM NAE interface | 9000 (verify current) | Required when UC1 (database TDE) is deployed: the CTM-backed TDE connector path (PKCS#11 library / EKM provider) is CADP/NAE-based and talks to CTM's NAE interface (connector interface verify current); also required for NAE application-protection clients |
| Monitoring → CTM SNMP | 161/udp (verify current) | Read-only community/credentials per your monitoring standard (verify current) |
| CTM node ↔ CTM node (cluster replication) | Per vendor documentation (verify current) | Inter-site; protect and monitor — replication carries policy and key metadata |
| Luna clients (LB hosts, CTM) → Luna HSM client service | Per Luna client documentation for your client version (verify current) | Client-to-HSM traffic; keep clients network-close to an HSM (§2 sizing latency caveat) |
| CTM / HSMs → SIEM collectors | Syslog over TCP+TLS, collector port per your SIEM (6514 is the standard syslog-over-TLS port; verify your collector) | §8(b); persistent queues at the collector |
| All tiers → NTP | 123/udp | Authenticated NTP where supported; drift alerting (§7 pitfalls, guide 05 F12) |

**Sizing pointer:** order hardware from the worked sizing example in §2 — S790 tier, ECDSA P-256 certificate keys, design demand 2,600 ops/s, ~7.7× headroom with one device down — and re-run that table with your own connection rates, resumption rates and certificate key types before purchase. If your numbers land on a smaller tier, the S700 failure line in §2's table is the warning to heed.

> **Common misconception:** "Install the key manager first and add the HSM later." Adding an external root of trust after keys exist means re-anchoring the master-key hierarchy under live keys. HSM first is not ceremony for its own sake; it is the order that avoids a migration (§6) inside your own deployment.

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

### Ceremony script excerpt (what the evidence pack actually looks like)

| Step | Operator | Witness | Expected output | Actual output | Hash/initials |
|---|---|---|---|---|---|
| 1. Verify HSM serials against asset record | CO-1 | Auditor | Serials match record | Match | ___ |
| 2. Activate partition with M-of-N PED keys | CO-1..3 | Auditor | Partition active, quorum 3-of-5 | Active | ___ |
| 3. Read request hash aloud; compare to approved script | CO-2 | CO-1 | Hash matches script v<hash> | Match | ___ |
| 4. Sign issuing-CA certificate | CO-1 | All | Certificate issued, serial recorded | Serial ___ | ___ |
| 5. Deactivate partition; power down to safe | CO-3 | Auditor | Partition inactive; seal number recorded | Seal ___ | ___ |
| 6. File evidence pack; notify SOC of in-window root use | Auditor | — | Pack filed; SOC ticket ___ | Filed | ___ |

Any deviation from "expected output" stops the ceremony — that sentence, plus the witness initials per row, is what turns a script into evidence (guide 05 Q19).

## 5. HA, backup, restore and disaster recovery

In one line: high availability keeps you running through a failure; backup brings you back after a loss; they are different controls and you need both.

**HA** has two layers here: the HSM HA group (cloned partitions, client failover) and the key-manager cluster (replicated configuration and key metadata; model and node limits verify current). HA covers device failure, site power loss and maintenance. It does not cover logical damage: delete a key and replication deletes it everywhere; corrupt a policy and both nodes enforce it. HA is availability, not recoverability.

> **Common misconception:** "We have HA, so we have backup." HA replicates mistakes at line speed. Backup is a point-in-time copy, ideally offline, that replication cannot reach. An estate with HA and no tested backup is one bad change away from permanent key loss — and permanent key loss usually means permanent data loss.

**Backup** exists at both tiers. Online HSM partitions are cloned to the offline backup HSM under ceremony (§4), which then returns to the safe; the offline `pki-root` partition gets its own backup clone to the backup HSM under a separate ceremony and quorum, so a restore of daily partitions never requires bringing the root online. Key-manager backups capture configuration, policies and wrapped keys, protected by a backup key escrowed under dual control, separately from the backup files (mechanics verify current). Backups are encrypted, integrity-checked and copied off-site.

**Restore** is a drill, not a hope. Meridian Pay runs a **quarterly restore drill**: restore the key-manager backup onto an isolated node, restore an HSM partition into a test partition, prove a wrapped database key unwraps, and prove a backup file on `SRV-BACKUP01` (10.0.5.23) decrypts — with timed evidence. "Restore drill or it didn't happen": an untested backup is a hypothesis.

**Worked drill (quarterly, timed — timings illustrative).** Meridian Pay's drill rehearses the HSM restore end to end: (1) two custodians retrieve the backup HSM from the safe and verify seal numbers against the ceremony record; (2) the backup device is connected to an isolated restore network and the `tls-web` partition is restored onto a spare HSM under quorum (PED quorum holders present in person; mechanics verify current); (3) the restored partition signs a known test message, and the signature is verified against the partition's known public key from the inventory record — proving the restored key is the right key, not merely *a* key; (4) the wrapped test database key unwraps and a sample backup file decrypts; (5) timings, seal numbers, verification results and audit-log hashes are filed as evidence; (6) the backup device is re-sealed and returned to the safe. Total elapsed time in the illustrative run: **47 minutes**, against a 4-hour recovery objective. **Failure branch:** if the required quorum holders are unavailable — one custodian on leave, another's token expired — the restore cannot start and the drill *fails*, even though the backup is intact. That is the drill working: the fix is roster depth (at least two more quorum holders than the threshold requires, across sites and leave calendars), not a weaker quorum. A drill that fails on people is cheaper than a disaster that does.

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

**Costed comparison (illustrative rates — measure your own).** Take an estate with 10,000 DEKs protecting 2 TB of data. A wrapped 256-bit DEK under AES Key Wrap is 40 bytes, so all wrapped DEKs together are 10,000 × 40 = **400 KB**. Re-wrapping them costs 10,000 unwraps + 10,000 wraps = **20,000 wrap operations** against the manager/HSM; at an illustrative sustained 1,000 wrap operations/second that is about **20 seconds** of cryptographic work (plus application and audit overhead — the real elapsed time is dominated by change control, not arithmetic). Re-keying instead means re-encrypting 2 TB; at an illustrative sustained 500 MB/s end-to-end (read, decrypt, encrypt, write), that is 2,000,000 MB ÷ 500 ≈ **4,000 seconds ≈ 67 minutes** for one stream, before verification, backup refresh and downtime planning — and every backup taken under the old DEKs must be handled too. Same decision, three orders of magnitude apart in data touched: that gap is why re-wrap-first is the default and re-key is reserved for distrusted keys. Re-run both lines with your measured wrap rate and storage throughput; the conclusion is robust, the exact minutes are yours to measure.

**Software-keystore migration** adds inventory: key files hide in config directories and old backup images. Each found key is either imported under policy (accepting it was once exportable, replacement scheduled) or replaced by a fresh HSM-resident key with dependents re-issued. For TLS keys, re-issue beats import: a key that lived as a file should be retired, not promoted.

**Worked example: importing a software TLS key (wrapped import).** Meridian Pay inherits a legacy service whose TLS private key lives as a `.pem` file on its server. First, the physics of import, because a common description of it is impossible: a wrapping key generated inside the HSM and never leaving it **cannot wrap a key that is still outside the HSM**. Wrapping must happen where the outside key is, so the wrap uses a key whose wrapping half can be outside while the unwrapping half stays inside — a transport key pair — or the key enters through an HSM import mechanism under dual control (supported mechanisms and tooling verify current). The controlled path:

1. **Generate a transport key pair in the target partition** (`tls-web`): the private half stays in the HSM, non-extractable, marked unwrap-only; the public half is exported to the import tool. (Equivalently, wrap under a key-encryption key the HSM can unwrap — the requirement is the same: wrap outside, unwrap only inside.)
2. **Wrap on the source host.** The vendor import tool reads the `.pem` file and wraps the private key under the transport public key. Be honest about where plaintext exists in this step: **in the import tool's memory on the source host** — the same host that already held the file, so the exposure is not new, but it is real. Run the tool on a hardened, isolated host, with no other copies, and clear temporary files afterwards.
3. **Import and lock down.** The wrapped blob travels to the HSM, is unwrapped inside the partition, and the key is stored **non-extractable** (`CKA_EXTRACTABLE = false`) with a label recording its origin (`tls-web-legacy-imported-v1`). Two consequences follow, and interviews probe both. *Future:* with extractability off, the key can never be wrapped out or re-exported again — a later migration must replace it, not move it. *Past:* `CKA_NEVER_EXTRACTABLE` stays **false forever** — the key was once in software, potentially copied, and no import can rewrite that history. Non-extractable-from-today and never-extractable are different claims; an imported key can only ever make the first.
4. **Repoint and verify.** Point the application from the `.pem` file to the PKCS#11 interface, restart in a change window, and verify signing with a real TLS handshake plus an HSM audit record of the sign operation.
5. **Destroy the file copies.** Securely delete the `.pem` file and hunt backup images and configuration repositories for other copies; each copy found is recorded, because each one is part of the key's history.
6. **Schedule the replacement.** Import is a bounded transition: generate a fresh key inside the HSM and re-issue the certificate on a dated plan, retiring the imported key.

**Policy guidance:** for crown-jewel keys (CA keys, code-signing keys, long-lived TLS keys on high-value services), skip import entirely — generate fresh in the HSM and re-issue, retiring the file-lived key outright. Import earns its place only where re-issue cannot happen immediately, and its audit record should say so.

> **SOC angle:** migration spikes legitimate exports/imports. Correlate D2 against the migration plan and tickets — agree expected key IDs and windows in advance — never blanket-suppress.

## 7. Upgrading both products (and change management)

In one line: upgrade discipline is generic — release notes, compatibility, backup, one node at a time — but key management adds two twists generic discipline alone will not catch: authorisation drift, and firmware that may not let you go back.

Plain-words version: upgrading the key manager is like renovating the office while the safe stays in use — do one room at a time and prove people can still get their keys after each room. Upgrading the HSM is like changing the safe's lock mechanism — check the new mechanism is still the certified one, and assume you may not be able to refit the old one.

### Before any upgrade (both products)

1. **Read the release notes** for behaviour changes, removed features and changed defaults — not just the version number.
2. **Check the compatibility matrix**: key-manager version against every connector/client version in the estate, and Luna firmware against Luna client versions (pairings verify current). An unsupported pairing found in the window is an outage you scheduled.
3. **Take a fresh backup and secure the backup key**: full key-manager backup completed and integrity-checked, backup key confirmed in dual-control escrow, HSM partition clones current. A backup whose key nobody can find is not a backup (guide 05, F7).
4. **Check the licence** for features the new version gates or re-counts (licensing mechanics verify current) — discover licence expiry in the plan, not in the window.
5. **Export the before-state**: effective permissions per production key and service account, certificate inventory with expiry dates, partition/key inventory, clock offsets. The after-state diff is your fastest diagnosis (guide 05, F3/F13).
6. **Define rollback criteria in advance**: the specific test failures (workload smoke test, replication not converging, key operation failing) that stop the upgrade and trigger rollback, and who may call it. Deciding this mid-incident is how windows overrun.

### Upgrading CipherTrust Manager (staged cluster upgrade)

1. Confirm prerequisites above, plus cluster health green on every node and replication caught up before you touch anything.
2. **Upgrade one node at a time.** Take node B through the vendor upgrade procedure (mechanics verify current) while node A carries production.
3. **Verify replication** after the upgraded node rejoins: replication status healthy, and a canary test — create a test key on A, use it via B, and the reverse. Do not proceed on a status light alone.
4. **Smoke-test workloads against the upgraded node**: a database TDE test-open, a KMIP client connect and test-key retrieval, an admin login via directory auth. Platform tests prove the platform runs; workload tests prove accounts can still use keys.
5. Only then upgrade node A the same way, and repeat the replication and smoke tests.
6. Keep the previous version's installers and the pre-upgrade backup until the new version survives a full business cycle (database restart, backup run, rotation).

**Rollback, generically:** rollback criteria are the triggers from step 6 above. How rollback works depends on the vendor procedure for your version (verify current), but generically it is a **restore**, not a downgrade-in-place: stop, restore the pre-upgrade backup (or snapshot, where supported) onto the node, rejoin the cluster, and reconcile anything created after the backup point — keys or policy changes made during the failed window must be inventoried and re-applied or consciously dropped. That reconciliation cost is why the rollback decision point sits early: the longer production runs on a half-upgraded cluster, the more there is to reconcile. Forward-fixing (patching the new version) beats rollback when the fault is understood and small; rollback beats forward-fixing when key access itself is broken and the cause is unknown.

### Upgrading Luna HSMs (firmware and clients)

1. **Pair firmware and client versions**: check the firmware/client compatibility pairing for every client type (LB hosts, key manager, code-signing) before the window (verify current). Upgrade clients and firmware in the order the vendor specifies for your pairing.
2. **Check the certificate before the firmware**: the FIPS 140-3 validation attaches to specific firmware (Things that change). Upgrading firmware can move you off the validated firmware on the CMVP record — confirm the target firmware's certificate status, or record the deviation as a risk decision.
3. **HA member order — standby first.** Take one HA member (say HSM-B) through the firmware upgrade while HSM-A carries the load; clients keep working through the HA group.
4. **Partition sync check**: before the upgrade, confirm partition inventories match on both members; after HSM-B returns, confirm it re-synchronises and a test key signs via B before touching HSM-A.
5. **Quorum holders present.** Schedule the window when the PED quorum holders (S-series) or the required officers (password variants) are physically available — firmware operations and any recovery path may need them, and a window that fails on absent people teaches the §5 drill lesson the expensive way.
6. Upgrade HSM-A the same way; repeat the sync check and test signs on both members.
7. **Rollback limits:** HSM firmware downgrade may be restricted or unsupported once upgraded (verify current for your model and target version). Plan the HSM upgrade as forward-only unless the vendor confirms a downgrade path in writing: the safety net is the HA member still on the old firmware plus the backup HSM, not a downgrade button.

### Find your path first, and the change record

**Step 0 — find your supported path.** Before touching a node, check the vendor's supported-upgrade-path table for your current version: moving between LTS lines (for example 2.11.x-LTS → 2.23.x-LTS) may require intermediate hops, and skipping one is the most common upgrade failure (hop list verify current — never invent it). The mechanics then run in the vendor's order: for CTM, copy the signed archive to the node over SSH as the admin user, verify its checksum, take a backup and confirm the backup key works, run the upgrade (script name verify current), then confirm node version, replication health and the canary key before moving to the next node. For Luna, check the firmware/client pairing in the release notes — whether clients or firmware go first is version-specific (verify current) — then apply the firmware update, confirm the target firmware appears on the CMVP certificate, and record any FIPS-mode deviation in the change record.

**One-page change record (go/no-go gates):**

| Gate | Evidence required | Go / no-go |
|---|---|---|
| Path | Supported-path table entry for from→to versions, hops listed | No-go if a hop is skipped |
| Backup | Fresh backup taken; backup key confirmed; restore rehearsed in lab | No-go without a tested restore |
| Canary | Test key created/used successfully on upgraded node 1 | No-go if canary fails |
| Replication | Cluster replication healthy after node 1 | No-go on replication lag/errors |
| Rollback | Rollback trigger and owner named before starting | No-go unnamed |
| FIPS | Target firmware on CMVP certificate; deviations recorded | Record, or no-go per policy |

### Post-upgrade verification checklist

Run every line, in the window, and file the evidence with the change record:

- [ ] Logins: key-manager admin (directory auth), HSM Security Officer / Crypto Officer / Crypto User test logins on both members
- [ ] Key operations test: sign/verify in `tls-web`, wrap/unwrap a test key, test key usable from both cluster nodes and both HSM members
- [ ] KMIP client connect: backup client connects, retrieves a test key, audit record shows the retrieval
- [ ] Database path: TDE test-open (or production restart test) against the external master key
- [ ] Audit forwarding: test events from CTM and both HSMs visible in the SIEM; D1–D3 test events fire; silence monitoring green
- [ ] HA status: CTM replication healthy with canary key A→B and B→A; Luna HA group shows both members in sync
- [ ] Permission diff: effective permissions match the pre-upgrade export, or every difference is explained and approved
- [ ] Certificate scan: no interface or client certificate inside 30 days of expiry; clocks within tolerance on all tiers

### Common upgrade pitfalls: symptom → cause → fix

| Symptom | Likely cause | Fix |
|---|---|---|
| Service account can no longer use its key (database won't open) | Role/group remapping during upgrade or policy migration dropped the grant (guide 05, F3) | Diff effective permissions against the pre-upgrade export; re-grant minimum rights under change control; add the account/key pair to the smoke tests |
| TLS failures start exactly at the upgrade | An interface or client certificate expired on its own schedule and the restart was the first event to exercise it (F9/F1) | Renew under change control, node by node; 30/14/7-day expiry alerts; no window opens with an involved certificate expiring inside the window plus 7 days |
| A feature stops working or clients are refused after upgrade | Licence expiry or licence re-counting in the new version (mechanics verify current) | Check licence status and entitlement against the new version before the window; renew/true-up first |
| Intermittent mTLS failures, tokens "not yet valid" | Clock skew beyond tolerance, exposed by restarts (F12) | Compare clocks to a trusted source; restore authenticated NTP; drift alerting in seconds |
| Service will not start, or cannot read its config/keystore files | File ownership or service-account permissions changed by the upgrade (generic OS-level drift; exact paths verify current) | Compare ownership/permissions with the vendor's requirements for your version; restore the least-privilege service account's rights — never "fix" it by running the service as root/administrator |
| Events stop arriving in the SIEM after upgrade | Log format drift broke the parser, or forwarding settings reset (F10) | Re-validate the §8(c) field mapping against new samples; test event end to end; silence monitoring should have caught it — check why it didn't |
| Keys visible on one node/member but not the other | Replication or partition sync did not converge after the staged upgrade (F14) | Halt the staged upgrade; check sync status and version pairing; re-synchronise/re-clone under change control; never force-sync over newer production keys |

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
| Cloud KMS logs | Cloud key import, disable, deletion, use | Cloud half of BYOK/HYOK. Scope note: the repo's SOC-AZ-002 covers vault access and policy-change events (secret/key/certificate reads and access-policy writes) — it does **not** by itself cover key disable or scheduled-deletion operations, so add detections for key-state changes or record that gap explicitly |

Collect all five: incidents need correlation (key manager: a key was used; connector log: by which database; cloud log: was the cloud copy touched?).

### 8(b). Transport: syslog over TCP+TLS

Forward logs over syslog on TCP with TLS to a collector tier per site — the discipline of [Syslog](../06-syslog.md): TCP for delivery feedback, TLS for confidentiality and peer authentication, persistent collector queues so outages fill disk instead of dropping events. Size queues with the formula in [Common Concepts](../siem-platforms/00-common-concepts.md) (peak EPS × event size × outage seconds × 1.5); alert at 50% queue use. Where formats or forwarders offer a choice (verify current), prefer what your SIEM parses natively and record it — format drift after upgrades silently breaks parsing (guide 05, F10). General method: [Log Sources and Integration](../05-log-sources-and-integration.md).

### 8(c). Parsing and field mapping

Parse first, normalize second — the repo's standing order ([Parsing](../03-parsing.md), then [Normalization](../04-normalization.md)). Start from one real event, not from a table. *Illustrative sample (sanitized shape, verify against your version):* a key-manager audit record for a failed login:

`{"time":"2026-12-09T03:00:14Z","actor":"<crypto_user_id>","action":"login","result":"failure","reason":"invalid credential","src_ip":"203.0.113.20","domain":"prod"}`

Read it as a sentence: at 03:00:14, this actor tried to log in from 203.0.113.20 and failed. Mapping that one line gives you the fields every detection needs — `time` → `<timestamp>`, `actor` → `<actor>`, `action` → `<operation>`, `result` → `<result>`, `src_ip` → `<source_ip>`, `domain` → `<domain_partition>`. The table below is that same mapping generalised to all five sources. Until you hold verified sample logs from your own estate, treat every field name below as a placeholder in angle brackets, to be replaced from real samples during onboarding:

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

- **Detects:** failed logins to an HSM role (Security Officer, Crypto Officer, Crypto User) or a key-manager admin/API account from one source within 10 minutes, at **per-role thresholds that are part of the detection as specified**: ≥3 for privileged roles (Security Officer, Crypto Officer, key-manager admins), ≥5 for Crypto User and application identities — *or* any HSM lockout event. The thresholds are starting points to tune against your baseline; the tiering is not optional tuning, because a privileged-role burst and an application retry storm are different risks.
- **Why it matters:** HSM credentials gate every key in the partition. Failure bursts mean guessing, a stale-password application hammering (precursor to guide 05's F6), or insider probing; a production lockout is itself an availability incident.
- **Log source & key fields:** HSM syslog + secure audit log, key-manager audit: `<timestamp>`, `<actor>`, `<source_ip>`, `<domain_partition>`, `<result>`.
- **MITRE ATT&CK (v20):** T1110 (Brute Force); T1078 (Valid Accounts) if failures are followed by a success — pair with a "failures then success" variant, as SOC-WIN-001 does for Windows logons.
- **Illustrative samples.** *Illustrative sample (sanitized shape, verify against your version) — illustrative, verify format against your version's docs.* A Luna-style authentication-failure syslog line:
  `Dec 9 03:00:14 hsm-a.meridianpay.example luna-audit: event=auth_failure role=CryptoUser partition=tls-web result=CKR_PIN_INCORRECT src=203.0.113.20`
  A key-manager audit record for the same event (*illustrative sample, sanitized shape — verify format against your version's docs*):
  `{"time":"2026-12-09T03:00:14Z","actor":"<crypto_user_id>","action":"login","result":"failure","reason":"invalid credential","src_ip":"203.0.113.20","domain":"prod"}`

  | Raw token (illustrative) | Normalized field | Detection field |
  |---|---|---|
  | `event=auth_failure` / `"action":"login"` | operation = login | `<operation>` |
  | `result=CKR_PIN_INCORRECT` / `"result":"failure"` | result = failure | `<result>` |
  | `role=CryptoUser` / `"actor":"<crypto_user_id>"` | actor identity/role | `<actor>` |
  | `src=203.0.113.20` / `"src_ip":"203.0.113.20"` | source address | `<source_ip>` |
  | `partition=tls-web` / `"domain":"prod"` | partition/domain | `<domain_partition>` |

- **False positives:** applications retrying after a password rotation; monitoring probes with stale credentials; HA client reconnect storms after failover. First check: is the source a registered client host, and did a credential rotation just occur?
- **Triage addition — correlate with the backup job schedule.** If the source is the backup host (`SRV-BACKUP01`, 10.0.5.23) or any KMIP client, compare the failure window against the backup job schedule before classifying. Failures *outside* a job window suggest probing of a client that should be idle; failures *during* a job may be a stale credential breaking the job — and, critically, a success after failures during a job window means someone may have been present while a DEK sat in host memory (§9). Record job-window overlap in the triage notes; D2 depends on it.

#### D2. Key export, wrap-out or extractability change

- **Detects:** any operation that moves key material out of protected storage, or makes it possible to: export or wrap-out (or the attempt) of a private or master key, a change to a key's exportability attribute (`unexportable` on the manager side — change rules verify current; on the HSM side `CKA_EXTRACTABLE` cannot flip FALSE→TRUE, so watch partition cloning/wrapping policy changes, new extractable keys, and `C_WrapKey` calls instead), enabling a cloning/export-related partition or key policy (policy names verify current), download of a key-manager backup — **or KMIP material retrieval (`Get`) by a backup client outside its scheduled job window, or in bulk**. A `Get` during a scheduled job is the designed flow (the DEK enters host memory for the job, §9); a `Get` at an unscheduled hour is material leaving custody with no job to explain it.
- **Why it matters:** non-extractability is why the HSM exists; an export outside a ceremony is exfiltration of the crown jewels. Policy changes that *allow* export are the preparation step — the earlier, better signal.
- **Log source & key fields:** key-manager audit, HSM secure audit log: `<operation>`, `<key_id>`, `<actor>`, `<source_ip>`, `<change_ticket>` where stamped. Correlate with change-calendar and ceremony lookups.
- **MITRE ATT&CK (v20):** map the act to T1078 (Valid Accounts) — an export through the legitimate interface is abuse of a valid identity. If key material actually leaves, add the Exfiltration tactic (TA0010), mapped by transfer channel when known. List T1552.004 (Private Keys) and T1588.004 (Digital Certificates) separately as "possible downstream", not as the detected event.
- **Illustrative sample.** *Illustrative sample (sanitized shape, verify against your version) — illustrative, verify format against your version's docs.* A key-export audit line, sourced from the admin jump host `jump-admin.meridianpay.example` (203.0.113.30) — an admin action sourced from a web-tier address would itself be the anomaly:
  `{"time":"2026-12-09T11:42:03Z","actor":"<admin_id>","action":"key_export","key_id":"<key_uuid>","key_label":"meridian-tde-master-v3","result":"success","src_ip":"203.0.113.30","domain":"prod"}`

  | Raw token (illustrative) | Normalized field | Detection field |
  |---|---|---|
  | `"action":"key_export"` | operation = export | `<operation>` |
  | `"key_id":"<key_uuid>"` / `"key_label":...` | key acted on | `<key_id>` |
  | `"actor":"<admin_id>"` | actor identity | `<actor>` |
  | `"result":"success"` | result | `<result>` |
  | `"src_ip":"203.0.113.30"` | source address (admin jump host) | `<source_ip>` |

- **False positives:** scheduled backups (exclude by known backup identity plus schedule, never by identity alone); planned migrations and ceremonies (suppress only with a matching ticket or ceremony reference, never by blanket allowlist).
- **Triage addition — the job-schedule correlation (see §9).** For every D2 hit involving a backup client, answer three questions from the job schedule: was a backup job running at the event time, which DEK did it use, and does the event fall inside any host-compromise window? A `Get` inside a scheduled job on a healthy host is routine. A `Get` inside a job that overlapped a compromise means the in-memory DEK must be treated as exposed: rotate the backup keys and re-encrypt the affected backups before trusting them. A `Get` outside any job is investigated as export, full stop. Keep the neighbouring operation distinct in triage: KMIP `Get Attributes` returns metadata only — reconnaissance worth logging, but not material retrieval and not a D2-grade event on its own.

#### D3. Key-manager administrative or policy change outside change control

- **Detects:** creation of admin users, role/group membership changes, domain creation or deletion, authentication-source changes (LDAP/OIDC), changes to logging or syslog forwarding, disabling of audit, key deletion/destroy, or key-policy changes — made outside an approved window or by an identity outside the key-admin group.
- **Why it matters:** with admin rights an attacker need not steal keys — they can grant themselves key-use, or destroy keys for irrecoverable data loss (ransomware without encryption). Disabling forwarding is the blind-the-SOC step (cf. SOC-WIN-013, SOC-FW-012).
- **Log source & key fields:** key-manager audit: `<actor>`, `<operation>`, `<key_id>`/target, `<old_value>`/`<new_value>`, `<domain_partition>`, `<source_ip>`.
- **MITRE ATT&CK (v20):** T1098 (Account Manipulation) for role and membership changes; T1078 (Valid Accounts) where a legitimate admin identity is abused to make the change; T1485 (Data Destruction) for key destroy; **T1685 (Disable or Modify Tools)** — introduced in ATT&CK v19 (which revoked T1562 and merged its sub-techniques, including T1562.001 Impair Defenses: Disable or Modify Tools) and carried into v20; dual-cite as T1562.001 (≤v18) / T1685 (v19+) for readers on older matrices — for logging or forwarding disabled. Note what is *not* mapped: T1484 (Domain or Tenant Policy Modification) covers Active Directory Group Policy and domain-trust modification; a key-manager "domain" is not an AD domain, so T1484 does not describe CTM policy edits and is deliberately not used here.
- **Illustrative sample.** *Illustrative sample (sanitized shape, verify against your version) — illustrative, verify format against your version's docs.* An admin-change audit line:
  `{"time":"2026-12-09T22:15:47Z","actor":"<admin_id>","action":"role_member_add","target":"<user_id>","role":"key-admin","old_value":"not_member","new_value":"member","result":"success","src_ip":"203.0.113.30"}`

  | Raw token (illustrative) | Normalized field | Detection field |
  |---|---|---|
  | `"action":"role_member_add"` | operation = admin change | `<operation>` |
  | `"actor":"<admin_id>"` | actor identity | `<actor>` |
  | `"target":"<user_id>"` / `"role":"key-admin"` | change target | `<key_id>`/target |
  | `"old_value"` / `"new_value"` | before/after state | `<old_value>`/`<new_value>` |
  | `"src_ip":"203.0.113.30"` | source address (admin jump host) | `<source_ip>` |

- **False positives:** planned admin work — require the change-ticket correlation used in D2. Key destroy at end of cryptoperiod is expected and should match the retention schedule from §1.

> **SOC angle:** D1 = knocking, D2 = carrying keys out, D3 = rearranging the locks. Tune and review them as a set.

**D1 as a rule (placeholder fields — verify on real samples).** The §8(c) field mapping turns D1 into a portable rule. Role-tiered thresholds become two rules: a strict one for privileged identities, a looser one for service accounts with known burst patterns.

```yaml
title: Key Manager Authentication Failure Burst
id: 00000000-0000-4000-8000-0000000000d1
status: test
description: Repeated key-manager/HSM authentication failures for one identity (D1).
logsource:
  product: keymanager
  service: audit
detection:
  selection:
    action: auth_failure
  timeframe: 10m
  condition: selection | count() by actor > 20
level: high
```

Convert with your Sigma backend for your SIEM; the privileged-identity variant lowers the count threshold and raises the level. A Wazuh decoder sketch for the JSON audit sample is a `<decoder>` matching the JSON fields (`actor`, `action`, `result`) into `srcuser`/`action`/`status` — build it against a real sample from your estate, not against this page.

### 8(f). Per-SIEM onboarding notes

**Google SecOps.** Forward syslog to the forwarder tier over TCP+TLS, one log type per source. Built-in parser support is not assumed — custom parser likely required (verify current); map §8(c) fields into UDM (principal = `<actor>`/`<source_ip>`, target = `<key_id>`/`<domain_partition>`) and express D1 as a YARA-L threshold rule. See [Google SecOps](../siem-platforms/google-secops.md) §3–§4.

**IBM QRadar.** One syslog log source per component, TCP+TLS listeners. Built-in DSM support is not assumed — custom parser likely required (verify current); build a DSM with QID mapping for the §8(c) operations, then D1–D3 as CRE rules with a change-calendar reference set. See [IBM QRadar](../siem-platforms/ibm-qradar.md) §3–§4.

**FortiSIEM.** Register nodes and HSMs as devices so CMDB enrichment attaches to events; collectors take TCP+TLS syslog. Built-in device-type support is not assumed — custom parser likely required (verify current); define event types for §8(c) operations and build D1–D3 as subpattern rules with ceremony-calendar watch lists. See [FortiSIEM](../siem-platforms/fortisiem.md) §3–§4.

**Wazuh.** Syslog to the manager (agents on connector hosts for client logs); write decoders for both formats. Built-in decoders are not assumed — custom parser likely required (verify current); D1 as frequency rules, D2/D3 as field-matched rules with CDB lists for change windows. See [Wazuh](../siem-platforms/wazuh.md) §3–§4.

**Splunk and others via Sigma.** No Splunk guide exists in this repo; write D1–D3 as Sigma rules over the §8(c) fields and convert via the [Sigma pack](../../sigma/README.md). Sigma versions are planned with the other dialects once verified samples fix the placeholders.

## 9. Night Shift epilogue: the key-management view

In one line: when the backup server is compromised, the key team's job is to prove exactly what key material the attacker could and could not have reached — and the honest answer has a timing condition in it.

The repo's canonical Night Shift incident (see the [SIEM Platforms section](../siem-platforms/README.md) for the single source of truth) runs as follows. The attacker at 203.0.113.9 makes 14 failed logons against `SRV-BACKUP01` (10.0.5.23) between 02:10 and 02:13, succeeds at 02:13, triggers the U1 detection at 02:14, accesses LSASS at 02:16, deletes shadow copies (U2) at 02:17, and generates U3 threat-intelligence egress at 02:19 toward a domain resolving to 203.0.113.66.

The incident commander asks the key team: **"Are the backup encryption keys on that host?"** The defensible answer is precise, not absolute: **no backup keys are stored at rest on the host — but a per-job DEK is present in host memory while a backup job runs**, because the backup software encrypts locally and a KMIP `Get` returns the key material to the client for the job. An attacker present on the host during a job could scrape that in-memory DEK (the LSASS access at 02:16 is exactly the kind of memory access that makes this question urgent). So the answer is a procedure:

1. **Compare 02:10–02:19 against the backup job schedule.** Was a backup job running, starting, or finishing inside the compromise window? This single check decides the key-exposure verdict. *No job overlapped:* no DEK was in memory, no keys were at rest — key exposure is unlikely, and the 02:17 shadow-copy deletion destroyed local copies, not keys. *A job overlapped:* treat that job's DEK as exposed — rotate the backup keys, re-encrypt the backups written under the exposed DEK, and treat data encrypted under it as potentially readable by the attacker until re-encrypted.
2. **Revoke the host's client registration** and certificate, so replayed credentials cannot request keys. A D3-class action — under incident change control, itself logged.
3. **Check for key-export and material-retrieval events.** Run D2 over 02:10–02:19 and surrounding hours, correlated with the job schedule from step 1: `Get` events inside a scheduled job are expected retrieval; exports, wrap-outs, or `Get` events outside a job are not. Clean = data access without key custody beyond the in-memory question already answered. A hit = rotate keys and re-encrypt backups before restoring.
4. **Restore with keys intact.** Rebuild the server, re-register under a fresh certificate, restore from off-host backups — a path the quarterly drill (§5) has already timed. If step 1 found an overlapped job, restore only from backups re-encrypted under rotated keys, or from backups predating the exposed DEK.

> **SOC angle:** U1–U3 describe the intrusion; D1–D3 describe recovery blast radius. A review that cannot answer "was a job running, and were keys exported?" has an open question at its centre. The absolute claim "the keys were never on that host" is the one answer that skips the job-schedule check — do not teach it.

> **Interview angle:** "Ransomware hits your backup server. What do you ask the key team?" — Were encryption keys stored at rest on the host, or held externally with only a per-job DEK in memory during jobs? Was a backup job running during the compromise window — if so, that DEK is treated as exposed? Can the host's key access be revoked immediately? Is there evidence of key export or out-of-schedule retrieval in the window? And when was the last successful restore drill? Those five questions separate a bad night from an unrecoverable one.

**The job-window correlation, as a query.** Night Shift triage step 1 (§9) joins key-retrieval events against the backup schedule. In pseudo-query form (field names from §8(c)):

```
events where action = "Get" and actor = "backup-client-srv-backup01"
| join backup_job_schedule on host
| where NOT (time between job_start and job_end)
   OR (time between compromise_start and compromise_end)
| table time, key_label, job_window, verdict
```

Three rows come back for Night Shift: the 02:14 `Get` inside the scheduled window but overlapping the compromise window (investigate — the job explains the retrieval, the compromise window decides whether the retrieved DEK was exposed), and any `Get` outside every window (material left custody with no job to explain it). The query is the triage: in-window-and-clean, in-window-but-compromised, and out-of-window are three different incidents wearing one log line.

## 10. Key takeaways

- Phase 0 decisions (form factor, root of trust, FIPS target, duties, naming, cryptoperiods) are the cheapest controls and hardest to retrofit.
- Reference shape = tiers: DEKs with the data, clustered key manager, HSM HA group as root of trust, offline backup device.
- Deploy in phases with failure-tested exit criteria; monitoring is an acceptance criterion.
- Ceremonies make crown-jewel operations multi-person and evidenced — and anchor D2 false-positive control.
- HA keeps you running; backup brings you back; only quarterly restore drills prove the second.
- Migrate by dual-run: re-wrap for custody, re-key when keys cannot be trusted.
- Implement in dependency order: HSM, partitions and HA first; key manager anchored in it; then connect, cluster, and onboard the first connector in shadow.
- Upgrade staged and verified: one cluster node / one HA member at a time, replication and workload smoke tests between steps, rollback criteria decided before the window. Upgrades break production via identity drift (lost rights, expired certs, clock skew), not cryptography.
- Monitor five sources over TCP+TLS, map fields first, watch for silence, run D1–D3 as a set.
- Externally held keys make incident recovery a procedure — with a timing condition: no keys at rest on the backup host, but a DEK in memory during a job, so triage always compares the compromise window against the backup job schedule before declaring keys safe.

## Things that change

- **Versions:** CipherTrust Manager 2.x — at verification (2026-12) the current LTS line is 2.23.x with feature releases to 2.24; 2.11 was the first LTS and receives scheduled patches only until Q4 2026 (vendor release information at verification; verify current). Luna 7 firmware/client as deployed here; KMIP port 5696, TLS 1.2 minimum (verify current). Never write "latest" — pin every claim and link to a version.
- **Client registration:** mandatory (2.2.0+ at verification); mechanics change between releases.
- **Certifications:** read the CMVP record, not the brochure. Luna K7 FIPS 140-3 Level 3 is certificate #4684, covering specific firmware (the 7.8.4/7.8.5 line at verification) — state the firmware you run against the record. Backup HSMs are listed under certificate #4962, the *Thales Luna G7 Cryptographic Module* (a USB-form module, firmware 7.7.3 at verification, interim validation with a 2027-02-06 sunset) — it is not a backup-only certificate, and the interim/sunset status is part of the claim (verify current). Password (A700/A750/A790) vs PED (S700/S750/S790) variants and HA/cloning behaviour vary by model (verify current).
- **Product generations:** Luna 8 was vendor-announced as a network appliance in August 2026, with FIPS 140-3 Level 3 assessment in progress — not validated — at verification (verify current). Meridian Pay stays on Luna 7 for its root of trust precisely because the validated configuration matters more than the newer generation; revisit when Luna 8's validation completes.
- **Licensing:** platform vs per-connector/client mechanics (verify current); no prices stated.
- **Log formats/fields:** §8 names are placeholders until verified against real samples.
- **SIEM support:** built-in parsers/DSMs/decoders (verify current); §8(f) assumes custom parsing.
- **ATT&CK:** pinned to v20. In v20, T1685 is *Disable or Modify Tools* ("Impair Defenses" was the revoked T1562); T1484 covers AD Group Policy/trust modification only and is not used for key-manager policy changes (§8(e)).

## Interview angles

> **Interview angle:** "How would you deploy a key-management estate from scratch?" — Phase 0 decisions first (duties, FIPS target, naming), then HSM foundation with a ceremony, clustered key manager anchored in the HSM, first connector in shadow, and monitoring plus a restore drill as go-live criteria. Name an exit criterion per phase.

> **Interview angle:** "What would you monitor on an HSM?" — Authentication failures and lockouts (D1), key export or extractability changes (D2), admin and policy changes outside change control (D3), plus silence monitoring so a logging outage cannot hide the other three.

> **Interview angle:** "Re-key or re-wrap during migration?" — Re-wrap to change custody cheaply when keys are trusted; re-key when the keys themselves may be compromised or are at end of cryptoperiod. Migration speed comes from re-wrapping first and re-keying on schedule.

> **Interview angle:** "Your database won't open after a key-manager upgrade. First checks?" — Can the service account still use the master key (permission drift), is the client certificate valid, and do the clocks agree for mutual TLS? Then check key availability and cluster health. (Full runbook: guide 05, F3/F4/F13.)

> **Interview angle:** "Walk me through upgrading a clustered key manager and its HSMs." — Compatibility matrix and backup (with backup key) first; one cluster node at a time with replication canary and workload smoke tests between nodes; HSM standby member first, partition sync checked before and after, quorum holders present; rollback criteria named before the window, knowing HSM firmware downgrade may be restricted so the HA member and backup device are the safety net.

## Further reading (official)

- Thales CipherTrust Manager documentation — use the **version-pinned** documentation set for your deployed LTS release (at verification, documentation for 2.11 LTS and later is published in Thales's current documentation portal rather than under a "latest" alias; locate the pinned set for your version — deployment, clustering, records and log forwarding) (verify current).
- Thales Luna HSM 7 documentation: <https://thalesdocs.com/gphsm/luna/7/> — HA groups, cloning, audit logging, roles (verify current).
- NIST CMVP validated modules search: <https://csrc.nist.gov/projects/cryptographic-module-validation-program> — certificate records for FIPS 140-3 claims.
- NIST SP 800-57 Part 1, *Recommendation for Key Management* — lifecycle and cryptoperiod guidance behind §1 and §6.
- OASIS KMIP specification — the protocol behind the backup client's key requests in §2 and §9.
- This repo: [Syslog](../06-syslog.md) · [Log Sources and Integration](../05-log-sources-and-integration.md) · [Parsing](../03-parsing.md) · [Normalization](../04-normalization.md) · [Detection Rules Explained](../07-detection-rules-explained.md) · [Common Concepts](../siem-platforms/00-common-concepts.md) · [Rules Index](../../RULES_INDEX.md) · [Sigma pack](../../sigma/README.md)
