# Key-Management Use Cases — Nine Patterns with a SOC Angle

> Part of the SOC & SIEM Fundamentals series, in the Thales key-management section. This guide applies the platform from [02 — CipherTrust Manager](02-ciphertrust-manager.md) to nine everyday problems. Implementation detail follows in [04 — Implementation](04-implementation.md).
>
> **Last verified: 2026-12.** At verification (2026-12): CipherTrust Manager 2.x line, docs to 2.11 (verify current). Anything tagged **(verify current)** is a product detail to check against Thales documentation before building on it. The full list is in [Things that change](#things-that-change).

**In one line:** nine everyday problems, and how a key manager plus HSM solves each — with what the SOC should watch.

## What you'll learn

- Nine reusable patterns: database TDE, TLS key protection, code signing, PKI protection, cloud BYOK/HYOK, file/volume encryption, secrets management, payments, and backup encryption.
- For each: where the keys live (data key, key-encryption key, root), which Thales component fits, and the two or three ways it goes wrong.
- The SOC signal for each pattern — the log, the anomaly, and the first question to ask.
- How to choose between patterns, and which use cases this guide deliberately skips.

Every use case uses the same six-part card — **problem → pattern → where keys live → how Thales fits → SOC angle → pitfalls** — so cards can be compared side by side. The running example is **Meridian Pay** (`meridianpay.example`): Oracle and SQL Server databases with cardholder data, web tier `www.meridianpay.example` (203.0.113.20), an internal PKI with an offline root CA, a code-signed mobile app, one public cloud, nightly backups to `SRV-BACKUP01` (10.0.5.23), and a card-issuing team needing PIN processing. Meridian Pay's CTM cluster and Luna HSM root of trust come from guide 02.

A note on vocabulary used in every card: **DEK** (data-encryption key) encrypts data; **KEK** (key-encryption key) wraps DEKs; the **root/master key** protects KEKs and lives in the most protected tier available (guide 00). Envelope encryption — DEK → KEK → root — is the shape underneath almost every card.

## UC1. Database TDE key management (Oracle, SQL Server)

**The problem.** Meridian Pay's Oracle and SQL Server databases hold cardholder data. Transparent Data Encryption (TDE) is on, but the master keys sit in database-local wallets on the same hosts as the data. Anyone who copies the database files and the wallet — a backup tape, a snapshot, a compromised admin account — can open the data offline. PCI DSS expects keys to be protected separately from the data they encrypt.

**The pattern.** Keep TDE, move the master key out. The database encrypts data with its DEKs as today; the master key that wraps those DEKs is held externally and fetched (or used) through a key-management integration at database startup and rotation. A stolen database backup is now ciphertext without its unwrapping key.

| Element | Stays in database | Moves out |
|---|---|---|
| Data encryption | Tablespaces/files encrypted by DEKs | — |
| Key wrapping | DEKs stored wrapped | Master key in CTM/HSM unwraps them |
| Rotation | Re-wrap DEKs under new master version | New version created in CTM |

**Where keys live.** DEKs: in the database, wrapped. Master/KEK: in CTM, anchored in the HSM root of trust. Root: Luna HSM 7 (FIPS 140-3 Level 3, CMVP #4684 — verify current) protecting CTM's master key.

**How Thales fits.** Database key-agent / application key-management integration for Oracle TDE and SQL Server Extensible Key Management (EKM), with CTM as the external key store (verify current product names and supported database versions). The database host registers as a CTM client with its own certificate (guide 02 §6), so each database's key access is individually attributable and revocable.

**SOC angle.** Master-key access is a startup-and-rotation event, not a steady stream. Alert on: master-key requests from a host that is not a registered database server; requests outside maintenance/restart windows; and key-unavailable errors, which are an availability incident (the database cannot open). Correlate CTM records with database audit logs — CTM says who asked for the key, the database says what opened.

**Pitfalls.** (1) Leaving the old local wallet in place "as a fallback" — the fallback is the vulnerability. (2) Rotating the master key without testing database restart against the new version; rotation day is not the day to discover an integration fault. (3) Backing up the database and the key-manager backup together, in the same place, under the same credentials — separation is the control.

> **Interview angle:** "TDE is on — are we safe?" — TDE protects data at rest against media theft only if the master key is protected separately. Ask where the master key lives, who can fetch it, and what happens when the database restarts. Those three answers decide whether TDE is a control or a checkbox.

## UC2. TLS private-key protection

**The problem.** `www.meridianpay.example` (203.0.113.20) terminates TLS with a private key stored as a file on the web servers. That file is copied to every node, included in snapshots, and readable by anyone with host access. If it leaks, an attacker can impersonate the site and, depending on key exchange, decrypt recorded traffic. The certificate is public; the private key is the identity.

**The pattern.** Generate and keep the TLS private key inside an HSM. The web server or load balancer holds only a reference (a key handle) and asks the HSM to perform the private-key operation — in TLS 1.3, signing the handshake (guide 00 §7). The key is used constantly and held nowhere else.

**Where keys live.** Session keys: negotiated per connection, ephemeral, in memory. TLS private key: HSM-resident, non-extractable. Certificate: public, on the servers as today.

**How Thales fits.** The web tier or load balancer integrates with a Luna HSM via PKCS#11 or an OpenSSL provider (verify current integration paths per platform); CTM can manage the key lifecycle and certificates around it (verify current scope). Keys are generated in the HSM partition assigned to the web tier — one partition per application is the isolation habit from guide 01.

**SOC angle.** The HSM becomes a signing oracle, so watch volume and context: signing operations per minute against baseline (a spike can mean a misconfigured client — or an attacker using your HSM to sign), new key-object creation in the web partition outside change windows, and authentication failures from web-tier clients. Also monitor the boring killer: certificate expiry, which takes the site down more reliably than any attacker.

**Pitfalls.** (1) Generating the key in software and importing it "for convenience" — the key existed outside hardware, so non-extractability is already lost; generate in the HSM. (2) One partition shared by web, PKI and code-signing — a compromise or lockout then spans three trust domains. (3) Forgetting HA: a single HSM is a single point of failure for every TLS handshake; HA groups exist for this (guide 01), and HA is still not a backup.

> **Common misconception:** "The key file is encrypted on disk, so we're fine." The decryption password must be available to the server at startup — in config, in memory, or typed by an admin — so an attacker with host access generally reaches the key. HSM-resident keys remove the file entirely; there is nothing to copy.

## UC3. Code signing

**The problem.** Meridian Pay ships a mobile app. Customers and app stores trust updates because they are signed. If the signing key leaks, an attacker signs malware that every device accepts as Meridian Pay's. Signing keys are therefore among the most valuable keys an organisation owns — and historically they lived on a build engineer's workstation.

**The pattern.** The signing key lives in an HSM. The build pipeline requests a signature over the release artefact's hash; the HSM signs in place; the signature is timestamped by a timestamping authority so it remains valid after the certificate expires. Release signing requires approval — quorum or pipeline policy — so no single identity can sign alone.

**Where keys live.** Signing private key: HSM partition dedicated to code signing, non-extractable. Artefact hashes: computed by the pipeline, sent to the HSM. Timestamp tokens: from the timestamping service, stored with the release.

**How Thales fits.** Luna HSM as the signing key's home, accessed by the build/signing service via PKCS#11 or platform signing integrations (verify current). CTM-side governance — key ownership, usage mask restricted to signing, quorum approval for sensitive key operations (verify current) — gives the audit trail around the HSM partition. Key generation and backup follow ceremony discipline (guide 04).

**SOC angle.** Signing is a low-volume, high-value event: every signature should map to a pipeline run and a release. Alert on signing operations from any identity other than the pipeline's, signing outside release windows, and any change to the signing key's attributes (usage mask, exportability). A single unexplained signature is a supply-chain incident until proven otherwise.

**Pitfalls.** (1) Signing on a developer workstation "for hotfixes" — the exception becomes the attack path. (2) No timestamping: when the signing certificate expires, old releases stop verifying. (3) Treating the HSM as the whole control while the pipeline itself is compromisable — if an attacker can submit arbitrary hashes through the legitimate pipeline identity, the HSM will faithfully sign them. Pipeline integrity and signing approval are part of the pattern.

## UC4. PKI root and issuing CA protection

**The problem.** Meridian Pay runs an internal PKI: an offline root CA, issuing CAs that sign device and service certificates. The root key is the crown jewel (guide 00 §6): whoever holds it can mint trusted identities for the whole estate. The issuing CA keys are nearly as sensitive and must be online to work.

**The pattern.** Two tiers, two postures. The **root CA key** lives in an HSM that stays offline except during ceremonies, activated under M-of-N quorum (split knowledge / dual control) with witnesses and an evidence pack. The **issuing CA keys** live in online network HSMs in HA configuration, signing certificates daily under policy. Root signs issuing; issuing signs leaves; compromise of an issuing CA is recoverable by revocation and re-issue from the root.

**Where keys live.** Root key: offline HSM (or offline partition), ceremony-activated. Issuing keys: network HSM partitions, HA-paired. Leaf keys: on the devices/services that own them.

**How Thales fits.** Luna HSMs for both tiers — network HSMs online for issuing, an offline/backup HSM arrangement for the root (verify current form-factor guidance). Multi-factor/quorum authentication variants support M-of-N activation (verify current). CTM manages surrounding key/certificate objects and client access where the CA software integrates (verify current CA integration scope).

**SOC angle.** Root-partition activity outside a scheduled ceremony is critical — there is no legitimate "quick root operation". For issuing CAs, monitor certificate issuance volume and patterns (a burst of certificates for unusual names is an identity-minting attack), HSM authentication failures on CA partitions, and any policy change affecting CA keys. Log every ceremony: attendees, quorum members, operations performed, evidence references.

**Pitfalls.** (1) Root HSM left online "because ceremonies are inconvenient" — convenience dissolves the tiering. (2) Quorum holders who are all on one team, one site, or one person's deputies — M-of-N must survive absence and resist collusion. (3) No rehearsed issuing-CA compromise playbook: revoking and re-issuing under time pressure, without a runbook, turns a bad day into a trust collapse.

> **Interview angle:** "What happens if the root CA key leaks?" — Everything under it is suspect: you must revoke the hierarchy, stand up a new root, and re-issue every certificate — which is why the root is offline, quorum-activated, and used a few times a year. The answer they want is the recovery cost, not just "it's bad".

## UC5. Cloud BYOK / HYOK

**The problem.** Meridian Pay runs workloads in one public cloud, encrypted with the provider's KMS. Its auditors ask the standard question: "who controls the keys — us or the provider?" With provider-generated keys, the provider operates the HSMs, the key lifecycle and the logs. Meridian Pay wants its own key governance without giving up cloud-native encryption.

**The pattern.** Two variants. **BYOK (Bring Your Own Key):** generate key material under your control — in CTM/HSM — and import it into the cloud KMS, which then uses it for envelope encryption of cloud data keys. You control generation, rotation and destruction; the cloud holds a usable copy inside its KMS boundary. **HYOK (Hold Your Own Key) / external key:** the cloud KMS calls out to your key infrastructure for unwrap operations, so key material never resides in the cloud; disabling your side disables decryption.

| | BYOK | HYOK / external |
|---|---|---|
| Key material in cloud? | Yes, inside cloud KMS/HSM boundary | No — operations call out |
| Your kill switch | Disable/destroy in cloud KMS | Disable on your side; cloud cannot unwrap |
| Availability dependency | Cloud KMS only | Your key infrastructure must be reachable |
| Typical driver | Governance, audit, key provenance | Sovereignty, exit, provider-distrust requirements |

**Where keys live.** BYOK: master material generated in CTM/HSM, imported copy in cloud KMS; data keys wrapped by it in the cloud. HYOK: master stays in CTM/HSM; the cloud holds wrapped data keys and requests unwraps.

**How Thales fits.** CipherTrust Cloud Key Manager (CCKM) centralises lifecycle for cloud keys across providers — BYOK and HYOK patterns, native-key management, rotation scheduling and reporting from CTM (verify current per-provider support, including external-key-manager endpoints). CTM/HSM is the trusted key source; cloud accounts connect under CCKM administration (guide 02 §9.2).

**SOC angle.** Watch both sides of the boundary. Cloud side: key import, disable, schedule-deletion and policy-change events in the provider audit log — the same family as this repo's [Azure Key Vault detection (SOC-AZ-002)](../../rules/azure.md), which covers Key Vault secret/key access and access-policy changes. CTM side: CCKM operations per cloud account, rotation failures, and (for HYOK) unwrap-call volume and failures — a HYOK outage is a cloud-data outage, so its health is a SOC signal, not just an IT one.

**Pitfalls.** (1) Believing BYOK means "the cloud can't see my key" — imported material operates inside the cloud KMS boundary; BYOK buys provenance and governance, not provider blindness. (2) HYOK without HA: your key infrastructure becomes a hard dependency for every cloud decryption. (3) Forgetting exit: keys you cannot export from a cloud KMS can strand data; know each provider's export/destruction semantics before committing (verify current).

> **Common misconception:** "BYOK = the cloud never touches my key." No. In BYOK the cloud KMS uses your imported key inside its boundary. If the requirement is "material never resides with the provider", that is HYOK/external — with the availability cost that comes with it.

## UC6. File/volume encryption with access policy

**The problem.** Meridian Pay's file servers hold cardholder-data extracts and finance shares. Disk encryption protects against a stolen drive, but any logged-on user or process — including ransomware running as a service account — reads cleartext. The requirement is finer: the database service reads its files; a browsing operator does not; an unknown process is denied.

**The pattern.** Transparent file/volume encryption with access policy: an agent encrypts data at the file-system layer, below applications, and policy decides per user/process whether access returns cleartext, ciphertext or denial. Encryption and access control become one control, enforced where the data sits.

**Where keys live.** File/volume keys: managed in CTM, delivered to registered host agents under policy. Policy: defined centrally in CTM, enforced by the agent. Data: encrypted at rest on the server.

**How Thales fits.** CipherTrust Transparent Encryption (CTE): host agent, centrally managed access policies, and Live Data Transformation for in-place rekeying without application downtime (verify current). Agents register as CTM clients; policy decisions flow back as client records (guide 02 §9.1).

**SOC angle.** CTE policy denials are a behavioural signal. Baseline per host: legitimate applications rarely trip denials. Spikes mean ransomware probing encrypted shares, an insider browsing outside their process set, or a broken deployment — all three deserve a look. Correlate denials with process and user: the same unknown binary denied across many hosts is a campaign, not a misconfiguration.

**Pitfalls.** (1) Policy written as "allow everyone, encrypt anyway" — encryption without access policy stops only drive theft. (2) Excluding backup and antivirus processes carelessly: broad process allowlists become the attacker's costume. Allowlist narrowly (signed path + account), as with any detection exclusion. (3) Rekeying without testing restore: Live Data Transformation makes rekey cheap, but a restore test is still the proof.

## UC7. Secrets management

**The problem.** Meridian Pay's applications need database passwords, API keys and service credentials. Today they live in configuration files, build variables and a shared spreadsheet — copied widely, rotated never, attributable to no one. A leaked config file is a leaked credential set.

**The pattern.** A central secrets store: applications authenticate (workload identity or certificate) and retrieve secrets at runtime; secrets are versioned, access-controlled per application, rotated on schedule, and every read is logged. Nothing secret is baked into code, images or config.

**Where keys live.** Secrets themselves: stored as managed objects in the secrets platform/CTM policy domain. Access credentials: short-lived or certificate-based per workload. Rotation: new secret versions issued centrally; applications pick them up without redeployment where designed for it (verify current patterns).

**How Thales fits.** CipherTrust secrets-management capability manages secrets and opaque objects under CTM policy (verify current packaging and integrations). The same identity machinery as guide 02 §6 applies: registered clients, group-based access, audit records per read.

**SOC angle.** The store turns invisible credential use into telemetry. Alert on: bulk secret reads by one identity (a service reading fifty secrets it normally reads two of), reads of production secrets by non-production identities, secret reads outside deployment windows, and failed authentication bursts against the store. The first question is always "which identity, and is that its normal shape?"

**Pitfalls.** (1) Migrating secrets into the store but leaving the old copies in config and repos — rotate on migration, or the store is theatre. (2) One shared application identity for everything: attribution dies. Per-workload identities are the control. (3) No break-glass design: if the store is down and nothing can start, teams will re-embed secrets permanently. Cache and outage behaviour must be designed, then monitored.

## UC8. Payments: PIN processing and key ceremonies

**The problem.** Meridian Pay's card-issuing team must process PINs — translate PIN blocks between systems, verify PINs, and manage the zone keys that protect PINs in transit between acquirers, issuers and networks. PIN cryptography has its own rules (PCI PIN), its own key types, and zero tolerance for keys in software.

**The pattern.** A **payment HSM** — a specialised HSM speaking a payment host-command interface rather than general-purpose PKCS#11 — performs PIN translation/verification and card-issuance crypto. Keys move between parties as **TR-31 key blocks**: encrypted, integrity-protected bundles that bind a key to its permitted usage, so a PIN key cannot be misused as a data key. Key exchange happens through ceremonies under dual control with split knowledge: no single person ever holds a complete key.

**Where keys live.** PIN/zone/master keys: inside the payment HSM, exchanged only as TR-31 blocks or ceremony components. Key-encrypting keys: ceremony-managed, dual-controlled. General-purpose keys (TLS, PKI): in the Luna estate, deliberately separate from payment keys.

**How Thales fits.** Thales's payment line is payShield (verify current models and PCI HSM certification status) — a payment HSM family distinct from the general-purpose Luna line. CTM's role is governance around the estate (inventory, policy, audit for non-payment keys); payment key management follows PCI PIN ceremony requirements with the payment HSM as the enforcement point (verify current integration scope).

**SOC angle.** Payment HSM events are ceremony-shaped: key loading, component entry, and administrative operations should be rare, scheduled and witnessed. Alert on any key-management operation outside a ceremony window, authentication failures on payment-HSM administrative roles, and PIN-operation volume anomalies (a translation spike can indicate PIN-guessing through a compromised channel). Keep ceremony evidence — scripts, witness lists, component-custodian attestations — as audit artefacts the SOC can reference during investigations.

**Pitfalls.** (1) Mixing payment and general-purpose keys in one HSM estate to save money — PCI scope and audit complexity explode. (2) Ceremony shortcuts: one custodian holding two components "temporarily" voids split knowledge. (3) Treating TR-31 as a format detail: usage-binding is a security control; accepting keys without validating block attributes re-opens key-misuse attacks.

> **Interview angle:** "Why a separate payment HSM?" — Payment crypto has specialised commands, key types (PIN, MAC, zone keys), TR-31 key-block rules and PCI PIN/HSM certification. A general-purpose HSM does not speak that language, and mixing estates drags the whole environment into payment audit scope.

## UC9. Backup encryption

**The problem.** Meridian Pay backs up nightly to `SRV-BACKUP01` (10.0.5.23). Backups concentrate everything an attacker wants — databases, files, system images — in one place. Unencrypted backups turn a backup-host compromise into a full data breach. Encrypted backups with keys stored on the same host are only slightly better: the attacker takes the ciphertext and the key in the same visit.

**The pattern.** Backup software encrypts backup data with backup keys obtained from the key manager over KMIP at job time. Keys live in CTM, never at rest on the backup host. The backup host is a registered KMIP client with its own certificate; if the host is compromised, its registration is revoked and the keys — and every backup ever made under them — stay out of reach.

**Where keys live.** Backup DEKs: generated/held via CTM, used by the backup job, not stored on `SRV-BACKUP01`. Backup KEKs: in CTM under HSM-anchored root. Backup data: encrypted on `SRV-BACKUP01` and replicated off-host.

**How Thales fits.** CTM's KMIP interface (port 5696, mTLS, registered clients — guide 02 §8) serves backup software and storage/tape KMIP clients (verify current integration list). Key lifecycle — rotation per backup cycle, retention matched to backup retention, destruction only after the last backup under a key expires — is CTM policy, audited like everything else.

**SOC angle — the Night Shift tie-in.** In this repo's Night Shift scenario, an attacker deletes shadow copies on `SRV-BACKUP01` at 02:17 (canonical timeline, SIEM Platforms section). The incident commander's key question: "are backup encryption keys on that host?" With this pattern the answer is no — and the playbook follows: (1) revoke/suspend the host's KMIP client registration in CTM; (2) check CTM records for key-export or unusual Get activity in the incident window; (3) restore from off-host backups, whose keys remain intact in CTM. Monitor KMIP Get volume per backup client against its job schedule, and alert on key requests outside backup windows.

**Pitfalls.** (1) Keys cached or exported to the backup host "for restore speed" — that re-creates the original problem. (2) Key retention shorter than backup retention: destroying a key whose backups still exist destroys the backups. Retention schedules must be joined up. (3) Never testing restore: an untested encrypted backup is a hypothesis. Restore drills exercise the whole chain — client registration, KMIP reachability, key availability — before an incident does.

> **Common misconception:** "Encrypted backups = safe backups." Only if the keys are separated from the backup host, retained at least as long as the backups, and proven by restore tests. Encryption with keys beside the data is encoding with extra steps.

## Choosing the pattern

| If the problem is… | Start with | Key lives in |
|---|---|---|
| Data at rest in a database | UC1 TDE with external master key | CTM/HSM (master), DB (wrapped DEKs) |
| Proving a server's identity (TLS) | UC2 HSM-resident TLS key | HSM partition |
| Proving software origin | UC3 code signing | HSM, quorum-gated |
| Minting trusted identities | UC4 PKI tiers | Offline root HSM + online issuing HSMs |
| Data in a public cloud | UC5 BYOK, or HYOK if material must not reside with provider | CTM/HSM (HYOK) or cloud KMS copy (BYOK) |
| Files shared by many users/processes | UC6 transparent encryption + access policy | CTM, delivered to agents |
| Credentials sprawled in config | UC7 secrets management | Secrets store under CTM policy |
| PINs and card issuance | UC8 payment HSM + TR-31 + ceremonies | Payment HSM |
| Backups as the crown jewels | UC9 KMIP-served backup keys | CTM — never on the backup host |

Patterns compose: Meridian Pay runs UC1 + UC6 on the same cardholder estate (database TDE for the DB, CTE for extracts), UC7 to give those systems their credentials, and UC9 to protect the backups of all of it. The decision rule underneath the table: identify the data or identity at risk, put its key in the most protected tier that still lets the workload run, and make every key use attributable.

**Use cases deliberately skipped.** *Kubernetes secrets encryption providers* (envelope encryption of etcd via a KMS plugin) — a real pattern, but it deserves its own card once Meridian Pay runs Kubernetes; the DEK/KEK shape is UC7's. *Post-quantum migration* (ML-KEM/ML-DSA key establishment and signatures) — algorithm support and FIPS validation status are moving quickly (verify current per HSM firmware/certificate); a card written now would age badly, so it is a v2 candidate.

## Key takeaways

- Every pattern is envelope encryption plus placement: DEK near the data, KEK in the manager, root in hardware — and every use attributable to an identity.
- UC1: TDE only counts when the master key lives outside the database host.
- UC2–UC4: identity keys (TLS, signing, CA) belong in HSMs — generated there, non-extractable, partitioned per purpose; the root CA stays offline under quorum.
- UC5: BYOK buys provenance and governance; HYOK buys "material never resides with the provider" at an availability cost. Watch both sides of the cloud boundary.
- UC6–UC7: policy is the control — CTE access policies and per-workload secret access turn encryption into telemetry the SOC can use.
- UC8: payments are their own estate — payment HSM, TR-31 key blocks, ceremonies under dual control.
- UC9: backup keys in CTM via KMIP, never on `SRV-BACKUP01` — that separation is what makes Night Shift recoverable.

## Things that change

- **CTM version and connector scope:** at verification (2026-12): 2.x line, docs to 2.11 (verify current). Connector names, supported database/cloud versions and per-provider BYOK/HYOK support change per release.
- **FIPS validation:** Luna HSM 7 FIPS 140-3 Level 3, CMVP #4684 — validated firmware versions and certificate status change (verify current).
- **Payment line:** payShield models and PCI HSM certification status (verify current).
- **Cloud external-key offerings:** provider support for external key managers and key import/export semantics (verify current per provider).
- **Post-quantum support:** ML-KEM/ML-DSA availability and validated configurations on HSM firmware (verify current) — the reason PQC is a skipped card, not a written one.
- **KMIP integrations:** the list of backup/storage/hypervisor clients verified against CTM (verify current).

## Interview angles

1. **"TDE is enabled — is the database protected?"** Only against media theft, and only if the master key is held separately from the database host, fetched by a registered client, and monitored. Ask where the master key lives and who can fetch it.
2. **"BYOK vs HYOK?"** BYOK: your material imported into the cloud KMS — governance and provenance, but the key operates inside the provider boundary. HYOK: the cloud calls out to your infrastructure — material never resides with the provider, but your key service becomes a hard availability dependency.
3. **"How do you protect a code-signing key?"** HSM-resident, generated in hardware, non-extractable, signing only via the pipeline identity with approval, timestamped signatures — and every signature alerted against release records.
4. **"Ransomware hit the backup server. Are backups safe?"** If backup keys live in CTM via KMIP and not on the host: revoke the host's client registration, check for key-export activity, restore from off-host backups with keys intact. Separation plus restore drills is the answer.
5. **"Why not one HSM partition for everything?"** Partition per purpose (TLS, PKI, signing) limits blast radius: a lockout, compromise or policy error in one trust domain must not span the others.

## Further reading (official sources only)

- Thales CipherTrust Manager documentation — KMIP reference: https://www.thalesdocs.com/ctp/cm/2.9/reference/kmip-ref/index.html
- Thales CipherTrust Cloud Key Manager overview: https://www.thalesdocs.com/ctp/cm/2.10/admin/cckm_ag/overview/index.html
- Thales CipherTrust Data Security Platform product brief: https://cpl.thalesgroup.com/sites/default/files/content/product_briefs/Ciphertrust-DSP-data-universe-pb.pdf
- Thales Luna HSM 7 FIPS compliance page: https://thalesdocs.com/gphsm/luna/7/docs/network/Content/compliance/fips.htm
- NIST CMVP certificate #4684: https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search?CertificateNumber=4684
- NIST SP 800-57 Part 1 — key management lifecycle: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- RFC 8446 — TLS 1.3: https://www.rfc-editor.org/rfc/rfc8446.html
- PCI Security Standards Council — X9.143 and PCI PIN compliant key blocks (TR-31): https://www.pcisecuritystandards.org/wp-content/uploads/2022/09/Day-2_Track-2_8_X9.143-and-PCI-PIN-Compliant-Key-Blocks_Richard-Kisley_Approved_8.19.22_v2dm.pdf
- This repo: [Azure rule SOC-AZ-002 — Key Vault access and policy changes](../../rules/azure.md)

Next: [04 — Implementation](04-implementation.md) deploys Meridian Pay's estate and turns these patterns into SIEM detections.
