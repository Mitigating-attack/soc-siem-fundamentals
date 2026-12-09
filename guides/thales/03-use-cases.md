# Key-Management Use Cases — Ten Patterns with a SOC Angle

> Part of the SOC & SIEM Fundamentals series, in the Thales key-management section. This guide applies the platform from [02 — CipherTrust Manager](02-ciphertrust-manager.md) to ten everyday problems. Implementation detail follows in [04 — Implementation](04-implementation.md).
>
> **Last verified: 2026-12.** At verification (2026-12): CipherTrust Manager current LTS line is 2.23.x-LTS, with feature releases to 2.24 (verify current); the earlier 2.11.x-LTS receives scheduled patches only until Q4 2026 (verify current). This guide anchors to the 2.23.x LTS documentation set. Anything tagged **(verify current)** is a product detail to check against Thales documentation before building on it. The full list is in [Things that change](#things-that-change).

**In one line:** ten everyday problems, and how a key manager plus HSM solves each — with what the SOC should watch.

## What you'll learn

- Ten reusable patterns: database TDE, TLS key protection, code signing, PKI protection, cloud BYOK/HYOK, file/volume encryption, secrets management, payments, backup encryption, and end-to-end banking application integration.
- For each: where the keys live (data key, key-encryption key, root), which Thales component fits, and the two or three ways it goes wrong.
- The SOC signal for each pattern — the log, the anomaly, and the first question to ask.
- How to choose between patterns, and which use cases this guide deliberately skips.

Every use case uses the same six-part card — **problem → pattern → where keys live → how Thales fits → SOC angle → pitfalls** — so cards can be compared side by side. The running example is **Meridian Pay** (`meridianpay.example`): Oracle and SQL Server databases with cardholder data, web tier `www.meridianpay.example` (203.0.113.20), an internal PKI with an offline root CA, a code-signed mobile app, one public cloud, nightly backups to `SRV-BACKUP01` (10.0.5.23), and a card-issuing team needing PIN processing. Meridian Pay's CTM cluster (two nodes, one per site) and Luna HSM root of trust come from guide 02.

A note on vocabulary used in every card: **DEK** (data-encryption key) encrypts data; **KEK** (key-encryption key) wraps DEKs; the **root/master key** protects KEKs and lives in the most protected tier available (guide 00). Envelope encryption — DEK → KEK → root — is the shape underneath almost every card.

## UC1. Database TDE key management (Oracle, SQL Server)

**The problem.** Meridian Pay's Oracle and SQL Server databases hold cardholder data. Transparent Data Encryption (TDE) is on, but the master keys sit in database-local wallets on the same hosts as the data. Anyone who copies the database files and the wallet — a backup tape, a snapshot, a compromised admin account — can open the data offline. PCI DSS expects keys to be protected separately from the data they encrypt.

**The pattern.** Keep TDE, move the master key out. The database encrypts data with its DEKs as today; the master key that wraps those DEKs is held externally and fetched (or used) through a key-management integration at database startup and rotation. A stolen database backup is now ciphertext without its unwrapping key.

| Element | Stays in database | Moves out |
|---|---|---|
| Data encryption | Tablespaces/files encrypted by DEKs | — |
| Key wrapping | DEKs stored wrapped | Master key in CTM/HSM unwraps them |
| Rotation | Re-wrap DEKs under new master version | New version created in CTM |

**Where keys live.** DEKs: in the database, wrapped. Master/KEK: in CTM, anchored in the HSM root of trust — Meridian Pay's Oracle master key is the CTM object `meridian-tde-master` (guide 02 §5, §7) — rotated by database-initiated rekey, which creates a new key object — the same name the SOC sees in CTM records and alerts. Root: Luna HSM 7 (CMVP certificate #4684, Thales Luna K7 Cryptographic Module, FIPS 140-3 Level 3 — verify current firmware on the certificate) protecting CTM's master key.

**How Thales fits.** Database key-agent / application key-management integration for Oracle TDE and SQL Server Extensible Key Management (EKM), with CTM as the external key store (verify current product names and supported database versions). The database host registers as a CTM client with its own certificate (guide 02 §6), so each database's key access is individually attributable and revocable.

**Architecture in words.** Oracle and SQL Server hosts hold data encrypted under DEKs, stored wrapped inside each database. The master keys live in the CTM cluster, anchored in the Luna HSM root of trust (guide 02 §3). The trust boundary is the host-to-CTM link: hosts authenticate as registered clients, and a stolen database file is ciphertext whose unwrapping key is elsewhere.

**Flow.**

1. The database service starts and needs to open its encrypted data.
2. The host authenticates to CTM with its client certificate; CTM checks registration, domain and key policy.
3. Via the EKM provider (SQL Server) or PKCS#11/key-agent path (Oracle) (verify current per platform), the database requests the master-key operation.
4. CTM unwraps — or authorises unwrapping of — the DEKs under the master key.
5. The database opens and serves queries; the master key is not written to a local wallet.

**Failure mode.** CTM unreachable at restart: the database will not open after an otherwise clean restart — key-access errors in the database log, no matching CTM record. A running database is unaffected; the failure bites at the next open (guide 02 §9.3).

**SOC angle.** Master-key access is a startup-and-rotation event, not a steady stream. Alert on: master-key requests from a host that is not a registered database server; requests outside maintenance/restart windows; and key-unavailable errors, which are an availability incident (the database cannot open). Correlate CTM records with database audit logs — CTM says who asked for the key, the database says what opened.

**Pitfalls.** (1) Leaving the old local wallet in place "as a fallback" — the fallback is the vulnerability. (2) Rotating the master key without testing database restart against the new version; rotation day is not the day to discover an integration fault. (3) Backing up the database and the key-manager backup together, in the same place, under the same credentials — separation is the control.

> **Interview angle:** "TDE is on — are we safe?" — TDE protects data at rest against media theft only if the master key is protected separately. Ask where the master key lives, who can fetch it, and what happens when the database restarts. Those three answers decide whether TDE is a control or a checkbox.

## UC2. TLS private-key protection

**The problem.** `www.meridianpay.example` (203.0.113.20) terminates TLS with a private key stored as a file on the web servers. That file is copied to every node, included in snapshots, and readable by anyone with host access. If it leaks, an attacker can impersonate the site and, depending on key exchange, decrypt recorded traffic. The certificate is public; the private key is the identity.

**The pattern.** Generate and keep the TLS private key inside an HSM. The web server or load balancer holds only a reference (a key handle) and asks the HSM to perform the private-key operation — in TLS 1.3, signing the handshake (guide 00 §7). The key is used constantly and held nowhere else.

**Where keys live.** Session keys: negotiated per connection, ephemeral, in memory. TLS private key: HSM-resident, non-extractable. Certificate: public, on the servers as today.

**How Thales fits.** The web tier or load balancer integrates with a Luna HSM via PKCS#11 or an OpenSSL provider (verify current integration paths per platform). Be precise about the management split: **the Luna-resident TLS key's lifecycle is managed through Luna tooling** (partition administration, key generation, backup/cloning — guide 01), not by CTM. CTM's role here is adjacent: it can hold the estate's other keys, issue and register client certificates through its local CA for clients that authenticate to CTM, and provide the common audit and policy home for CTM-managed objects (verify current scope). It does not become the lifecycle manager of a key that lives in a Luna partition. Keys are generated in the HSM partition assigned to the web tier — one partition per application is the isolation habit from guide 01.

**Architecture in words.** Clients reach `www.meridianpay.example` (203.0.113.20) at a load balancer that terminates TLS. The balancer holds the public certificate and a handle to the private key, generated inside and never leaving a dedicated Luna HSM partition. The trust boundary is the balancer-to-HSM channel: the balancer may *request* signatures, never extract the key, and every request is countable.

**Flow.**

1. A client opens a TLS connection to the load balancer and sends its ClientHello.
2. The load balancer responds with the certificate and its handshake parameters.
3. To prove it owns the certificate, the balancer asks the HSM to sign the handshake transcript (the CertificateVerify step in TLS 1.3).
4. The HSM signs inside the partition and returns only the signature.
5. Both sides derive ephemeral session keys; application traffic flows under those, not under the long-term key.

**Failure mode.** HSM latency under load: handshake timeouts at peak traffic while established sessions stay healthy — new connections fail, old ones do not. The fix is capacity: handshake rate is an HSM sizing input, covered in guide 04 (HA groups, throughput).

**SOC angle.** The HSM becomes a signing oracle, so watch volume and context: signing operations per minute against baseline (a spike can mean a misconfigured client — or an attacker using your HSM to sign), new key-object creation in the web partition outside change windows, and authentication failures from web-tier clients. Also monitor the boring killer: certificate expiry, which takes the site down more reliably than any attacker.

**Pitfalls.** (1) Generating the key in software and importing it "for convenience" — the key existed outside hardware, so non-extractability is already lost; generate in the HSM. (2) One partition shared by web, PKI and code-signing — a compromise or lockout then spans three trust domains. (3) Forgetting HA: a single HSM is a single point of failure for every TLS handshake; HA groups exist for this (guide 01), and HA is still not a backup.

> **Common misconception:** "The key file is encrypted on disk, so we're fine." The decryption password must be available to the server at startup — in config, in memory, or typed by an admin — so an attacker with host access generally reaches the key. HSM-resident keys remove the file entirely; there is nothing to copy.

## UC3. Code signing

**The problem.** Meridian Pay ships a mobile app. Customers and app stores trust updates because they are signed. If the signing key leaks, an attacker signs malware that every device accepts as Meridian Pay's. Signing keys are therefore among the most valuable keys an organisation owns — and historically they lived on a build engineer's workstation.

**The pattern.** Mobile platforms sign differently from desktop software, and the pattern must match the platform. On **Android**, the app is signed with the developer's signing key; with Play App Signing, Google holds the app signing key and Meridian Pay signs uploads with a separate upload key (verify current platform model). On **iOS**, apps are code-signed under Apple's model — signing certificates and provisioning profiles issued through Apple's developer programme, with the final signature applied under Apple's rules for store distribution (verify current platform model). Neither platform uses the Windows/Authenticode model of RFC 3161 timestamp countersignatures, devices do not verify timestamping-authority tokens, and signing-certificate expiry does **not** invalidate already-signed, already-distributed *store* releases (App Store / Play) the way it can strand timestamp-less Authenticode signatures. One scoped exception: iOS enterprise and ad hoc distribution, where revoking the certificate or letting the provisioning profile expire stops already-installed apps from launching — if Meridian Pay distributes an internal app that way, its certificate and profile expiry dates are release-critical calendar items, not paperwork. So the HSM's role in mobile signing is precise and narrower than the desktop story: **protect the keys Meridian Pay itself controls** — the Android upload key, any self-managed app signing key where the distribution model allows it, and the private keys behind its Apple signing identities where platform tooling permits HSM-backed storage (verify current per platform) — and make every signature attributable. Release signing requires approval — quorum or pipeline policy — so no single identity can sign alone.

**Where keys live.** Meridian Pay-controlled signing keys (Android upload key; Apple signing-identity private keys where the platform allows): HSM partition dedicated to code signing, non-extractable, or the platform's managed key service where the platform mandates it (verify current). Artefact hashes: computed by the pipeline, sent to the signing service. Platform-held keys (for example the Play app signing key under Play App Signing): held by the platform under its own protections — Meridian Pay's control there is account security and the upload key, not an HSM.

**How Thales fits.** Luna HSM as the home for the signing keys Meridian Pay controls, accessed by the build/signing service via PKCS#11 or platform signing integrations (verify current per platform and toolchain). CTM-side governance — key ownership and audit for CTM-managed objects (verify current) — complements the Luna partition's own controls; the Luna-resident key's lifecycle itself is managed through Luna tooling (see UC2). Key generation and backup follow ceremony discipline (guide 04).

**Architecture in words.** The CI pipeline builds the mobile app and hashes the release artefact. A signing service — the only identity permitted to request signatures — submits the hash to a dedicated HSM partition for the keys Meridian Pay controls; platform signing steps (Play App Signing re-signing, Apple store signing) then apply under the platforms' own models (verify current). The trust boundary is the approval gate: the HSM signs what an authorised requester submits, so *who may submit, with whose approval*, is the control.

**Flow.**

1. The pipeline builds the release artefact from a tagged, reviewed commit.
2. The pipeline computes the artefact hash and submits a signing request with the release identity.
3. The request passes its approval gate (pipeline policy and/or quorum approval — verify current scope).
4. For keys Meridian Pay controls, the HSM signs the hash inside the partition; the key never leaves hardware.
5. The platform distribution step applies: for example, Play App Signing re-signs the uploaded bundle with the platform-held app signing key, or Apple's store pipeline applies its signing (verify current per platform).
6. The signed artefact is published; devices and app stores verify the platform signature and the app's signing identity against the installed app's identity — an update signed under a different identity is refused as a different app.

**Failure mode.** Signing-key misuse outside the pipeline: a valid Meridian Pay signature on an artefact no pipeline run produced. Devices trust it because it verifies — so any signature without a matching run and approval record is a supply-chain signal first.

**SOC angle.** Signing is a low-volume, high-value event: every signature should map to a pipeline run and a release. Alert on signing operations from any identity other than the pipeline's, signing outside release windows, and any change to the signing key's attributes (usage mask, exportability). A single unexplained signature is a supply-chain incident until proven otherwise.

**Pitfalls.** (1) Signing on a developer workstation "for hotfixes" — the exception becomes the attack path. (2) Losing or leaking the platform signing identity: on Android, losing the upload key is recoverable through the store's reset process, but a leaked self-managed signing key (or a compromised store/developer account) lets an attacker ship trusted updates — protect the upload key in the HSM, protect the store and developer accounts with strong authentication, and know each platform's key-reset and revocation path *before* you need it (verify current). Do not import desktop assumptions: mobile signing-certificate expiry does not strand already-distributed releases, and RFC 3161 timestamping is not part of the Android/iOS verification model. (3) Treating the HSM as the whole control while the pipeline itself is compromisable — if an attacker can submit arbitrary hashes through the legitimate pipeline identity, the HSM will faithfully sign them. Pipeline integrity and signing approval are part of the pattern.

## UC4. PKI root and issuing CA protection

**The problem.** Meridian Pay runs an internal PKI: an offline root CA, issuing CAs that sign device and service certificates. The root key is the crown jewel (guide 00 §6): whoever holds it can mint trusted identities for the whole estate. The issuing CA keys are nearly as sensitive and must be online to work.

**The pattern.** Two tiers, two postures. The **root CA key** lives in an HSM that stays offline except during ceremonies, activated under M-of-N quorum (split knowledge / dual control) with witnesses and an evidence pack. The **issuing CA keys** live in online network HSMs in HA configuration, signing certificates daily under policy. Root signs issuing; issuing signs leaves; compromise of an issuing CA is recoverable by revocation and re-issue from the root.

**Where keys live.** Root key: offline HSM (or offline partition), ceremony-activated. Issuing keys: network HSM partitions, HA-paired. Leaf keys: on the devices/services that own them.

**How Thales fits.** Luna HSMs for both tiers — network HSMs online for issuing, an offline/backup HSM arrangement for the root (verify current form-factor guidance). Multi-factor/quorum authentication variants support M-of-N activation (verify current). Keep the management split straight: **the CA keys' lifecycle is managed through Luna tooling and the CA software**, and Meridian Pay's enterprise PKI (root and issuing CAs) is run as a PKI, not as a CTM feature. CTM's local CA exists to issue client-registration certificates for CTM clients (guide 02 §6) — a narrow, CTM-internal purpose — and CTM manages CTM-side objects and client access. CTM is not the manager of the enterprise PKI's CA hierarchy (verify current integration scope).

**Architecture in words.** The root CA key lives in an HSM powered down in a safe between ceremonies (backup arrangement — verify current); quorum custodians hold activation material under split knowledge. Issuing CAs sign daily from online network HSMs in HA configuration. The trust boundary is physical as much as cryptographic — ceremony room, safe and quorum — and the root crosses it only on schedule.

**Flow.**

1. A ceremony is scheduled and scripted: purpose, attendees, operations, evidence requirements.
2. Custodians assemble; M-of-N quorum activates the root HSM under witness.
3. The root signs the issuing-CA certificate (or CRL) — the one operation the ceremony exists for.
4. The HSM is powered down and returned to the safe; activation material is re-secured.
5. The evidence pack — script, witness list, operations performed, outputs — is signed off and archived.

**Failure mode.** Root-partition activity outside a ceremony: any root authentication, activation or signing record with no ceremony around it. There is no benign version — treat it as a critical alert and potential trust-anchor compromise until evidence proves otherwise.

**SOC angle.** Root-partition activity outside a scheduled ceremony is critical — there is no legitimate "quick root operation". For issuing CAs, monitor certificate issuance volume and patterns (a burst of certificates for unusual names is an identity-minting attack), HSM authentication failures on CA partitions, and any policy change affecting CA keys. Log every ceremony: attendees, quorum members, operations performed, evidence references.

**Pitfalls.** (1) Root HSM left online "because ceremonies are inconvenient" — convenience dissolves the tiering. (2) Quorum holders who are all on one team, one site, or one person's deputies — M-of-N must survive absence and resist collusion. (3) No rehearsed issuing-CA compromise playbook: revoking and re-issuing under time pressure, without a runbook, turns a bad day into a trust collapse.

> **Interview angle:** "What happens if the root CA key leaks?" — Everything under it is suspect: you must revoke the hierarchy, stand up a new root, and re-issue every certificate — which is why the root is offline, quorum-activated, and used a few times a year. The answer they want is the recovery cost, not just "it's bad".

## UC5. Cloud BYOK / HYOK

**The problem.** Meridian Pay runs workloads in one public cloud, encrypted with the provider's KMS. Its auditors ask the standard question: "who controls the keys — us or the provider?" With provider-generated keys, the provider operates the HSMs, the key lifecycle and the logs. Meridian Pay wants its own key governance without giving up cloud-native encryption.

**The pattern.** Two variants. **BYOK (Bring Your Own Key):** generate key material under your control — in CTM/HSM — and import it into the cloud KMS, which then uses it for envelope encryption of cloud data keys. You control generation, rotation and destruction; the cloud holds a usable copy inside its KMS boundary. **HYOK (Hold Your Own Key) / external key:** the cloud KMS calls out to your key infrastructure for unwrap operations, so key material never resides in the cloud; disabling your side disables decryption.

| | BYOK | HYOK / external |
|---|---|---|
| Key material in cloud? | Yes, inside cloud KMS/HSM boundary | No — **unwrap operations** call out; data encryption runs locally under unwrapped (often cached) DEKs |
| Your kill switch | Disable/destroy in cloud KMS | Disable on your side; cloud cannot unwrap |
| Availability dependency | Cloud KMS only | Your key infrastructure must be reachable for unwrap operations and cache misses — not for every data encryption |
| Typical driver | Governance, audit, key provenance | Sovereignty, exit, provider-distrust requirements |

**Where keys live.** BYOK: master material generated in CTM/HSM, imported copy in cloud KMS; data keys wrapped by it in the cloud. HYOK: master stays in CTM/HSM; the cloud holds wrapped data keys and requests unwraps.

**How Thales fits.** CipherTrust Cloud Key Manager (CCKM) centralises lifecycle for cloud keys across providers — BYOK and HYOK patterns, native-key management, rotation scheduling and reporting from CTM (verify current per-provider support, including external-key-manager endpoints). CTM/HSM is the trusted key source; cloud accounts connect under CCKM administration (guide 02 §9.2).

**Architecture in words.** Meridian Pay's side: CTM/HSM, administered through CCKM. The provider's side: the cloud KMS and its workloads. The trust boundary is the organisation-to-provider line — BYOK imports a key copy into the cloud KMS boundary; HYOK keeps material on-premises and the cloud calls back for unwraps (verify current per provider).

**Flow (BYOK).**

1. Generate the key in CTM/HSM under Meridian Pay's policy and ownership.
2. Wrap the key material with the cloud KMS wrapping key for transport (verify current import mechanics per provider).
3. Import the wrapped key into the cloud KMS; the provider unwraps it inside its KMS/HSM boundary.
4. Cloud services use the imported key to wrap their data keys; CCKM tracks lifecycle, rotation and reporting from CTM.
5. To retire it, disable or schedule deletion in the cloud KMS and reconcile against CTM's inventory.

**Failure mode.** The imported key is disabled in the cloud — by error, a compromised cloud admin, or an uncancelled deletion schedule: workloads fail to decrypt, and cloud audit shows the key-state change. Note the detection gap honestly: this repo's [Azure Key Vault detection (SOC-AZ-002)](../../rules/azure.md) detects Key Vault secret/key/certificate *access* and access-policy writes; key **disable and schedule-deletion operations are not in its operation list**, so SOC-AZ-002 alone will not catch this failure mode. Cover key-state operations with a dedicated rule (or extend SOC-AZ-002's operation list), and correlate cloud-side changes with CCKM records to judge intent.

**Worked example: BYOK into AWS, and the logs that catch "key disabled".**

```bash
aws kms create-key --origin EXTERNAL
aws kms get-parameters-for-import --key-id <id> \
  --wrapping-algorithm RSAES_OAEP_SHA_256 --wrapping-key-spec RSA_4096
# Wrap the key material in CTM/HSM under the returned wrapping key, then:
aws kms import-key-material --key-id <id> --encrypted-key-material fileb://wrapped.bin \
  --import-token fileb://token.bin
```

The CloudTrail events to alert on are the key-state family: `ImportKeyMaterial`, `DisableKey`, `ScheduleKeyDeletion`, `DeleteImportedKeyMaterial` (plus `PutKeyPolicy`). On Azure the equivalents are the Key Vault diagnostic operation names for key disable/delete (verify current). This is exactly the gap named in the SOC angle below: access-focused detections (this repo's SOC-AZ-002) do not by themselves catch a key being disabled at 14:00 — key-state changes need their own rule.

**SOC angle.** Watch both sides of the boundary. Cloud side: key import, disable, schedule-deletion and policy-change events in the provider audit log. This repo's [Azure Key Vault detection (SOC-AZ-002)](../../rules/azure.md) covers the access and access-policy part of that family (secret/key/certificate access, vault access-policy writes) — cite it for those events only, and treat key disable/delete-state operations as a named gap needing its own coverage (see Failure mode). CTM side: CCKM operations per cloud account, rotation failures, and (for HYOK) unwrap-call volume and failures — because unwraps call out to your infrastructure, a HYOK-side outage blocks new unwraps and cache misses, so its health is a SOC signal, not just an IT one.

**Pitfalls.** (1) Believing BYOK means "the cloud can't see my key" — imported material operates inside the cloud KMS boundary; BYOK buys provenance and governance, not provider blindness. (2) HYOK without HA: your key infrastructure becomes a hard dependency for unwrap operations — every new unwrap and every cache miss waits on it, so an outage degrades into a cloud-data outage as caches drain. Size and monitor it as production infrastructure, not as an offline vault. (3) Forgetting exit: keys you cannot export from a cloud KMS can strand data; know each provider's export/destruction semantics before committing (verify current).

> **Common misconception:** "BYOK = the cloud never touches my key." No. In BYOK the cloud KMS uses your imported key inside its boundary. If the requirement is "material never resides with the provider", that is HYOK/external — with the availability cost that comes with it.

## UC6. File/volume encryption with access policy

**The problem.** Meridian Pay's file servers hold cardholder-data extracts and finance shares. Disk encryption protects against a stolen drive, but any logged-on user or process — including ransomware running as a service account — reads cleartext. The requirement is finer: the database service reads its files; a browsing operator does not; an unknown process is denied.

**The pattern.** Transparent file/volume encryption with access policy: an agent encrypts data at the file-system layer, below applications, and policy decides per user/process whether access returns cleartext, ciphertext or denial. Encryption and access control become one control, enforced where the data sits.

**Where keys live.** File/volume keys: managed in CTM, delivered to registered host agents under policy. Policy: defined centrally in CTM, enforced by the agent. Data: encrypted at rest on the server.

**How Thales fits.** CipherTrust Transparent Encryption (CTE): host agent, centrally managed access policies, and Live Data Transformation for in-place rekeying without application downtime (verify current). Agents register as CTM clients; policy decisions flow back as client records (guide 02 §9.1).

**Architecture in words.** File servers hold the extracts; a CTE agent on each enforces policy at the file-system layer, below every application. CTM holds keys and policy and receives decision records. The trust boundary runs through the server: same host, same file, cleartext only for named process-and-identity pairs (worked example: guide 02 §9.1).

**Flow.**

1. A process on the file server opens a file inside a guarded path.
2. The CTE agent intercepts the access before data is returned.
3. The agent evaluates policy: process, account/group, path, operation.
4. Policy match: the agent decrypts transparently and the process reads cleartext. No match: ciphertext or denial.
5. The agent sends the decision record to CTM, where it becomes SOC telemetry.

**Failure mode.** A policy-denied spike: a burst of denials from processes that normally never trip policy. Ransomware enumerating shares trips exactly this wire — an unlisted process touching guarded paths at machine speed — so a cross-host denial spike is a ransomware signal until triaged.

**SOC angle.** CTE policy denials are a behavioural signal. Baseline per host: legitimate applications rarely trip denials. Spikes mean ransomware probing encrypted shares, an insider browsing outside their process set, or a broken deployment — all three deserve a look. Correlate denials with process and user: the same unknown binary denied across many hosts is a campaign, not a misconfiguration.

**Pitfalls.** (1) Policy written as "allow everyone, encrypt anyway" — encryption without access policy stops only drive theft. (2) Excluding backup and antivirus processes carelessly: broad process allowlists become the attacker's costume. Allowlist narrowly (signed path + account), as with any detection exclusion. (3) Rekeying without testing restore: Live Data Transformation makes rekey cheap, but a restore test is still the proof.

## UC7. Secrets management

**The problem.** Meridian Pay's applications need database passwords, API keys and service credentials. Today they live in configuration files, build variables and a shared spreadsheet — copied widely, rotated never, attributable to no one. A leaked config file is a leaked credential set.

**The pattern.** A central secrets store: applications authenticate (workload identity or certificate) and retrieve secrets at runtime; secrets are versioned, access-controlled per application, rotated on schedule, and every read is logged. Nothing secret is baked into code, images or config.

**Where keys live.** Secrets themselves: stored as managed objects in the secrets platform/CTM policy domain. Access credentials: short-lived or certificate-based per workload. Rotation: new secret versions issued centrally **and** applied at the target by a rotation integration; applications pick them up without redeployment where designed for it (verify current patterns).

**How Thales fits.** CipherTrust secrets-management capability manages secrets and opaque objects under CTM policy (verify current packaging and integrations). The same identity machinery as guide 02 §6 applies: registered clients, group-based access, audit records per read.

**Architecture in words.** Applications run as workloads with their own mTLS identities; the secrets store holds credentials as managed objects under CTM policy. The trust boundary is the workload identity: nothing secret lives in code or config, so the only path to a credential is an authenticated, attributable fetch.

**Flow.**

1. An application instance starts and authenticates to the secrets store with its mTLS workload identity.
2. The store checks policy: this identity may read these secrets, in this environment.
3. The application fetches its database credential at startup and connects; the credential exists in memory, not on disk.
4. On rotation, two separate things must happen, and only the first is automatic: the store **issues a new secret version**, and a **rotation integration at the target** changes the credential at the database itself (for example a database rotation function or a managed rotation workflow — verify current patterns per target). A new version in the store does not, by itself, change the password the database will accept; without the target-side integration, rotation is just a new copy of an unchanged secret.
5. Running instances fetch the new version on their next refresh — rotation without redeploy, and no code change carries a secret.

**Failure mode.** Bulk reads by one identity: a workload reading many secrets, or secrets outside its normal set, in a short window. A healthy service reads two or three at startup; an identity sweeping the store looks like credential harvesting with a stolen workload certificate — visible only because every read is audited.

**SOC angle.** The store turns invisible credential use into telemetry. Alert on: bulk secret reads by one identity (a service reading fifty secrets it normally reads two of), reads of production secrets by non-production identities, secret reads outside deployment windows, and failed authentication bursts against the store. The first question is always "which identity, and is that its normal shape?"

**Pitfalls.** (1) Migrating secrets into the store but leaving the old copies in config and repos — rotate on migration, or the store is theatre. (2) One shared application identity for everything: attribution dies. Per-workload identities are the control. (3) No break-glass design: if the store is down and nothing can start, teams will re-embed secrets permanently. Cache and outage behaviour must be designed, then monitored.

## UC8. Payments: PIN processing and key ceremonies

**The problem.** Meridian Pay's card-issuing team must process PINs — translate PIN blocks between systems, verify PINs, and manage the zone keys that protect PINs in transit between acquirers, issuers and networks. PIN cryptography has its own rules (PCI PIN), its own key types, and zero tolerance for keys in software.

**The pattern.** A **payment HSM** — a specialised HSM speaking a payment host-command interface rather than general-purpose PKCS#11 — performs PIN translation/verification and card-issuance crypto. Keys move between parties as **TR-31 key blocks**: encrypted, integrity-protected bundles that bind a key to its permitted usage, so a PIN key cannot be misused as a data key. In plain words: a TR-31 key block is a sealed envelope with the permitted use printed on the outside and enforced by the seal — a PIN key cannot be opened as a data key, even by its holder. Key exchange happens through ceremonies under dual control with split knowledge: no single person ever holds a complete key.

**Where keys live.** PIN/zone/master keys: inside the payment HSM, exchanged only as TR-31 blocks or ceremony components. Key-encrypting keys: ceremony-managed, dual-controlled. General-purpose keys (TLS, PKI): in the Luna estate, deliberately separate from payment keys.

**How Thales fits.** Thales's payment line is payShield (verify current models and PCI HSM certification status) — a payment HSM family distinct from the general-purpose Luna line. CTM's role is governance around the estate (inventory, policy, audit for non-payment keys); payment key management follows PCI PIN ceremony requirements with the payment HSM as the enforcement point (verify current integration scope).

**Architecture in words.** Acquirer, payment host and issuer exchange PIN blocks — PINs encrypted under zone PIN keys (ZPKs) — through a payment HSM (payShield family — verify current). The PIN team exchanges zone master keys (ZMKs) as ceremony components under dual control, so no individual holds a complete key. The trust boundary is the HSM: PINs are in cleartext only inside it, never on the host.

**Flow (PIN block translation).**

1. A PIN block arrives from the acquirer, encrypted under the acquirer's ZPK.
2. The host passes the block to the payment HSM with a translate command — the host handles ciphertext only.
3. Inside the HSM, the block is decrypted under the acquirer ZPK and re-encrypted under the issuer ZPK.
4. The HSM returns the translated block; at no point did the PIN exist in cleartext on the host.
5. The issuer side verifies the PIN under its own keys inside its HSM boundary.

**Failure mode.** Ceremony evidence gaps: not an outage but an audit finding — missing witness signatures, an unattested custodian, an unrecorded key-loading session. PCI PIN audits assess the ceremony record as strictly as the cryptography; evidence gaps fail the audit even when the crypto was correct.

**SOC angle.** Payment HSM events are ceremony-shaped: key loading, component entry, and administrative operations should be rare, scheduled and witnessed. Alert on any key-management operation outside a ceremony window, authentication failures on payment-HSM administrative roles, and PIN-operation volume anomalies (a translation spike can indicate PIN-guessing through a compromised channel). Keep ceremony evidence — scripts, witness lists, component-custodian attestations — as audit artefacts the SOC can reference during investigations.

**Pitfalls.** (1) Mixing payment and general-purpose keys in one HSM estate to save money — PCI scope and audit complexity explode. (2) Ceremony shortcuts: one custodian holding two components "temporarily" voids split knowledge. (3) Treating TR-31 as a format detail: usage-binding is a security control; accepting keys without validating block attributes re-opens key-misuse attacks.

> **Interview angle:** "Why a separate payment HSM?" — Payment crypto has specialised commands, key types (PIN, MAC, zone keys), TR-31 key-block rules and PCI PIN/HSM certification. A general-purpose HSM does not speak that language, and mixing estates drags the whole environment into payment audit scope.

**Worked example: reading a TR-31 header, and a component ceremony with KCVs.**

A TR-31 key block carries its permitted use in a cryptographically bound header. Read it field by field (values illustrative — verify current against ANSI X9.143):

| Field | Example | Means |
|---|---|---|
| Version ID | `D` | AES key block format |
| Key usage | `P0` / `K0` / `B0` / `D0` | PIN encryption / key-encrypting key / base derivation key / data encryption |
| Algorithm | `A` / `T` | AES / TDEA |
| Mode of use | `E` / `D` / `B` / `N` | Encrypt only / decrypt only / both / neither (e.g. a KEK) |
| Exportability | `E` / `N` / `S` | Exportable under a KEK / non-exportable / sensitive (exportable only in a trusted key block) |

That binding is the control: a block marked usage `P0` (PIN) presented to a data-decrypt command is refused by the payment HSM — the key cannot be talked into a second job. (A conceptual PIN-translate step — PIN block in under one key, out under another, never in clear outside the device — is the daily work; vendor command codes are verify-current and deliberately not printed here.)

**Three-component ZMK ceremony.** (1) Each of three custodians enters one key component and records its **key check value (KCV)** — encrypt a block of zeros under the component and keep the first 6 hex digits. The KCV proves correct entry without revealing the component. (2) The components combine into the ZMK; its KCV is read out and matched against the counterparty's KCV over a separate channel (a phone call between named officers). (3) The evidence pack records: custodians present, component KCVs, combined KCV, counterparty match, device serials, and the script hash. PIN auditors check exactly these rows — which is why KCVs are a common interview probe (guide 05).

## UC9. Backup encryption

**The problem.** Meridian Pay backs up nightly to `SRV-BACKUP01` (10.0.5.23). Backups concentrate everything an attacker wants — databases, files, system images — in one place. Unencrypted backups turn a backup-host compromise into a full data breach. Encrypted backups with keys stored on the same host are only slightly better: the attacker takes the ciphertext and the key in the same visit.

**The pattern.** Backup software encrypts backup data with backup keys obtained from the key manager over KMIP at job time. Keys are managed in CTM and **never stored at rest on the backup host** — no key file ever lands on its disk. Be precise about the one exception that physics imposes: because the backup software encrypts locally, the per-job DEK is retrieved over KMIP (`Get` returns the key material — guide 02 §8) and exists **in the backup host's memory for the duration of the job**, then is cleared. The defensible claim is the series' precise claim (guide 02 §8): *no backup keys stored at rest on the host; a DEK is present in memory only during a job.* The backup host is a registered KMIP client with its own certificate; if the host is compromised, its registration is revoked and future key access stops — while triage must still ask whether the attacker was present during a job, when a DEK was in memory (see Failure mode).

**Where keys live.** Backup DEKs: generated/held via CTM, retrieved by the backup job at job time, present in `SRV-BACKUP01` memory only while the job runs, never stored at rest on the host. Backup KEKs: in CTM under HSM-anchored root. Backup data: encrypted on `SRV-BACKUP01` and replicated off-host.

**How Thales fits.** CTM's KMIP interface (port 5696, mTLS, registered clients — guide 02 §8) serves backup software and storage/tape KMIP clients (verify current integration list). Key lifecycle — rotation per backup cycle, retention matched to backup retention, destruction only after the last backup under a key expires — is CTM policy, audited like everything else.

**Architecture in words.** The backup job on `SRV-BACKUP01` (10.0.5.23) is a registered KMIP client. CTM holds the KEK under its HSM-anchored root; each job uses its own DEK, wrapped by that KEK. The trust boundary is the backup host: ciphertext may live there; keys may not rest there — DEKs are obtained at job time, held in memory only for the job, and never stored at rest on the host.

**Flow.**

1. The nightly job starts on `SRV-BACKUP01` and connects to CTM over KMIP (port 5696, mTLS).
2. The job identifies its per-job DEK (managed in CTM under the KEK — guide 02 §8) and confirms the object's attributes with `Get Attributes` (metadata only).
3. CTM checks the client registration and key policy; the job retrieves the DEK material with KMIP `Get` (verify current retrieval mechanics). **From this moment until the job ends, the DEK is present in the backup host's memory** — local encryption requires it.
4. The job encrypts the backup set under the DEK, writes ciphertext to `SRV-BACKUP01`, and clears the DEK from memory when the job finishes. Nothing key-shaped is written to disk.
5. The encrypted backup replicates off-host; the DEK's retention is tied to the backup's retention in CTM policy.

**Failure mode — the Night Shift shape.** In this repo's Night Shift scenario (canonical timeline, SIEM Platforms section), the attacker at 203.0.113.9 makes 14 failed logons against `SRV-BACKUP01` (10.0.5.23) between 02:10 and 02:13, succeeds at 02:13, and the sequence runs: U1 at 02:14, LSASS access at 02:16, **U2 at 02:17 — shadow-copy deletion**, and U3 at 02:19 (traffic to 203.0.113.66). The shadow-copy deletion destroys local recovery points, but off-host backups still decrypt because no backup keys were ever **stored at rest** on that host: the keys remain intact in CTM while the host's KMIP registration is revoked and its key-access history reviewed. Had DEKs been stored on the host, the same visit would have taken data and keys together.

One triage step is mandatory and must not be skipped: **compare the 02:10–02:19 attacker window against the backup job schedule.** If a backup job was running during that window, a DEK was present in host memory, and an attacker with LSASS-level access could have scraped it. In that case the affected DEK — and every backup encrypted under it — must be treated as exposed: rotate the backup keys, re-encrypt or retire the affected backups, and widen the incident. If no job ran in the window, the in-memory exposure did not exist and the at-rest separation carries the recovery. The architecture gives you recoverability; the schedule comparison tells you whether it also gives you confidentiality for that night's backups.

**SOC angle — the Night Shift tie-in.** The incident commander's key questions are two, not one: "are backup encryption keys *stored* on that host?" (with this pattern: no) and "was a backup job *running* while the attacker was present?" (check the job schedule against 02:10–02:19). The playbook follows: (1) revoke/suspend the host's KMIP client registration in CTM; (2) check CTM records for key-export or unusual `Get` activity in the incident window, distinguishing `Get` (material) from `Get Attributes` (metadata — guide 02 §8); (3) if a job overlapped the window, treat that job's DEK as exposed and rotate backup keys before trusting restores from backups made under it; (4) restore from off-host backups, whose keys remain intact in CTM. Monitor KMIP `Get` volume per backup client against its job schedule, and alert on key requests outside backup windows — the schedule is part of the detection, not just context.

**Pitfalls.** (1) Keys cached on disk or exported to the backup host "for restore speed" — that re-creates the original problem. In-memory presence during a job is unavoidable in this pattern; at-rest storage is a choice, and it is the wrong one. (2) Key retention shorter than backup retention: destroying a key whose backups still exist destroys the backups. Retention schedules must be joined up. (3) Never testing restore: an untested encrypted backup is a hypothesis. Restore drills exercise the whole chain — client registration, KMIP reachability, key availability — before an incident does.

> **Common misconception:** "Encrypted backups = safe backups — and the keys were never on the host, so we need not check." Two corrections. Encryption protects backups only if keys are separated from the backup host *at rest*, retained at least as long as the backups, and proven by restore tests. And "never on the host" is false as an absolute: the DEK is in host memory during every job. The safe sentence is "no keys stored at rest; DEK in memory only during a job" — and the job-schedule comparison is part of every backup-host incident.

## UC10. Banking application integration, end to end

**The problem.** UC1–UC9 each protect one thing. A bank protects everything at once, under audit, without downtime: customers log in to internet banking, transfers move money through core banking, cards are authorised by a payment service, and every one of those actions touches keys. Meridian Pay's banking estate is where the earlier patterns compose into one system — and where a key-management mistake is not a failed backup but a failed payment, a breached card database, or a regulatory finding.

**The pattern.** One key-management backbone, specialised tiers. CTM is the central manager for the banking applications' keys — inventory, policy, lifecycle, audit (guide 02). A Luna HSM anchors CTM's root of trust and serves high-rate operations (TLS signing, transaction signing). A separate **payment HSM** handles PIN and card cryptography (UC8) — banking does not blur that boundary. Applications never hold long-lived keys in files; they authenticate as registered clients and ask CTM (REST or KMIP) or the HSM (PKCS#11) for key operations, so every use is attributable.

**Architecture in words.** Three application tiers face the customer and the money. The **internet banking app** (web/mobile front end at `www.meridianpay.example`, 203.0.113.20) terminates customer TLS and calls internal services. The **core banking system** holds accounts and ledgers in its database. The **payment service** authorises card transactions and talks to card networks. Behind them: the **CTM cluster** (two nodes, one per site — guide 02 §3) managing keys for all three tiers; the **Luna HSM** pair anchoring CTM and serving signing operations; and the **payment HSM** (payShield family — verify current) for PIN translation and card crypto. The trust boundaries are the authenticated channels: app → CTM, app → HSM, payment service → payment HSM. Nothing crosses them without an identity, and every crossing is recorded.

**Key hierarchy.**

| Tier | Key | Lives in | Protects |
|---|---|---|---|
| Root | CTM master key / HSM root of trust | Luna HSM (non-extractable; extractability is a per-key attribute enforced by the token — guide 02 §8) | CTM's stored key material |
| KEK | Key-encryption keys per domain/application (e.g. `meridian-tde-master` for database TDE) | CTM, under the HSM-anchored root | DEKs |
| DEK | Per-application / per-database / per-job data keys | Wrapped with the data they protect; unwrapped only in the using system's memory or the HSM | Actual banking data: database pages, card fields, files, backups |

**Flow (a) — database TDE key management.** (UC1, applied to core banking.)

1. The core banking database service starts and must open its encrypted database.
2. The database host authenticates to CTM as a registered client (client certificate — guide 02, Interface (server) and client certificates).
3. Via the EKM provider (SQL Server) or PKCS#11/key-agent path (Oracle) (verify current per platform), the database requests the master-key operation for `meridian-tde-master`.
4. CTM checks registration, domain and key policy, and performs or authorises the unwrap of the database DEKs.
5. The database opens; the master key is never written to a local wallet. Rotation follows guide 02 §5: the database initiates the rekey, a new master-key object is created in CTM, DEKs are re-wrapped, and the old key stays decrypt-only for backups.

**Flow (b) — PIN block translation (concept).** (UC8, in the payment path.)

1. A card transaction arrives with a PIN block — the PIN encrypted under a zone PIN key (ZPK) — from the acquiring side.
2. The payment service passes the block to the **payment HSM** with a translate command; the host handles ciphertext only.
3. Inside the payment HSM, the block is decrypted under the incoming ZPK and re-encrypted under the outgoing ZPK (TR-31 key blocks bind each key to its permitted use — UC8).
4. The translated block continues to the issuer/network side. The PIN existed in cleartext only inside the HSM.
5. CTM's role is governance of the surrounding estate, not PIN crypto: PIN keys live and die inside the payment HSM under PCI PIN ceremony rules (verify current).

**Flow (c) — card-data tokenization / encryption.** (Guide 02 §9.4, applied to stored card data.)

1. A customer adds a card in internet banking; the payment service receives the card number over TLS.
2. The service calls the tokenization service (authenticated app identity); the number is stored in the vault, encrypted under CTM-managed keys, and a format-preserving token is returned.
3. Core banking and internet banking store and display only the token (masked as needed); the real number exists in the vault, not in application databases.
4. At payment time, the payment service detokenizes — one number, one transaction, one audit record — and hands the number to the payment path.
5. Fields that cannot be tokenized (for example free-text references) are encrypted at field level under per-application DEKs wrapped by CTM-held KEKs, with decryption restricted to named services.

**Flow (d) — TLS key protection for internet banking.** (UC2, at the front door.)

1. A customer's browser/app opens TLS to `www.meridianpay.example` (203.0.113.20).
2. The load balancer presents the public certificate and must sign the handshake to prove it owns the private key.
3. The balancer asks the Luna HSM (PKCS#11) to sign the handshake transcript; the private key never leaves its HSM partition.
4. Both sides derive ephemeral session keys; the banking session runs under those.
5. Certificate renewal is a dated, monitored operation (guide 02, Interface (server) and client certificates): an expired internet-banking certificate is a customer-facing outage with a calendar invite nobody sent.

**Flow (e) — HSM-backed transaction signing.**

1. A customer confirms a high-value transfer in internet banking.
2. The banking application builds the transaction record (payer, payee, amount, timestamp, nonce) and computes its hash.
3. The application sends the **hash** — not the customer's credentials, not a key — to the HSM signing service (via its authenticated channel to the HSM partition / signing service).
4. The HSM signs the hash with the bank's transaction-signing key, which is non-extractable and usage-restricted to signing. Only the signature returns.
5. Downstream systems (core banking posting, audit archive) verify the signature against the bank's public key before acting: a transfer record without a valid HSM signature is not posted. The signature binds the exact transaction content, so tampering with amount or payee after signing breaks verification.

**Audit trail.** Every flow above writes to the same backbone: CTM audit records (who asked for which key, which operation, what result — guide 02 §11), HSM operation records, payment-HSM command logs, and application logs, all forwarded to the SIEM. The banking question "who authorised this key use at 14:03?" has one answer format across database, TLS, tokenization and signing events. Detokenize events, signing operations and master-key accesses are low-volume, high-value signals; baseline them per application identity and alert on shape changes (bulk detokenization, signing outside transaction patterns, master-key access outside restart windows).

**Regulatory angle — PCI DSS and RBI (verify current).** Card-data protection brings PCI DSS key-management requirements into scope. In substance, PCI DSS expects strong cryptography with formal key management: documented key-management procedures, **dual control** (no one person can perform a sensitive key operation alone), **split knowledge** (no one person holds a complete key), key ceremonies for generation and loading, restricted key access, periodic key review and rotation, and secure key storage (verify current requirement text and version — PCI DSS v4.x at verification; do not quote clause numbers from memory). Payment HSMs and PIN processing additionally fall under PCI PIN and PCI HSM requirements (UC8). For an Indian banking operation, Reserve Bank of India directions on payment security, outsourcing, IT governance and cyber resilience apply generically to how payment systems, keys and audits are governed (verify current directions and applicability; this guide deliberately names no clause numbers). The design point survives every version change: regulators audit *evidence* — ceremonies, dual-control records, key inventories, rotation logs — so the audit trail above is a compliance artefact, not just SOC telemetry.

**Failure modes, per flow.**

| Flow | Failure | What breaks | First check |
|---|---|---|---|
| (a) TDE | CTM unreachable at database restart | Core banking database will not open (running DB unaffected until next open) | CTM cluster health; client-certificate expiry; "do not restart during a key-manager incident" runbook |
| (b) PIN translation | Payment HSM unavailable or ZPK mismatch | Card authorisations fail at PIN verification | Payment-HSM health; key-block/zone-key agreement with the counterparty |
| (c) Tokenization | Vault/CTM outage, or bulk-detokenize anomaly | Payments needing real numbers stall; or card data is being harvested | Service health vs identity behaviour: outage is uniform, harvesting is one identity's shape change |
| (d) TLS | HSM latency at peak; certificate expiry | New customer connections fail while existing sessions continue; or the site presents an expired certificate | HSM signing rate vs baseline; certificate expiry inventory (30/7-day alerts) |
| (e) Transaction signing | Signing service down; signatures without matching transactions | High-value transfers cannot post; or a forged/abused signing path exists | Signing volume vs transaction volume — every signature must map to a customer-confirmed transaction |

**SOC angle.** Banking integration turns key telemetry into money telemetry. Alert on: master-key access outside restart/rotation windows; detokenize volume or identity anomalies; transaction-signing operations without matching customer transactions (and transactions without signatures reaching posting); TLS signing-rate spikes at the HSM (a signing-oracle abuse pattern, UC2); payment-HSM key-management operations outside ceremony windows (UC8); and any interface-certificate expiry inside 7 days on a banking path. The first question is always the banking one: *which flow, which identity, and does the money movement match the key movement?*

**Pitfalls.** (1) Letting one tier's convenience dissolve the tiers — payment keys on the general-purpose HSM, or the TLS key copied to a balancer "temporarily" — banking audits and incidents both punish blurred boundaries. (2) Signing whatever the application sends: if a compromised app tier can submit arbitrary transaction hashes, the HSM faithfully signs fraud; transaction signing needs application-side authorisation evidence (customer confirmation, limits, anomaly checks) *before* the hash reaches the HSM. (3) Treating audit records as exhaust: in banking they are evidence for regulators and disputes; retention, integrity and clock synchronisation of key records are part of the control. (4) Rotation theatre: keys rotated on paper while old versions remain usable indefinitely — banking rotation ends with old versions decrypt-only, then destroyed on retention evidence (guide 02 §5).

> **Interview angle:** "Walk me through key management for a banking app." — Root in the HSM, KEKs in CTM, DEKs with the data; databases unwrap through CTM at open; PINs never leave the payment HSM; card numbers become tokens; TLS keys sign from the HSM; transactions are hash-then-sign with downstream verification; and every operation lands in one audit trail that PCI DSS dual-control/split-knowledge evidence and the SOC both consume. Name the failure mode per flow and you have answered like an operator, not a brochure.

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
| Backups as the crown jewels | UC9 KMIP-served backup keys | CTM — never stored at rest on the backup host; DEK in host memory only during a job |
| A whole banking estate, end to end | UC10 banking integration (composes UC1–UC9) | Root in HSM, KEKs in CTM, DEKs with the data; PIN keys in the payment HSM |

Patterns compose: Meridian Pay runs UC1 + UC6 on the same cardholder estate (database TDE for the DB, CTE for extracts), UC7 to give those systems their credentials, and UC9 to protect the backups of all of it. The decision rule underneath the table: identify the data or identity at risk, put its key in the most protected tier that still lets the workload run, and make every key use attributable.

**Use cases deliberately skipped.** *Kubernetes secrets encryption providers* (envelope encryption of etcd via a KMS plugin) — a real pattern, but it deserves its own card once Meridian Pay runs Kubernetes; the DEK/KEK shape is UC7's. *Post-quantum migration* (ML-KEM/ML-DSA key establishment and signatures) — algorithm support and FIPS validation status are moving quickly (verify current per HSM firmware/certificate); a card written now would age badly, so it is a v2 candidate.

## Key takeaways

- Every pattern is envelope encryption plus placement: DEK near the data, KEK in the manager, root in hardware — and every use attributable to an identity.
- UC1: TDE only counts when the master key lives outside the database host.
- UC2–UC4: identity keys (TLS, signing, CA) belong in HSMs — generated there, non-extractable, partitioned per purpose; the root CA stays offline under quorum.
- UC5: BYOK buys provenance and governance; HYOK buys "material never resides with the provider" at an availability cost. Watch both sides of the cloud boundary.
- UC6–UC7: policy is the control — CTE access policies and per-workload secret access turn encryption into telemetry the SOC can use.
- UC8: payments are their own estate — payment HSM, TR-31 key blocks, ceremonies under dual control.
- UC9: backup keys in CTM via KMIP, never *stored at rest* on `SRV-BACKUP01`; a DEK is in host memory only during a job, so Night Shift triage compares the incident window with the job schedule — that separation plus that check is what makes Night Shift recoverable.
- UC10: banking composes every pattern — TDE, tokenization, TLS signing, PIN translation, transaction signing — over one hierarchy (root in HSM, KEKs in CTM, DEKs with the data) and one audit trail that serves the SOC and PCI DSS/RBI evidence alike (verify current).

## Things that change

- **CTM version and connector scope:** at verification (2026-12): current LTS is 2.23.x-LTS, feature releases to 2.24; 2.11.x-LTS receives scheduled patches only until Q4 2026 (verify current). Connector names, supported database/cloud versions and per-provider BYOK/HYOK support change per release; anchor to the version-pinned 2.23 LTS documentation set.
- **FIPS validation:** CMVP certificate #4684 (Thales Luna K7 Cryptographic Module, FIPS 140-3 Level 3; firmware 7.8.4/7.8.5 line at verification) — validated firmware versions, caveats and certificate status change; read the CMVP record (verify current).
- **Banking regulation:** PCI DSS version and key-management requirement text, PCI PIN/HSM requirements, and RBI payment-security directions all change (verify current); UC10 states their substance generically and quotes no clause numbers.
- **Payment line:** payShield models and PCI HSM certification status (verify current).
- **Cloud external-key offerings:** provider support for external key managers and key import/export semantics (verify current per provider).
- **Post-quantum support:** ML-KEM/ML-DSA availability and validated configurations on HSM firmware (verify current) — the reason PQC is a skipped card, not a written one.
- **KMIP integrations:** the list of backup/storage/hypervisor clients verified against CTM (verify current).

## Interview angles

1. **"TDE is enabled — is the database protected?"** Only against media theft, and only if the master key is held separately from the database host, fetched by a registered client, and monitored. Ask where the master key lives and who can fetch it.
2. **"BYOK vs HYOK?"** BYOK: your material imported into the cloud KMS — governance and provenance, but the key operates inside the provider boundary. HYOK: the cloud calls out to your infrastructure for unwrap operations — material never resides with the provider, data encryption stays local under unwrapped DEKs, and your key service becomes an availability dependency for unwraps and cache misses.
3. **"How do you protect a mobile code-signing key?"** Match the platform model first (Play App Signing / Apple signing — no Authenticode-style timestamping on mobile). For keys you control (Android upload key, signing identities): HSM-resident, generated in hardware, non-extractable, signing only via the pipeline identity with approval — and every signature alerted against release records; protect the store/developer accounts just as hard.
4. **"Ransomware hit the backup server. Are backups safe?"** If backup keys live in CTM via KMIP and are never stored at rest on the host: revoke the host's client registration, check for key-export and unusual `Get` activity, **compare the incident window against the backup job schedule** (a DEK is in host memory during a job — if a job overlapped, treat that DEK as exposed and rotate), then restore from off-host backups with keys intact. Separation, the schedule check, and restore drills are the answer.
5. **"Why not one HSM partition for everything?"** Partition per purpose (TLS, PKI, signing) limits blast radius: a lockout, compromise or policy error in one trust domain must not span the others.

## Further reading (official sources only)

- Thales CipherTrust Manager documentation — release model (current LTS line): https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/admin/cm_admin/cm_release_model/index.html
- Thales CipherTrust Manager documentation (2.23 LTS bundle) — KMIP reference: https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/reference/kmip-ref/index.html
- Thales CipherTrust Cloud Key Manager documentation (2.23 LTS bundle): https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/reference/cckmapi/index.html
- Thales CipherTrust Data Security Platform product brief: https://cpl.thalesgroup.com/sites/default/files/content/product_briefs/Ciphertrust-DSP-data-universe-pb.pdf
- Thales Luna HSM 7 FIPS compliance page: https://thalesdocs.com/gphsm/luna/7/docs/network/Content/compliance/fips.htm
- NIST CMVP certificate #4684: https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search?CertificateNumber=4684
- NIST SP 800-57 Part 1 — key management lifecycle: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- RFC 9846 — TLS 1.3 (obsoletes RFC 8446; wire-compatible revision — verify current): https://www.rfc-editor.org/rfc/rfc9846.html
- PCI Security Standards Council — PCI DSS and PCI PIN/HSM standards library (verify current versions): https://www.pcisecuritystandards.org/document_library/
- Reserve Bank of India — directions and notifications (payment security, IT governance — verify current applicability): https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx
- PCI Security Standards Council — X9.143 and PCI PIN compliant key blocks (TR-31): https://www.pcisecuritystandards.org/wp-content/uploads/2022/09/Day-2_Track-2_8_X9.143-and-PCI-PIN-Compliant-Key-Blocks_Richard-Kisley_Approved_8.19.22_v2dm.pdf
- This repo: [Azure rule SOC-AZ-002 — Key Vault access and policy changes](../../rules/azure.md)

Next: [04 — Implementation](04-implementation.md) deploys Meridian Pay's estate and turns these patterns into SIEM detections.
