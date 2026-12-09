# CipherTrust Manager — Architecture, Concepts and Connectors

> Part of the SOC & SIEM Fundamentals series, in the Thales key-management section. CipherTrust Manager (CTM) is Thales's central key manager: the control plane that creates, stores, policies and audits keys for databases, file servers, clouds and applications. This guide builds on [00 — Cryptography foundations](00-cryptography-foundations.md) and [01 — HSM fundamentals](01-hsm-fundamentals.md), and sets up [03 — Use cases](03-use-cases.md) and [04 — Implementation](04-implementation.md).
>
> **Last verified: 2026-12.** At verification (2026-12): 2.x line, docs to 2.11 (verify current). Anything tagged **(verify current)** is a product detail — a model name, default, limit, group name or licence rule — to check against Thales documentation before building on it. The full list is in [Things that change](#things-that-change).

**In one line:** CipherTrust Manager is the central control plane that creates, stores, policies and audits keys for many systems — databases, file servers, clouds, apps — and anchors its own root of trust in hardware.

## What you'll learn

- Why key manager and HSM are different tiers, and why most estates need both.
- CTM's build: nodes, clusters, interfaces, internal vs external roots of trust.
- Core objects — keys, versions, certificates, secrets — and their governing attributes.
- Identity: users, groups, domains, client registration, external authentication.
- KMIP as the client wire protocol, and how it differs from PKCS#11.
- What each connector protects, and what the SOC should watch.
- Clustering, backup and logging — including incident-grade failure modes.

Throughout, we follow **Meridian Pay** (`meridianpay.example`): Oracle and SQL Server databases with cardholder data, a web tier at `www.meridianpay.example` (203.0.113.20), an internal PKI with an offline root CA, a code-signed mobile app, one public cloud, a nightly backup to `SRV-BACKUP01` (10.0.5.23), and a card-issuing team needing PIN processing. Here Meridian Pay stands up its CTM cluster; guide 03 puts it to work.

## 1. Key manager vs HSM: two tiers, one system

In one line: an HSM is a vault that performs cryptography without releasing keys; a key manager is the operations team around the vault — inventory, policy, lifecycle and audit for hundreds of clients.

Guide 01 covered the HSM tier: a tamper-resistant device that uses keys in place, so material never exists in plaintext outside its boundary. That suits a small number of high-value keys. It does not answer "we have four hundred databases and three clouds — who owns each key, when does it rotate, who used it last Tuesday?" That second job is key management:

| Concern | HSM tier | Key-manager tier |
|---|---|---|
| Core promise | Keys are used, never held, outside hardware | Every key has an owner, a policy, a lifecycle and an audit trail |
| Scale | Few partitions, limited keys | Hundreds of clients, large inventories (verify current) |
| Interfaces | PKCS#11, vendor APIs | KMIP, REST, web UI, connector agents |
| Policy | Partition/object attributes | Per-key, per-user, per-domain, per-connector |
| Worst failure | Tamper / zeroization | Policy error, lost backup key, unmonitored admin change |

The tiers are complementary. CTM sits in the middle and can anchor its own master key in an HSM, giving Meridian Pay one place for policy and lifecycle, with hardware underneath.

| Layer | What lives there | Meridian Pay example |
|---|---|---|
| Applications and data | The things being protected | Oracle/SQL Server databases, web tier, backup software |
| Connectors and clients | Agents and protocol clients that ask for keys or crypto operations | Transparent-encryption agent, database key agent, KMIP client in backup software |
| CipherTrust Manager | Key generation, storage, policy, lifecycle, audit | Two-node CTM cluster managing all of the above |
| HSM root of trust | Hardware protection of CTM's master key (and direct HSM use where needed) | Luna HSM 7 as the external root-of-trust option (see §3) |

Read it bottom-up for trust, top-down for operations.

> **Interview angle:** "Do I need both?" — One app, one key: an HSM may suffice. Once keys multiply, you need the manager for inventory, policy, rotation and audit, anchored in the HSM. The HSM answers "can the key be stolen?"; the manager answers "do we know what keys exist and who used them?"

> **Common misconception:** "A key manager is just a software HSM." No — CTM's job is management at scale; the HSM's job is non-extractable key use inside a certified boundary. Conflating them yields either an HSM with no lifecycle discipline, or a manager whose master key is only as safe as a VM snapshot.

## 2. Lineage, briefly

In one line: CTM is the successor platform to Thales's earlier key managers, which matters because many estates still run them and migration is a real project, not a footnote.

Thales's line passed through SafeNet KeySecure and the Vormetric Data Security Manager (DSM) before consolidating on CTM as the centre of the CipherTrust Data Security Platform (verify current). Vendor docs describe migration from DSM — for example restoring a DSM 6.4.5 backup into CTM with `ksctl`, carrying over agent keys, domains and transparent-encryption configuration, with some object types skipped (verify current). NextGen KeySecure firmware reached end of support in December 2023 per the release notes (verify current); legacy hardware may need migration rather than in-place upgrade (verify current).

For the SOC, lineage matters twice. An estate "on CTM" may still carry KeySecure/DSM-era keys and permissive attribute defaults. And migration is a high-risk window: keys move, permissions remap, and the person restoring typically becomes administrator of the migrated domains (verify current). Treat migration like a ceremony: scheduled, witnessed, logged.

> **SOC angle:** During any key-manager migration, alert on key-export and backup-download events outside the agreed window, and reconcile the key inventory before and after. A migration that silently drops a key version looks, weeks later, like a restore failure.

## 3. Architecture

In one line: CTM runs as an appliance node; nodes form a cluster; administrators and clients reach it through a web UI, a REST API, a CLI, KMIP and a vendor API; and its master key is protected either internally or by an external HSM.

### Nodes and clusters

A CTM node is a self-contained appliance (§4) running the services, object/policy database and interfaces below. Production deployments cluster nodes so clients can reach any node (§10). Meridian Pay runs two nodes at its primary site, a third planned at its recovery site (guide 04).

### Interfaces

| Interface | Who uses it | Notes |
|---|---|---|
| Web UI | Admins, key users | Administration; domain-scoped views (verify current) |
| REST API | Automation, integrations | Programmatic surface for keys, users, policies, records (verify current) |
| `ksctl` CLI | Admins, scripts | CLI over REST; registration, interface, migration tasks (verify current syntax) |
| KMIP | Storage, hypervisors, DBs, backup | Port 5696, mTLS (§8) |
| NAE-XML | Application-protection clients | Vendor API for app-layer crypto (verify current scope) |

Each interface has its own TLS settings — versions, cipher suites, trusted CAs (verify current). Tightening KMIP TLS affects every KMIP client at once, so interface changes are change-controlled events, not tweaks.

### Root of trust: internal vs external HSM

CTM protects its stored key material with a master key hierarchy. Two anchoring choices exist (verify current options):

- **Internal:** the appliance protects its master key. Simpler; the trust boundary is the appliance platform.
- **External HSM:** the master key lives in an attached HSM (e.g. Luna Network/Cloud HSM, or another supported HSM — verify current list); such domains are termed HSM-anchored (verify current).

The Luna HSM 7 family is validated to FIPS 140-3 Level 3 under NIST CMVP certificate #4684 (firmware versions on the certificate — verify current). Meridian Pay chooses the external option: its cardholder-data keys trace back to hardware, the answer its auditors want.

```mermaid
flowchart TB
    subgraph Clients
        DB[Database key agents]
        AG[Transparent-encryption agents]
        BK[Backup software<br/>KMIP client]
        CL[Cloud key management]
    end
    DB --> CTM
    AG --> CTM
    BK -->|KMIP 5696, mTLS| CTM
    CL --> CTM
    subgraph CTM["CipherTrust Manager cluster"]
        N1[Node 1]
        N2[Node 2]
        N1 <-->|replication| N2
    end
    CTM --> HSM[Luna HSM 7<br/>external root of trust]
    CTM --> LOG[Syslog / log forwarders<br/>to SIEM]
```

Clients above, cluster in the middle, HSM underneath, records out to the SIEM.

> **SOC angle:** Know which root-of-trust option each domain uses. An HSM-anchored domain and a software-anchored domain have different incident answers: "the VM snapshot leaked" is a very different event depending on where the master key lives.

## 4. Form factors

In one line: CTM is delivered as physical appliances, virtual appliances, public-cloud images and a free Community Edition — pick by trust boundary first, convenience second.

Vendor documentation and data sheets describe (verify current availability and specifications):

- **Physical:** rack-mount k470/k570 (verify current); vendor material describes the k570 with an embedded HSM — hardware root of trust in one box (verify current).
- **Virtual:** hypervisor images (OVA/VHDX/QCOW2 per release notes — verify current), k170v/k470v licence tiers (verify current).
- **Public cloud:** virtual CTM in major clouds, incl. BYOL marketplace images (verify current). Cloud hosting does not answer the root-of-trust question.
- **Community Edition:** new virtual instances start restricted; a 90-day trial or purchased licence lifts restrictions (verify current). The home-lab path for learning UI, KMIP registration and lifecycle.

Model names, capacities and sizing change between revisions — quote them from the current data sheet, never from memory (verify current).

> **Common misconception:** "Virtual means less secure, full stop." A virtual CTM anchored in a network HSM can have a stronger root of trust than a physical appliance running with an internal software root. The form factor decides where the software runs; the root-of-trust choice decides what protects the master key. Assess both separately.

## 5. Core objects

In one line: CTM manages keys, certificates and secrets as first-class objects, each with attributes that decide what it may be used for, by whom, and whether it can ever leave.

### Keys and versions

The central object is the **key**: symmetric (e.g. AES) and asymmetric pairs (e.g. RSA, elliptic-curve) (verify current algorithms). A key is a named object with a lifecycle, not a blob. **Versions** let material change under a stable name: rotation creates a new version for new encryptions while older versions decrypt existing data until deactivated and destroyed. Meridian Pay's Oracle TDE master key is one such versioned CTM object.

Key attributes are where security is actually decided. The important ones (verify current names and semantics):

| Attribute | What it decides | SOC relevance |
|---|---|---|
| Usage mask | Permitted operations (encrypt, sign, wrap…) | Decrypt-only key suddenly wrapping = red flag |
| Exportability | May material leave CTM (typically wrapped, under policy)? | Flips to exportable = theft preparation |
| Owner | Accountable user/group | Orphaned keys are audit findings |
| State | Pre-active, active, deactivated, compromised, destroyed (verify current names) | Use of deactivated/compromised key should alarm |
| Deletability | May the key be deleted/destroyed? | Destroying a key destroys its data |

**Rotation** creates a new version on schedule or demand; old versions age out to destruction. It is cheap because of envelope encryption (guide 00): rotating a key-encryption key re-wraps data keys instead of re-encrypting terabytes.

### Certificates and secrets

CTM also manages **certificates** (local CAs and external CAs trusted for client authentication, §6) and **secrets/opaque objects** — passwords and tokens stored and access-controlled like keys (verify current). A database password as a managed secret, with owner and audit trail, is the point of UC7 in guide 03.

> **SOC angle:** Build your monitoring around attribute changes, not just key use. Exportability flips, usage-mask widening, owner changes and state changes to compromised/destroyed are small, rare, high-signal events — ideal detection material (guide 04, detection D2).

> **Interview angle:** "Rotate a TDE master key without downtime?" — New version in the manager, database re-wraps data keys in the background, old version decrypt-only until done, then deactivate. Envelope encryption makes it a background task, not an outage.

## 6. Identity, domains and access

In one line: CTM separates *who you are* (users and clients), *where you operate* (domains), and *what you may do* (groups and policies) — and every client must register with a certificate before it can ask for anything.

### Users and groups

Permissions come from **groups**. Vendor docs describe system-defined groups including `admin` (application administrators), **Key Users** (required to create/manage keys), **Client Admins**, and specialised groups such as CA Admins, Domain Admins and Audit Admins (verify current). Key operations need Key Users; KMIP client administration needs both Key Users and Client Admins (verify current). A group-membership change is a privilege-escalation event and belongs in the SIEM.

### Domains

**Domains** are the multi-tenancy boundary: a root domain plus sub-domains, each with its own users, keys and policies (verify current limits). Meridian Pay uses one per environment — production cardholder data, production general, non-production — so a test administrator cannot reach production keys. Audit records are scoped to the querying user's domain permissions (verify current): a narrow SOC account sees a narrow slice.

### Client registration

Machines authenticate too. Since 2.2.0, **client registration is mandatory**: CTM recognises only registered clients, each with a certificate (verify current). Certificates come from CTM's local CA or a trusted external CA; registration is manual or automated with an administrator-created **registration token** (verify current flow). Registered clients join client groups governing service enrolment (verify current).

This enables the Night Shift answer (guide 04): `SRV-BACKUP01` has its own registration, so Meridian Pay can revoke it alone and cut the compromised host off from backup keys.

### External authentication

CTM can authenticate against LDAP/AD and OIDC (verify current), moving password policy and MFA to the IdP while CTM owns groups and key policy. Watch the seam: an IdP change flowing into Key Users is a key-management privilege change, even from another console.

> **SOC angle:** Alert on group-membership changes for Key Users, Client Admins and administrator groups; on new client registrations (especially auto-registrations); and on authentication-source changes. These map to detection D3 in guide 04.

## 7. Policies

In one line: policies are where intent becomes enforcement — which keys may be used, by whom, for what, on what schedule, and with whose approval.

Three policy families matter most (verify current names and scope):

- **Key access control:** per-object rules on who may use a key and how (§5) — the backup account may decrypt, not export, rotate or destroy.
- **Access policies (CTE, §9):** which users/processes see cleartext vs ciphertext or denial, enforced below the application.
- **Rotation schedules:** dated, auditable rotation for CTM and CCKM-managed cloud keys (verify current); a missed rotation becomes a visible exception.

**Quorum approvals** require multiple approvers before sensitive operations execute (verify current scope) — dual control in the platform, not just a procedure document. Meridian Pay requires quorum for key destruction and export-related changes.

> **Common misconception:** "Policy is set once." Policies drift — roles change, exceptions become permanent. The SOC value is in the *changes*: a policy-diff feed beats a snapshot (guide 04).

## 8. KMIP deep-dive

In one line: KMIP is the open standard protocol by which clients ask a key manager to create, fetch, rotate and destroy keys — CTM's most important wire interface.

### The standard

KMIP is an OASIS standard for client–server key management. Its value is interoperability: any KMIP-speaking array, hypervisor or backup product can use any KMIP server. CTM documents its supported objects/operations against KMIP specification 1.4 (verify current).

### Transport and authentication

KMIP listens on **port 5696** over mutually authenticated TLS; since 2.2.0 clients must be registered (§6) (verify current). TLS 1.2/1.3 are the recommended versions; TLS 1.0/1.1 are deprecated for future discontinuation (verify current). Treat a client still on TLS 1.0/1.1 as a finding, not a compatibility to preserve.

### Operations

The KMIP operations a SOC analyst will see named in records (verify current support per object type):

| Operation | Meaning | Why the SOC cares |
|---|---|---|
| Create | Generate a key/object | Creation outside change windows |
| Get | Retrieve material/attributes (per policy) | Highest-value to monitor; bulk Gets suspicious |
| Locate | Find objects by attributes | Broad Locate = reconnaissance pattern |
| Activate | Enter active use | Outside rotation schedule |
| Revoke | Withdraw from use | Must match incident/lifecycle record |
| Destroy | Irreversibly destroy material | Data loss unless on retention schedule |

KMIP also carries crypto operations (encrypt, decrypt, sign, verify) for clients that want the server to perform crypto rather than release material (verify current). Fetch-the-key versus ask-for-the-operation changes the risk: the latter client never holds material to steal.

### Typical clients

Typical clients: storage arrays, VMware vSphere encryption, databases, tape libraries, backup software (verify current list). Meridian Pay's backup software on `SRV-BACKUP01` asks CTM for keys over mTLS and never stores them at rest (guide 03, UC9).

### PKCS#11 vs KMIP

| Dimension | PKCS#11 | KMIP |
|---|---|---|
| What it is | C API (Cryptoki) to a token/HSM | Wire protocol to a key-management server |
| Endpoint | HSM partition, smart card, token | Central manager (CTM) |
| Key material | Non-extractable; ops in token | Retrieved under policy, or used server-side |
| Object model | Sessions, slots, handles, mechanisms | Managed objects, attributes, lifecycle states |
| Transport | Local library / HSM channel | mTLS, port 5696 |
| Choose when | App needs HSM-resident keys | Many systems need central lifecycle |

Not rivals: Meridian Pay's issuing CA uses PKCS#11 to an HSM (UC4); its backup software uses KMIP to CTM (UC9). PKCS#11 is an API to a token; KMIP is a protocol to a key manager.

> **Interview angle:** "PKCS#11 vs KMIP?" — PKCS#11 is a local API: the application calls a library, the token performs operations, keys stay put. KMIP is a network protocol: the client asks a central server to manage key lifecycle and may retrieve keys under policy. HSMs speak PKCS#11; key managers serve KMIP. Many estates use both, at different tiers (§1).

> **SOC angle:** KMIP records give client, operation, object and result per call. Baseline each client: a backup client suddenly issuing broad Locate or Get on unfamiliar keys behaves like an intruder with a stolen certificate.

## 9. Connectors

In one line: connectors are how CTM's keys reach the data — each family hooks into a different layer, and each logs differently.

Connectors sit on the CipherTrust Data Security Platform with CTM at the centre (verify current catalogue). Each uses one template: **protects · hooks in · key held where · logs**.

### 9.1 CipherTrust Transparent Encryption (CTE)

- **Protects:** files/volumes at rest, access control at the file system.
- **Hooks in:** host agent below the application (no code changes); access policies decide cleartext vs ciphertext/deny (verify current). **Live Data Transformation** rekeys in place without downtime (verify current).
- **Key held where:** CTM-managed, delivered to registered agents under policy (verify current caching).
- **Logs:** client records to CTM (incl. policy decisions) plus agent-local logs (verify current).

Meridian Pay's cardholder shares: the database account reads cleartext, a browsing operator sees ciphertext, an unknown process is denied and logged.

> **SOC angle:** Policy-denied access spikes from CTE are a ransomware/insider signal — encryption malware and curious insiders both trip over access policies that legitimate applications never touch (guide 03, UC6).

### 9.2 CipherTrust Cloud Key Manager (CCKM)

- **Protects:** cloud KMS and SaaS keys.
- **Hooks in:** CTM connects to cloud accounts, one console across clouds/regions (verify current support).
- **Key held where:** **BYOK** — your material (CTM/HSM) imported into cloud KMS; **HYOK/external** — cloud calls out to your infrastructure, material never resides in cloud (verify current per provider). Native cloud keys can also be lifecycle-managed.
- **Logs:** CTM records plus provider audit logs — correlate both (UC5).

### 9.3 Database protection: Key Agents and EKM

- **Protects:** Oracle/SQL Server TDE master keys.
- **Hooks in:** key agent / provider for Oracle TDE and SQL Server EKM (verify current names/versions).
- **Key held where:** wrapped data keys in the DB; master key in CTM/HSM — a stolen DB backup alone cannot be opened.
- **Logs:** CTM master-key access per DB host; DB-side TDE audit (verify current).

Meridian Pay's first connector: TDE stays on, master keys move from local wallets into CTM (UC1).

### 9.4 Application data protection and tokenization

- **Protects:** sensitive app fields (card numbers, personal data).
- **Hooks in:** APIs/libraries for format-preserving encryption and tokenization with dynamic masking (verify current); apps store tokens/ciphertext, only authorised services detokenize.
- **Key held where:** CTM-managed vault/encryption keys; apps call the service, hold no keys (verify current).
- **Logs:** tokenize/detokenize/decrypt calls per app identity (verify current).

### 9.5 Secrets management

- **Protects:** passwords, API keys, private keys, machine secrets.
- **Hooks in:** runtime retrieval from a central store instead of code/config embedding (verify current packaging; vendor material describes CipherTrust Secrets Management with a vault component).
- **Key held where:** managed secret objects under CTM policy, per-secret rotation/access (verify current).
- **Logs:** every read attributable to an identity — enabling bulk-read detection (UC7).

### 9.6 Data discovery and classification

- **Protects:** indirectly — finds sensitive data so other connectors can protect it.
- **Hooks in:** data-store scanning, classification, risk reporting (verify current).
- **Key held where:** n/a — findings feed CTE policy and tokenization scope.
- **Logs:** scan findings; a new cardholder-data store is a PCI DSS scope-change event.

> **Common misconception:** "Enabling a connector encrypts everything safely." Without policy it is an engine with doors open. Security lives in access policy, key attributes (§5) and monitoring (§11).

## 10. Clustering, HA and backup

In one line: clustering keeps CTM available; backup keeps it recoverable; they are different controls, and confusing them loses keys.

Clusters replicate configuration and key data so clients can use any node, for availability and throughput (verify current limits). Interface changes can replicate and disrupt live connections — plan downtime (verify current). Treat cluster-wide changes as fleet changes.

**Backup** is recoverability. Backups are always encrypted with a **backup key** (a default if none is specified), required to restore; backups and backup keys are not auto-copied to other nodes, and backup keys are excluded from backups (verify current). Bluntly: **lose the backup key, lose the backup** — potentially every key CTM held. Backup keys get ceremony-grade handling: offline, dual control, restore-tested (guide 04).

**Quorum loss:** with too few nodes agreeing, the cluster trades availability against consistency; exact behaviour is version-specific (verify current). Design answer: odd node counts across failure domains, tested node-loss drills, clients able to reach survivors.

> **Common misconception:** "The cluster is our backup." Replication faithfully copies mistakes — a destroyed key replicates its destruction. HA protects against node loss; only backups (with their backup keys, stored separately) protect against data loss, corruption and malicious destruction.

> **SOC angle:** Monitor cluster health as a security signal: node loss, replication lag and quorum events change what "the key manager said" means. A key-destroy event during a quorum incident deserves extra scrutiny, not less.

## 11. Logging

In one line: CTM records who did what to which key, and can forward those records to your SIEM — if you configure it, and keep it configured.

CTM distinguishes **audit records** (auditable events, JSON-based), **server records** (CTM's own operations) and **client records** (uploaded from clients such as CTE) (verify current). Records are queryable via GUI/REST/CLI, scoped by domain permissions (verify current). Local retention is configurable (default 240 hours — verify current) and local records are not cluster-replicated: forward them.

**Log forwarding** supports Elasticsearch, Loki and syslog destinations (verify current transports/formats). Forward from every node over a reliable transport, and monitor the forwarder configuration itself: disabling forwarding blinds the SOC and must alarm (guide 04, D3).

What to build detections on (field names are placeholders until verified against your version's records — verify current):

| Signal | Records | First detection |
|---|---|---|
| Auth failures | Audit/server | Failures per user/client, then success |
| Export/attribute change | Audit | Exportability change or export outside ceremony window |
| Admin/policy change | Audit | Group/domain/policy edits by non-admin identities |
| Client behaviour | Client + KMIP activity | Keys/operations outside client baseline |
| Pipeline health | Forwarder status, volume | Silence from any node past a short threshold |

> **SOC angle:** The most important CTM log is the one that stops arriving. Silence monitoring per node — no records for N minutes from a node that was chatty — catches forwarder tampering, network faults and dead nodes with one cheap rule.

## 12. Licensing (mechanics only)

In one line: CTM licensing is per-platform plus per-feature/per-connector, with trial mechanics you must plan around — prices are a commercial conversation, never a guide topic.

Mechanics described in vendor documentation (verify current on every line):

- Virtual CTM instances launch as **Community Edition** with restricted functionality; a 90-day trial enables full features, after which a purchased licence is required for the restricted features (verify current).
- Virtual licensing tiers (k170v / k470v) differ by CPU allowance (verify current).
- The **KMIP interface** is active for a 90-day trial after installation; after expiry, a purchased KMIP licence must be installed to keep using it (verify current). Plan the purchase before day 90 — a KMIP licence lapse is a self-inflicted outage for every KMIP client.
- Connector features (cloud key management, transparent encryption, and so on) are licensed per feature/connector, with licence state visible in the GUI's Licensing pages (verify current).

Licence expiry is a dated availability risk: monitor it like certificate expiry.

## Key takeaways

- Key manager and HSM are complementary: CTM gives inventory, policy, lifecycle and audit; the HSM gives non-extractable use and the root of trust.
- CTM: clustered nodes (physical/virtual/cloud/Community Edition) via web UI, REST, `ksctl`, KMIP, NAE-XML (verify current).
- Security is decided by object attributes — usage mask, exportability, owner, state — and who can change them. Monitor changes.
- Identity is three-layered: users/groups, domains, certificate-based client registration (mandatory since 2.2.0, verify current); Key Users + Client Admins gate administration (verify current).
- KMIP (port 5696, mTLS, TLS 1.2+ recommended, verify current) is the client protocol; PKCS#11 is the HSM API.
- Connectors carry keys to data: CTE, CCKM (BYOK/HYOK), database TDE, app protection/tokenization, secrets, discovery.
- Clustering = availability; backup = recoverability; the backup key is a root-key-grade secret.
- Forward audit/server/client records from every node; alarm on silence.

## Things that change

- **Version line:** at verification (2026-12): 2.x line, docs to 2.11 (verify current). Check the current release notes before quoting any behaviour.
- **Model names and capacities:** k470/k570 physical, k170v/k470v virtual tiers, key/domain maxima (verify current data sheet).
- **Community Edition restrictions and trial mechanics:** 90-day trials for virtual licensing and the KMIP interface (verify current).
- **Group names and registration flows:** Key Users, Client Admins and other system-defined groups; registration-token auto-registration (verify current).
- **KMIP details:** supported KMIP specification version, operations per object type, TLS version support and deprecations (verify current).
- **Connector catalogue:** names, supported clouds/SaaS/databases, and per-provider BYOK/HYOK support (verify current).
- **Logging:** record taxonomy, local retention defaults, forwarder types and formats (verify current).
- **FIPS validation:** Luna HSM 7 FIPS 140-3 Level 3, CMVP certificate #4684 — validated firmware versions and certificate status change; check the CMVP record (verify current).
- **Licensing:** feature packaging and what each licence enables (verify current). Never quote prices from this guide; it contains none.

## Interview angles

1. **"Key manager vs HSM — both?"** HSM: non-extractable operations in hardware. Manager: inventory, policy, rotation, audit at scale. Anchor the manager in the HSM for both.
2. **"PKCS#11 vs KMIP?"** PKCS#11: local API to a token, keys stay put. KMIP: network protocol to a manager, lifecycle + policy-controlled retrieval over mTLS/5696.
3. **"Rotate a TDE master key without downtime?"** New version, background re-wrap of data keys, old version decrypt-only until done, then deactivate.
4. **"KMIP client certificate stolen?"** Revoke that registration/certificate, review its Get/Locate activity, rotate keys it could reach, check for policy/exportability changes. Per-client registration enables single-client revocation.
5. **"Worst CTM failure mode?"** Lost backup key, destroyed key with live data, quorum loss mid-incident — all prevented by process (dual-control backup keys, quorum on destroy, cluster drills), not the appliance alone.

## Further reading (official sources only)

- Thales CipherTrust Manager documentation — KMIP reference (port 5696, licensing trial, client registration): https://www.thalesdocs.com/ctp/cm/2.9/reference/kmip-ref/index.html
- Thales CipherTrust Manager documentation — groups and system-defined roles: https://thalesdocs.com/ctp/cm/2.5/admin/cm_admin/groups/index.html
- Thales CipherTrust Manager documentation — backups and backup keys: https://www.thalesdocs.com/ctp/cm/2.7/admin/cm_admin/backups/index.html
- Thales CipherTrust Manager documentation — virtual licensing model and Community Edition: https://thalesdocs.com/ctp/cm/2.8/get_started/license/cm-licensing/index.html
- Thales CipherTrust Manager release notes (form factors, migration, end-of-support notes): https://thalesdocs.com/ctp/cm/2.8/release_notes/index.html
- Thales CipherTrust Cloud Key Manager overview: https://www.thalesdocs.com/ctp/cm/2.10/admin/cckm_ag/overview/index.html
- Thales CipherTrust Manager product brief (data sheet library): https://cpl.thalesgroup.com/sites/default/files/content/product_briefs/ciphertrust-manager-pb.pdf
- Thales Luna HSM 7 FIPS compliance page: https://thalesdocs.com/gphsm/luna/7/docs/network/Content/compliance/fips.htm
- NIST CMVP certificate #4684 (Thales Luna K7 Cryptographic Module): https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search?CertificateNumber=4684
- OASIS KMIP specification (standards body): https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html
- NIST SP 800-57 Part 1 — key management lifecycle and states: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final

Next: [03 — Use cases](03-use-cases.md) puts this platform to work on Meridian Pay's nine problems.
