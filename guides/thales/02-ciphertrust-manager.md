# CipherTrust Manager — Architecture, Concepts and Connectors

> Part of the SOC & SIEM Fundamentals series, in the Thales key-management section. CipherTrust Manager (CTM) is Thales's central key manager: the control plane that creates, stores, policies and audits keys for databases, file servers, clouds and applications. This guide builds on [00 — Cryptography foundations](00-cryptography-foundations.md) and [01 — HSM fundamentals](01-hsm-fundamentals.md), and sets up [03 — Use cases](03-use-cases.md) and [04 — Implementation](04-implementation.md).
>
> **Last verified: 2026-12.** At verification (2026-12): the current Long Term Support line is 2.23.x-LTS, with feature releases to 2.24 (verify current). The earlier 2.11.x-LTS receives scheduled patches only until Q4 2026 (verify current), so this guide anchors to the 2.23.x LTS documentation set, not to 2.11. Anything tagged **(verify current)** is a product detail — a model name, default, limit, group name or licence rule — to check against Thales documentation before building on it. The full list is in [Things that change](#things-that-change).

**In one line:** CipherTrust Manager is the central control plane that creates, stores, policies and audits keys for many systems — databases, file servers, clouds, apps — and anchors its own root of trust in hardware.

## What you'll learn

- Why key manager and HSM are different tiers, and why most estates need both.
- CTM's build: nodes, clusters, interfaces, internal vs external roots of trust.
- Core objects — keys, versions, certificates, secrets — and their governing attributes.
- Identity: users, groups, domains, client registration, external authentication.
- KMIP as the client wire protocol, and how it differs from PKCS#11.
- The REST API in plain words: tokens, example calls, and when to choose REST, KMIP or PKCS#11.
- Interface (server) and client certificates: how both sides prove identity to each other, and what happens when a certificate expires.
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
| CipherTrust Manager | Key generation, storage, policy, lifecycle, audit | Two-node CTM cluster, one node per site, managing all of the above |
| HSM root of trust | Hardware protection of CTM's master key (and direct HSM use where needed) | Luna HSM 7 as the external root-of-trust option (see §3) |

Read it bottom-up for trust, top-down for operations.

> **Interview angle:** "Do I need both?" — One app, one key: an HSM may suffice. Once keys multiply, you need the manager for inventory, policy, rotation and audit, anchored in the HSM. The HSM answers "can the key be stolen?"; the manager answers "do we know what keys exist and who used them?"

> **Common misconception:** "A key manager is just a software HSM." No — CTM's job is management at scale; the HSM's job is non-extractable key use inside a certified boundary. Conflating them yields either an HSM with no lifecycle discipline, or a manager whose master key is only as safe as a VM snapshot.

## Why CipherTrust Manager — in plain words

In one line: CTM exists because keys multiply faster than any team can track them by hand — it puts every key in one inventory, under one policy, with one audit trail.

### The problem it solves

Picture Meridian Pay before CTM. The Oracle database has its own master key in a local wallet file. SQL Server has another. The backup software has a key in its own configuration. A cloud workload uses a provider key nobody documented. An application keeps an encryption key in a config file on the server. Each key was created by a different person, at a different time, for a good reason — and now nobody can answer three simple questions:

- **What keys do we have?** There is no inventory. Keys hide in wallets, config files, scripts and cloud consoles.
- **Who used this key, and when?** Each system logs differently, or not at all. There is no single audit trail.
- **How do we rotate this key?** Rotation means touching every system that holds a copy, in the right order, without breaking anything. Done by hand, rotation becomes an outage risk — so it gets postponed, sometimes for years.

That is the real-world problem: not weak cryptography, but **scattered keys with no owner, no inventory and no safe way to change them**.

### What CTM gives you

CTM turns that scatter into one managed system:

- **One place to create, rotate and revoke keys.** A key is created once, in CTM, with an owner and a policy (§5, §7). Rotation is a scheduled version change, not a weekend project. Revoking a compromised client cuts off that client alone (§6).
- **Policy in one place.** "This key may wrap database keys, may never be exported, and only these registered hosts may use it" is stated once and enforced everywhere the key is used.
- **One audit trail.** Every key use, attribute change and admin action is recorded in one format the SOC can monitor (§11).
- **Connectors do the last mile.** Databases, backup software, file servers and clouds do not need to be rewritten. A connector or standard protocol (KMIP, a database key agent, a transparent-encryption agent — §8, §9) carries CTM's keys to each system in the language that system already speaks.
- **Hardware underneath.** CTM's own master key can be anchored in an HSM (§3), so the central inventory does not become a single soft target.

### Without CTM vs with CTM

| Question | Key in a config file, per application | Central CTM anchored in an HSM |
|---|---|---|
| Where is the key? | Copied onto every server that needs it; copies drift and multiply | Held in CTM; systems ask for key operations or fetch keys under policy |
| Who owns it? | Often nobody; the person who created it may have left | A named owner/group on the key object (§5) |
| How do we rotate it? | Edit every copy, restart everything, hope nothing breaks | Create a new version in CTM for app-consumed keys; databases rekey on their own command (§5) |
| Who used it last week? | Check each server's local logs, if they exist | One audit trail in CTM, forwarded to the SIEM (§11) |
| How do we cut off one server? | Change the key everywhere, because every copy is the same secret | Revoke that server's client registration; other systems keep working (§6) |

**The compromised-server scenario makes the difference concrete.** An attacker gains control of one application server. In the config-file world, the key is *on that server*, in a file the attacker can read. They now hold the key itself — they can decrypt data offline, anywhere, forever, until every copy everywhere is replaced. In the CTM world, the server holds a *client certificate and permission to ask*, not a drawer full of keys. The attacker can abuse that permission while they hold the server — that is still serious, and the audit trail will show it — but the SOC can revoke that one registration, see exactly which keys that client touched, and rotate those keys centrally. The blast radius is one client identity, not every copy of a shared secret.

> **Interview angle:** "Why not just put keys in a vault file on each server?" — Because copies multiply, rotation becomes an outage, and a stolen server hands over the key itself. A key manager gives you inventory, policy, rotation and revocation per client; the HSM underneath protects the manager's own root of trust.

> **Common misconception:** "CTM is only for large enterprises." The trigger is not company size; it is key count and key spread. Once keys live in more than a couple of systems — a database, a backup tool, one cloud — the inventory and rotation problem exists, whatever the headcount.

## 2. Lineage, briefly

In one line: CTM is the successor platform to Thales's earlier key managers, which matters because many estates still run them and migration is a real project, not a footnote.

Thales's line passed through SafeNet KeySecure and the Vormetric Data Security Manager (DSM) before consolidating on CTM as the centre of the CipherTrust Data Security Platform (verify current). Vendor docs describe migration from DSM — for example restoring a DSM 6.4.5 backup into CTM with `ksctl`, carrying over agent keys, domains and transparent-encryption configuration, with some object types skipped (verify current). NextGen KeySecure firmware reached end of support in December 2023 per the release notes (verify current); legacy hardware may need migration rather than in-place upgrade (verify current).

For the SOC, lineage matters twice. An estate "on CTM" may still carry KeySecure/DSM-era keys and permissive attribute defaults. And migration is a high-risk window: keys move, permissions remap, and the person restoring typically becomes administrator of the migrated domains (verify current). Treat migration like a ceremony: scheduled, witnessed, logged.

> **SOC angle:** During any key-manager migration, alert on key-export and backup-download events outside the agreed window, and reconcile the key inventory before and after. A migration that silently drops a key version looks, weeks later, like a restore failure.

## 3. Architecture

In one line: CTM runs as an appliance node; nodes form a cluster; administrators and clients reach it through five interfaces — web, SSH, NAE-XML, KMIP and SNMP; and its master key is protected either internally or by an external HSM.

### Nodes and clusters

A CTM node is a self-contained appliance (§4) running the services, object/policy database and interfaces below. Production deployments cluster nodes so clients can reach any node (§10). Meridian Pay runs **two nodes, one per site** — one at its primary site, one at its recovery site — matching the reference architecture in guide 04. A third node in a third failure domain is the planned move to an odd node count, because two nodes cannot form a majority if the sites lose sight of each other (§10).

### Interfaces

CTM exposes five interfaces (verify current names and ports against your version's interface documentation):

| Interface | Port | Who uses it | Notes |
|---|---|---|---|
| Web | 443 (80 is an HTTP→HTTPS redirect, not a service) | Admins, key users, automation | One interface serving three faces: the Web UI (GUI), the REST API, and the `ksctl` CLI, which rides the REST API (verify current) |
| SSH | 22 | Appliance administrators | The administrative shell path — upgrades, system tasks, emergency access. For the SOC this is an admin path like any other: monitor it, do not discover it during an incident |
| NAE-XML | 9000 | Application-protection clients | Vendor API for app-layer crypto (verify current scope) |
| KMIP | 5696 | Storage, hypervisors, databases, backup | Mutual TLS (§8) |
| SNMP | 161 | Monitoring systems | Appliance health and metrics polling — read-only monitoring access is still an access path to inventory and restrict |

Two consequences follow. First, the Web UI, REST API and `ksctl` are not three separate doors; they are three faces of the web interface, so web-interface TLS and authentication settings govern all three. Second, SSH and SNMP belong in the architecture diagram and the monitoring plan: an unmonitored SSH admin path or an unrestricted SNMP community is a blind spot, not a footnote.

Each TLS-bearing interface has its own TLS settings — versions, cipher suites, trusted CAs (verify current). Tightening KMIP TLS affects every KMIP client at once, so interface changes are change-controlled events, not tweaks. SSH and SNMP have their own access controls (keys, credentials, source restrictions — verify current); treat changes to any of the five interfaces as change-controlled events.

### Root of trust: internal vs external HSM

CTM protects its stored key material with a master key hierarchy. Two anchoring choices exist (verify current options):

- **Internal:** the appliance protects its master key. Simpler; the trust boundary is the appliance platform.
- **External HSM:** the master key lives in an attached HSM (e.g. Luna Network/Cloud HSM, or another supported HSM — verify current list); such domains are termed HSM-anchored (verify current).

The Luna HSM 7 family is validated to FIPS 140-3 Level 3 under NIST CMVP certificate #4684, which names the module the **Thales Luna K7 Cryptographic Module** and covers specific firmware versions (the 7.8.4/7.8.5 line at verification — verify current against the CMVP record). The certificate, with its named module, firmware versions and any caveats, is the claim — not the product brochure. Meridian Pay chooses the external option: its cardholder-data keys trace back to hardware, the answer its auditors want.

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
        N1[Node 1 — primary site]
        N2[Node 2 — recovery site]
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

The central object is the **key**: symmetric (e.g. AES) and asymmetric pairs (e.g. RSA, elliptic-curve) (verify current algorithms). A key is a named object with a lifecycle, not a blob. **Versions** let material change under a stable name: rotation creates a new version for new encryptions while older versions decrypt existing data until deactivated and destroyed. Meridian Pay's Oracle TDE master key is a CTM object under the same lifecycle — with the database-driven rotation shape described in the worked example below.

Key attributes are where security is actually decided. The important ones (verify current names and semantics):

| Attribute | What it decides | SOC relevance |
|---|---|---|
| Usage mask | Permitted operations (encrypt, sign, wrap…) | Decrypt-only key suddenly wrapping = red flag |
| Exportability (`unexportable`) | May material leave CTM (typically wrapped, under policy)? | `unexportable` true→false (or a policy change enabling it) = theft preparation |
| Owner | Accountable user/group | Orphaned keys are audit findings |
| State | Pre-active, active, deactivated, compromised, destroyed (verify current names) | Use of deactivated/compromised key should alarm |
| Deletability | May the key be deleted/destroyed? | Destroying a key destroys its data |

**Rotation** creates a new version on schedule or demand; old versions age out to destruction. It is cheap because of envelope encryption (guide 00): rotating a key-encryption key re-wraps data keys instead of re-encrypting terabytes.

#### Worked example: rotating the Oracle TDE master key

Meridian Pay rotates `meridian-tde-master` on its 12-month schedule. The mechanism is the *database's* rekey, not a manager-side version bump:

1. **The current master key is active.** Oracle tablespaces are encrypted under DEKs; those DEKs are wrapped under the current master key. Every unwrap request names it.
2. **The database initiates rotation.** Oracle runs its own rekey (`ADMINISTER KEY MANAGEMENT SET KEY …`): it asks the external keystore — through the PKCS#11/key-agent path to CTM — for a **new master-key object** with its own label, activates it, and deactivates the previous one. SQL Server's EKM path is analogous: create a new asymmetric key in the provider, then `ALTER DATABASE ENCRYPTION KEY … ENCRYPTION BY SERVER ASYMMETRIC KEY`. (How the CTM TDE connector surfaces the new key — new object versus version — verify current; the database-driven shape is the point.)
3. **DEKs are re-wrapped under the new master key.** **The DEKs themselves are unchanged** — no tablespace data is re-encrypted; only the wrapping layer changes. This re-wrap is driven by the database as part of its rekey, not something CTM does to the database "in the background".
4. **The old master key stays available.** It can still unwrap, so old backups referencing it keep working while the estate converges on the new key.
5. **The old key is archived after retention.** After the retention window in which old-key-wrapped backups may still be restored, the old key moves to archived/deactivated, and eventually destruction under quorum (§7) once no backup under it survives.

Keep the two rotation stories separate: keys applications consume through REST or KMIP rotate by manager-side versioning (Example call 3 above); database TDE master keys rotate by database-initiated rekey creating a new key object.

| Version state | May wrap new DEKs? | May unwrap existing DEKs? | Typical moment |
|---|---|---|---|
| New master key — active | Yes | Yes | After the database rekey completes |
| Old master key — decrypt-only | No | Yes | Re-wrap finished, backups still referencing it |
| Old master key — archived | No | Restore-only, by procedure | Retention window closing |
| Old master key — destroyed | No | No | Last backup under it expired; destruction quorum-approved |

This prevents the classic rotation outage: replacing a key outright strands every backup wrapped under the old material. Destruction is gated on backup retention, not the calendar alone.

### Certificates and secrets

CTM also manages **certificates** (local CAs and external CAs trusted for client authentication, §6) and **secrets/opaque objects** — passwords and tokens stored and access-controlled like keys (verify current). A database password as a managed secret, with owner and audit trail, is the point of UC7 in guide 03.

> **SOC angle:** Build your monitoring around attribute changes, not just key use. Exportability flips, usage-mask widening, owner changes and state changes to compromised/destroyed are small, rare, high-signal events — ideal detection material (guide 04, detection D2).

> **Interview angle:** "Rotate a TDE master key without downtime?" — The database runs the rekey, which creates a new master-key object in the external key manager; DEKs are re-wrapped (data is not re-encrypted), the old key stays decrypt-only for backups, then it is deactivated on the retention schedule. Envelope encryption makes it a metadata task, not an outage — but it is the database's task, not a manager version bump.

## 6. Identity, domains and access

In one line: CTM separates *who you are* (users and clients), *where you operate* (domains), and *what you may do* (groups and policies) — and every client must register with a certificate before it can ask for anything.

### Users and groups

Permissions come from **groups**. Vendor docs describe system-defined groups including `admin` (application administrators), **Key Users** (required to create/manage keys), **Client Admins**, and specialised groups such as CA Admins, Domain Admins and Audit Admins (verify current). Key operations need Key Users; KMIP client administration needs both Key Users and Client Admins (verify current). A group-membership change is a privilege-escalation event and belongs in the SIEM.

### Domains

**Domains** are the multi-tenancy boundary: a root domain plus sub-domains, each with its own users, keys and policies (verify current limits). Meridian Pay uses one per environment — production cardholder data, production general, non-production — so a test administrator cannot reach production keys. Audit records are scoped to the querying user's domain permissions (verify current): a narrow SOC account sees a narrow slice.

### Client registration

Machines authenticate too, but registration scope depends on the interface. For **KMIP clients** (and agent families such as CTE), registration with a certificate is mandatory in current releases (mandatory-registration behaviour dates to 2.2.0 — verify current scope and version). NAE access follows the NAE interface's mode (certificate and/or password — see interface modes below), and REST callers authenticate as users or service accounts, not as registered clients. Do not carry the KMIP rule across every interface. Certificates come from CTM's local CA or a trusted external CA; registration is manual or automated with an administrator-created **registration token** (verify current flow). Registered clients join client groups governing service enrolment (verify current).

This enables the Night Shift answer (guide 04): `SRV-BACKUP01` has its own registration, so Meridian Pay can revoke it alone and cut the compromised host off from backup keys.

### External authentication

CTM can authenticate against LDAP/AD and OIDC (verify current), moving password policy and MFA to the IdP while CTM owns groups and key policy. Watch the seam: an IdP change flowing into Key Users is a key-management privilege change, even from another console.

> **SOC angle:** Alert on group-membership changes for Key Users, Client Admins and administrator groups; on new client registrations (especially auto-registrations); and on authentication-source changes. These map to detection D3 in guide 04.

## Interface (server) and client certificates: how both sides prove who they are

In one line: an **interface certificate** is CTM's own server certificate for one interface (web, KMIP, NAE) — it proves to clients that they reached the real CTM. A **client certificate** is the application's identity card — it lets CTM know *which* registered client is calling, before any key operation is allowed. The two are different objects, configured in different places; confusing them sends you to the wrong settings page.

### What interface certificates are

When an application, database agent or backup server connects to CTM, CTM must answer one question before anything else: **who is this?** A password typed by a person does not fit machine-to-machine calls at 02:00. Instead, each registered client holds a **certificate** — a signed statement binding a client identity to a public key — plus the matching private key, which never leaves the client host. CTM's interfaces that serve clients (KMIP, NAE-XML, and the web/REST interface for registered API clients — verify current per interface) can require these certificates. In CTM's Admin → Interfaces settings, each interface has its **own server certificate** (the interface certificate, downloadable from the interface page), a set of trusted external CAs for client certificates, and a **mode** deciding whether a client certificate and/or password is required (mode names such as `tls-cert-pw-opt` — TLS with client-certificate verification, username taken from the certificate, password optional — verify current). The certificate a backup server presents to the KMIP interface is its *client* certificate; the certificate CTM presents back is the *interface* certificate. Registration tokens for auto-registration are a third, separate mechanism (§6).

### Why mutual TLS: both sides prove identity

Ordinary TLS (the padlock in a browser) proves one direction: the server proves it is who it claims to be, and the connection is encrypted. **Mutual TLS (mTLS)** adds the second direction: the client also presents a certificate, so the server proves *who is calling* before serving anything. For a key manager, one-directional TLS is not enough. Encryption stops eavesdroppers; it does not stop an unknown host from politely asking for keys over an encrypted connection. Mutual TLS means an unregistered host cannot even complete the handshake — there is no anonymous path to a key operation (§6, §8).

### How a client certificate authenticates an application — the handshake in plain words

1. **The application connects** to CTM's KMIP interface on port 5696 and says hello, offering the TLS versions and cipher suites it supports.
2. **CTM presents its server certificate.** The application checks it: signed by a CA it trusts, name matches, not expired. This proves the application reached the real CTM, not an impostor.
3. **CTM asks for the client's certificate.** The application presents its client certificate — its identity card.
4. **The application proves it holds the private key.** It signs a handshake value with its private key. Anyone can copy a certificate (it is public); only the real client can produce this signature. The private key itself is never sent.
5. **CTM checks the certificate:** signed by a CA the interface trusts (its local CA or a configured external trusted CA), not expired, not revoked — and, for KMIP clients, matching a **registered client** (§6). A valid certificate for an unregistered KMIP client still gets no key operations.
6. **Both sides derive session keys** and the KMIP conversation begins, encrypted, with every operation attributable to that named client identity in CTM's records (§11).

Notice what the certificate does and does not do. It authenticates the *client identity* — "this connection is `SRV-BACKUP01`'s backup service." What that identity may then do — which keys, which operations — is decided by registration, groups and key policy (§6, §7). Identity first, authorisation second.

### The certificate lifecycle

Certificates are not permanent. Each one lives through the same five stages:

1. **Issue.** A CA signs a certificate for the client identity, with a validity period (for example 12 months — verify current defaults and set your own policy). Issuance is an administrative act: someone accountable approves that this identity should exist.
2. **Install.** The certificate and its private key are placed on the client host, the client is registered in CTM (§6), and the connection is tested end to end.
3. **Rotate.** Before expiry, a new certificate (ideally with a new key pair) is issued and installed, the registration is updated, and the old certificate is retired. Rotation is planned work with a window, not an emergency.
4. **Expire.** If nobody rotates it, the certificate reaches its expiry date and stops being accepted. Expiry is not a malfunction; it is the certificate doing exactly what it promised. The failure is operational: nobody acted in time.
5. **Renew.** Renewal is rotation done late — issue and install a fresh certificate, update the registration, re-test. The mechanics are the same; only the urgency differs.

Revocation sits beside this flow: if a client host is compromised, its registration and certificate are revoked immediately (§6), without waiting for expiry.

### Worked example: inspect, renew, and require client certificates

You can inspect any interface's server certificate from any client host — no CTM login needed:

```bash
# KMIP interface certificate (repeat for 443 and the NAE port 9000)
openssl s_client -connect ctm.lab:5696 -servername ctm.lab </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -enddate
```

Renewal and hardening, in order:

1. **Generate a CSR** for the KMIP interface and have it signed by the enterprise CA (GUI path or `ksctl` subcommand — verify current).
2. **Install** the signed certificate and the trusted-CA chain on the interface (Admin → Interfaces), on every cluster node.
3. **Set the interface mode** to require a client certificate (mode names verify current — e.g. a `tls-cert-pw-opt`-style mode verifies the client certificate and takes the username from it).
4. **Negative test:** connect *without* a client certificate and expect a handshake failure:
   `openssl s_client -connect ctm.lab:5696 -servername ctm.lab` → handshake alert, no KMIP conversation.
5. **Positive test:** connect *with* one and expect success:
   `openssl s_client -connect ctm.lab:5696 -servername ctm.lab -cert client.pem -key client.key -CAfile ctm-ca.pem`
6. **Expiry watch:** loop step 0 over every interface on every node and alert at 30/14/7 days to expiry. The Sunday 02:00 failure below is what this loop exists to prevent.

### Worked failure: the KMIP certificate that expired on Sunday at 02:00

Meridian Pay's backup server, `SRV-BACKUP01` (10.0.5.23), holds a KMIP client certificate issued twelve months earlier. Nobody owns its renewal date.

1. **Sunday 02:00** — the nightly backup job starts and connects to CTM's KMIP interface. During the handshake, CTM checks the client certificate and finds it expired. The handshake is refused. No KMIP operation executes; the job fails before it ever asks for a key.
2. **What the SOC sees.** CTM records authentication/handshake failures for the backup client identity — the same signal family as detection D1 in guide 04 (repeated authentication failures, then a pattern break). The backup system reports a failed job. Two systems are telling the same story from opposite sides: CTM says "this client could not prove who it is," the backup job says "I could not get my key."
3. **Triage in one question.** Is this expiry or attack? Check the certificate's expiry date first: an expired certificate with failures starting exactly at the expiry minute is an operations failure. Failures from an unexpected source, or with a certificate that is *not* expired, are treated as hostile until proven otherwise.
4. **The fix.** Issue a new certificate for the backup client identity, install it on `SRV-BACKUP01`, update the client registration in CTM, re-run the connection test, then re-run the backup job. The missed backup window is recovered the same night; no keys were exposed at any point — the failure was closed, not open.
5. **Prevention.** Certificate expiry is a *dated* risk, so it is monitored like one: alert at **30 days** before expiry (time to schedule rotation calmly) and again at **7 days** (time to treat it as urgent). Track every interface certificate — KMIP, NAE-XML, web/REST, and CTM's own server certificates — in one expiry inventory with a named owner per certificate. An expiry alert that fires at 30 days is a ticket; the same event discovered at 02:00 on Sunday is an incident.

### Local CA vs external CA: which should issue client certificates?

CTM can issue client certificates from its own local CA, or trust certificates from an external CA (for example Meridian Pay's internal PKI — verify current trust configuration). Neither choice is automatically correct:

| Question | CTM local CA | External (enterprise) CA |
|---|---|---|
| Setup effort | Lowest — issuance and registration live in one place | Higher — CA trust, enrolment and renewal processes must be wired into CTM |
| Identity governance | CTM administrators govern client identities | The enterprise PKI team governs identities under PKI policy |
| Revocation | Revoke the registration/certificate in CTM | Revocation must propagate from the CA (CRL/OCSP — verify current) *and* the CTM registration should be revoked |
| Fits when | A contained CTM estate; clients exist only to talk to CTM | The organisation already runs a PKI with issuance, renewal and expiry monitoring it wants to reuse |
| Watch out for | A second, forgotten PKI growing inside CTM with no expiry discipline | Renewal owned by a team that does not know CTM's backup jobs depend on the date |

Meridian Pay's rule of thumb: the CA matters less than the ownership. Whichever CA issues, every certificate has a named owner, a 30/7-day expiry alert, and a tested rotation path.

> **SOC angle:** Handshake and authentication failures on KMIP/NAE-XML are identity events, not network noise. Baseline them per client: one failure after a rebuild is a ticket; a burst from an unexpected source, or failures followed by a success from a new source, is a detection (guide 04, D1).

> **Common misconception:** "The certificate is the secret, so protect the certificate file." The certificate is public — it is presented to every server the client talks to. The secret is the **private key** paired with it. Protect the private key's storage and permissions; a copied certificate without the private key authenticates nothing.

## 7. Policies

In one line: policies are where intent becomes enforcement — which keys may be used, by whom, for what, on what schedule, and with whose approval.

Three policy families matter most (verify current names and scope):

- **Key access control:** per-object rules on who may use a key and how (§5) — the backup account may decrypt, not export, rotate or destroy.
- **Access policies (CTE, §9):** which users/processes see cleartext vs ciphertext or denial, enforced below the application.
- **Rotation schedules:** dated, auditable rotation for CTM and CCKM-managed cloud keys (verify current); a missed rotation becomes a visible exception.

**Quorum approvals** require multiple approvers before sensitive operations execute (verify current scope) — dual control in the platform, not just a procedure document. Meridian Pay requires quorum for key destruction and export-related changes.

#### Worked example: policy for `meridian-tde-master`

Meridian Pay's Oracle TDE master key is one CTM object, `meridian-tde-master`, in the production cardholder-data domain. Its policy fits on one screen — auditor, DBA and SOC all read the same intent from it.

| Attribute | Setting | What it enforces |
|---|---|---|
| Usage mask | Wrap / unwrap only | The key may wrap and unwrap database DEKs; it may not directly encrypt application data or sign anything |
| Exportable | `false` | Key material may not leave CTM in usable form (verify current export semantics) |
| Owner | `db-team` group | One accountable team; the key is never an orphan (§5) |
| Rotation | Every 12 months | A dated schedule, so a missed rotation is a visible exception (§7) |
| State | Active | Pre-active, deactivated or compromised states are deliberate transitions, not accidents (verify current state names) |
| Permitted clients | Registered Oracle database hosts only | No other registered client may request this key |

Two choices matter most. **Wrap/unwrap only**: a TDE master key's job is protecting DEKs, so the mask grants exactly that — a stolen database-host credential cannot turn it into a general encryption oracle. **`unexportable=true`**: the key never needs to leave CTM (databases ask CTM to unwrap DEKs), so export is denied outright.

> **SOC angle:** flipping `unexportable` from `true` to `false` on `meridian-tde-master` (whether CTM permits that change on an existing key is itself verify-current — either way, the attempt and any policy change that enables it are the signal) is detection D2 territory (guide 04): a rare, high-signal attribute change that prepares a key for removal. Alert on the change itself, not only on a later export — by the time material leaves, the preparation event is the earlier and cleaner signal.

> **Common misconception:** "Policy is set once." Policies drift — roles change, exceptions become permanent. The SOC value is in the *changes*: a policy-diff feed beats a snapshot (guide 04).

## 8. KMIP deep-dive

In one line: KMIP is the open standard protocol by which clients ask a key manager to create, fetch, rotate and destroy keys — CTM's most important wire interface.

### The standard

KMIP is an OASIS standard for client–server key management. Its value is interoperability: any KMIP-speaking array, hypervisor or backup product can use any KMIP server. CTM documents its supported objects/operations against the KMIP specification (1.4 is the documented baseline in the material this guide draws on; supported version range verify current). The operations an analyst will meet in logs include Create, Register (import of externally generated material), Get, Get Attributes, Locate, Activate, Re-key, Modify/Set Attribute, Revoke and Destroy. Two deserve emphasis: **Register** is how outside material enters custody, and **Modify/Set Attribute** is how a KMIP-driven exportability or usage-mask change appears in the record — directly relevant to detection D2 (guide 04).

### Transport and authentication

KMIP listens on **port 5696** over mutually authenticated TLS; since 2.2.0 clients must be registered (§6) (verify current). TLS 1.2/1.3 are the recommended versions; TLS 1.0/1.1 are deprecated for future discontinuation (verify current). Treat a client still on TLS 1.0/1.1 as a finding, not a compatibility to preserve.

### Operations

The KMIP operations a SOC analyst will see named in records (verify current support per object type):

| Operation | Meaning | Why the SOC cares |
|---|---|---|
| Create | Generate a key/object | Creation outside change windows |
| Get | Retrieve the managed **object** — the key material itself (optionally wrapped, per policy) | Highest-value to monitor: this is material leaving the manager. Bulk or off-schedule Gets are suspicious |
| Get Attributes | Retrieve an object's **metadata** — algorithm, usage mask, state — without material | Reconnaissance and verification traffic; a client suddenly reading attributes of keys it never uses is mapping the estate |
| Get Attribute List | List which attributes an object carries | Same family as Get Attributes: metadata, not material |
| Locate | Find objects by attributes | Broad Locate = reconnaissance pattern |
| Activate | Enter active use | Outside rotation schedule |
| Revoke | Withdraw from use | Must match incident/lifecycle record |
| Destroy | Irreversibly destroy material | Data loss unless on retention schedule |

The `Get` / `Get Attributes` distinction matters in real records. `Get Attributes` tells you a client *looked at* a key's description; `Get` tells you key material was *handed over*. They are different events with different severities: attribute reads are how a client verifies it has the right key (and how an intruder with a stolen certificate would scout), while material retrieval is the moment custody changes. A detection that treats them as one event will both over-alert on verification traffic and understate a real material retrieval.

KMIP also carries crypto operations (encrypt, decrypt, sign, verify) for clients that want the server to perform crypto rather than release material (verify current). Fetch-the-key versus ask-for-the-operation changes the risk: the latter client never holds material to steal. The backup pattern below is a fetch-the-key pattern — the backup software encrypts locally, so the key material must reach the backup host's memory during the job. That fact drives the incident triage in guide 03, UC9.

#### Worked example: registering `SRV-BACKUP01` as a KMIP client

Meridian Pay's backup software on `SRV-BACKUP01` (10.0.5.23) needs a backup-encryption key from CTM. First, the host must become a recognised client (§6):

1. **The backup server gets a client certificate.** A certificate for the backup service identity is issued from CTM's local CA (a trusted external CA is equally valid — verify current). The private key stays on `SRV-BACKUP01`.
2. **An administrator registers the client in CTM.** Registration binds the certificate to a named client identity in a client group, with only the key-access rights the backup role needs. The administrator holds both **Key Users** and **Client Admins** (verify current). Registration is mandatory since CTM 2.2.0 — no anonymous KMIP path exists.
3. **The client connects with mutual TLS** to KMIP on **port 5696**, each side presenting its certificate. TLS 1.2 is the minimum in this design (1.2/1.3 recommended — verify current). Both sides authenticate before any KMIP message flows.
4. **KMIP `Create` generates the key.** The client requests creation of a symmetric AES-256 key (verify current algorithm support) with a usage mask limited to encrypt/decrypt. `Create` returns the new object's **unique identifier** — the handle every later operation uses — and the key starts life in a pre-active state (verify current state names).
5. **KMIP `Get Attributes` confirms the object.** `Get Attributes` returns the object's metadata — algorithm, usage mask, state — *not* key material. The backup software verifies the attributes match the request; a mismatch means stop. (Material retrieval is the separate `Get` operation, step 7.)
6. **KMIP `Activate` puts the key into service.** `Activate` transitions the key to active use and returns confirmation of the new state. Only now may the key encrypt backup data.
7. **At job time, KMIP `Get` retrieves the key material.** The nightly job connects, and `Get` returns the key object — the material itself — to the backup software, because the backup software encrypts data locally on `SRV-BACKUP01` and encryption needs the key present. For the duration of the job, the DEK exists **in the backup host's memory**. When the job ends, the software clears it; the key is not written to disk on the host.
8. **The backup job encrypts and finishes.** The job encrypts backup data under the retrieved key, writes ciphertext, and clears the key from memory. CTM records each operation — client, operation, object, result — which is exactly the telemetry the SOC baselines in §11. The `Get` at job start is the expected, schedulable event; a `Get` outside the backup window is not.

**Failure branch — the unregistered client.** A host presenting an unrecognised certificate — a rebuilt server with a stale certificate, or an intruder — is rejected: no key operation executes, and the rejection is recorded. One rejection after a rebuild is an operations ticket; repeated rejections from an unexpected source are a detection. Because every legitimate client is named in advance, "unknown client" is a meaningful alarm, not noise.

Note precisely what does and does not happen. No key is ever **stored at rest** on `SRV-BACKUP01` — no key file lands on its disk, and no shared password authenticates the service. But during each job, the DEK *is* present in the host's memory (step 7); that is how local backup encryption works. > **The precise claim (used across this series):** no backup keys stored at rest on the host; a DEK is present in memory only during a job. That distinction decides incident triage — an attacker present on the host *during* a job could scrape the in-memory DEK, so the incident window must always be compared against the backup job schedule (guide 03, UC9). Revoking this registration cuts off this host alone.

### Lab: KMIP client onboarding you can watch in the logs

1. In CTM, create a **registration token** and a client profile for the lab client (mechanics verify current).
2. Enrol the client: generate a key pair and CSR, obtain the client certificate from CTM's local CA or your enterprise CA, and register the client (§6).
3. Drive it with PyKMIP (vendor-neutral). A minimal `pykmip.conf`:

```ini
[client]
host=ctm.lab
port=5696
certfile=client.pem
keyfile=client.key
ca_certs=ctm-ca.pem
```

Then run the lifecycle: `create → get_attributes → activate → get → destroy`.
4. Open CTM's audit records side by side with the client output. You will see `Get Attributes` (metadata only — custody unchanged) and `Get` (material handed over — custody changed) as **separate events**. That visible difference is the whole basis of the alerting distinction in §8: baseline `Get` against the job schedule, and treat broad `Locate` + `Get Attributes` sweeps as reconnaissance.

### Typical clients

Typical clients: storage arrays, VMware vSphere encryption, databases, tape libraries, backup software (verify current list). Meridian Pay's backup software on `SRV-BACKUP01` asks CTM for keys over mTLS, holds each DEK in memory only for the duration of a job, and never stores keys at rest (guide 03, UC9).

### PKCS#11 vs KMIP

| Dimension | PKCS#11 | KMIP |
|---|---|---|
| What it is | C API (Cryptoki) to a token/HSM | Wire protocol to a key-management server |
| Endpoint | HSM partition, smart card, token | Central manager (CTM) |
| Key material | Extractability is a **per-key attribute** enforced by the token: non-extractable keys are used in place, extractable keys may be wrapped out under policy | Retrieved under policy (`Get`), or used server-side (crypto operations) |
| Object model | Sessions, slots, handles, mechanisms | Managed objects, attributes, lifecycle states |
| Transport | Local library / HSM channel | mTLS, port 5696 |
| Choose when | App needs HSM-resident keys | Many systems need central lifecycle |

In plain words: **PKCS#11 — the application asks the box next to it to use a key that never moves. KMIP — the application asks a central service to manage keys (create, fetch, retire) over the network.** Note the correction in the table above: PKCS#11 does not make every key non-extractable by nature. Extractability is an attribute set on each key and enforced by the token — a key created extractable can be wrapped out; a key created non-extractable cannot. The guarantee comes from the attribute and the token's enforcement, not from the API's name.

Not rivals: Meridian Pay's issuing CA uses PKCS#11 to an HSM (UC4); its backup software uses KMIP to CTM (UC9). PKCS#11 is an API to a token; KMIP is a protocol to a key manager.

> **Interview angle:** "PKCS#11 vs KMIP?" — PKCS#11 is a local API: the application calls a library, the token performs operations, keys stay put. KMIP is a network protocol: the client asks a central server to manage key lifecycle and may retrieve keys under policy. HSMs speak PKCS#11; key managers serve KMIP. Many estates use both, at different tiers (§1).

> **SOC angle:** KMIP records give client, operation, object and result per call. Baseline each client: a backup client suddenly issuing broad Locate or Get on unfamiliar keys behaves like an intruder with a stolen certificate.

## The REST API, explained simply

In one line: the REST API lets programs — not people clicking screens — ask CTM to create, list, rotate and audit keys, using ordinary HTTPS requests with a token that proves who is asking.

### What a REST API call is, in plain words

Think of a visitor badge. Logging in gets you a **badge that expires in 5 minutes**. You show it at every door, and each door checks the badge, not your face. The catch: anyone holding your badge *is* you until it expires — so a token is not a harmless place-holder, it is your identity for its lifetime, and it has to be protected like one.

A REST API call works the same way, between programs:

- **HTTPS request:** your program sends a request over an encrypted connection to a specific address (an *endpoint*), saying what it wants — for example, "create a key" or "list my keys." The request type carries the verb: `POST` creates, `GET` reads, `PATCH` updates, `DELETE` removes (verify current per endpoint).
- **JSON:** the request and the response are written in JSON, a simple text format of named fields — `"name": "meridian-tde-master"` — that both sides can read.
- **Auth token:** before any of this, the program proves who it is and receives a token. Every later request carries that token, like showing your counter number. CTM checks the token, knows which identity is asking, applies that identity's permissions, and records the action.

No screens, no clicking: a script, an application or an automation pipeline can do everything the GUI does, repeatably and with an audit record per call.

### CTM's authentication flow: login, token, Bearer header

CTM's REST API is hosted under `https://{addr}/api/v1` (verify current base URL for your version). The flow has three steps:

1. **Login — trade credentials for a token.** The client sends its credentials (a username/password, or a registered client's credentials/certificate — verify current options) to the token endpoint. Vendor documentation describes `POST /api/v1/auth/tokens/` returning a JSON Web Token (JWT) in a `jwt` field (verify current endpoint and response shape against the official API documentation / embedded API guide for your version). API tokens are short-lived — vendor documentation states 5 minutes (verify current) — and longer-lived refresh tokens exist to obtain fresh API tokens without re-entering credentials (verify current lifetimes).
2. **Carry the token as a Bearer header.** Every subsequent request includes the header `Authorization: Bearer <token>`. "Bearer" means exactly what it sounds like: whoever bears (presents) this token is treated as that identity until it expires — which is why tokens are short-lived and must be protected like credentials while they live.
3. **CTM authorises and records.** CTM validates the token, resolves the identity and its groups/domains (§6), checks key policy (§7), performs or refuses the operation, and writes the audit record (§11). An expired token gets a refusal, and the client logs in again or uses its refresh token.

`ksctl` (§3) is this same flow wearing a command-line coat: `ksctl login` obtains and stores a refresh token, and each `ksctl` command makes REST calls with fresh API tokens (verify current behaviour).

### Example calls (illustrative)

The snippets below show the *shape* of four everyday calls. Field names and endpoint paths follow the documented patterns at verification (`/api/v1/auth/tokens/`, `/api/v1/vault/keys2/` for key operations — verify current), but treat every path and field as **illustrative until checked against the official API documentation or the embedded API guide of your CTM version**. The host `ctm.meridianpay.example` is a documentation example.

**1. Create a key** — `POST /api/v1/vault/keys2/` (verify current)

Request:
```json
{
  "name": "meridian-app-dek",
  "algorithm": "aes",
  "size": 256,
  "unexportable": true,
  "undeletable": false,
  "usageMask": 12
}
```
Response (abridged):
```json
{
  "id": "9c2e…-…-…",
  "name": "meridian-app-dek",
  "algorithm": "AES",
  "size": 256,
  "state": "active",
  "unexportable": true,
  "version": 1
}
```
The response gives the key its permanent `id` and confirms the policy that was applied — `unexportable: true` is the attribute from §5 doing its work. Field notes (verify current per endpoint): CTM uses `unexportable`/`undeletable` booleans, not `exportable`; `usageMask` is an integer KMIP bitmask (4 = Encrypt, 8 = Decrypt, so 12 = both), not an array of strings; request algorithm values are lowercase (`aes`) even where a response echoes `AES`; list responses carry items under `resources`.

**2. List keys** — `GET /api/v1/vault/keys2/` (verify current)

Request: no body; the Bearer header scopes the answer to keys the identity may see (domain-scoped, §6).

Response (abridged):
```json
{
  "resources": [
    { "id": "9c2e…", "name": "meridian-app-dek", "state": "active", "version": 1 },
    { "id": "41af…", "name": "meridian-tde-master", "state": "active", "version": 2 }
  ],
  "total": 2
}
```
This is the inventory question from "Why CipherTrust Manager" answered in one call — and note `meridian-tde-master` at version 2, the rotation from §5 made visible.

**3. Rotate a key (create a new version)** — new material versions are created through the key's versions sub-resource (e.g. `POST /api/v1/vault/keys2/{id}/versions` — verify current endpoint and semantics; there is no `/rekey` call in the documented shape this guide follows)

Request:
```json
{
  "name": "meridian-tde-master"
}
```
Response (abridged):
```json
{
  "id": "41af…",
  "name": "meridian-tde-master",
  "version": 3,
  "state": "active"
}
```
For keys applications consume through REST or KMIP, rotation creates a new version under the same name (§5): new wraps use version 3, older versions become decrypt-only until their backups age out. The API call is one line of automation; the *consequences* are the versioning discipline of §5. Database TDE master keys are the exception — the database initiates that rekey and it produces a new key object, not a version bump (see "Rotating the Oracle TDE master key" below).

**4. Get key usage / audit records** — audit records query (e.g. under `/api/v1/audit/records` — verify current endpoint and filters; list responses use `resources`)

Request: `GET` with filters for the key and time window (verify current filter names).

Response (abridged):
```json
{
  "resources": [
    {
      "time": "2026-12-09T02:00:11Z",
      "actor": "backup-client-srv-backup01",
      "operation": "Get",
      "key": "meridian-backup-dek",
      "result": "success"
    }
  ]
}
```
This is the SOC's view of the same system: who touched which key, when, with what result (§11). An automation that can create keys must be matched by monitoring that can see it create keys.

### Try it in a lab (Community Edition)

The snippets above show shapes. This sequence runs end to end against a lab CTM (Community Edition or a trial node). Every path and field is **verify current** against your version's embedded API guide before you rely on it; the flow — login, create, list, version, audit, refresh, revoke — is the durable part.

```bash
# 1. Log in; keep tokens in environment variables, never in shell history files
RESP=$(curl -s --cacert ctm-ca.pem -X POST https://ctm.lab/api/v1/auth/tokens/ \
  -H 'Content-Type: application/json' \
  -d '{"grant_type":"password","username":"lab-admin","password":"…"}')
JWT=$(echo "$RESP" | jq -r .jwt)
REFRESH=$(echo "$RESP" | jq -r .refresh_token)

# 2. Create a key (corrected field shape: unexportable, integer usageMask 12 = Encrypt+Decrypt)
curl -s --cacert ctm-ca.pem -X POST https://ctm.lab/api/v1/vault/keys2/ \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d '{"name":"lab-dek-01","algorithm":"aes","size":256,"unexportable":true,"usageMask":12}'

# 3. List it back
curl -s --cacert ctm-ca.pem "https://ctm.lab/api/v1/vault/keys2/?name=lab-dek-01" \
  -H "Authorization: Bearer $JWT"

# 4. Create a new version (versions sub-resource; path verify current)
curl -s --cacert ctm-ca.pem -X POST https://ctm.lab/api/v1/vault/keys2/<id>/versions \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' -d '{}'

# 5. Query audit records for the last 10 minutes and find your own calls
curl -s --cacert ctm-ca.pem "https://ctm.lab/api/v1/audit/records?..." \
  -H "Authorization: Bearer $JWT"   # filters verify current

# 6. After the API token expires (~300 s), refresh it
curl -s --cacert ctm-ca.pem -X POST https://ctm.lab/api/v1/auth/tokens/ \
  -H 'Content-Type: application/json' \
  -d "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"$REFRESH\"}"

# 7. Revoke the refresh token when done (endpoint verify current)
```

Safety notes: never use `-k` (it disables the certificate check that proves you reached the real CTM); keep tokens in environment variables and out of shell history, scripts and tickets; run this only against a lab node, with a lab-only account. Step 5 is the point of the exercise: your own create/version calls appearing in the audit records is what detection D2 (guide 04) is built on.

### REST vs KMIP vs PKCS#11: which integration, when?

| | REST API | KMIP | PKCS#11 / SDK to HSM |
|---|---|---|---|
| What it is | HTTPS + JSON management API to CTM | Standard key-management wire protocol to CTM (§8) | Local API to an HSM token/partition (guide 01) |
| Best for | Application developers and automation: create/list/rotate keys, manage policy, query records from code and pipelines | Storage, database, hypervisor and backup appliances that already speak KMIP | High-rate cryptographic operations (signing, decryption) where the key must stay in hardware and every millisecond counts |
| Key material | Managed through CTM; material handling per key policy | Retrieved under policy (`Get`) or used server-side | Used in place inside the HSM; extractability is a per-key attribute (§8) |
| Typical Meridian Pay user | The platform team automating key creation for a new application | `SRV-BACKUP01`'s backup software (§8) | The web tier asking the HSM to sign TLS handshakes (guide 03, UC2) |

Rule of thumb: **developers and automation → REST; appliances that speak the standard → KMIP; raw crypto performance with hardware-resident keys → PKCS#11.** The three are not competitors; Meridian Pay uses all three, at different tiers, against the same policy and audit backbone.

> **SOC angle:** REST automation is privileged automation. A token that can create and rotate keys can also, in the wrong hands, create a key nobody inventoried or rotate one at a hostile moment. Alert on key creation, rotation and attribute changes from API identities outside change windows, exactly as you would for GUI administrators (§11) — the API is not a quieter door, just a faster one.

> **Common misconception:** "The token is just a login detail, not a secret." A Bearer token *is* the identity for its lifetime: anyone presenting it is treated as that user or client. Short lifetimes (verify current) limit the damage, but tokens still belong in protected storage, never in code, tickets or chat logs.

## 9. Connectors

In one line: connectors are how CTM's keys reach the data — each family hooks into a different layer, and each logs differently.

Connectors sit on the CipherTrust Data Security Platform with CTM at the centre (verify current catalogue). Each uses one template: **protects · hooks in · key held where · logs**.

### 9.1 CipherTrust Transparent Encryption (CTE)

- **Protects:** files/volumes at rest, access control at the file system.
- **Hooks in:** host agent below the application (no code changes); access policies decide cleartext vs ciphertext/deny (verify current). **Live Data Transformation** rekeys in place without downtime (verify current).
- **Key held where:** CTM-managed, delivered to registered agents under policy (verify current caching).
- **Logs:** client records to CTM (incl. policy decisions) plus agent-local logs (verify current).

Meridian Pay's cardholder shares: the database account reads cleartext, a browsing operator sees ciphertext, an unknown process is denied and logged.

#### Worked example: a guard point on the cardholder file share

Meridian Pay places a CTE guard point (verify current terminology) on the share holding cardholder-data extracts. Policy, in one sentence: **only the backup-agent process under the `backup-admins` group sees cleartext; everyone else sees ciphertext or is denied.**

**Attempt 1 — allowed.** In the nightly window, the backup agent opens an extract file. The CTE agent checks policy: process matches, account is in `backup-admins`, path is inside the guard point. It decrypts transparently; the backup reads cleartext and never handles keys. Client record, in substance: *guard point cardholder-extracts, process backup-agent, decision allow-cleartext* (fields are placeholders — verify current).

**Attempt 2 — denied.** An operator browses the same share with a general-purpose tool. Process and account match no allow entry, so the operator gets ciphertext (unreadable bytes) or an outright denial, per policy (verify current actions). Client record: *process unlisted, account operator, decision deny/ciphertext*.

File, permissions and encryption are identical in both attempts; only the process-plus-identity pair differs. Legitimate applications match their policy entries every time, so a denial means something unusual ran — the detection guide 03, UC6 builds on.

> **SOC angle:** Policy-denied access spikes from CTE are a ransomware/insider signal — encryption malware and curious insiders both trip over access policies that legitimate applications never touch (guide 03, UC6).

### 9.2 CipherTrust Cloud Key Manager (CCKM)

- **Protects:** cloud KMS and SaaS keys.
- **Hooks in:** CTM connects to cloud accounts, one console across clouds/regions (verify current support).
- **Key held where:** **BYOK** — your material (CTM/HSM) imported into cloud KMS; **HYOK/external** — the key stays home and the cloud phones you each time it needs to unlock a data key (**key wrap/unwrap operations**); key material never resides in cloud, while data-plane encryption runs locally in the cloud under unwrapped DEKs (often cached) (verify current per provider). BYOK, by contrast: you make the key and hand the cloud a copy to hold. The dependency therefore sits on unwrap operations and cache misses, not on every data encryption. Native cloud keys can also be lifecycle-managed.
- **Logs:** CTM records plus provider audit logs — correlate both (UC5).

### 9.3 Database protection: Key Agents and EKM

- **Protects:** Oracle/SQL Server TDE master keys.
- **Hooks in:** key agent / provider for Oracle TDE and SQL Server EKM (verify current names/versions).
- **Key held where:** wrapped data keys in the DB; master key in CTM/HSM — a stolen DB backup alone cannot be opened.
- **Logs:** CTM master-key access per DB host; DB-side TDE audit (verify current).

Meridian Pay's first connector: TDE stays on, master keys move from local wallets into CTM (UC1).

#### Worked example: SQL Server opens its database through the Key Agent

Meridian Pay's SQL Server instance holds cardholder data under TDE, with its master key in CTM and the database host registered as a CTM client (§6). A routine restart walks the integration:

1. The SQL Server service starts and reaches the point of opening the encrypted database.
2. Through the EKM provider / key-agent integration (verify current names and supported versions), SQL Server asks CTM for the master key, authenticating with the host's client certificate.
3. CTM checks the registration, the key's policy and the usage mask — this host may unwrap DEKs with this key — and performs or authorises the unwrap (verify current mechanics per integration).
4. SQL Server unwraps its DEKs, opens the database, and serves queries. The master key itself is not written to a local wallet file; the database holds wrapped DEKs only.

**The outage branch is the lesson.** If CTM is unreachable at restart — network fault, cluster incident, expired client certificate — step 2 fails and **the database does not open**. The asymmetry matters: an outage does *not* close an already-open database (unwrapped DEKs are in memory); it blocks the *next* open — restarts, failovers, new attachments. So CTM clustering (§10) and certificate-expiry monitoring are database-availability controls, and "do not restart the database during a key-manager incident" belongs in the runbook verbatim. The SOC sees both halves: the master-key access at each open, and its absence in a known restart window.

### 9.4 Application data protection and tokenization

- **Protects:** sensitive app fields (card numbers, personal data).
- **Hooks in:** APIs/libraries for format-preserving encryption and tokenization with dynamic masking (verify current); apps store tokens/ciphertext, only authorised services detokenize.
- **Key held where:** CTM-managed vault/encryption keys; apps call the service, hold no keys (verify current).
- **Logs:** tokenize/detokenize/decrypt calls per app identity (verify current).

#### Worked example: tokenizing a card number

Meridian Pay's payment application must store a card number for repeat billing without keeping the number itself in its database.

1. **Tokenize.** The application sends the card number `4111-1111-1111-1111` (a well-known test number, never a real card) to the tokenization service over its authenticated channel. The service stores the number in its vault, encrypted under CTM-managed keys, and returns a **token** of the same shape — for example `4111-1187-3302-1111` (illustrative format — verify current format-preserving options): the BIN (first six) and last four digits are preserved so existing displays and lookups keep working, and the middle digits are randomised. A token that preserved the first twelve digits would expose far more than truncation practice allows. Same length, same format, different value: existing database columns and downstream formats keep working, which is what *format preservation* buys. Many schemes also make tokens deliberately fail the Luhn check so they can never be mistaken for real card numbers (format options verify current).
2. **Store the token.** The application database now holds only the token. A stolen database dump yields tokens, not card numbers; tokens are useless outside Meridian Pay's vault.
3. **Detokenize, only when needed.** At billing time, an authorised service presents the token; the tokenization service checks the caller's identity and policy, looks the token up in the vault, and returns the original number for that one transaction.
4. **The audit record is the control.** Each detokenize writes a record in substance: *time, calling identity, token reference, result* (fields are placeholders — verify current). Tokenization is high-volume and boring; **detokenization is the event the SOC watches** — a service that suddenly detokenizes thousands of tokens, or detokenizes outside billing windows, is converting stored tokens back into card data at scale.

The pattern's discipline mirrors §8: tokenize freely, detokenize rarely, and make every detokenize attributable.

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

**Quorum loss:** if the nodes cannot agree on cluster state, the cluster must choose: answer requests with possibly stale state, or refuse requests it cannot confirm. That choice — availability versus consistency — is exactly what your node-loss drill must reveal before an incident does; the precise behaviour is version-specific (verify current). Design answer: odd node counts across failure domains, tested node-loss drills, clients able to reach survivors. Meridian Pay's two-node, one-per-site cluster (§3) cannot form a majority when the sites lose sight of each other, which is why the third node is planned rather than optional.

#### Worked example: two-node cluster, one node down

Meridian Pay runs a two-node CTM cluster, one node per site (§3); clients can reach either node (verify current failover behaviour).

**Moment 1 — a key created on node A appears on node B.** an administrator creates a backup key via node A; replication carries the object — identifier, attributes, policy — to node B, where `Locate` finds it and `Get Attributes` shows the same key with `unexportable=true` intact (metadata confirmed without retrieving material — §8). One logical manager, two doors. Mistakes replicate too: a wrong attribute set on A is faithfully held by B.

**Moment 2 — node A goes down** mid-backup. `SRV-BACKUP01`'s KMIP connection to A fails; it reconnects to B with the same certificate and continues against the same keys — nothing re-created or reconfigured. Records show a connection failure on A, then normal operations on B: an availability event, not a key event.

**Moment 3 — quorum is lost.** If nodes can no longer agree on cluster state (a network partition is the generic shape), the cluster must choose between serving possibly stale state and refusing unconfirmable requests. Exact behaviour — which operations continue, which block, how recovery works — is version-specific (verify current). Design answers that hold regardless: odd node counts, separate failure domains, clients able to reach survivors, and a node-loss drill that has actually been run.

> **Common misconception:** "The cluster is our backup." Replication faithfully copies mistakes — a destroyed key replicates its destruction. HA protects against node loss; only backups (with their backup keys, stored separately) protect against data loss, corruption and malicious destruction.

> **SOC angle:** Monitor cluster health as a security signal: node loss, replication lag and quorum events change what "the key manager said" means. A key-destroy event during a quorum incident deserves extra scrutiny, not less.

## 11. Logging

In one line: CTM records who did what to which key, and can forward those records to your SIEM — if you configure it, and keep it configured.

CTM distinguishes **audit records** (auditable events, JSON-based), **server records** (CTM's own operations) and **client records** (uploaded from clients such as CTE) (verify current). Records are queryable via GUI/REST/CLI, scoped by domain permissions (verify current). Local retention needs care: CTM keeps its own records only briefly (an internal record store with a short default retention, and a separate local database audit log — exact defaults verify current, and applying one store's number to the other mis-sizes SIEM forwarding). Either way, local records are not cluster-replicated: forward everything to the SIEM. That copy is what counts.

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
- CTM: clustered nodes (physical/virtual/cloud/Community Edition; Meridian Pay: two nodes, one per site) via five interfaces — web (443, with 80 redirecting to it; GUI, REST and `ksctl`), SSH (22), NAE-XML (9000), KMIP (5696), SNMP (161) (verify current).
- Security is decided by object attributes — usage mask, exportability, owner, state — and who can change them. Monitor changes.
- Identity is three-layered: users/groups, domains, certificate-based client registration (mandatory since 2.2.0, verify current); Key Users + Client Admins gate administration (verify current).
- KMIP (port 5696, mTLS, TLS 1.2+ recommended, verify current) is the client protocol; PKCS#11 is the HSM API. In KMIP records, `Get` retrieves material and `Get Attributes` retrieves metadata — different events, different severities.
- The REST API (`/api/v1`, Bearer JWT after login — verify current) is how developers and automation manage keys; KMIP serves appliances; PKCS#11 serves high-rate HSM operations.
- Interface (server) certificates prove CTM to its clients; client certificates authenticate every client before any key operation. Expiry on either side is a dated risk — alert at 30 and 7 days, with a named owner per certificate.
- Backup keys are never stored at rest on the backup host, but a DEK is present in host memory during each job — incident triage always compares the incident window against the job schedule.
- Connectors carry keys to data: CTE, CCKM (BYOK/HYOK), database TDE, app protection/tokenization, secrets, discovery.
- Clustering = availability; backup = recoverability; the backup key is a root-key-grade secret.
- Forward audit/server/client records from every node; alarm on silence.

## Things that change

- **Version line:** at verification (2026-12): current LTS is 2.23.x-LTS (scheduled patches to Q2 2028, support to Q2 2030 — verify current); feature releases reach 2.24; 2.11.x-LTS is the first LTS and receives scheduled patches only until Q4 2026 (verify current). Vendor documentation for current releases lives in the version-pinned 2.23 documentation bundle, not on the older documentation host (verify current). Check the current release notes and release model before quoting any behaviour.
- **Model names and capacities:** k470/k570 physical, k170v/k470v virtual tiers, key/domain maxima (verify current data sheet).
- **Community Edition restrictions and trial mechanics:** 90-day trials for virtual licensing and the KMIP interface (verify current).
- **Group names and registration flows:** Key Users, Client Admins and other system-defined groups; registration-token auto-registration (verify current).
- **KMIP details:** supported KMIP specification version, operations per object type, TLS version support and deprecations (verify current).
- **Connector catalogue:** names, supported clouds/SaaS/databases, and per-provider BYOK/HYOK support (verify current).
- **Logging:** record taxonomy, local retention defaults, forwarder types and formats (verify current).
- **FIPS validation:** CMVP certificate #4684 (Thales Luna K7 Cryptographic Module, FIPS 140-3 Level 3; firmware 7.8.4/7.8.5 line at verification) — validated firmware versions, caveats and certificate status change; check the CMVP record itself, which names the module and firmware the claim covers (verify current).
- **Licensing:** feature packaging and what each licence enables (verify current). Never quote prices from this guide; it contains none.

## Interview angles

1. **"Key manager vs HSM — both?"** HSM: non-extractable operations in hardware. Manager: inventory, policy, rotation, audit at scale. Anchor the manager in the HSM for both.
2. **"PKCS#11 vs KMIP?"** PKCS#11: local API to a token, keys stay put. KMIP: network protocol to a manager, lifecycle + policy-controlled retrieval over mTLS/5696.
3. **"Rotate a TDE master key without downtime?"** The database initiates the rekey, creating a new master-key object externally; DEKs are re-wrapped, the old key stays decrypt-only for backups, then deactivates on retention.
4. **"KMIP client certificate stolen?"** Revoke that registration/certificate, review its Get/Locate activity, rotate keys it could reach, check for policy/exportability changes. Per-client registration enables single-client revocation.
5. **"Worst CTM failure mode?"** Lost backup key, destroyed key with live data, quorum loss mid-incident — all prevented by process (dual-control backup keys, quorum on destroy, cluster drills), not the appliance alone.

## Further reading (official sources only)

- Thales CipherTrust Manager documentation — release model (LTS/feature-release lines, support windows): https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/admin/cm_admin/cm_release_model/index.html
- Thales CipherTrust Manager documentation (2.23 LTS bundle) — KMIP reference (port 5696, licensing trial, client registration): https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/reference/kmip-ref/index.html
- Thales CipherTrust Manager documentation (2.23 LTS bundle) — keys, groups and system-defined roles: https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/admin/cm_admin/keys/index.html
- Thales CipherTrust Manager documentation (2.23 LTS bundle) — authentication tokens and the REST API: https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/admin/cm_admin/authentication/tokens/index.html
- Thales CipherTrust Manager documentation (2.23 LTS bundle) — backups and backup keys: https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/admin/cm_admin/backups/index.html
- Thales CipherTrust Manager documentation (2.23 LTS bundle) — interfaces (web, SSH, NAE-XML, KMIP, SNMP) and licensing: https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/admin/cm_admin/interfaces/index.html
- Thales CipherTrust Cloud Key Manager documentation (2.23 LTS bundle): https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/page/reference/cckmapi/index.html
- Thales CipherTrust Manager product brief (data sheet library): https://cpl.thalesgroup.com/sites/default/files/content/product_briefs/ciphertrust-manager-pb.pdf
- Thales Luna HSM 7 FIPS compliance page: https://thalesdocs.com/gphsm/luna/7/docs/network/Content/compliance/fips.htm
- NIST CMVP certificate #4684 (Thales Luna K7 Cryptographic Module): https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search?CertificateNumber=4684
- OASIS KMIP specification (standards body): https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html
- NIST SP 800-57 Part 1 — key management lifecycle and states: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final

Next: [03 — Use cases](03-use-cases.md) puts this platform to work on Meridian Pay's ten problems.
