# HSM Fundamentals and the Luna Family

> Part of the SOC & SIEM Fundamentals series, in the Thales Products section. This guide builds directly on [Cryptography Foundations](00-cryptography-foundations.md): it assumes keys, wrapping, PKI, TLS, and the key lifecycle, and explains the hardware that protects keys — with the Thales Luna HSM family as the worked product.
>
> **Last verified: 2026-12.** Standards claims cite NIST and OASIS sources inline. Thales product claims cite official Thales documentation (thalesdocs.com) or the NIST CMVP certificate record; performance figures are attributed to the vendor. Anything tagged **(verify current)** — model availability, firmware, licensing, cloud-service naming — must be re-checked against current vendor documentation before procurement or design decisions. See [Things that change](#things-that-change).

**In one line:** a hardware security module (HSM) is a tamper-resistant computer whose only job is to generate, hold, and use keys, so that the keys never exist in plaintext anywhere else.

## What you'll learn

- The problem HSMs solve: why keys in files and memory can always be copied, and the "use, don't hold" model that replaces them.
- What "hardware security" means: tamper evidence, resistance, and response (zeroization), and why FIPS 140-3 Level 3 is the common target.
- How applications talk to an HSM through PKCS#11 (sessions, slots, handles, mechanisms) and the JCA/JCE, CNG/KSP, and OpenSSL provider layers above it.
- Roles, authentication, and quorum (M-of-N); partitions and multi-tenancy; export, wrapping, cloning, and backup; and high-availability groups — and why HA is not a backup.
- The Thales Luna family's positioning (network, PCIe, USB/backup, cloud), what to monitor, and how HSM audit logging feeds the SOC.

Meridian Pay (`meridianpay.example`) returns from guide 00. Its web tier `www.meridianpay.example` (203.0.113.20) needs a TLS private key; its Oracle and SQL Server databases need TDE master keys; its internal PKI has an offline root CA; its mobile app needs a code-signing key; its backups land on `SRV-BACKUP01` (10.0.5.23); its card-issuing team needs PIN processing. This guide decides where each of those keys should live.

## 1. The problem HSMs solve

**In one line:** any key that exists in plaintext on a general-purpose computer can be copied by whoever controls that computer — an HSM removes the plaintext from the computer entirely.

Consider Meridian Pay's TLS key as a `.pem` file on the web server: copied by every backup, readable by every admin and file-access vulnerability, present in memory for scraping malware. Encrypting the file helps only until the passphrase is also on the server (it must be, for unattended restart). The pattern is general:

- **Keys in files** are copied by backups, snapshots, configuration management, and anyone with read access.
- **Keys in memory** are exposed to memory-scraping malware, debuggers, crash dumps, and hypervisor-level access.
- **Keys held by administrators** walk away with departing staff and cannot be "un-copied" — a copied key is compromised forever, and you may never know it was copied.

The HSM answer is **"use, don't hold"**: the key is generated, stored, and used inside the HSM; the application sends data ("sign this transcript," "unwrap this key") and receives a result. A fully compromised web server gains only the ability to *request* operations — authenticated, policy-checked, logged — not the key. Evict the attacker, revoke its HSM credentials, and the key remains safe. With a copied `.pem`, eviction changes nothing: reissue and revoke.

*Possession* versus *authorised use* is this guide's central idea; everything else makes "use" governable and "hold" impossible outside the boundary.

> **Common misconception:** "An HSM is just a very secure place to store keys, like a safe." — Storage is half the story. An HSM is an active cryptographic computer: it generates keys with its own validated random generator, performs operations internally, enforces who may invoke which operation, and audits every use. A safe cannot sign a handshake; an HSM can, without the key ever leaving.

## 2. What makes it "hardware security"

**In one line:** an HSM draws a physical and logical boundary around keys, detects attacks on that boundary, and destroys the keys rather than surrender them.

Three escalating tamper concepts structure the hardware story:

- **Tamper evidence** means an attack leaves visible traces — seals, coatings, enclosures that show they were opened. It tells you afterwards that something happened.
- **Tamper resistance** means the device is hard to attack successfully — hardened enclosures, potted circuitry, sensors for drilling, probing, voltage and temperature excursions.
- **Tamper response** means the device reacts to a detected attack, typically by **zeroization**: immediately erasing plaintext keys and sensitive parameters from memory. The attacker who opens the box gets an empty box.

Zeroization means the HSM is *designed* to destroy its keys under attack. A zeroized device must be restored from backup under ceremony conditions (§6), not rebooted — plan availability assuming the device always chooses destruction over disclosure.

Inside the boundary: a validated DRBG seeded from hardware entropy (guide 00 §8), protected key storage (plaintext only inside), self-tests, and a minimal purpose-built firmware surface.

**FIPS 140-3 Level 3** (guide 00 §11) is the common enterprise target because it packages exactly these properties: tamper detection with response, identity-based operator authentication, protected plaintext-key entry, and environmental failure protection or testing. When evaluating any HSM claim, go to the CMVP certificate record: it names the module, the validated firmware, the level per requirement area, and the approved-mode conditions. A module operated outside its validated configuration — wrong firmware, non-approved algorithms enabled — is not operating as validated, whatever the datasheet says.

> **Interview angle:** "Why not just encrypt the key file with a strong passphrase?" — Because the passphrase must be available to the unattended server at every restart, so it ends up on the same host, in a script, or in a vault the host can read — the attacker who owns the host gets both. And a copied encrypted file can be attacked offline forever. An HSM never releases the key at all: the host can request operations but cannot extract material, and every request is authenticated and logged.

## 3. How applications talk to an HSM

**In one line:** applications hold *handles* to keys and request *mechanisms* (operations); the key material stays inside the HSM.

The lingua franca is **PKCS#11**, the OASIS Cryptographic Token Interface standard. Its vocabulary maps directly onto HSM concepts:

- A **slot** is a logical reader/token position; a **token** is the cryptographic device or partition present in it. On a multi-partition HSM, each partition typically appears as its own token/slot to clients.
- A **session** is an authenticated connection to a token. Applications open a session, log in with a role credential (§4), and perform operations within it.
- **Objects** are keys and certificates stored on the token. The application receives an **object handle** — an opaque reference — never the key bytes. Attributes on the object govern what may be done: a private key marked non-extractable, usable for signing only, will refuse decryption or export requests at the HSM, regardless of what the application asks.
- **Mechanisms** are the operations: generate a key pair, sign, verify, wrap, unwrap, derive. The application names a mechanism and supplies data; the HSM executes internally and returns the result.

Above PKCS#11 sit the platform crypto APIs applications already use, each with an HSM-backed provider so existing code gains hardware protection with configuration changes rather than rewrites:

| Layer | What it is | HSM connection |
|---|---|---|
| PKCS#11 | Cross-platform token API (OASIS) | Direct: sessions, handles, mechanisms |
| JCA/JCE | Java Cryptography Architecture / Extension | Provider backed by the HSM client library |
| CNG / KSP | Microsoft Cryptography API: Next Generation; Key Storage Provider | KSP backed by the HSM client library (Windows services, IIS, SQL Server EKM patterns) |
| OpenSSL provider | OpenSSL 3 provider model | Provider delegating key operations to the HSM (e.g. TLS servers, databases) |

The Thales Luna client software provides these interfaces — PKCS#11, JCA/JCE, CAPI/CNG, and OpenSSL integration are the documented Luna APIs **(verify current client version and provider details against the Luna 7 documentation)**. The operational point is vendor-neutral: whichever API an application uses, it ends at a client library on the application host, which authenticates to the HSM over the network (for network HSMs) and forwards operation requests.

A TLS signing operation, end to end:

```
Web server (www.meridianpay.example, 203.0.113.20)
  │ 1. TLS handshake needs CertificateVerify signature over transcript hash
  ▼
OpenSSL provider → Luna client library (on web server)
  │ 2. Authenticated session to HSM partition; request: sign(handle, hash)
  ▼
Network HSM partition (holds TLS private key, non-extractable, sign-only)
  │ 3. Policy check: role may sign with this key? → sign internally
  ▼
Signature returned → web server completes handshake
     (private key never left the HSM; operation is in the audit log)
```

Read this as a trust statement: the server may *request* signatures for its own certificate, nothing more — no decryption, export, or arbitrary signing if policy forbids it. On compromise, revoke its access and read its operations from the audit log.

> **SOC angle:** the client library and its credentials on each application host are part of the attack surface. Inventory which hosts hold HSM client credentials, for which partitions, with which roles. A signing operation requested by an unexpected host, or at an unexpected volume, is a detection — it means either misconfiguration or a compromised host abusing its "use" rights.

## 4. Roles and authentication

**In one line:** HSMs separate *administering the device*, *managing keys*, *using keys*, and *auditing* into different roles, so no single credential can do everything.

Generic role model first (names vary by vendor; the separations are what matter):

| Generic role | Owns | Must not be able to |
|---|---|---|
| Security Officer (SO) | Device initialisation, firmware, network, creating partitions and officers | Use application keys |
| Crypto Officer (CO) | Key lifecycle within a partition: generate, activate, set policy, manage users | Read audit logs exclusively; use keys as the application |
| Crypto User (CU) | Use keys: sign, decrypt, unwrap — typically the application identity | Change key policy, export keys, administer the partition |
| Auditor | Read and export audit logs | Anything else — no key use, no administration |

This is separation of duties (guide 00 §10) enforced by the device: the identity that can create a key cannot silently use it, and the identity that audits cannot alter what it audits. On Luna HSMs the documented roles include an HSM Security Officer, Partition Security Officer, Crypto Officer, Crypto User, and Auditor, with exact capabilities defined in the Luna 7 documentation **(verify current role names and permissions)**.

**Authentication: passwords vs multi-factor quorum.** Entry models authenticate roles with passwords/PINs. Stronger models use physical tokens with PINs — Thales's PED (PIN Entry Device) with operator cards/keys is the Luna example **(verify current)** — so authentication requires *something held* plus *something known*, per individual. On top of per-person authentication sits **quorum (M-of-N)**: sensitive operations (activating a partition, authorising key export, restoring a backup) require any M of N authorised officers to authenticate together. Quorum is split knowledge enforced by hardware: no individual, however senior, can perform the operation alone, and FIPS 140-3 Level 3's identity-based authentication is what makes the module's counting of *distinct* officers meaningful.

At Meridian Pay, the root partition needs a 2-of-3 quorum and activates only in ceremonies; the TLS Crypto User is the web tier's service identity (sign only); the Auditor holds no other HSM role.

> **SOC angle:** not all login failures are equal. Repeated Crypto User failures usually mean a misconfigured application (an availability risk — lockouts follow). Repeated Security Officer or Crypto Officer failures, or any quorum-activation attempt outside a ceremony window, are security events. Alert thresholds should be role-aware: privileged roles alert at far lower counts.

## 5. Partitions and multi-tenancy

**In one line:** a partition is a logically independent HSM inside the physical HSM — its own keys, roles, policies, and audit trail.

A single physical HSM serves many applications by dividing into **partitions** (the PKCS#11 token each client sees). Partitions are cryptographically isolated: keys, officers, users, and policies in one partition are invisible and unusable from another. One application per partition is the standard pattern, because it gives each application:

- **Least privilege:** the web tier's partition holds only the TLS key, sign-only; the database partition holds only TDE master keys.
- **Independent lifecycle:** rotate, suspend, or destroy one application's keys without touching others.
- **Independent audit:** every operation attributes to a partition and role, so "which application did this?" is answerable from logs alone.
- **Blast-radius control:** compromise of one application's HSM credentials exposes use of that partition's keys only.

Partition count drives capacity planning (up to 100 on Luna 790 models, **verify current**): settle partition design before model selection. Non-production partitions must never share officers or backup domains with production.

For Meridian Pay, a starting partition map: `tls-web` (TLS signing), `db-tde` (database master keys), `pki-root` (offline root, quorum-activated), `pki-issuing` (issuing CA), `codesign` (mobile app signing, approval-gated), `backup` (backup wrapping keys). The card-issuing team's PIN processing does not belong here at all — payment HSMs are a different device class (§8).

## 6. Key export, wrapping, cloning, and backup

**In one line:** keys leave an HSM only in wrapped form, under policy, to another HSM or backup device — and the policy settings that permit export are among the highest-value monitoring targets in the estate.

A key's **extractability** attribute decides whether it can ever leave. Non-extractable keys — the default for private and master keys — can be *used* and can be *wrapped* (encrypted under a wrapping key, guide 00 §9) for backup or transport, but can never be unwrapped to plaintext outside protected hardware. Extractable keys exist for legitimate interoperability needs and should be rare, explicitly justified, and separately approved.

Four mechanisms move keys without exposing them:

- **Wrap-to-export:** a key is wrapped under a designated wrapping/transport key and exported as ciphertext, to be unwrapped only inside the destination HSM or system. Policy controls which wrapping keys are acceptable; wrapping to an arbitrary external key is equivalent to export and must be governed as such.
- **Cloning:** HSM-to-HSM replication of partition contents within a **cloning domain** — a trust grouping established during initialisation, typically by sharing domain material under ceremony conditions. Cloning is how HA members (§7) hold identical keys and how a replacement HSM is populated. Luna documents cloning domains as the mechanism governing which devices may clone to which **(verify current)**.
- **Backup HSMs:** dedicated devices (Thales offers a Luna Backup HSM) that hold wrapped partition backups offline. A backup is restored to an HSM of the same domain under officer quorum. The backup device's own custody — safe storage, access logging, periodic restore drills — is part of key management, not facilities management.
- **Key-manager backup:** key-manager backups (guide 02) are encrypted under a backup key; losing it makes backups unrestorable. Backup keys deserve HSM-grade custody.

The security crux: **export-enabling policy is preparation for exfiltration.** Changing a key to extractable, adding a wrapping key, enabling a cloning/export partition policy, or downloading a backup are the steps an insider or attacker must take *before* key material can leave. Each is individually legitimate during ceremonies and migrations — and individually alertable outside them.

> **SOC angle:** detection priority one for HSM estates: any export, wrap-out of a private/master key, extractability change, cloning-policy change, or backup download, correlated against the ceremony/change calendar. Suppress only with a ticket reference, never by blanket allowlist. This is detection D2 in the implementation guide.

## 7. High availability

**In one line:** HA groups spread operations across cloned HSMs so one device can fail without stopping cryptography — but a group of synchronised devices is not a backup.

Applications cannot pause while an HSM is repaired: a TLS terminator that cannot sign cannot complete handshakes. **HA groups** solve this on the client side: the client library is configured with a group of HSMs holding cloned partitions (§6), distributes operations across members, and fails over to surviving members when one becomes unreachable. Luna implements HA groups in the client, with partition synchronisation keeping members' key objects aligned **(verify current synchronisation behaviour and requirements)**. Design points:

- **Members must be truly cloned**, including newly generated keys: a key generated on one member must exist on all members before failover needs it. Synchronisation lag is a real failure mode ("key not found" after failover — guide 05).
- **HA is availability, not durability.** A destructive event that replicates — key deletion, partition policy corruption, malicious destruction by an authorised-but-compromised officer — replicates to every member. Backups (§6) are the durability control; HA groups are the uptime control. Confusing the two is the classic design error.
- **Failover is a security event too.** A member dropping out changes where operations execute; reconnect storms after failover produce authentication noise that tuning must anticipate without silencing privileged-role alerts.

> **Common misconception:** "We have an HA group, so our keys are backed up." — HA protects against a device failing. It does not protect against deletion, corruption, zeroization of the group, or loss of the site — all of which need offline backups on separate devices, restored under ceremony, and proven by drills.

Meridian Pay runs two network HSMs in an HA group across its two sites for the online partitions (TLS, database, issuing CA), plus an offline backup HSM in a safe. The root partition is not in an HA group at all: it is offline by design, and availability is not its requirement.

## 8. Form factors

**In one line:** the same HSM concepts ship as network appliances, PCIe cards, USB/backup devices, and cloud services — and payment HSMs are a separate class entirely.

| Form factor | Shape | Fits |
|---|---|---|
| Network-attached appliance | Rack appliance on the network; many clients, partitions, HA groups | Centralised enterprise key protection; the default for shared services |
| PCIe card | Card inside a server; keys bound to that host | Single-host, low-latency needs; host failure = HSM failure unless paired |
| USB / backup device | Portable token-class device | Backup and transport of wrapped keys; offline custody |
| Cloud HSM service | Provider-operated HSM partitions, consumed over the network | Cloud workloads needing hardware-backed keys without owning hardware |

**General-purpose vs payment HSMs.** General-purpose HSMs (the Luna family) expose PKCS#11-style APIs for arbitrary keys and operations: TLS, PKI, database, code signing. **Payment HSMs** — Thales's payShield line is the example **(verify current models)** — expose a host command set built for payment transactions: PIN block translation and verification, card verification values, key-block (TR-31) management, under PCI PIN/HSM requirements. They are not interchangeable: a payment HSM will not serve as your TLS key store, and a general-purpose HSM must not process PINs. Meridian Pay's card-issuing team gets a payment HSM; everyone else in this guide gets general-purpose partitions.

Cloud caution: "HSM-backed" ranges from dedicated partitions to provider-managed multi-tenant services. Guide 00 §9's questions still apply, plus import/export and deletion protection **(verify current per provider)**.

## 9. The Thales Luna family (positioning only)

**In one line:** Luna HSM 7 is Thales's current general-purpose HSM generation — network, PCIe, USB, and backup form factors sharing one cryptographic core and one client stack.

> **Caution:** this section is positioning, not a datasheet. Model availability, firmware versions, partition limits, performance, and licensing change; verify every figure against current Thales documentation and the CMVP record before design or procurement use **(verify current)**.

**Validation anchor.** The Luna K7 cryptographic module (Luna HSM 7 network and PCIe models) holds **FIPS 140-3 Level 3** validation under NIST CMVP certificate **#4684** (validated 2024-04-02), covering specified firmware versions operated in the approved configuration. The Luna Backup HSM 7 holds its own FIPS 140-3 Level 3 certificate (#4962) **(verify current firmware lists on both certificates)**. These certificate records — not marketing pages — are the authoritative source for level, firmware, and conditions.

**Network models.** Luna Network HSM 7 models come in two authentication families: **A-series (A700/A750/A790)** using password-based authentication, and **S-series (S700/S750/S790)** using PED multi-factor authentication (§4), across performance tiers. The 790 models support up to 100 partitions **(verify current per-model partition counts and licence requirements)**. The vendor states throughput above 20,000 ECC operations per second on the high-end network model — treat this as a vendor claim to validate against your workload's operation mix, not as a planning constant.

**Other form factors.** Luna PCIe HSM 7 provides the same core as an in-server card. Luna USB HSM 7 and the Luna Backup HSM 7 serve portable and backup roles (§6). Luna Cloud HSM offerings (historically under Data Protection on Demand naming) provide cloud-consumed partitions **(verify current service names, regions, and tenancy model)**.

**Integration surface.** Documented Luna client APIs include PKCS#11, JCA/JCE, CAPI/CNG (KSP), and OpenSSL integration, with client-side HA groups and cloning domains as described in §§6–7 **(verify current client version)**. Keys are generated and held in hardware; private/master keys default to non-extractable handling under partition policy.

**Post-quantum positioning.** The vendor states Luna HSM 7 is quantum-ready, with post-quantum algorithm support (ML-KEM/ML-DSA, guide 00 §11) in current firmware lines. Support, mechanisms, and — critically — CMVP validation status of PQC operations vary by firmware; the FIPS 140-3 certificate above covers specified firmware that may predate PQC mechanisms. Treat PQC capability as **(verify current)** against the firmware release notes and the certificate record for the exact firmware you would deploy.

Meridian Pay's design: two S-series Network HSM 7 appliances in an HA group, root partition offline except ceremonies, one Backup HSM in a safe, a separate payment HSM for card issuing, and CipherTrust Manager (guide 02) for central policy above the partitions.

## 10. Audit on an HSM

**In one line:** an HSM produces two different log streams — appliance operational logs and a tamper-evident secure audit log — and the SOC needs both, for different questions.

- **Appliance syslog** covers the device as a network appliance: boot, network and service events, authentication successes/failures at the appliance level, HA and synchronisation events, firmware and configuration changes. It is the stream that answers "is the device healthy and who touched its configuration?"
- **Secure audit log** records security-relevant cryptographic and administrative operations — logins by role, key generation, use, policy changes, export/wrap operations, quorum activations — in a tamper-evident form (integrity-protected so deletion or alteration is detectable), readable only by the Auditor role. Luna documents a secure audit log distinct from appliance syslog, with auditor-controlled access and export **(verify current integrity mechanism, capacity, and export procedure)**.

Syslog gives real-time detection; the secure audit log gives verifiable forensic evidence. Forwarding only one leaves either evidence stranded or the SOC blind in real time. The implementation guide builds the SIEM integration (transport, field mapping, silence monitoring, detections D1–D3).

Design against **audit-capacity exhaustion** (alert well before full; choose deliberately whether a full log stops recording or stops the HSM) and **log silence** (absence of logs is itself an alert).

> **SOC angle:** minimum viable HSM monitoring: role-aware authentication-failure alerting (D1), export/policy-change alerting (D2), administrative-change alerting (D3), log-silence alerting, and a weekly Auditor review of the secure audit log reconciled against the change calendar. If any of these cannot be produced, that gap is itself a finding.

## Key takeaways

- "Use, don't hold": HSM keys are generated, stored, and used inside the boundary; applications receive results, never key material. Host compromise yields abusable *use* rights — logged and revocable — not the key.
- Tamper evidence → resistance → response: at FIPS 140-3 Level 3 the device detects attack and zeroizes keys, authenticates individual operators, and protects plaintext-key entry. Verify claims on the CMVP certificate (Luna K7: #4684).
- Applications use handles and mechanisms via PKCS#11, JCA/JCE, CNG/KSP, or OpenSSL providers. Key attributes (non-extractable, sign-only) are enforced by the HSM, not by application goodwill.
- Roles separate administration, key management, key use, and audit; PED multi-factor authentication plus M-of-N quorum makes sensitive operations require cooperating individuals.
- Partitions isolate applications (keys, roles, policies, audit). Export-enabling policy changes are pre-exfiltration signals and top detection targets.
- HA groups (client-side, cloned partitions) provide uptime, not backup. Offline backup HSMs, cloning domains, and restore drills provide durability.
- General-purpose HSMs (Luna) and payment HSMs (payShield class) are different device classes. HSM audit has two streams — appliance syslog for detection, secure audit log for evidence — and the SOC needs both.

## Things that change

- **Firmware and validation.** CMVP certificates cover specified firmware in approved configuration. Luna K7 (#4684) and Luna Backup HSM 7 (#4962) firmware lists, and any successor certificates, must be re-checked before citing validation status **(verify current)**.
- **Models, partitions, licensing.** A/S-series model availability, per-model partition limits (up to 100 on 790 models), and licence requirements change **(verify current)**.
- **Client software and APIs.** Luna client versions, provider details (PKCS#11/JCE/CNG/OpenSSL), HA synchronisation behaviour, and role/permission definitions evolve by release **(verify current)**.
- **Cloud naming and tenancy.** Luna cloud offerings and their service names, regions, and tenancy models change **(verify current)**.
- **PQC support.** ML-KEM/ML-DSA mechanisms, firmware availability, backup-HSM recognition of PQC keys, and CMVP validation of PQC operations are moving targets **(verify current)**.
- **Payment HSM line.** payShield models and PCI HSM certification status change on PCI cycles **(verify current)**.

## Interview angles

**Q1. "What is an HSM, and what problem does it solve?"** A tamper-resistant cryptographic computer that generates, holds, and uses keys inside a protected boundary, so applications request operations (sign, unwrap) without ever possessing key material. It solves the copyability of keys in files/memory: host compromise yields logged, revocable use rights, not the key.

**Q2. "Why not store the TLS key encrypted on the server?"** The decryption passphrase must be reachable by the unattended server, so host compromise yields both; and a copied file can be attacked offline indefinitely. An HSM never releases the key, enforces sign-only policy in hardware, and audits every use.

**Q3. "HA group or backup — which do we need?"** Both. HA (cloned partitions, client-side failover) survives device failure. Backup (offline backup HSM, cloning domain, restore drills) survives deletion, corruption, zeroization, and site loss — including destructive events HA faithfully replicates.

**Q4. "What would you monitor on an HSM?"** Role-aware auth failures (privileged roles at low thresholds), export/wrap/extractability and cloning-policy changes correlated to ceremonies, admin/policy changes, quorum activations outside windows, unusual operation volumes per partition/host, and log silence — with the secure audit log reconciled weekly by the Auditor role.

**Q5. "What does FIPS 140-3 Level 3 on an HSM certificate actually tell you?"** An accredited lab validated that module/firmware/configuration at Level 3 in all areas: tamper response with zeroization, identity-based authentication, protected key entry. It says nothing about your surrounding system, and it holds only in approved configuration — verify on the CMVP record (e.g. Luna K7 #4684).

## Further reading

Official sources only:

- Thales Luna HSM 7 documentation (network/PCIe/USB/backup, roles, HA, audit, FIPS compliance) — https://thalesdocs.com/gphsm/luna/7/
- Thales Luna FIPS compliance guidance — https://thalesdocs.com/gphsm/luna/7/docs/network/Content/compliance/fips.htm
- NIST CMVP certificate #4684, Thales Luna K7 Cryptographic Module — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4684
- NIST CMVP certificate #4962, Luna Backup HSM 7 — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4962
- NIST FIPS 140-3, *Security Requirements for Cryptographic Modules* — https://csrc.nist.gov/pubs/fips/140-3/final
- NIST SP 800-57 Part 1 Rev. 5, *Recommendation for Key Management* — https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- OASIS PKCS #11 Cryptographic Token Interface — https://www.oasis-open.org/standards/#pkcs11
- Thales CipherTrust/Luna product documentation portal — https://cpl.thalesgroup.com/
- PCI Security Standards Council document library (PCI PIN / HSM requirements) — https://www.pcisecuritystandards.org/document_library/
