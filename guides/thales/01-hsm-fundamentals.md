# HSM Fundamentals and the Luna Family

> Part of the SOC & SIEM Fundamentals series, in the Thales Products section. This guide builds directly on [Cryptography Foundations](00-cryptography-foundations.md): it assumes keys, wrapping, PKI, TLS, and the key lifecycle, and explains the hardware that protects keys — with the Thales Luna HSM family as the worked product.
>
> **Last verified: 2026-12.** Standards claims cite NIST and OASIS sources inline. Thales product claims cite official Thales documentation (thalesdocs.com) or the NIST CMVP certificate record; performance figures are attributed to the vendor. Anything tagged **(verify current)** — model availability, firmware, licensing, cloud-service naming — must be re-checked against current vendor documentation before procurement or design decisions. See [Things that change](#things-that-change).

**In one line:** a hardware security module (HSM) is a tamper-resistant computer whose only job is to generate, hold, and use keys, so that the keys never exist in plaintext anywhere else.

## What you'll learn

- The problem HSMs solve, in plain words: why keys in files and memory can always be copied, what an HSM gives you instead, and the "use, don't hold" model.
- What can be done from an HSM — the capability catalogue: for each operation, what the application sends, what comes back, and why the key never leaves.
- What "hardware security" means: tamper evidence, resistance, and response (zeroization), and why FIPS 140-3 Level 3 is the common target.
- How applications talk to an HSM through PKCS#11 (sessions, slots, handles, mechanisms) and the JCA/JCE, CNG/KSP, and OpenSSL provider layers above it.
- Roles, authentication, and quorum (M-of-N); partitions and multi-tenancy; export, wrapping, cloning, and backup; and high-availability groups — and why HA is not a backup.
- The Thales Luna family's positioning (network, PCIe, USB/backup, cloud), what to monitor, and how HSM audit logging feeds the SOC.

Meridian Pay (`meridianpay.example`) returns from guide 00. Its web tier `www.meridianpay.example` (203.0.113.20) needs a TLS private key; its Oracle and SQL Server databases need TDE master keys; its internal PKI has an offline root CA; its mobile app needs a code-signing key; its backups land on `SRV-BACKUP01` (10.0.5.23); its card-issuing team needs PIN processing. This guide decides where each of those keys should live.

## 1. The problem HSMs solve

**In one line:** any key that exists in plaintext on a general-purpose computer can be copied by whoever controls that computer — an HSM removes the plaintext from the computer entirely.

Meridian Pay's TLS key as a `.pem` file would be copied by backups, readable by admins and file-access flaws, and present in memory for scraping malware; encrypting it helps only until the passphrase sits on the same server (it must, for unattended restart):

- **Keys in files** are copied by backups, snapshots, and anyone with read access; **keys in memory** face scraping malware, debuggers, and crash dumps; **keys held by administrators** walk away with departing staff — and a copied key is compromised forever, possibly unknowingly.

The HSM answer is **"use, don't hold"**: keys are generated, stored, and used inside the HSM; applications send requests and receive results. A compromised server gains only *request* rights — authenticated, policy-checked, logged. Revoke its credentials and the key remains safe; with a copied `.pem`, eviction changes nothing.

*Possession* versus *authorised use* is this guide's central idea.

> **Common misconception:** "An HSM is just a very secure place to store keys, like a safe." — Storage is half the story. An HSM is an active cryptographic computer: it generates keys with its own validated random generator, performs operations internally, enforces who may invoke which operation, and audits every use. A safe cannot sign a handshake; an HSM can, without the key ever leaving.

## 2. Why an HSM — in plain words

**In one line:** an HSM keeps the key in a locked box that does the work for you, so stealing the server does not steal the key.

**The problem it solves.** Keys kept as files or in server memory can be *copied* — quietly, completely, and forever (§1) — and a copied key cannot be un-copied; the only cure is replacing it everywhere. An HSM removes the copyable object: the key is created, stays, and is used inside the box. Your application sends work in ("sign this") and gets results back; it never holds the key, so it cannot leak it.

**What you get — the outcomes:**

- **Keys never in software.** No key file to steal from a backup, a repository, a snapshot, or a memory dump. The most common key-theft paths simply have nothing to take.
- **Audit proof.** Every key use is recorded by the box — who asked, which key, when, allowed or refused — so "was this key used by the attacker?" is answered from evidence.
- **Compliance you can point to.** Validated-hardware requirements (FIPS 140-3, PCI) become a certificate and configuration to show an auditor, not a promise about file permissions.
- **One place to rotate and revoke.** Cutting off a compromised server is one controlled action, not a hunt for copies.

**Without vs with — the same break-in, two endings.** Meridian Pay's web server is compromised at 02:00; the attacker has full control of the host for nine minutes before being evicted.

| | Keys in a config file on the server | Keys in an HSM |
|---|---|---|
| What the attacker takes | Copies the TLS private-key file in seconds | No key material exists on the host to copy |
| After eviction | Copied key works **offline, forever**, from anywhere; eviction changed nothing | Attacker could only *request* signatures while inside — a signing oracle, not the key |
| Evidence | File-read may leave no reliable record | Requests land in the HSM audit log — count, times, source host — for the audit categories you configure (per-use logging is a configured choice with a volume cost; category names verify current) |
| Cut-off | Reissue with a new key, revoke the old everywhere — on suspicion | Deregister the host's NTLS client / unassign it from the partition: that host is cut off while others keep working; key remains safe, usually unchanged. (Crypto User credentials belong to the partition and are shared by its hosts — changing the CU password breaks every host, so per-host cut-off is a client-registration action; commands verify current) |
| Honest summary | One nine-minute intrusion becomes a permanent key compromise | One nine-minute intrusion becomes a bounded, logged, revocable abuse of *use* rights |

Same for a database server: a TDE master key in a file, copied, makes every backup it protects readable offline; in an HSM, the attacker gets logged, revocable unwrap *requests*, not the key.

## 3. What makes it "hardware security"

**In one line:** an HSM draws a physical and logical boundary around keys, detects attacks on that boundary, and destroys the keys rather than surrender them.

Three tamper concepts structure the story:

- **Tamper evidence** means an attack leaves visible traces — seals, coatings, enclosures that show they were opened. It tells you afterwards that something happened.
- **Tamper resistance** means the device is hard to attack successfully — hardened enclosures, potted circuitry, sensors for drilling, probing, voltage and temperature excursions.
- **Tamper response** means the device reacts to a detected attack, typically by **zeroization**: immediately erasing plaintext keys and sensitive parameters from memory. The attacker who opens the box gets an empty box.

A zeroized device must be restored from backup under ceremony (§8), not rebooted — plan assuming the device always chooses destruction over disclosure.

Inside the boundary: a validated DRBG seeded from hardware entropy (guide 00 §8), protected key storage (plaintext only inside), self-tests, and a minimal purpose-built firmware surface.

**FIPS 140-3 Level 3** (guide 00 §11) is the common enterprise target because it packages exactly these properties: tamper detection with response, identity-based operator authentication, protected entry/output of sensitive security parameters (encrypted transfer; split-knowledge manual entry), and environmental failure protection or testing. When evaluating any HSM claim, go to the CMVP certificate record: it names the module, the validated firmware, the overall level with any security-level exceptions (areas marked not applicable), and the approved-mode conditions. A module operated outside its validated configuration — wrong firmware, non-approved algorithms enabled — is not operating as validated, whatever the datasheet says.

#### Worked example: what each FIPS 140-3 level adds, concretely

Each level keeps everything below it. The analogy in the last column is a memory hook only — useful once, then drop it and use the requirement language.

| Level | What it adds | Concrete example | Analogy |
|---|---|---|---|
| 1 | Approved algorithms in a correctly implemented module; no physical-security requirements | A validated software crypto library running on a general-purpose OS: keys sit in process memory, protected only by OS access control | A good lock on a diary |
| 2 | Tamper *evidence* (seals/coatings/locks showing interference) + role-based authentication ("a Crypto Officer" may act, not a named person) | A sealed appliance whose enclosure shows if it was opened; operators log in by role | A sealed envelope: opening is visible afterwards |
| 3 | Tamper *detection and response* (zeroization on enclosure opening) + *identity-based* authentication (this named officer) + protected entry/output of sensitive security parameters (encrypted transfer; split-knowledge manual entry) + environmental failure protection/testing | Thales Luna K7 module (Luna HSM 7), FIPS 140-3 Level 3, CMVP certificate #4684 (certificate details verify current): drill the enclosure and keys are erased; M-of-N quorum rebuilds the role secret from PED keys (§6) | A safe that shreds its contents when attacked |
| 4 | Complete envelope against penetration from any direction + mandatory protection against environmental attacks (voltage/temperature manipulation) + multi-factor authentication | A module validated for hostile locations, where even fault-injection through power/temperature extremes must not yield keys | A safe that also notices being frozen, heated or electrically tampered with |

Two reading rules. First, the overall level is the *lowest* rated area, and certificates list exceptions: the Luna K7 certificate (#4684), for example, shows areas such as operational environment, non-invasive security, and mitigation of other attacks as not applicable — so read the certificate's own table, not a claim of "Level 3 in every area." Second, the level describes the module in its validated configuration, not your deployment: #4684 covers specified firmware in approved mode (§11), so running other firmware or enabling non-approved mechanisms voids the claim in practice. For Meridian Pay, Level 3 is the floor for root, issuing, and master-key partitions: identity-based authentication strengthens M-of-N quorum (§6) by letting the module count distinct authenticated officers, though quorum counting is a module service feature rather than something authentication alone creates. A Level 1 software module would leave key material in host memory, re-creating the §1 problem.

> **Interview angle:** "Why not just encrypt the key file with a strong passphrase?" — Because the passphrase must be available to the unattended server at every restart, so it ends up on the same host, in a script, or in a vault the host can read — the attacker who owns the host gets both. And a copied encrypted file can be attacked offline forever. An HSM never releases the key at all: the host can request operations but cannot extract material, and every request is authenticated and logged.

## 4. How applications talk to an HSM

**In one line:** applications hold *handles* to keys and request *mechanisms* (operations); the key material stays inside the HSM.

The lingua franca is **PKCS#11**, the OASIS Cryptographic Token Interface standard. Its vocabulary maps directly onto HSM concepts:

- A **slot** is a logical token position; a **token** is the device/partition in it (each partition typically appears as its own token).
- A **session** is an authenticated connection to a token (login with a role credential, §6).
- **Objects** are keys/certificates on the token, referenced by an opaque **handle** — never key bytes. Object attributes govern use: a sign-only, non-extractable private key refuses decryption/export at the HSM whatever the application asks.
- **Mechanisms** are the operations (generate, sign, verify, wrap, derive): the application names one and supplies data; the HSM executes and returns the result.

Above PKCS#11 sit the platform crypto APIs applications already use, each with an HSM-backed provider so existing code gains hardware protection with configuration changes rather than rewrites:

| Layer | What it is | HSM connection |
|---|---|---|
| PKCS#11 | Cross-platform token API (OASIS) | Direct: sessions, handles, mechanisms |
| JCA/JCE | Java Cryptography Architecture / Extension | Provider backed by the HSM client library |
| CNG / KSP | Microsoft Cryptography API: Next Generation; Key Storage Provider | KSP backed by the HSM client library (Windows services, IIS, SQL Server EKM patterns) |
| OpenSSL provider | OpenSSL 3 provider model | Provider delegating key operations to the HSM (e.g. TLS servers, databases) |

Luna client software provides PKCS#11, JCA/JCE, CAPI/CNG, and OpenSSL interfaces **(verify current client version)**. Vendor-neutral point: every API ends at a client library on the application host, which authenticates to the HSM and forwards requests.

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

The server may *request* signatures for its own certificate, nothing more. On compromise, revoke its access and read its operations from the audit log.

#### Worked example: a PKCS#11 session, call by call

In plain words first: the application gets a ticket number (a handle), not the key. The template is the rule sheet the HSM enforces. The digest goes in; only a signature comes out.

Illustrative generic PKCS#11 (OASIS Cryptographic Token Interface) — call names and attributes are standard; error handling and vendor extensions are omitted. Meridian Pay's code-signing service generates a P-256 key pair in the `codesign` partition and signs a release digest. Note the mechanism choice: the pipeline has already hashed the package, so it uses the raw `CKM_ECDSA` mechanism, which signs a digest as-is. The combined `CKM_ECDSA_SHA256` mechanism would hash its input internally — passing it a precomputed digest would sign the hash of the hash.

```c
C_Initialize(NULL_PTR);                          // load the PKCS#11 library; no HSM contact yet
C_OpenSession(slot, CKF_RW_SESSION|CKF_SERIAL_SESSION, ...);  // session to the partition's slot/token
C_Login(session, CKU_USER, pin, pinLen);         // authenticate as Crypto User (§6)

// Mechanisms are passed as structs (CK_MECHANISM_PTR), not bare constants:
CK_MECHANISM keyGenMech = { CKM_EC_KEY_PAIR_GEN, NULL_PTR, 0 };
CK_MECHANISM signMech   = { CKM_ECDSA, NULL_PTR, 0 };   // raw ECDSA: input is a digest

// Public template: what the public half is and may do (CKA_EC_PARAMS names the curve):
CKA_CLASS       = CKO_PUBLIC_KEY;
CKA_TOKEN       = CK_TRUE;    // persistent object on the token
CKA_VERIFY      = CK_TRUE;    // this key may verify signatures
CKA_EC_PARAMS   = P-256 OID;  // DER-encoded curve OID (secp256r1) — generation fails without it

// Private template: the rule sheet the HSM enforces on the private half:
CKA_CLASS       = CKO_PRIVATE_KEY;
CKA_TOKEN       = CK_TRUE;    // persistent, not session-only
CKA_PRIVATE     = CK_TRUE;    // login required to use it
CKA_SIGN        = CK_TRUE;    // this key may sign
CKA_DECRYPT     = CK_FALSE;   // ...and may not decrypt
CKA_SENSITIVE   = CK_TRUE;    // material cannot be read back in plaintext
CKA_EXTRACTABLE = CK_FALSE;   // cannot be wrapped out at all (§8)

C_GenerateKeyPair(session, &keyGenMech, pubTemplate, privTemplate, &hPub, &hPriv);
                                                 // HSM generates internally; app receives handles only
C_SignInit(session, &signMech, hPriv);           // bind session to "sign digest with hPriv"
C_Sign(session, digest, 32, signature, &sigLen); // 32-byte SHA-256 digest in, signature out
C_Logout(session); C_CloseSession(session);      // drop rights, release the session
```

Read the data flow, because it is the whole HSM idea in one listing. What crosses the API: a PIN at login, two templates (policy) at generation, handles (`hPub`, `hPriv` — opaque references meaningful only inside this token), a 32-byte digest, and signature bytes. What never crosses: private-key material at any point. Two defects to avoid copying from abbreviated examples: passing a mechanism constant where a `CK_MECHANISM_PTR` is required, and pairing `CKM_ECDSA_SHA256` with a precomputed digest (it would hash the digest again). `C_GenerateKeyPair` returns handles, not keys; there is no PKCS#11 call that reads a `CKA_SENSITIVE` private key back. If the application later requests `C_Decrypt` with `hPriv`, the HSM refuses — `CKA_DECRYPT=false` is enforced in hardware, not by application politeness. If an attacker steals the application's PIN and session rights, they inherit exactly these capabilities: sign with this key, within this partition, fully audit-logged — annoying and revocable, not catastrophic. Two operational notes: handles are not portable identifiers (persist key *labels/IDs* and look handles up per session), and `CKU_USER` here is the generic PKCS#11 user role, which vendor role models (§6) refine into Crypto User and friends.

> **SOC angle:** the client library and its credentials on each application host are part of the attack surface. Inventory which hosts hold HSM client credentials, for which partitions, with which roles. A signing operation requested by an unexpected host, or at an unexpected volume, is a detection — it means either misconfiguration or a compromised host abusing its "use" rights.

## 5. What can be done from the HSM — capability catalogue

**In one line:** for every capability below, the pattern is identical — the application sends data or a request, the HSM does the cryptographic work inside its boundary, and only the result comes back.

| Capability | App sends → HSM returns (key never leaves) | Meridian Pay example |
|---|---|---|
| Key generation | App sends a template (algorithm, size, usage rules) → HSM returns a handle and the public key; the private key is born and stays inside | The `codesign` service requests a P-256 pair; the private half never exists outside the partition |
| Signing | App sends a digest (or data) + key handle → HSM returns signature bytes | Web tier sends the TLS transcript digest; `tls-web` returns the CertificateVerify signature |
| Verify | App sends data + signature + public-key handle → HSM returns valid/invalid | Payment service verifies a counterparty file signature before settlement |
| Encryption / decryption | App sends plaintext (or ciphertext) + key handle → HSM returns ciphertext (or plaintext) for small, high-value payloads | A one-time secret is decrypted inside the HSM; bulk data still uses envelope DEKs (guide 00 §9) |
| Key wrapping / unwrapping | App sends a wrapped DEK + KEK handle → HSM returns the DEK unwrapped *to the authorised requester* (or re-wrapped); the KEK never leaves | Backup restore presents a wrapped DEK to `backup`; the KEK stays in the HSM and the unwrap is logged |
| Random number generation | App sends a byte count → HSM returns random bytes from its validated DRBG | Session keys and nonces for a service that must not trust host entropy alone |
| MAC / HMAC | App sends a message + MAC-key handle → HSM returns a tag (or a verify verdict) | API messages between Meridian Pay services are HMAC-authenticated with a key no service holds |
| Key derivation | App sends derivation inputs (shared secret handle, context) → HSM returns derived key material or a derived-key handle | Per-session keys derived from an HSM-held master secret, so the master is never in application memory |
| Certificate signing (CA operations) | App (CA software) sends a certificate signing request digest → HSM returns the CA signature; the CA key never leaves | `pki-issuing` signs leaf certificates daily; `pki-root` signs only in ceremonies (§6) |

Bulk encryption is the exception: envelope encryption (guide 00 §9) keeps gigabytes under DEKs and reserves the HSM for KEK/private-key operations. Every row is policy-checked and audit-logged per key and requester — which makes this catalogue a detection surface (§12).

## 6. Roles and authentication

**In one line:** HSMs separate *administering the device*, *managing keys*, *using keys*, and *auditing* into different roles, so no single credential can do everything.

Generic role model first (names vary by vendor; the separations are what matter):

| Generic role | Owns | Must not be able to |
|---|---|---|
| Security Officer (SO) | Device initialisation, firmware, network, creating partitions and officers | Use application keys |
| Crypto Officer (CO) | Key lifecycle within a partition: generate, activate, set policy, manage users | Use keys as the application does; alter or suppress the audit trail of its own actions |
| Crypto User (CU) | Use keys: sign, decrypt, unwrap — typically the application identity | Change key policy, export keys, administer the partition |
| Auditor | Read and export audit logs | Anything else — no key use, no administration |

This is separation of duties (guide 00 §10) enforced by the device: the identity that can create a key cannot silently use it, and the identity that audits cannot alter what it audits. On Luna HSMs the documented roles include an HSM Security Officer, Partition Security Officer, Crypto Officer, Crypto User, and Auditor, with exact capabilities defined in the Luna 7 documentation **(verify current role names and permissions)**.

**Authentication: passwords vs multi-factor quorum.** Entry models use passwords/PINs; stronger models use physical tokens with PINs — Thales's PED with operator keys is the Luna example **(verify current)** — *something held* plus *something known*, per individual. On top sits **quorum (M-of-N)**: sensitive operations (partition activation, export authorisation, restore) require any M of N officers together. No individual can act alone; Level 3 identity-based authentication lets the module count *distinct* officers.

At Meridian Pay, the root partition needs a 3-of-5 quorum and activates only in ceremonies; the TLS Crypto User is the web tier's service identity (sign only); the Auditor holds no other HSM role.

#### Worked example: a 3-of-5 PED ceremony — root CA signing day

Meridian Pay's offline root CA (guide 00 §6) must sign a renewed issuing-CA certificate. The root key sits in the `pki-root` partition on a **dedicated offline HSM** — a separate general-purpose HSM, distinct from the online HA pair and from the Backup HSM — that stays powered off in a safe outside ceremonies, is not in any HA group, and is never cloned to the online pair. Five officers hold PED keys (each key plus a PIN known only to its holder); any **three of the five** must authenticate together to activate the partition:

| PED holder (role) | Why this role holds a key |
|---|---|
| CISO | Security ownership of the root of trust |
| Infrastructure lead | Operates the HSM estate day to day |
| Compliance officer | Independent witness that procedure was followed |
| PKI administrator | Runs the CA software the key will serve |
| Internal audit representative | Separation: audit present at creation, not only at review |

**Ceremony day, in order.** (1) *Preparation:* the script — steps, expected outputs, request hash — is approved under change control; the Auditor (no PED key) opens the log. (2) *Activation:* three of five holders insert PED keys and enter PINs; any three of the five PED keys rebuild the partition's authentication secret and activate `pki-root` (§3). Two would fail — the secret simply cannot be reconstructed. Distinctness is enforced by custody (each key held by a different named officer), not by the module counting identities. (3) *Signing:* the request hash is read aloud and checked against the script before signing; any deviation stops the ceremony. (4) *Close-out:* partition deactivated, HSM powered down to its safe, certificate and log filed, SOC notified root-key use occurred inside its window — so the same event outside a window alerts.

Why 3-of-5: misuse needs three colluding/coerced officers, while two absences are tolerated (5-of-5 would block an emergency re-issue). The SOC invariant is simpler: *root activation without a scheduled ceremony is an incident.*

> **SOC angle:** not all login failures are equal. Repeated Crypto User failures usually mean a misconfigured application (an availability risk — lockouts follow). Repeated Security Officer or Crypto Officer failures, or any quorum-activation attempt outside a ceremony window, are security events. Alert thresholds should be role-aware: privileged roles alert at far lower counts.

## 7. Partitions and multi-tenancy

**In one line:** a partition is a logically independent HSM inside the physical HSM — its own keys, roles, policies, and audit trail.

A physical HSM divides into **partitions** (the PKCS#11 token each client sees), cryptographically isolated: keys, officers, and policies in one are invisible from another. One application per partition gives **least privilege** (web partition: TLS key only), **independent lifecycle** (rotate one app without touching others), **independent audit** (operations attribute to partition + role), and **blast-radius control** (one credential compromise exposes one partition's use rights).

Settle partition design before model selection (up to 100 partitions on 790 models as a licensed maximum, **verify current**). Non-production partitions must never share officers or backup domains with production.

For Meridian Pay, the partition map (names canonical across this series): on the online HA pair, `ctm-root` (key-manager root of trust — the HSM-anchored hierarchy guide 02's manager anchors to; TDE master keys are generated and versioned by the manager under this hierarchy, so there is no separate `db-tde` partition), `tls-web` (TLS signing), `pki-issuing` (issuing CA), `codesign` (mobile app signing, approval-gated), and `pay-sign` (payment-*file* signing, §7 worked example — file signing is a general-purpose HSM job, not PIN cryptography). Backup DEKs are served by the key manager over KMIP (guide 02); the Backup HSM is a restore device, not a partition the backup job talks to. On the dedicated offline HSM only: `pki-root` (offline root, quorum-activated, not in HA, not cloned online). The card-issuing team's PIN processing does not belong here at all — payment HSMs are a different device class (§10).

#### Worked example: two applications, two partitions

Meridian Pay runs a payment-instruction signing service (signs outbound payment files; PIN processing stays on the payment HSM, §10) and the public web tier. Same physical HSMs, deliberately separate partitions:

| | `pay-sign` partition | `tls-web` partition |
|---|---|---|
| Keys | Payment file-signing key (ECDSA, sign-only) | TLS private key for `www.meridianpay.example` (sign-only) |
| Crypto User | Payment service identity, from the payments hosts only | Web tier service identity, from `www.meridianpay.example` hosts only |
| Crypto Officer | Payments platform officer | Web platform officer |
| Policy highlights | Signing allowed only in settlement windows; key non-extractable; quorum for key generation/activation | Signing at handshake rate, 24×7; key non-extractable; activation by its own officer |
| Audit trail | Every signature attributed to `pay-sign` + payment CU; reconciled against settlement batches | Signature volume trended against handshake rates; spikes investigated as possible abuse |
| Rotation | Annual, aligned to scheme key-exchange calendars | With certificate renewal (guide 00 §6) |

Compromise the web tier completely: the attacker gets logged TLS-signature *requests* from `tls-web` until revocation — and nothing else. `pay-sign` keys, policy, and audit are invisible from that token; conversely a compromised payment host cannot mint TLS signatures. **Credential compromise degrades to one application's use rights, not the estate's keys.** Draw partitions along trust boundaries (owners, exposure, audit consumers), not application names; two applications sharing a partition are, for risk purposes, one application.

## 8. Key export, wrapping, cloning, and backup

**In one line:** keys leave an HSM only in wrapped form, under policy, to another HSM or backup device — and the policy settings that permit export are among the highest-value monitoring targets in the estate.

A key's **extractability** attribute decides whether it can ever leave, and the PKCS#11 rule is absolute: with `CKA_EXTRACTABLE = CK_FALSE` the key **cannot be wrapped at all** — `C_WrapKey` must fail. A non-extractable key (the default for private and master keys) can only be *used* inside the HSM. It does not leave as a wrapped blob for backup or transport; backup and cloning below are a separate vendor mechanism, not a PKCS#11 wrap-out. Extractable keys (`CKA_EXTRACTABLE = CK_TRUE`) can be wrapped out under a wrapping key (guide 00 §9); they exist for legitimate interoperability needs and should be rare, explicitly justified, and separately approved. A related attribute, `CKA_NEVER_EXTRACTABLE`, records history: a key imported from a software file can be made non-extractable going forward, but it can never become never-extractable — auditors probe exactly that distinction.

Four mechanisms move keys without exposing them:

- **Wrap-to-export (extractable keys only):** a key with `CKA_EXTRACTABLE = CK_TRUE` is wrapped under a designated wrapping/transport key and exported as ciphertext, to be unwrapped only inside the destination HSM or system. Policy controls which wrapping keys are acceptable; wrapping to an arbitrary external key is equivalent to export and must be governed as such. This mechanism is unavailable — by design — for non-extractable keys.
- **Cloning and backup (vendor mechanism, not wrap-out):** HSM-to-HSM replication of partition contents within a **cloning domain** — a family of HSMs that share a secret set up at birth (domain material shared under ceremony conditions at initialisation). Only family members can copy keys to each other. Cloning is how HA members (§9) hold identical keys and how a replacement HSM is populated; partition backup to a Backup HSM is the same family of operation. Critically, neither produces a wrapped blob the application can see or carry: material moves device-to-device inside the domain, which is why cloning a non-extractable key does not contradict the PKCS#11 rule above. Luna documents cloning domains as the mechanism governing which devices may clone to which **(verify current)**.
- **Backup HSMs:** dedicated devices (Thales offers a Luna Backup HSM) that hold wrapped partition backups offline. A backup is restored to an HSM of the same domain under officer quorum. The backup device's own custody — safe storage, access logging, periodic restore drills — is part of key management, not facilities management.
- **Key-manager backup:** key-manager backups (guide 02) are encrypted under a backup key; losing it makes backups unrestorable. Backup keys deserve HSM-grade custody.

#### Worked example: a cloning-domain mismatch on restore

Meridian Pay replaces a failed HSM and restores `tls-web`. The replacement was initialised with a *new* cloning domain instead of joining the existing one under ceremony. The target checks domain membership, finds a mismatch, and refuses: the target partition stays empty, the restore fails with a domain error, and no key material is exposed (safe failure, service still down). Recovery is procedural: re-initialise the target into the correct domain under quorum, repeat the restore, and prove it with a test signature before rejoining HA. Lesson: domain membership is part of the backup — a backup whose domain no surviving device belongs to is unrestorable, however intact the media. Restore drills must verify domains; "restore refused" is a domain/ceremony problem first, not a media problem.

The security crux: **export-enabling policy is preparation for exfiltration.** On a PKCS#11 HSM a non-extractable key cannot be flipped to extractable (`CKA_EXTRACTABLE` only ever moves TRUE→FALSE), so the real precursors are: enabling a cloning/wrapping partition policy, creating a *new* extractable key, invoking `C_WrapKey`, adding a wrapping key, or downloading a backup — the steps an insider or attacker must take *before* key material can leave. (On the key-manager side, exportability attributes have their own change rules — verify current; detection D2 in guide 04 splits the two sides.) Each is individually legitimate during ceremonies and migrations — and individually alertable outside them.

> **SOC angle:** detection priority one for HSM estates: any export, wrap-out of a private/master key, extractability change, cloning-policy change, or backup download, correlated against the ceremony/change calendar. Suppress only with a ticket reference, never by blanket allowlist. This is detection D2 in the implementation guide.

## 9. High availability

**In one line:** HA groups spread operations across cloned HSMs so one device can fail without stopping cryptography — but a group of synchronised devices is not a backup.

A TLS terminator that cannot sign cannot complete handshakes. **HA groups** solve this client-side: the library is configured with HSMs holding cloned partitions (§8), distributes operations, and fails over to survivors. Luna implements HA in the client, with synchronisation keeping key objects aligned **(verify current behaviour)**:

- **Members must be truly cloned**, including newly generated keys; synchronisation lag causes "key not found" after failover (guide 05).
- **HA is availability, not durability.** Deletion or policy corruption replicates to every member; backups (§8) are the durability control. Confusing the two is the classic design error.
- **Failover is a security event:** reconnect storms produce auth noise that tuning must anticipate without silencing privileged-role alerts.

> **Common misconception:** "We have an HA group, so our keys are backed up." — HA protects against a device failing. It does not protect against deletion, corruption, zeroization of the group, or loss of the site — all of which need offline backups on separate devices, restored under ceremony, and proven by drills.

Meridian Pay runs two network HSMs in an HA group across its two sites for the online partitions (`ctm-root`, `tls-web`, `pki-issuing`, `codesign`, `pay-sign`), plus a Backup HSM in a safe. The `pki-root` partition is not in an HA group and is not cloned to the online pair: it lives on the dedicated offline HSM (§6), powered off outside ceremonies, because availability is not its requirement — custody is.

#### Worked example: HSM-A dies mid-handshake

Meridian Pay's HA group: HSM-A (primary site) and HSM-B (secondary site), cloned `tls-web` partitions, client libraries on the web tier configured with both members.

| Time | Event | What the application sees |
|---|---|---|
| 14:02:11 | A TLS handshake reaches CertificateVerify (guide 00 §7, step 4); the client library sends the sign request to HSM-A | Nothing unusual |
| 14:02:11 | HSM-A loses power mid-operation; the request times out without a response | One handshake stalls for the client timeout (seconds, not minutes) |
| 14:02:13 | Client notices: the library marks HSM-A unreachable | One handshake stalls for the client timeout |
| 14:02:13 → | Work moves to HSM-B, whose cloned partition holds the identical TLS key under the same label | Handshake completes if the client's timeout budget allows; a short-timeout client may already have aborted and must reconnect. User impact is decided by timeout budgets, not by the HSM |
| 14:02:13 → | New sessions distribute to HSM-B only; monitoring fires "HA member down" and "failover executed" alerts | Normal service on one member; capacity headroom halved |
| 15:40 | HSM-A restored, re-cloned/synchronised (any keys generated on HSM-B during the outage replicate back), rejoins the group | Brief rebalancing; no key loss, no certificate change |

**Why no key was lost:** the key existed on both members before the failure (cloning, §8), so failover needed no restore ceremony — but be precise about the mechanism: Luna HA is client-library routing, and it reschedules pending single-part operations on the surviving members — the in-flight sign completes on HSM-B after a latency stall (failover timeout ~20 s, verify current). Multi-part operations and session-object state do not survive, and the application may still retry if its own timeout fires first. The safe mental model is "pending work moves to a survivor, but slowly enough that timeouts decide what the user notices." Design and load-test for that stall, not for invisible mid-operation rescue. **What HA does not protect against:** correlated site failure; a key deletion or policy corruption replicated to HSM-B before 14:02 (the retry then fails "key not found" on a healthy device); or a key generated on HSM-A but not yet synchronised. Those are backup/restore events (§8) — hence different runbook first calls for "member down" vs "key missing on the survivor." 

> **SOC angle:** failover is a detection-relevant transition, not just an availability one. Alert on member loss, on operations suddenly concentrating on one member, and on any "key not found" after failover (synchronisation lag or replicated deletion). Correlate the failover window with authentication noise from reconnecting clients, without suppressing privileged-role alerts (§6).

## 10. Form factors

**In one line:** the same HSM concepts ship as network appliances, PCIe cards, USB/backup devices, and cloud services — and payment HSMs are a separate class entirely.

| Form factor | Shape | Fits |
|---|---|---|
| Network-attached appliance | Rack appliance on the network; many clients, partitions, HA groups | Centralised enterprise key protection; the default for shared services |
| PCIe card | Card inside a server; keys bound to that host | Single-host, low-latency needs; host failure = HSM failure unless paired |
| USB / backup device | Portable token-class device | Backup and transport of wrapped keys; offline custody |
| Cloud HSM service | Provider-operated HSM partitions, consumed over the network | Cloud workloads needing hardware-backed keys without owning hardware |

**General-purpose vs payment HSMs.** General-purpose HSMs (Luna) expose PKCS#11-style APIs for TLS, PKI, database, and code-signing keys. **Payment HSMs** (payShield class, **verify current models**) expose payment command sets — PIN translation/verification, card verification values, TR-31 key blocks — under PCI PIN/HSM rules. They are not interchangeable: a payment HSM will not store TLS keys, and a general-purpose HSM must not process PINs. Meridian Pay's card-issuing team gets a payment HSM; everyone else gets general-purpose partitions.

Cloud caution: "HSM-backed" ranges from dedicated partitions to multi-tenant services; guide 00 §11's questions still apply, plus import/export and deletion protection **(verify current)**.

## 11. The Thales Luna family (positioning only)

**In one line:** Luna HSM 7 is Thales's validated general-purpose HSM generation — network, PCIe, USB, and backup form factors sharing one cryptographic core — and Luna 8, launched as a network appliance on 2026-08-04, is its successor, not yet FIPS-validated at this guide's verification date.

> **Caution:** this section is positioning, not a datasheet. Model availability, firmware versions, partition limits, performance, and licensing change; verify every figure against current Thales documentation and the CMVP record before design or procurement use **(verify current)**.

**Validation anchor — read the certificates as written.** The **Luna K7 Cryptographic Module** holds **FIPS 140-3 Level 3** under CMVP **#4684** (2024-04-02), covering firmware 7.8.4/7.8.5 in approved configuration **(verify the exact firmware list on the current record)**. Certificate **#4962** is the **Luna G7 Cryptographic Module** — USB-form, firmware 7.7.3, *interim* validation, sunset 2027-02-06 — under which Backup HSMs are listed; it is not backup-only, and its caveats are material. Name modules as certificates name them; the records, not marketing pages, are authoritative.

**Luna 7 vs Luna 8 — the honest trade-off.** Luna 8 launched as a network appliance on 2026-08-04 with FIPS 140-3 Level 3 assessment in progress (not validated) at verification **(verify current validation status)**. Luna 7 is therefore not "the current generation" unqualified; it is the *validated* generation. Meridian Pay stays on Luna 7 for its root of trust because a validated module in its approved configuration is what its compliance claims rest on, and revisits Luna 8 when its CMVP certificate issues — choosing the newer appliance today would trade a certificate for a roadmap.

**Network models.** Luna Network HSM 7 models come in two authentication families: **A-series (A700/A750/A790)** using password-based authentication, and **S-series (S700/S750/S790)** using PED multi-factor authentication (§6), across performance tiers. The 790 models support up to 100 partitions as a licensed maximum (base counts are lower) **(verify current per-model partition counts and licence requirements)**. Vendor-stated ECC P-256 signing throughput by tier is approximately: 790 tier 22,000 operations/second, 750 tier 10,000, 700 tier 2,000 — attributed vendor figures to validate against your operation mix, not planning constants. Tier choice is therefore a sizing decision, not a detail: Meridian Pay standardises on the **S790** tier with **ECDSA P-256** TLS certificates, because the implementation guide's TLS sizing demand exceeds a 700-tier device's total capacity.

**Other form factors.** Luna PCIe HSM 7 is the in-server card; USB/Backup HSM 7 serve portable and backup roles (§8); Luna Cloud HSM offerings provide cloud-consumed partitions **(verify current names, regions, tenancy)**.

**Integration surface.** Documented Luna client APIs include PKCS#11, JCA/JCE, CAPI/CNG (KSP), and OpenSSL integration, with client-side HA groups and cloning domains as described in §§8–9 **(verify current client version)**. Keys are generated and held in hardware; private/master keys default to non-extractable handling under partition policy.

**Post-quantum positioning.** The vendor states Luna HSM 7 is quantum-ready (ML-KEM/ML-DSA, guide 00 §11) in current firmware lines. Mechanisms and CMVP validation of PQC operations vary by firmware, and the certificate above may predate PQC mechanisms — treat PQC capability as **(verify current)** for the exact firmware you would deploy.

Meridian Pay's design: two **S790** Network HSM 7 appliances in an HA group for the online partitions, a dedicated offline HSM (powered off in a safe, not in HA) for `pki-root`, one Backup HSM in a safe, a separate payment HSM for card issuing, and CipherTrust Manager (guide 02) for central policy above the partitions.

## 12. Audit on an HSM

**In one line:** an HSM produces two different log streams — appliance operational logs and a tamper-evident secure audit log — and the SOC needs both, for different questions.

- **Appliance syslog** covers the device as a network appliance: boot, network and service events, authentication successes/failures at the appliance level, HA and synchronisation events, firmware and configuration changes. It is the stream that answers "is the device healthy and who touched its configuration?"
- **Secure audit log** records security-relevant cryptographic and administrative operations — logins by role, key generation, use, policy changes, export/wrap operations, quorum activations — in a tamper-evident form (integrity-protected so deletion or alteration is detectable), readable only by the Auditor role. Luna documents a secure audit log distinct from appliance syslog, with auditor-controlled access and export **(verify current integrity mechanism, capacity, and export procedure)**.

Syslog gives real-time detection; the secure audit log gives forensic evidence. Forwarding only one leaves evidence stranded or the SOC blind. The implementation guide builds the SIEM integration (detections D1–D3).

Design against **audit-capacity exhaustion** (alert well before full; choose deliberately whether a full log stops recording or stops the HSM) and **log silence** (absence of logs is itself an alert).

> **SOC angle:** minimum viable HSM monitoring: role-aware authentication-failure alerting (D1), export/policy-change alerting (D2), administrative-change alerting (D3), log-silence alerting, and a weekly Auditor review of the secure audit log reconciled against the change calendar. If any of these cannot be produced, that gap is itself a finding.

## Key takeaways

- "Use, don't hold": HSM keys are generated, stored, and used inside the boundary; applications receive results, never key material. Host compromise yields abusable *use* rights — logged and revocable — not the key.
- Tamper evidence → resistance → response: at FIPS 140-3 Level 3 the device detects attack and zeroizes keys, authenticates individual operators, and protects entry/output of sensitive security parameters. Verify claims on the CMVP certificate as written (Luna K7 #4684; Luna G7 #4962 is interim with a 2027-02-06 sunset). Luna 8 is the newer generation but was not yet validated at verification — Meridian Pay stays on validated Luna 7 (S790 tier).
- Applications use handles and mechanisms via PKCS#11, JCA/JCE, CNG/KSP, or OpenSSL providers. Key attributes (non-extractable, sign-only) are enforced by the HSM, not by application goodwill.
- Roles separate administration, key management, key use, and audit; PED multi-factor authentication plus M-of-N quorum makes sensitive operations require cooperating individuals.
- Partitions isolate applications (keys, roles, policies, audit); `pki-root` sits offline on its own HSM, outside HA. A non-extractable key cannot be wrapped out at all (`C_WrapKey` must fail); cloning/backup inside a domain is a separate mechanism. Export-enabling policy changes are pre-exfiltration signals and top detection targets.
- HA groups (client-side, cloned partitions) provide uptime, not backup. Offline backup HSMs, cloning domains, and restore drills provide durability.
- General-purpose HSMs (Luna) and payment HSMs (payShield class) are different device classes. HSM audit has two streams — appliance syslog for detection, secure audit log for evidence — and the SOC needs both.

## Things that change

- **Firmware and validation.** CMVP certificates cover specified firmware in approved configuration. Luna K7 (#4684, firmware 7.8.4/7.8.5 line) and Luna G7 (#4962, firmware 7.7.3, interim, sunset 2027-02-06) records, Luna 8's validation status, and any successor certificates must be re-checked before citing validation status **(verify current)**.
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

**Q5. "What does FIPS 140-3 Level 3 on an HSM certificate actually tell you?"** An accredited lab validated that module/firmware/configuration at an overall Level 3 (lowest rated area, exceptions listed on the certificate): tamper response with zeroization, identity-based authentication, protected entry/output of sensitive security parameters. It says nothing about your surrounding system, and it holds only in approved configuration — verify on the CMVP record (e.g. Luna K7 #4684, firmware 7.8.4/7.8.5 line; Luna G7 #4962 is interim, firmware 7.7.3, sunset 2027-02-06).

**Q6. "Your HSM is intact but a web server is compromised and abusing its signing rights. First hour?"** Revoke the host's HSM credential (cut off the signing oracle); preserve audit records; quantify signatures in the window from the secure audit log; decide certificate revocation on evidence (abuse alone does not prove key compromise — the key never left — but unexplained signatures may force re-issue); add per-host rate/allowlist controls before restoring access.

**Q7. "Size an HSM tier for 5,000 new TLS connections/second."** Split full vs resumed handshakes; one signature per full handshake; key type drives capacity (S790 vs S700 vendor P-256 figures differ ~10×; RSA-3072 signing is far slower); design N+1; check latency/queueing, not just ops/second; load-test with production key types.

## Further reading

Official sources only:

- Thales Luna HSM 7 documentation (network/PCIe/USB/backup, roles, HA, audit, FIPS compliance) — https://thalesdocs.com/gphsm/luna/7/
- Thales Luna FIPS compliance guidance — https://thalesdocs.com/gphsm/luna/7/docs/network/Content/compliance/fips.htm
- NIST CMVP certificate #4684, Thales Luna K7 Cryptographic Module — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4684
- NIST CMVP certificate #4962, Thales Luna G7 Cryptographic Module (USB-form module under which Backup HSMs are listed; interim, firmware 7.7.3) — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4962
- NIST FIPS 140-3, *Security Requirements for Cryptographic Modules* — https://csrc.nist.gov/pubs/fips/140-3/final
- NIST SP 800-57 Part 1 Rev. 5, *Recommendation for Key Management* — https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- OASIS PKCS #11 Cryptographic Token Interface — https://www.oasis-open.org/standards/#pkcs11
- Thales CipherTrust/Luna product documentation portal — https://cpl.thalesgroup.com/
- PCI Security Standards Council document library (PCI PIN / HSM requirements) — https://www.pcisecuritystandards.org/document_library/
