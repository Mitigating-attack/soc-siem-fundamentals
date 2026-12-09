# Cryptography Foundations

> Part of the SOC & SIEM Fundamentals series, in the Thales Products section. This is the vendor-neutral foundations guide: the cryptography every key-management conversation assumes, for SOC analysts, security engineers, and interview preparation. Next: [HSM fundamentals](01-hsm-fundamentals.md).
>
> **Last verified: 2026-12.** Everything here is standards-based and cites the standard inline — NIST FIPS and Special Publications, IETF RFCs, and OASIS specifications. Anything tagged **(verify current)** is a transition date or moving detail to re-check against the issuing body's current publication. See [Things that change](#things-that-change).

**In one line:** cryptography is the mathematics of keeping secrets and proving identity — and in practice, every hard problem in it is a *key-management* problem.

## What you'll learn

- The four security goals — confidentiality, integrity, authenticity, non-repudiation — and which primitive gives which.
- How symmetric encryption, asymmetric encryption, hashing, MACs, and signatures differ, and why real systems combine them.
- How certificates and PKI bind a public key to an identity, and how TLS 1.3 uses all of it in one handshake.
- Why randomness, key hierarchy (envelope encryption), and the key lifecycle matter more in operations than the choice of algorithm.
- The standards vocabulary: FIPS 140-3, SP 800-57, PKCS#11, KMIP, PCI DSS, FIPS 203/204/205.

The running example is **Meridian Pay**, a fictional payments company (`meridianpay.example`): Oracle and SQL Server databases holding cardholder data, a web tier at `www.meridianpay.example` (203.0.113.20), an internal PKI with an offline root CA, a mobile app it code-signs, workloads in one public cloud, a nightly backup to `SRV-BACKUP01` (10.0.5.23), and a card-issuing team needing PIN processing.

## 1. Why a SOC analyst needs cryptography

**In one line:** cryptography answers four questions — *can only the right people read this, has it been changed, who really sent it, and can they later deny it?*

A SOC analyst rarely implements cryptography but constantly reasons about it: "Was the TLS private key exposed?" "Can we still decrypt the backups?" "Who signed this binary?" If you cannot tell encryption from hashing, or a certificate from a key, you cannot scope an incident that touches keys — and most serious incidents do.

Keep the four goals separate:

| Goal | Plain English | Typical primitive |
|---|---|---|
| Confidentiality | Only authorised parties can read the data | Encryption |
| Integrity | Any change is detectable | Hashes, MACs, signatures |
| Authenticity | The data really came from the claimed sender | MACs, signatures, certificates |
| Non-repudiation | The sender cannot later credibly deny it | Signatures with PKI and good key custody |

**Kerckhoffs's principle:** the algorithm is public, the key is the secret. AES (FIPS 197), SHA-2 (FIPS 180-4), and TLS 1.3 (RFC 8446) are published standards; security rests on keeping keys secret and using algorithms correctly. A system "secure because nobody knows how it works" is not secure, only untested. This is why the guide dwells on keys: the maths is settled, so generation, storage, rotation, and destruction are where systems fail.

**Primitives are building blocks, not solutions.** TLS 1.3 combines key agreement, signatures, hashes, and authenticated encryption (§7). When someone says "we use AES-256, so we are secure," ask: which mode, keys generated how, stored where, rotated when, used by whom?

## 2. Symmetric encryption

**In one line:** one shared secret key both encrypts and decrypts — fast enough for bulk data, but both sides must somehow hold the same secret.

Symmetric encryption is the workhorse for data at rest and in motion; modern hardware encrypts gigabytes per second.

**AES**, the Advanced Encryption Standard (FIPS 197), operates on 128-bit blocks with keys of 128, 192, or 256 bits. It replaced DES and Triple DES, both retired for new use. "AES-256" means a 256-bit key; the block size remains 128 bits.

> **Interview angle:** "AES-128 or AES-256?" — Both resist classical attacks; 256 offers more margin for long-lived data, 128 is faster. Key management matters far more than the choice.

**Modes of operation.** AES is a *block* cipher; a mode chains blocks to encrypt longer data. The mode is a security decision:

- **ECB** encrypts each block independently, so identical plaintext blocks yield identical ciphertext blocks and patterns leak. Never use ECB for real data.
- **CBC** chains blocks, hiding patterns, but gives confidentiality only; tampering may go undetected without a separate integrity mechanism.
- **GCM** is an *AEAD* mode — Authenticated Encryption with Associated Data — giving confidentiality *and* integrity: decryption fails if ciphertext was altered. GCM is the common modern default, including in TLS 1.3. Its critical rule: never reuse a key with the same nonce (per-message unique value); good libraries generate nonces internally. ChaCha20-Poly1305 is the other AEAD suite in TLS 1.3.

> **Common misconception:** "Encrypted means tamper-proof." — Encryption without authentication (ECB, raw CBC) hides content but may not detect modification. Integrity requires an AEAD mode, a MAC, or a signature — check for it explicitly.

**The key-distribution problem.** Both parties need the *same* secret, delivered over an already-secure channel. If Meridian Pay encrypts its database file with a symmetric key, that key must exist on the database server — and anywhere it exists in plaintext, it can be copied. "Who holds which key, and how did it get there?" becomes the dominant operational problem. Section 3 solves it by moving keys safely; §9 by reducing how many keys need moving.

## 3. Asymmetric encryption

**In one line:** a mathematically linked key *pair* — a public key anyone may hold, a private key only the owner holds — so secrets can be established without pre-sharing one.

What the public key encrypts, only the private key decrypts. What the private key signs, anyone with the public key can verify (§5). The private key never needs to travel — exactly the property symmetric encryption lacks.

- **RSA** rests on the difficulty of factoring large integers; common sizes are 2048, 3072, and 4096 bits. RSA can encrypt (key transport) and sign.
- **Elliptic-curve cryptography (ECC)** rests on the elliptic-curve discrete logarithm problem and achieves comparable strength with far smaller keys — a 256-bit ECC key is roughly comparable to 3072-bit RSA — hence faster operations and smaller certificates. ECDSA signs; ECDH/ECDHE agree keys; curves such as P-256 are standardised in FIPS 186-5. Ed25519 is another widely deployed signature scheme.

Three operational facts matter more than the mathematics:

1. **Asymmetric operations are slow** for bulk data. Nobody encrypts a database file directly with RSA.
2. **Real systems use hybrid encryption.** Generate a fresh random symmetric key, encrypt the data with AES-GCM, then encrypt *the symmetric key* with the recipient's public key. Speed of symmetric, distribution of asymmetric.
3. **Private keys are the crown jewels.** Public keys can be published; private-key compromise breaks confidentiality or authenticity completely. The HSM guide exists to answer: where does the private key live, and who can use it?

Meridian Pay example: the backup system encrypts an archive under a random AES key, then wraps that key to the recovery team's public key. The SOC cares not about the AES, but about custody of that one private key.

## 4. Hashing

**In one line:** a hash function turns any input into a fixed-size fingerprint — same input, same fingerprint; the fingerprint reveals nothing usable about the input.

A cryptographic hash maps data of any length to a fixed-length digest: SHA-256 outputs 256 bits for one byte or one terabyte. Three properties make it cryptographic: **pre-image resistance** (cannot find an input for a given hash), **second pre-image resistance** (cannot find a different input with the same hash as a given input), and **collision resistance** (cannot find any two inputs with the same hash).

**The families.** SHA-2 (SHA-224/256/384/512, FIPS 180-4) is the current workhorse. SHA-3 (FIPS 202) uses a different construction (Keccak) and serves as a standardised alternative. MD5 and SHA-1 are retired: practical collision attacks exist, and they must not be used for integrity or signatures in new systems. You will still meet them in legacy logs and old threat feeds; treat them as weak identifiers, not integrity evidence.

> **Common misconception:** "Hashing is a form of encryption." — It is not. Encryption is reversible with the key; hashing is one-way, with no key and no "decrypt." A system storing passwords "encrypted with SHA-256" has misunderstood both primitives.

**Integrity use.** Meridian Pay hashes each backup before writing it to `SRV-BACKUP01` (10.0.5.23) and re-hashes on restore; matching fingerprints prove it intact — the same idea behind forensic image integrity.

> **SOC angle:** hashes are the SOC's universal file identifier. IOCs are commonly shared as SHA-256 hashes; endpoint tools, sandboxes, and threat platforms join on them. A one-byte change produces a brand-new, unrecognised hash — hash detection is precise but brittle, which is why behaviour-based detection exists alongside it.

**Passwords.** Use a per-password **salt** plus a deliberately slow **KDF** — bcrypt, scrypt, Argon2, PBKDF2 (HKDF is for key derivation, not passwords). For the SOC: unsalted MD5 leaks are mass-compromise events; salted Argon2 buys time. The algorithm name sets reset urgency.

## 5. MACs and digital signatures

**In one line:** a MAC proves "someone holding our shared key made this"; a signature proves "the holder of *this specific private key* made this" — to anyone.

Hashing detects accidental change, but anyone can recompute a hash after altering data. Detecting deliberate tampering requires a key.

**Message authentication codes.** A MAC combines the message with a shared secret through an approved construction and outputs a tag; the receiver recomputes and compares. **HMAC** (FIPS 198-1) builds a MAC from a hash such as SHA-256. A valid MAC proves integrity and authenticity — but only to key holders, and any holder could have produced the tag. A MAC gives no non-repudiation: Meridian Pay cannot prove to a third party *which* holder created a MAC'd message.

**Digital signatures.** The signer hashes the message and transforms the hash with their *private* key; anyone with the *public* key verifies. RSA signatures, ECDSA, and EdDSA (Ed25519) are common; FIPS 186-5 standardises the approved algorithms. A valid signature proves integrity and authenticity to anyone who trusts the key's binding to an identity (§6) and, with proper key custody, supports non-repudiation.

| | MAC (HMAC) | Signature |
|---|---|---|
| Keys | One shared secret | Private signs, public verifies |
| Who can create | Any key holder | Only the private-key holder |
| Who can verify | Any key holder | Anyone with the public key |
| Non-repudiation | No | Yes (with PKI + custody) |
| Typical use | API signing, session integrity | Code signing, certificates, TLS authentication |

**What signing really proves:** that whoever controlled the private key endorsed exactly those bytes. It does not prove the signer was honest or uncompromised — a build server with a stolen signing key produces valid signatures on malicious code. Hence code-signing keys are among the most protected keys in any estate, and signing operations are heavily logged.

Meridian Pay code-signs its mobile app: the pipeline hashes the package, the signing key signs the hash, phones verify against Meridian Pay's certificate. The SOC question is not only "is the signature valid?" but "was it produced by the authorised pipeline, at an authorised time, for an authorised build?"

## 6. Certificates and PKI

**In one line:** a certificate is a signed statement binding a public key to an identity; PKI is the system of authorities that issue, chain, and revoke those statements.

A public key alone is just a number. Trusting that "this key belongs to `www.meridianpay.example`" requires someone already trusted to vouch for the binding. That vouching is a **certificate**: subject identity, public key, validity dates, permitted uses, and the signature of the issuing **certificate authority (CA)**. The format is X.509, profiled in RFC 5280.

Fields to recognise: **Subject Alternative Names** (hostnames covered; validation checks SANs, not the legacy Common Name); **Issuer**; **validity period** (expiry is a favourite SOC alert); **key usage** (TLS, code signing, CA signing); **serial number** (the revocation handle).

**Chain of trust.** A **root CA** holds a self-signed certificate trusted because it was deliberately installed in a trust store (operating system or browser roots). The root signs **issuing (intermediate) CA** certificates; issuing CAs sign **leaf** certificates. Validation walks leaf → intermediate(s) → root, checking each signature, validity window, and usage constraint. A chain not terminating in a trusted root is not trusted.

**Why the root key is the crown jewel.** Whoever holds a root private key can mint certificates for *any* identity trusting that root. There is no higher authority to appeal to. Root keys therefore live offline, are used rarely (signing intermediates and revocation lists), and sit under the strongest custody: hardware protection, multi-person authorisation, formal ceremonies (§10). Meridian Pay's internal PKI follows this pattern: offline root, online issuing CA, leaves for servers and services.

> **Interview angle:** "What happens if the root CA key leaks?" — Every certificate chaining to that root becomes suspect, because fraudulent certificates are indistinguishable from real ones. Recovery means distrusting the root everywhere and re-issuing the hierarchy — an estate-wide event. Hence offline, hardware-protected, multi-person custody.

**Revocation.** A **CRL** is a signed list of revoked serials; **OCSP** (RFC 6960) answers per-certificate status. Stale CRLs, unreachable responders, and "soft-fail" clients each silently revive revoked certificates.

> **SOC angle:** certificate telemetry is high-value monitoring: expiry within 30/14/7 days, issuance outside change windows, chains to unexpected roots, revocation-status failures, and any root/issuing key use outside a scheduled ceremony. Certificate Transparency logs let you detect mis-issuance for your domains even when you did not request the certificate.

## 7. TLS in one handshake

**In one line:** TLS 1.3 (RFC 8446) agrees fresh session keys, proves the server's identity with a certificate and a signature, then encrypts everything — and the long-term private key is used only to sign, never to decrypt traffic.

TLS protects data in motion: web traffic, APIs, database connections, syslog over TLS. TLS 1.3 (RFC 8446) is current; TLS 1.2 remains widely deployed; SSL and TLS 1.0/1.1 are deprecated and must not be used. A handshake between a browser and `www.meridianpay.example` (203.0.113.20), at concept level:

1. **ClientHello.** The client proposes versions and suites and sends its ephemeral ECDHE public share plus a random value.
2. **ServerHello.** The server selects parameters and sends its ECDHE share; both sides derive the same shared secret, which never crosses the wire. Handshake messages are encrypted from here.
3. **Server authentication.** The server sends its certificate chain and a **CertificateVerify** signature — made with its long-term private key over the handshake transcript — proving it holds the key matching the certificate, plus a Finished MAC.
4. **Client Finished.** The client verifies chain, hostname against SANs, validity, and signature, then confirms. Application data flows under AEAD keys derived from the ECDHE secret.

Four properties, each a SOC-relevant fact:

- **Forward secrecy.** Session keys come from ephemeral shares discarded after the session. Stealing the long-term key next year does not decrypt recorded sessions. TLS 1.3 removed RSA key transport, which lacked this property.
- **The private key only signs.** It never decrypts traffic. This shapes HSM design: an HSM protecting a TLS key must perform fast signing on demand while the key never leaves the hardware (guide 01).
- **Authentication is certificate-based, not IP-based.** DNS or IP spoofing alone does not defeat TLS; a fraudulently issued certificate does — hence Certificate Transparency monitoring (§6).
- **Failure should be loud.** Expired, mismatched, untrusted, or revoked certificates should abort the handshake. Alerts on those failures — and any configuration suppressing them — are SOC signals.

> **SOC angle:** monitor (1) certificate inventory/expiry, (2) handshake-failure spikes, (3) downgrade to TLS 1.0/1.1 or weak suites. A TLS private key in a share or repository is an identity compromise: reissue with a new key pair and revoke the old certificate.


## 8. Randomness and entropy

**In one line:** every key, nonce, and ephemeral share begins as random bits; predictable randomness makes the cryptography built on it decoration.

Keys generated from predictable sources — timestamps, process IDs, poorly seeded generators — can be brute-forced by regenerating the same sequence. Historical failures of this kind have broken real products: keys that looked 256-bit strong were drawn from a space an attacker could enumerate.

- **Entropy** is unpredictability harvested from physical or system sources: hardware noise, timing jitter, interrupt timings. It is the raw material.
- A **deterministic random bit generator (DRBG)**, standardised in SP 800-90A, expands a properly seeded entropy input into output suitable for key generation. Hash_DRBG, HMAC_DRBG, and CTR_DRBG are the approved constructions. The DRBG is deterministic given its seed — so the seed's entropy and secrecy are everything, and DRBGs are reseeded and health-tested.

Generate keys only via an approved DRBG seeded from validated entropy — the OS cryptographic RNG or, for high-value keys, an HSM generator (guide 01). Never invent randomness. Nonces need uniqueness per key; AEAD nonce reuse (§2) is a randomness failure. VM cloning can duplicate RNG state (platforms reseed on resume). For the SOC, randomness failures become forensic questions — were keys generated on the affected version, do systems share keys? — deciding patching vs mass re-keying.

## 9. Key hierarchy and envelope encryption

**In one line:** keys protect keys — data is encrypted under a data key, the data key is wrapped under a key-encryption key, and that key is protected by a root key that almost never moves.

This is the core concept for everything after this guide. Envelope encryption separates *encrypting data* from *protecting the keys that encrypt data*:

| Tier | Name | Protects | Lives | Changes |
|---|---|---|---|---|
| 1 | Data-encryption key (DEK) | The data: database pages, files, backups | With the data, only in wrapped form | Per object/backup, or short rotation |
| 2 | Key-encryption key (KEK) | DEKs (wraps/unwraps them) | Key manager or HSM | Periodic rotation (months to a year typical) |
| 3 | Root / master key | KEKs | HSM, strongest custody | Rarely, by design |

**How it works.** Meridian Pay's backup system generates a fresh DEK, encrypts the archive with AES-GCM, then asks the key manager to wrap the DEK under a KEK. The wrapped DEK is stored with the archive on `SRV-BACKUP01` (10.0.5.23); the KEK never leaves the key manager. On restore, the system presents the wrapped DEK; the key manager authenticates the requester, checks policy, unwraps, and the archive decrypts. Stealing the archive plus wrapped DEK yields nothing without the KEK. Compromising the backup server still faces the key manager's authentication, policy, and audit log.

The same shape appears as database TDE: pages under a database key, that key protected by a master key held outside the database. Names vary; the shape does not.

**Why wrapping makes rotation cheap.** Rotating a DEK re-encrypts all its data; rotating a KEK merely re-wraps DEKs. Rotate upper tiers on schedule or suspicion; re-encrypt data only when a DEK is suspect. Blast radius is bounded: one DEK exposes one object; one KEK is recoverable by re-wrapping *provided* wrapped DEKs were not also exposed.

Wrapping uses approved constructions (AES Key Wrap, RFC 3394/5649) that detect tampering. Wrapped keys are ciphertext — safe to store, useless without the wrapping key. "Non-extractable" keys may be wrapped for backup/transport but never unwrapped to plaintext outside protected hardware.

> **Common misconception:** "Envelope encryption encrypts data twice, so it is twice as strong." — No: data is encrypted once, under the DEK. The strength is operational — cheap rotation, bounded compromise, central policy and audit at the KEK tier, and a root key guarded by hardware and multi-person control because it is used rarely.

Ask of any system: how many tiers, where does each live, what authenticates an unwrap, is it logged per key/requester, what happens when a KEK rotates or is destroyed? Guides 02–03 answer concretely.

## 10. The key lifecycle

**In one line:** a key is born, activated, used, rotated, retired, archived, and destroyed — and every transition is a controlled, auditable event.

Algorithms get the attention; lifecycle gets the incidents. NIST SP 800-57 Part 1 is the reference framework.

**Stages:** generation → registration/distribution → use → rotation → suspension/revocation → archiving (decrypt/verify only) → destruction with evidence. Key backup under equal or stronger controls runs across the whole life: an unrecoverable key means undecryptable data.

**Key states (SP 800-57):**

| State | Meaning | Permitted use |
|---|---|---|
| Pre-activation | Generated, not yet authorised | None |
| Active | In normal service | Protect and process (encrypt/sign, decrypt/verify) |
| Suspended | Temporarily withdrawn (e.g. under investigation) | Processing only or none, per policy; reversible |
| Deactivated | Retired from protecting new data | Process only: decrypt/verify historical data |
| Compromised | Known or suspected exposure | None, except controlled recovery |
| Destroyed | Material erased | None; metadata and audit history remain |

State discipline makes rotation safe: version 2 becomes Active for encryption while version 1 moves to Deactivated — still decrypting yesterday's backups, barred from encrypting today's. Versioned keys are how databases and backup systems rotate without downtime.

**Cryptoperiods** cap key-use lifetime by data volume, strength margin, and compromise impact (SP 800-57 guides; policy sets numbers): session keys minutes, KEKs months–years, roots years–decades.

**Separation of duties and split knowledge.** No single person should create, use, and destroy a high-value key alone. *Separation of duties* assigns lifecycle steps to different roles (guide 01 maps these to HSM roles). *Split knowledge / dual control (M-of-N)* divides a secret or authorisation so any M of N custodians must cooperate — e.g. any 2 of 3 officers to activate a root key. Key ceremonies (implementation guide) formally create and evidence these arrangements.

> **SOC angle:** every transition is an auditable event and a detection source: generation outside a ceremony window, activation without quorum, export-policy changes, suspension/destruction of production keys, unwrap requests from unusual requesters. Ask any key-management system for one key's complete biography — who generated it, who used it, when its state changed, when it was destroyed. If it cannot produce one, it cannot support incident response or audit.

**A year in one key's life.** Meridian Pay's master key is generated in a January ceremony, activated under dual control, rotated in July (v2 Active, v1 Deactivated), suspended in October over a suspicious unwrap, cleared back to Active, and destroyed years later when its last backup passes retention — every step reconstructible from logs.

## 11. Standards you will hear

**In one line:** FIPS 140-3 grades how well a module protects keys, SP 800-57 governs key management, PKCS#11 and KMIP are how applications request cryptographic services, PCI rules govern payment keys, and FIPS 203/204/205 prepare for quantum computers.

**FIPS 140-3**, *Security Requirements for Cryptographic Modules*, adopts ISO/IEC 19790 with NIST modifications. It grades a module — software library to rack-mounted HSM — across eleven requirement areas (interfaces, roles/authentication, physical security, sensitive-parameter management, self-tests, and others); the overall level (1–4) equals the lowest area rating. Validation runs through the Cryptographic Module Validation Program (CMVP); the certificate record — not a datasheet — states what was validated, at what level, in which configuration.

| Level | Plain English | Typical module |
|---|---|---|
| 1 | At least one approved algorithm; no physical protection required | Software libraries |
| 2 | Tamper *evidence* (seals, coatings, locks) + role-based authentication | Modules where after-the-fact detection suffices |
| 3 | Tamper *detection and response* (zeroization on enclosure opening) + *identity-based* authentication + protected plaintext-key entry + environmental failure protection/testing | HSMs guarding high-value keys |
| 4 | Complete envelope vs penetration from any direction + mandatory environmental-attack protection | Modules in hostile locations |

The jump that matters is Level 2 → 3: evidence becomes response, "acting as officer" becomes "this named officer" — making M-of-N quorum module-enforceable. Level 3 is the common HSM target. FIPS 140-2 certificates moved to the historical list on 2026-09-21 **(verify current)**. Always check certificate number, validated firmware, and approved-mode conditions.

> **Interview angle:** "What does FIPS 140-3 Level 3 mean?" — An accredited lab validated the module, in a specific configuration, at Level 3 in every area: tamper response with zeroization, identity-based operator authentication, protected plaintext-key entry. It describes the module, not the surrounding system — verify it on the CMVP certificate, not the brochure.

**Common Criteria** (ISO/IEC 15408, EAL1–EAL7) can evaluate a broader product — management, audit, access control — where FIPS 140-3 focuses on the module. Both marks appear on datasheets; they answer different questions.

**PCI DSS / PCI PIN.** PCI DSS requires strong cryptography with formal key management for cardholder data, including split knowledge and dual control. PCI PIN governs PIN processing, key-block protection (TR-31), and ceremonies — Meridian Pay's card-issuing team lives under these rules (guide 03).

**PKCS#11** (OASIS) is the API through which applications use tokens and HSMs: open a session to a slot, authenticate, reference keys by handle, request mechanisms. It is the lingua franca of HSM integration (guide 01 §3). **KMIP** (OASIS) is the protocol by which systems request central key lifecycle operations — create, get, locate, activate, revoke, destroy — from a key manager over mutually authenticated TLS. PKCS#11 is "use this key in hardware"; KMIP is "manage keys for me centrally" (guide 02 compares them).

**Post-quantum cryptography.** Shor's algorithm on a large quantum computer would break RSA/ECC. NIST standardised replacements in August 2024: **FIPS 203** (ML-KEM), **FIPS 204** (ML-DSA), **FIPS 205** (SLH-DSA). Today this means *crypto-agility*: inventory RSA/ECC, prefer hybrid establishment, choose PQC-ready products — data encrypted now may be harvested for later decryption. Product PQC support is always **(verify current)**.

> **SOC angle:** treat the key inventory — every key, type, state, owner, cryptoperiod, location — as a crown-jewel asset register; without it, a key-compromise incident cannot be scoped.

## 12. Where Thales fits

Everything above is vendor-neutral. Thales enters where keys need a protected home and central governance. Its **Luna HSM** family provides tamper-resistant hardware that generates, holds, and uses keys without exposing them — [guide 01](01-hsm-fundamentals.md). Its **CipherTrust Manager** provides the central control plane — policy, lifecycle, inventory, audit across databases, files, applications, and clouds — anchoring its root of trust in hardware. The following guides take Meridian Pay from these concepts to a working design: HSMs, then the key manager, then use cases, implementation, and troubleshooting.

## Key takeaways

- Four goals — confidentiality, integrity, authenticity, non-repudiation — each provided by specific primitives. Name the goal before choosing the primitive.
- Kerckhoffs's principle: algorithms are public; security lives in keys and correct use. Key management, not algorithm choice, is where systems fail.
- AES-GCM moves bulk data; RSA/ECC establish and protect symmetric keys; hybrid encryption combines both. In TLS 1.3 the long-term private key only signs.
- Hashing is not encryption. SHA-2/SHA-3 fingerprint data and identify files for IOC matching; MD5/SHA-1 are retired; passwords need salts and slow KDFs.
- HMAC authenticates to key holders; signatures authenticate to anyone and support non-repudiation with proper custody. PKI (X.509, RFC 5280) binds keys to identities; the root key is the crown jewel.
- Envelope encryption (DEK → KEK → root) makes rotation cheap and compromise bounded. The SP 800-57 lifecycle turns key handling into auditable, monitorable events.
- FIPS 140-3 Level 3 = tamper response with zeroization + identity-based authentication, verified on the CMVP certificate. PKCS#11 uses HSM keys; KMIP requests central key management; FIPS 203/204/205 are the PQC successors.

## Things that change

- **FIPS 140-2 → 140-3.** 140-2 certificates moved to the CMVP historical list on 2026-09-21. Re-check CMVP status and successor dates before citing validation status **(verify current)**.
- **Algorithm approvals.** NIST revises approved algorithms, key sizes, and transition timelines (see the current SP 800-131A revision) when you set key sizes and cryptoperiods **(verify current)**.
- **PQC adoption.** FIPS 203/204/205 are final; product support, hybrid TLS, and CMVP validation of PQC modules move quickly. Treat specific product claims as **(verify current)**.
- **Public PKI practice.** RFC 8446 and RFC 5280 are stable, but CA/Browser Forum requirements (certificate lifetimes, revocation) change on their own schedule **(verify current)**.
- **PCI versions.** PCI DSS and PCI PIN revise on multi-year cycles; confirm the version in force for your assessment **(verify current)**.

## Interview angles

**Q1. "Explain encryption vs hashing vs signing to a manager."** Encryption hides content, reversible with the key (confidentiality). Hashing fingerprints content, one-way (integrity, IOC matching). Signing proves who endorsed exact content (authenticity, non-repudiation). Give one example each: AES-GCM on the database, SHA-256 on the backup, a code signature on the mobile app.

**Q2. "Why did TLS 1.3 drop RSA key transport?"** It encrypted the session secret under the long-term key, so later key compromise decrypted recorded sessions. TLS 1.3 uses ephemeral ECDHE: session keys derive from discarded per-session shares (forward secrecy); the long-term key only signs the handshake.

**Q3. "What is envelope encryption, and why not one master key for everything?"** Data sits under per-object DEKs, DEKs wrap under KEKs, KEKs under a hardware root. Upper-tier rotation re-wraps small keys instead of re-encrypting terabytes, and one DEK's compromise exposes one object. One master key makes rotation impractical and compromise total.

**Q4. "A backup tape is stolen; backups are AES-256 encrypted. Safe?"** Only if keys are not on the tape or derivable from what was stolen. Ask where DEKs live (wrapped under which KEK, held where), who may unwrap, whether unwrap is audited, and whether the KEK ever touched the backup host. The algorithm name answers none of these.

## Further reading

Official sources only:

- NIST FIPS 197, *Advanced Encryption Standard (AES)* — https://csrc.nist.gov/pubs/fips/197/final
- NIST FIPS 180-4, *Secure Hash Standard* — https://csrc.nist.gov/pubs/fips/180-4/upd1/final
- NIST FIPS 202, *SHA-3 Standard* — https://csrc.nist.gov/pubs/fips/202/final
- NIST FIPS 186-5, *Digital Signature Standard* — https://csrc.nist.gov/pubs/fips/186-5/final
- NIST FIPS 198-1, *HMAC* — https://csrc.nist.gov/pubs/fips/198-1/final
- NIST FIPS 140-3, *Security Requirements for Cryptographic Modules* — https://csrc.nist.gov/pubs/fips/140-3/final
- NIST SP 800-57 Part 1 Rev. 5, *Recommendation for Key Management* — https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- NIST SP 800-90A Rev. 1, *Random Number Generation Using DRBGs* — https://csrc.nist.gov/pubs/sp/800/90/a/r1/final
- NIST SP 800-131A Rev. 2, *Transitioning Cryptographic Algorithms and Key Lengths* — https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
- NIST FIPS 203/204/205 (ML-KEM/ML-DSA/SLH-DSA) — https://csrc.nist.gov/pubs/fips/203/final · https://csrc.nist.gov/pubs/fips/204/final · https://csrc.nist.gov/pubs/fips/205/final
- NIST CMVP validated modules — https://csrc.nist.gov/projects/cryptographic-module-validation-program
- IETF RFC 8446, *TLS 1.3* — https://www.rfc-editor.org/rfc/rfc8446
- IETF RFC 5280, *X.509 PKI Certificate and CRL Profile* — https://www.rfc-editor.org/rfc/rfc5280
- IETF RFC 6960, *OCSP* — https://www.rfc-editor.org/rfc/rfc6960
- IETF RFC 3394, *AES Key Wrap* — https://www.rfc-editor.org/rfc/rfc3394
- OASIS PKCS #11 — https://www.oasis-open.org/standards/#pkcs11
- OASIS KMIP — https://www.oasis-open.org/standards/#kmipv2.1
- PCI Security Standards Council document library — https://www.pcisecuritystandards.org/document_library/
