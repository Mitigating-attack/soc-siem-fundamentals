# Asymmetric Encryption and Hybrid Systems

> Part of the SOC & SIEM Fundamentals series, in the Encryption section. Public-key cryptography solves the two problems symmetric crypto cannot: agreeing a secret with a stranger, and proving who sent something. This guide covers RSA (and its padding history), elliptic-curve systems (ECDH/ECDSA/Ed25519), hybrid encryption, and forward secrecy. Next: [Hashing, Signatures and PKI](03-hashing-signatures-pki.md).
>
> **Last verified: 2026-12.** Standards cited inline — RFC 8017 (PKCS #1), FIPS 186-5 (ECDSA), RFC 7748 (X25519), RFC 8032 (Ed25519), SP 800-56A (key agreement). Anything tagged **(verify current)** is a moving detail to re-check against the issuing body's current publication.

**In one line:** asymmetric crypto is slow and small-capacity by design — it exists to agree keys and prove identity, while symmetric AEAD (guide 01) does the bulk work; hybrid encryption is the combination, and forward secrecy is what makes recordings safe.

## What you'll learn

- RSA encryption vs RSA signatures, PKCS#1 v1.5 vs OAEP/PSS, and why padding is a security boundary.
- ECC: ECDH for agreement, ECDSA/Ed25519 for signatures, X25519 in TLS — and why 256-bit ECC ≈ 3072-bit RSA strength.
- Hybrid encryption end to end: KEM/DEM structure, one Meridian Pay message wrapped and sealed.
- Forward secrecy: ephemeral vs static key exchange, and the harvest-now-decrypt-later consequence.
- Key sizes, performance, and algorithm selection for 2026 deployments.

## 1. RSA: one key pair, two operations, one padding trap

**In one line:** RSA encrypts with the public key and decrypts with the private key (or signs with private, verifies with public) — but raw RSA is malleable, so padding (OAEP for encryption, PSS for signatures) is mandatory.

RSA security rests on factoring: given n = p·q, recovering p and q from n is hard at 2048+ bits. Encryption computes c = m^e mod n; decryption m = c^d mod n. Raw ("textbook") RSA is deterministic (same m → same c: guessable plaintexts leak) and malleable (multiplying c multiplies m) — hence padding:

| Scheme | Use | Status |
|---|---|---|
| PKCS#1 v1.5 encryption | Legacy key transport | **Broken in practice** — Bleichenbacher oracle (§6); TLS 1.3 removed RSA key transport |
| RSA-OAEP (RFC 8017) | Encryption / key wrapping | Current RSA encryption standard; use SHA-256+ |
| PKCS#1 v1.5 signatures | Legacy signatures | Still acceptable for signatures (different attack surface); prefer PSS |
| RSA-PSS (RFC 8017) | Signatures | Preferred RSA signature scheme (TLS 1.3 uses PSS) |

**Capacity:** RSA-2048 with OAEP-SHA256 encrypts at most ~190 bytes per operation. Nobody encrypts files with RSA; they encrypt a 256-bit symmetric key (hybrid, §3) or sign a hash (§03). Performance: RSA private-key operations are ~100–1000× slower than AES block operations — another reason RSA never touches bulk data.

> **Common misconception:** "We encrypt with the private key and decrypt with the public key — that's signing." — Signing is not "encryption with the private key": modern signatures (PSS, ECDSA, Ed25519) hash-then-sign with scheme-specific structure; textbook-RSA intuition misleads. Teach: encrypt→public, decrypt→private; sign→private, verify→public.

## 2. Elliptic curves: smaller keys, same strength

**In one line:** ECC gets RSA-3072-class security from 256-bit keys because the elliptic-curve discrete-log problem is harder per bit — ECDH agrees secrets, ECDSA/Ed25519 sign.

| System | Job | Where you meet it |
|---|---|---|
| X25519 (RFC 7748) | ECDH key agreement | TLS 1.3 default group; WireGuard; Signal |
| ECDH (NIST P-256/P-384) | Key agreement | TLS, IPsec, smart cards |
| ECDSA (FIPS 186-5) | Signatures | TLS certificates, code signing |
| Ed25519 (RFC 8032) | Signatures (EdDSA) | SSH, Signal identity keys, software signing |
| X448 / P-384 | Higher-margin agreement | Regulated/high-assurance deployments |

**Strength equivalence (NIST SP 800-57):** 128-bit security ≈ AES-128 ≈ ECC-256 ≈ RSA-3072. Smaller keys mean smaller certificates, faster handshakes, and feasible smart-card/IoT use — why TLS and messaging migrated to ECC.

**ECDH in one picture:** Alice and Bob each pick a private scalar, publish scalar×G (a curve point), and multiply the other's public point by their own private scalar. Both arrive at the same shared point; an eavesdropper sees only the public points and cannot derive the shared secret (elliptic-curve Diffie–Hellman problem).

```
Alice: a (private), A = a·G ──────► Bob
Bob:   b (private), B = b·G ──────► Alice
Shared: a·B = b·A = ab·G  → HKDF → session keys   (never transmitted)
```

**ECDSA's nonce trap:** ECDSA signing needs a fresh secret k per signature; k reuse (or biased k) leaks the private key algebraically — the 2010 PlayStation 3 signing-key recovery used a constant k. Ed25519 derives k deterministically from key + message (RFC 8032), removing the RNG dependency — a design lesson repeated in guide 04 §6: *deterministic where possible, CSPRNG where necessary*.

## 3. Hybrid encryption: asymmetric introduces, symmetric works

**In one line:** hybrid encryption = KEM (asymmetric: establish a random symmetric key) + DEM (symmetric AEAD: encrypt the data) — every real system (TLS, PGP, Signal, file encryption) is this shape.

```
Sender                                          Recipient
──────                                          ─────────
1. Generate random DEK (256-bit, CSPRNG)
2. KEM: encapsulate DEK to recipient pubkey ──► 3. Decapsulate with private key
   (RSA-OAEP wrap, or ECDH+HKDF)                    → same DEK
4. DEM: AES-256-GCM(DEK, nonce, data, AAD) ───► 5. Verify tag → decrypt
6. Send: wrapped-DEK ‖ nonce ‖ ciphertext ‖ tag
```

**Worked example — Meridian Pay seals a settlement file to its bank:** the app generates a fresh 256-bit DEK, encrypts the 40 MB settlement file with AES-256-GCM (random 96-bit nonce, AAD = `settlement/2026-12-09/batch-7`), wraps the DEK with the bank's RSA-3072 public key using OAEP-SHA256, and signs the package hash with Meridian's Ed25519 key. The bank unwraps the DEK with its private key (HSM-held), verifies the GCM tag, then verifies the signature. Confidentiality (GCM+OAEP), integrity (tag+signature), authenticity (signature), non-repudiation evidence (signature + key custody logs). RSA touched 32 bytes; AES touched 40 MB. That division of labour is hybrid encryption.

**KEM/DEM discipline:** fresh DEK per message/file (limits nonce-reuse blast radius and enables per-object revocation); AAD binds context; wrapped-DEK and ciphertext travel together; private keys never leave HSM/KMS boundaries (guide 04 §4).

## 4. Forward secrecy: recordings must stay useless

**In one line:** with ephemeral key agreement (ECDHE), each session's keys die with the session — stealing the server's long-term key later decrypts nothing recorded earlier.

**Static RSA key transport** (TLS ≤1.2 option): the client encrypts the session secret to the server's long-term RSA key. Record the traffic, steal the key years later, decrypt everything. **Ephemeral (EC)DHE:** fresh key pairs per session; the long-term key only *signs* the ephemeral public values. Later compromise enables future impersonation, not past decryption. TLS 1.3 mandates ephemeral agreement — static RSA transport was removed precisely for this property (and the Bleichenbacher surface, §6).

**SOC consequence:** incident scoping changes. "TLS private key exposed" + forward secrecy + no endpoint compromise = recorded traffic stays protected; rotate the cert/key, hunt for active MITM during the exposure window. Without forward secrecy, assume recorded sessions in scope. Forward secrecy does **not** protect against live endpoint compromise, coerced key disclosure during sessions, or quantum adversaries recording today for tomorrow (harvest-now-decrypt-later, guide 05 §5 — the reason hybrid ML-KEM key exchange is deploying now).

## 5. Sizes, performance, and selection

**In one line:** for 2026: X25519 + Ed25519/ECDSA-P256 + AES-256-GCM/ChaCha20-Poly1305 covers most systems; RSA-3072+ where RSA is required; plan ML-KEM hybridisation for long-lived confidentiality.

| Choice | Security | Public key / signature size | Notes |
|---|---|---|---|
| RSA-2048 | ~112-bit | 256 B key / 256 B sig | Minimum legacy; migrate |
| RSA-3072 | ~128-bit | 384 B / 384 B | RSA floor for new systems |
| P-256 ECDSA/ECDH | ~128-bit | 65 B point / ~64–72 B sig | Ubiquitous (TLS, cards) |
| X25519 + Ed25519 | ~128-bit | 32 B / 64 B | Fast, misuse-resistant design |
| ML-KEM-768 (FIPS 203) | Category 3 | 1,184 B key / 1,088 B ciphertext | Post-quantum KEM (guide 05 §5) |
| ML-DSA-65 (FIPS 204) | Category 3 | 1,952 B key / 3,309 B sig | Post-quantum signatures |

**Selection rules:** prefer ECDHE+AEAD in TLS (guide 04); Ed25519 for new signature systems where ecosystem allows, ECDSA-P256/P384 where it doesn't; RSA only for compatibility (OAEP/PSS, ≥3072); never invent combinations — use vetted suites (TLS 1.3 suites, Noise patterns, HPKE RFC 9180 for application hybrid encryption).

> **Interview angle:** "ECC-256 vs RSA-3072 — why prefer ECC?" — Equal classical strength, ~10× smaller keys/signatures, faster operations; RSA remains for compatibility. Both fall to Shor's algorithm on a cryptographically relevant quantum computer — hence ML-KEM/ML-DSA migration (guide 05 §5).

## 6. Chain links: Bleichenbacher → ROBOT → OAEP/ECDHE; static → ephemeral

**Link 1 — RSA PKCS#1 v1.5 encryption.** **Weakness:** v1.5 padding structure (00 02 … 00) plus distinguishable decryption errors gives an adaptive chosen-ciphertext oracle: multiply a ciphertext by s^e, ask "is the padding valid?", and binary-search the plaintext. **Attack:** Bleichenbacher (1998) broke SSL RSA key exchange this way. TLS added countermeasures (uniform errors, random substitute secrets) — complicated, fragile, repeatedly mis-implemented. **Return:** ROBOT (Böck, Somorovsky, Young; Dec 2017) found oracle variants across ≥7 vendors; **27 of the top-100 domains** (incl. Facebook, PayPal) exposed RSA decryption/signing oracles (e.g., F5 CVE-2017-6168; Citrix CVE-2017-17382); researchers signed a test message with Facebook's private key as proof. **Successor:** RSA-OAEP for RSA encryption; ECDHE for TLS key exchange; TLS 1.3 deletes RSA key transport entirely. **Residual:** OAEP must be implemented constant-time with uniform errors; any v1.5 decryption oracle anywhere (XML Encryption, S/MIME, PKCS#11) revives the class — inventory and remove.

**Link 2 — Static key transport → ephemeral agreement.** **Weakness:** one long-term key decrypts every recorded session. **Attack:** passive recording + later key theft (or compelled disclosure) = retroactive decryption; DROWN (CVE-2016-0800, 2016) showed even an SSLv2 oracle on the same key could decrypt TLS sessions. **Successor:** ephemeral (EC)DHE with forward secrecy; TLS 1.3 mandates it. **Residual:** forward secrecy protects recordings, not live endpoints — and quantum recording attacks motivate hybrid X25519+ML-KEM-768 today (guide 05 §5).

**Link 3 — ECDSA nonce fragility (design lesson).** **Weakness:** per-signature secret k must be uniform and unique. **Attack:** constant k → private-key recovery (PlayStation 3, 2010); biased k → lattice recovery (multiple incidents). **Successor:** deterministic k (RFC 6979) and Ed25519's built-in deterministic derivation. **Residual:** fault-injection and side-channel variants persist — constant-time, vetted libraries only.

## Things that change

- NIST deprecation timelines for 112-bit security (RSA-2048) and PQC transition (IR 8547) — **(verify current)**.
- HPKE (RFC 9180) PQ hybrid drafts and TLS group registrations (X25519MLKEM768) — **(verify current)** with IETF.

## Interview angles

- "Explain hybrid encryption in 30 seconds." — Random symmetric key encrypts data (AEAD); asymmetric wraps that key to the recipient; signature proves sender. RSA touches bytes, AES touches megabytes.
- "Forward secrecy: what exactly survives a key theft?" — Past recorded sessions stay secret (ephemeral keys destroyed); future sessions can be impersonated until rotation/revocation.
- "Why did TLS 1.3 remove RSA key exchange?" — No forward secrecy + Bleichenbacher oracle surface (ROBOT proved countermeasures fail in practice).

## Key takeaways

- RSA without OAEP/PSS is broken by design (malleable, deterministic); v1.5 encryption oracles returned as ROBOT in 2017 against 27/100 top domains.
- ECC-256 ≈ RSA-3072 strength at a fraction of the size; X25519/Ed25519 are the modern defaults.
- Hybrid = KEM + DEM: asymmetric establishes a fresh symmetric key; AEAD encrypts the data. Fresh DEK per object, AAD binds context.
- Forward secrecy (ephemeral ECDHE) makes recordings worthless after key theft; TLS 1.3 mandates it.
- Deterministic nonces where possible (Ed25519, RFC 6979), CSPRNG where necessary — randomness discipline is an asymmetric-crypto control too.

## Deep dive: Diffie–Hellman, HPKE, and key-compromise impersonation

**In one line:** Diffie–Hellman agreement is the engine under TLS/VPN/messaging key exchange — its security depends on group choice, public-value validation, and authenticating the exchange, or MITM and small-subgroup attacks follow.

**Finite-field DH vs ECDH:** classic DH (modular exponentiation) needs 2048+ bit groups and strict validation (safe primes, subgroup checks); Logjam (CVE-2015-4000) downgraded TLS to 512-bit export DH and precomputed against shared 1024-bit primes. ECDH (X25519/P-256) gives equal strength at small sizes; X25519 additionally accepts any 32-byte public value safely (cofactor handling by design), removing a validation footgun class. TLS 1.3 allows only named groups (no custom DH parameters) — another deleted legacy option.

**Authentication is not optional:** unauthenticated DH agrees a secret with *whoever is on the wire*. TLS authenticates via CertificateVerify signature over the transcript; WireGuard via static-key Noise handshake; Signal via identity keys + safety numbers/key transparency. Key-compromise impersonation (KCI) resistance asks: if Alice's long-term key leaks, can the attacker impersonate *Bob to Alice*? Well-designed AKE protocols (TLS 1.3, Noise) resist KCI; naive signed-DH variants may not. Review cue: any "DH + sign the public key" homebrew must prove transcript binding and KCI resistance — or use HPKE/TLS instead.

**HPKE (RFC 9180)** standardises hybrid public-key encryption for applications: KEM (DHKEM-X25519 or PQ hybrids) + KDF (HKDF) + AEAD (AES-GCM/ChaCha20-Poly1305) with context binding (`info`, AAD). It is the correct default for "encrypt to this public key" application needs (sealed configs, encrypted notifications, Oblivious HTTP) — replacing hand-rolled RSA-wrap+AES constructions and their oracle histories.
