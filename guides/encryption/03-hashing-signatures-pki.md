# Hashing, Signatures and PKI

> Part of the SOC & SIEM Fundamentals series, in the Encryption section. Hashing is not encryption, signatures are not encryption, and certificates are how strangers' keys become trustworthy. This guide separates the three, covers SHA-256/HMAC and password hashing (bcrypt/Argon2), and walks the certificate chain of trust. Next: [TLS 1.3 and Key Management](04-tls-and-key-management.md).
>
> **Last verified: 2026-12.** Standards cited inline — FIPS 180-4 (SHA-2), FIPS 202 (SHA-3), RFC 2104 (HMAC), RFC 9106 (Argon2), RFC 5280 (X.509), SP 800-63B (password storage). Anything tagged **(verify current)** is a moving detail to re-check against the issuing body's current publication.

**In one line:** hashes fingerprint, MACs authenticate between key-holders, signatures authenticate to anyone, and PKI binds the verification keys to identities — confusing any two of these breaks designs and investigations alike.

## What you'll learn

- Hash vs encryption vs MAC vs signature: keys, reversibility, and guarantees side by side.
- SHA-256 properties (preimage, second-preimage, collision) and HMAC construction.
- Password hashing done right: salt + slow memory-hard KDF (Argon2id/bcrypt), and why fast hashes fail.
- Digital signatures step by step, and what non-repudiation actually requires beyond mathematics.
- The X.509 chain of trust: root → intermediate → leaf, validation, revocation, and transparency.

## 1. Hashing is not encryption

**In one line:** a hash is a one-way fingerprint with no key and no decryption; encryption is keyed and reversible — using one where the other belongs is the most common cryptography error in breach reports.

| Property | Hash (SHA-256) | Encryption (AES-GCM) | MAC (HMAC) | Signature (Ed25519) |
|---|---|---|---|---|
| Key | None | Shared secret | Shared secret | Private signs / public verifies |
| Reversible | No (one-way) | Yes, with key | No | No (verify only) |
| Confidentiality | No | Yes | No | No |
| Integrity | Vs trusted digest only | Yes (AEAD tag) | Yes | Yes |
| Authenticity | No | Between key-holders (AEAD) | Between key-holders | To anyone with public key |
| Typical use | Fingerprints, commitments | Data protection | API/webhook auth | Code signing, TLS, documents |

**The three hash security properties** (know which one your use needs):

- **Preimage resistance:** given digest d, cannot find any m with H(m)=d. (Protects: hash-as-commitment.)
- **Second-preimage resistance:** given m1, cannot find m2≠m1 with H(m2)=H(m1). (Protects: integrity vs a trusted digest.)
- **Collision resistance:** cannot find *any* pair m1≠m2 with equal digests. (Protects: signatures — attacker controls both files.) Collisions are the easiest to find (birthday bound: ~2^(n/2) work for n-bit hashes) and the property MD5/SHA-1 lost (§6).

> **Common misconception:** "Passwords are encrypted with SHA-256." — If they were encrypted, the server could decrypt them (and so could an attacker with the key). Passwords must be *hashed* with a slow KDF (§3) so verification works without reversibility. A breach report saying "encrypted passwords" demands the follow-up: reversible? with what key, held where?

## 2. SHA-256 and HMAC

**In one line:** SHA-256 (FIPS 180-4) is the default fingerprint; HMAC turns a hash into a keyed authenticator — and naive `H(key‖message)` constructions are not HMAC.

SHA-256 outputs 256 bits; classical collision resistance ~2^128 (birthday), preimage ~2^256. SHA-384/SHA-512 serve higher-margin uses; SHA-3 (FIPS 202, Keccak sponge) is the structurally independent alternative — valuable diversity if SHA-2 ever weakens. Length-extension: SHA-256's Merkle–Damgård structure lets `H(key‖msg)` be extended without the key — which is why keyed hashing uses HMAC's nested construction (RFC 2104):

```
HMAC(K, m) = H( (K' ⊕ opad) ‖ H( (K' ⊕ ipad) ‖ m ) )     ipad=0x36…, opad=0x5c…
```

**Worked example — Meridian Pay webhook authentication:** the bank signs each settlement webhook with HMAC-SHA-256 over `timestamp ‖ body` using a per-merchant secret. Meridian verifies: recompute HMAC, compare in **constant time**, reject timestamps older than 5 minutes (replay window). Three SOC-relevant details: constant-time comparison prevents byte-by-byte timing forgery; the timestamp inside the MAC prevents replay of captured webhooks; the secret lives in the KMS, rotated per guide 04. HMAC proves the sender held the secret — it does not prove *which* holder, and gives no non-repudiation (either side could have produced it). That distinction is §4.

**Hash uses in SOC work:** file fingerprints (malware/sample identity), integrity baselines (compare vs trusted digest), deduplication, hash-chained logs (each record hashes its predecessor — tamper-evident audit trails), and KDF/HKDF internals. In every case ask: *where did the trusted digest come from?* A hash beside the file it "protects," from the same untrusted source, proves nothing.

## 3. Password hashing: salt + slow + memory-hard

**In one line:** password storage needs a unique salt and a deliberately expensive KDF (Argon2id preferred, bcrypt/scrypt acceptable) — fast hashes let attackers test billions of guesses per second after a leak.

**Why fast hashes fail:** SHA-256 computes ~10^9+ hashes/second on GPUs. A leaked unsalted SHA-256 password database falls to dictionary+rules attacks in hours. Salting (unique random 16+ bytes per password) kills precomputation (rainbow tables) and cross-user amortization, but a fast salted hash still allows billions of guesses *per user*. The fix is cost: make each guess expensive in time *and memory*.

| KDF | Design | Guidance (SP 800-63B-4 / RFC 9106) |
|---|---|---|
| Argon2id (RFC 9106) | Memory-hard, tunable time/memory/parallelism | Preferred. E.g., m=64 MiB, t=3, p=4 (~0.5–1 s) — tune to ~0.25–1 s per verify |
| bcrypt | Blowfish-based, cost factor | Acceptable; cost ≥12; 72-byte input limit — pre-hash long passwords carefully |
| scrypt | Memory-hard (ROMix) | Acceptable alternative |
| PBKDF2 | Iterated HMAC | FIPS-constrained fallback; ≥600k iterations (SHA-256) — weakest vs GPUs |

**Worked contrast:** Meridian Pay stores `Argon2id(password, salt=16B random, m=64MiB, t=3)`. Verification costs ~0.7 s and 64 MiB — invisible at login, ruinous at cracking scale (a GPU rig testing 10^10 SHA-256/s manages only ~10^3–10^4 Argon2id/s with memory limits). Pepper (a server-side secret added before hashing, HSM-held) adds a second barrier if the database alone leaks. Cross-link: Authentication guide 01 covers the login-side attacks (stuffing/spraying) that KDF cost blunts.

> **Interview angle:** "SHA-256 with a salt — secure password storage?" — No. Salt stops precomputation; only slowness+memory stops per-user guessing economics. Salt + fast hash is the LinkedIn-2012 lesson repeated.

## 4. Digital signatures: integrity + authenticity + evidence

**In one line:** a signature is a private-key operation over a hash of the message that anyone can verify with the public key — proving integrity and key-holder origin, with non-repudiation only as strong as key custody.

```
Sign:    sig = Sign(private_key, Hash(message))        (Ed25519 hashes internally)
Verify:  Verify(public_key, message, sig) → true/false
```

**Worked example — Meridian Pay code-signs its mobile app:** the release pipeline hashes the app bundle (SHA-256), signs with an Ed25519 key in an HSM (guide 04), and publishes bundle + signature + certificate. App stores and devices verify: hash matches, signature verifies under the certified public key, certificate chains to a trusted root and is unexpired/unrevoked. Alter one byte of the bundle and verification fails. This is the control Flame defeated by forging the *certificate* (§6) — the signature mathematics held; the trust binding broke.

**What signatures do not prove:** that the named human intended this message (keys get stolen, malware signs), that the key was uncompromised at signing time (needs timestamping + revocation evidence), or confidentiality (signatures hide nothing — sign-then-encrypt or encrypt-then-sign per protocol design; TLS signs the handshake transcript, then AEAD-encrypts data). **Non-repudiation** is a system property: HSM custody + audit logs + trusted timestamps + PKI policy — never mathematics alone.

## 5. Certificates and the chain of trust

**In one line:** an X.509 certificate is a CA's signature binding a public key to an identity (names, validity, usages); validation walks leaf → intermediate(s) → trusted root, checking every signature, date, name, and revocation status.

```
Root CA (self-signed, offline, in trust store)
  └─ Intermediate CA (online issuing, path-length constrained)
       └─ Leaf: www.meridianpay.example  SAN=DNS:www.meridianpay.example
                 KeyUsage=digitalSignature, EKU=serverAuth, validity ≤398 days (web PKI)
```

**Validation checklist (what browsers/TLS stacks do — guide 04 §1):**

1. Build chain to a root in the local trust store; verify each signature (SHA-256+; SHA-1 signatures rejected since 2017).
2. Check validity period, BasicConstraints/path length, KeyUsage/EKU for the intended purpose.
3. Match identity: SAN dNSName vs requested hostname (CN ignored in modern validation).
4. Check revocation: OCSP (stapled preferred) / CRL; web PKI increasingly relies on short lifetimes + transparency.
5. Check Certificate Transparency logs (SCTs) — public append-only logs that make mis-issuance detectable.

**Failure modes SOC analysts meet:** expired certs (availability incidents), private-key compromise (revoke + reissue; hunt for MITM in window), rogue/mis-issued certs (CT monitoring catches), internal PKI template abuse (Authentication guide 02/06: AD CS ESC1–ESC8), and pinning breakage. **Certificate ≠ key:** the certificate is public and copyable; security lives in the private key's custody. "Certificate leaked" is usually harmless; "private key leaked" is an incident.

> **Common misconception:** "Self-signed = insecure." — A self-signed cert with the fingerprint verified out-of-band (pinning, internal trust store) can be perfectly sound; an unvalidated CA-issued cert accepted blindly is not. Trust comes from validation against an anchor you chose.

## 6. Chain links: MD5 → Flame; SHA-1 → SHAttered → SHA-256

**Link 1 — MD5.** **Weakness:** collision resistance collapsed (Wang et al. 2004: collisions in hours, later seconds; RFC 6151 documents the break). **Attacks:** 2008 rogue CA (Stevens et al.: MD5 chosen-prefix collision + ~200 PlayStation 3s → a browser-trusted intermediate CA certificate); **Flame (2012):** espionage malware used a previously unknown MD5 chosen-prefix collision to forge a Microsoft code-signing certificate (via Terminal Server Licensing Service), signing fake Windows Update packages delivered by WPAD MITM. Microsoft revoked the intermediate chain (Security Advisory 2718704). **Successor:** SHA-256 signatures; MD5 prohibited in certificates. **Residual:** MD5 persists in file-fingerprinting and legacy protocols — collision-vulnerable uses (signatures, certs, integrity-vs-attacker) must be hunted down; fingerprint-only uses are untidy, not fatal.

**Link 2 — SHA-1.** **Weakness:** theoretical collision attacks from 2005 (~2^63 work vs 2^80 birthday bound). **Attack:** **SHAttered (23 Feb 2017, CWI Amsterdam + Google):** first practical SHA-1 collision — two different PDFs, one digest, at ~2^63.1 compressions (~6,500 CPU-years + ~100 GPU-years, >100,000× faster than brute force). 2020 chosen-prefix follow-up (Leurent & Peyrin, ~$45k GPU time) forged PGP key certifications (CVE-2019-14855). Browsers removed SHA-1 certificate trust in 2017. **Successor:** SHA-256 (SHA-2 family) / SHA-3. **Residual:** SHA-1 second-preimage resistance still holds (no practical preimage attack) — Git's SHA-1 object IDs are migrating to SHA-256 for collision hygiene, not emergency; HMAC-SHA-1 remains acceptable in legacy contexts but new designs use SHA-256.

**The chain lesson:** both hashes died by *collision*, and both weaponisations targeted *signatures/certificates* — exactly the use where the attacker controls both inputs. Hash selection must start from "which property, against whom?" (§1), not "which hash is famous?"

## Things that change

- CA/Browser Forum baseline requirements (validity periods, automation, revocation timelines) — **(verify current)**.
- NIST SP 800-63B-4 password/KDF guidance and FIPS 140-3 validated-module lists — **(verify current)**.
- PQC signature migration for certificates (ML-DSA in X.509, IETF drafts) — **(verify current)**.

## Interview angles

- "Hash vs MAC vs signature?" — No key / shared key / key pair; fingerprint / symmetric authenticity / public verifiability + non-repudiation evidence.
- "Collision vs preimage — which broke MD5/SHA-1?" — Collisions (attacker controls both inputs); preimage resistance of both remains practically intact, which is why legacy HMAC-SHA-1 didn't instantly fall.
- "Walk a certificate validation." — Chain to trusted root, signatures, dates, SAN hostname, EKU, revocation (OCSP stapling), CT SCTs — any failure aborts.

## Key takeaways

- Hashes fingerprint (no key, one-way); encryption hides (keyed, reversible); MACs authenticate symmetrically; signatures authenticate publicly. Name the property you need before choosing.
- SHA-256 is the default; HMAC (never `H(key‖msg)`) for keyed authentication, constant-time compare, replay windows.
- Passwords: unique salt + Argon2id/bcrypt at ~0.25–1 s per verify. Fast hashes are fingerprints, not password stores.
- Signatures prove key-holder origin + integrity; non-repudiation needs custody, timestamps, and audit — systems, not just maths.
- MD5 (Flame 2012) and SHA-1 (SHAttered 2017) died by collision against signatures — SHA-256 is the successor; hunt residual collision-vulnerable uses.

## Deep dive: Merkle trees, transparency, and signature verification discipline

**In one line:** hash trees let one trusted digest vouch for millions of records — the structure behind Certificate Transparency, software-update systems, and tamper-evident logs the SOC relies on.

**Merkle trees:** hash leaves pairwise up to a single root; inclusion proofs verify any leaf with O(log n) hashes. CT logs (RFC 9162) are append-only Merkle trees of certificates: monitors verify consistency (log only grows) and watch for mis-issuance for their domains. The same structure secures binary-transparency and firmware-update metadata (TUF). SOC use: CT monitoring is a detection (guide 06 §2); Merkle-root anchoring (periodic signed roots in WORM storage) makes log tampering evident.

**Signature verification discipline — the failures are procedural:** verify *before* use (never parse-then-verify complex formats — parser differentials caused signature-bypass CVEs across XML/SAML/JWT ecosystems); verify the exact bytes signed (canonicalisation attacks); check algorithm allowlists (JWT `alg=none`/confusion class); check key usage, validity, and revocation at signing time (timestamping separates "signed while valid" from "verified after expiry"). Worked rule for code signing: signature valid + cert chain valid + timestamp within validity + hash matches artifact + transparency/log evidence where available — all five, or reject.

**Hash agility:** store hash algorithm IDs with digests (`sha256:…`); dual-hash during transitions (Git's SHA-1→SHA-256 migration is the public worked example). Collision-broken hashes may remain for non-adversarial fingerprinting only with documented risk acceptance — signatures and integrity-vs-attacker uses migrate immediately.
