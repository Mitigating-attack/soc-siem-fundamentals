# Encryption Foundations: Why We Encrypt

> Part of the SOC & SIEM Fundamentals series, in the Encryption section. This is the vendor-neutral foundations guide: what encryption protects, how the primitives fit together, why randomness decides everything, and one payment message traced from key exchange to database field. Next: [Symmetric Encryption: AES and ChaCha20](01-symmetric-aes-chacha.md).
>
> **Last verified: 2026-12.** Standards cited inline — NIST FIPS/SP, IETF RFCs. Anything tagged **(verify current)** is a transition date or moving detail to re-check against the issuing body's current publication. See [Things that change](#things-that-change).

**In one line:** encryption is how data stays readable only to key-holders while it crosses networks, disks, and databases full of people and machines that must not read it.

## What you'll learn

- The CIA triad in encryption terms: confidentiality, integrity, and the authenticity/availability neighbours encryption alone does not give you.
- Kerckhoffs's principle and the primitive map: symmetric, asymmetric, hash, MAC, signature — which gives which guarantee.
- Why randomness (entropy) is a security control, and what silent RNG failure looks like.
- One Meridian Pay message end to end: ECDHE key exchange → AES-GCM → signature → TLS record → envelope-encrypted database field, with the log each step leaves.

The running example is **Meridian Pay**, a fictional payments company (`meridianpay.example`): a customer web app at `www.meridianpay.example` (203.0.113.20), a payments API, a cardholder database, an internal PKI, and 400 staff. Priya, a payments operations analyst, is our example user; a customer's card payment is our example message.

## 1. Why encryption: the CIA framing

**In one line:** encryption primarily buys confidentiality; paired with authentication it also buys integrity and authenticity; it never buys availability.

| Goal | Question | Encryption's contribution | What encryption does NOT do |
|---|---|---|---|
| **Confidentiality** | Can only authorised parties read this? | Ciphertext is unreadable without the key (AES, ChaCha20) | Hide metadata: sizes, timing, endpoints still leak |
| **Integrity** | Has this been altered? | AEAD tags, MACs, signatures detect any change | Plain encryption (ECB/CBC alone) detects nothing reliably |
| **Authenticity** | Did this really come from the claimed sender? | Signatures + certificates bind keys to identities | Encryption to a public key proves nothing about the sender |
| **Availability** | Can authorised parties still use it? | Nothing — lost keys mean lost data | Ransomware proves encryption can *destroy* availability |

**Data lives in three states, and each needs a different control** (guide 05): *in transit* (TLS, VPN — protect the wire), *at rest* (disk/database/file encryption — protect the stolen disk or snapshot), *in use* (memory — the hard frontier: confidential computing, application-layer field encryption). A SOC analyst scoping a breach asks "which state, which keys, who held them?" before asking "was it encrypted?"

> **Common misconception:** "The database was encrypted, so the breach doesn't matter." — If the attacker reached the data through the application, the application decrypted it for them. At-rest encryption defeats stolen media and snapshots; it does not defeat compromised credentials or SQL injection. Always ask which layer decrypted, for whom.

**Threats encryption answers, in SOC language:** passive eavesdropping (sniffed credentials, card data), active man-in-the-middle (altered payment instructions), stolen media/snapshots/backups, curious insiders without key access, and bulk collection ("harvest now, decrypt later" — guide 05 §5). Threats it does not answer: compromised endpoints (malware reads plaintext before encryption), key theft, and legitimate-access abuse. Those become detections (guide 06).

## 2. Kerckhoffs's principle and the primitive map

**In one line:** the algorithm is public and peer-reviewed; the key is the only secret — so security lives in key generation, custody, and correct use.

Auguste Kerckhoffs stated the principle in 1883; every modern standard embodies it. AES (FIPS 197), SHA-2 (FIPS 180-4), TLS 1.3 (RFC 8446) are published for anyone to attack, and that scrutiny is why we trust them. A proprietary "secret algorithm" has had none. When a vendor says "military-grade encryption" without naming algorithm, mode, and key management, you have marketing, not cryptography.

**The primitive map** — five building blocks, combined by protocols:

| Primitive | Keys | Gives | Example | Guide |
|---|---|---|---|---|
| Symmetric encryption | One shared secret | Confidentiality (+ integrity if AEAD) | AES-GCM, ChaCha20-Poly1305 | 01 |
| Asymmetric encryption / agreement | Public/private pair | Key distribution, confidentiality to a key-holder | RSA-OAEP, ECDH | 02 |
| Hash function | None | Fingerprint: integrity check vs a trusted digest | SHA-256 | 03 |
| MAC | Shared secret | Integrity + authenticity between key-holders | HMAC-SHA-256 | 03 |
| Digital signature | Private signs, public verifies | Integrity + authenticity + non-repudiation evidence | ECDSA, Ed25519, ML-DSA | 03 |

```
                        ┌─ Symmetric AEAD ──── bulk confidentiality + integrity
Plaintext ──protect──►  ├─ Asymmetric ─────── key agreement / transport, signatures
                        ├─ Hash ───────────── fingerprint (one-way)
                        └─ MAC / Signature ── tamper evidence + sender proof
Protocols (TLS, Signal, IPsec) = choreography of the above + key management
```

**Security strength is measured in bits of work.** A 128-bit key resists ~2^128 operations classically — beyond any feasible brute force. DES fell because 56 bits (2^56) became searchable in 56 hours in 1998 (guide 01 §6). Key *length* is rarely the weak point today; mode misuse, nonce reuse, weak randomness, and key theft are. That sentence is the thesis of this whole section.

> **Interview angle:** "Is AES-256 twice as secure as AES-128?" — No: 2^256 vs 2^128 work, both infeasible classically; 256 buys margin for long-lived data and quantum-era (Grover) halving. Key management matters more than the choice.

## 3. Symmetric vs asymmetric in one page

**In one line:** symmetric is fast but needs a shared secret; asymmetric is slow but solves distribution and identity — real systems use asymmetric to agree a symmetric key, then symmetric for everything else (hybrid encryption, guide 02 §3).

| Property | Symmetric (AES/ChaCha) | Asymmetric (RSA/ECC) |
|---|---|---|
| Keys | Same key both sides | Public encrypts/verifies; private decrypts/signs |
| Speed | GB/s in hardware | Orders of magnitude slower per operation |
| Bulk data | Yes — the workhorse | No — keys/signatures only |
| Key distribution | Problem: how to share the secret? | Solved: publish the public key |
| Identity | No (any key-holder could be anyone) | Yes, via certificates (guide 03 §5) |

**Worked intuition:** Meridian Pay's TLS server cannot pre-share a secret with every customer's browser. So the handshake uses ephemeral elliptic-curve Diffie–Hellman (ECDHE) to *agree* a fresh symmetric key neither side transmitted, the server's certificate *signs* the handshake to prove identity, and AES-GCM then encrypts the payment at line speed. Asymmetric does the introduction; symmetric does the work.

## 4. Randomness: the silent control

**In one line:** every key, nonce, and ephemeral secret is only as strong as the randomness that produced it — and RNG failure is silent until keys are guessed.

A **CSPRNG** (cryptographically secure pseudorandom number generator) expands a seed of true entropy (OS entropy pool: interrupts, timing, hardware RNG) into unpredictable output. NIST SP 800-90A defines approved DRBG constructions; modern systems seed from the OS (`getrandom`, `BCryptGenRandom`) and never from time, PID, or `rand()`.

Three rules SOC analysts should enforce in reviews:

1. **Keys and nonces come from the OS CSPRNG or a vetted library** — never hand-rolled, never seeded by hand.
2. **Uniqueness is a separate requirement from secrecy.** GCM/ChaCha nonces must never repeat under one key (guide 01 §4); counters or library-managed random nonces with key rotation before birthday bounds.
3. **Virtual-machine cloning/snapshots can replay RNG state.** Re-seed on boot/clone; cloud images must regenerate host keys (the Debian lesson, guide 04 §6, was a seeding bug that shipped for 20 months).

**Entropy math:** a 256-bit AES key generated from only 15 bits of seed entropy (Debian's PID-only seeding, ~2^15 possibilities) has 15 bits of real security. The key *looks* 256 bits long. Length is not strength; unpredictability is.

## 5. Worked example: one payment message, end to end

**In one line:** follow `POST /pay` from browser to database field; every primitive in this section appears exactly once, in order.

```
Customer browser                                    Meridian Pay
────────────────                                    ────────────
1. ClientHello: TLS1.3, X25519 key_share ────────►  2. ServerHello + cert chain
                                                    3. ECDHE → shared secret
                                                    4. HKDF → handshake + app keys
5. Verify cert chain + signature (Finished) ◄────── 6. EncryptedExtensions, CertVerify
7. AES-128-GCM record: POST /pay {card…} ─────────► 8. Verify GCM tag → decrypt
                                                    9. App encrypts card field:
                                                       AES-256-GCM under DEK
                                                      10. DEK wrapped by KEK (KMS/HSM)
                                                      11. DB stores nonce‖ct‖tag + wrapped DEK
12. GCM record: 200 OK {auth_code} ◄────────────── 13. Audit log: key IDs, not keys
```

Step by step:

1. **Key exchange (guide 02):** browser and server each generate an ephemeral X25519 key pair; ECDH yields a shared secret neither transmitted. Ephemeral = forward secrecy: stealing the server's long-term key tomorrow does not decrypt today's recording.
2. **Key derivation (guide 04):** HKDF (RFC 5869) stretches the shared secret plus handshake transcript hash into separate client/server traffic keys — key separation means one compromised key does not unlock everything.
3. **Authentication (guide 03):** the server presents an X.509 chain to a trusted root and signs the transcript (CertificateVerify). The browser validates chain, hostname, expiry — *before* trusting the keys.
4. **Bulk encryption (guide 01):** the HTTP request travels as TLS records encrypted with AES-128-GCM: ciphertext + 128-bit tag. Flip one bit in transit and decryption fails loudly — integrity, not silent corruption.
5. **Storage (guides 04–05):** the app encrypts the card field with a fresh data key (DEK); the DEK is wrapped by a key-encryption key (KEK) inside the KMS/HSM (envelope encryption). The database stores ciphertext and the wrapped DEK — never a usable key.
6. **SOC visibility (guide 06):** logs record key IDs, cipher suites, certificate fingerprints, KMS decrypt calls, and failures — never plaintext or key material. That telemetry is what makes key incidents investigable.

> **Why this order matters:** identity (certificate) is verified before data flows; integrity (GCM tag) is verified before plaintext is released; the database never holds a key that decrypts its own contents. Each "before" is a place real systems get breached when the order is skipped.

## 6. Chain link: the chain map

**Weakness:** every era's default mechanism eventually leaks — through small key spaces, pattern-preserving modes, padding oracles, collision-prone hashes, downgrade paths, predictable randomness, or broken key scheduling.

**Attack:** the verified incidents in the [master chain table](README.md#master-chain-weakness--attack--successor--residual) — Deep Crack (1998) through ROBOT (2017) — each exploited a *highlighted* weakness, not "encryption" in general.

**Successor:** AES-GCM/ChaCha20-Poly1305, OAEP/ECDHE, SHA-256, TLS 1.3, CSPRNG + envelope encryption, WPA3 — and now ML-KEM/ML-DSA for the quantum successor (guide 05 §5).

**Residual:** every successor leaves a new weak point (nonce discipline, implementation side channels, harvest-now-decrypt-later, endpoint compromise). Guide 06 turns each residual into a detection. That is the spine of this section: *every fix moved the weak point; it never removed it.*

## Things that change

- Post-quantum migration timelines (NIST IR 8547 transition guidance; FIPS 206 FN-DSA in development) — **(verify current)** against NIST CSRC.
- TLS revision status (RFC 8446 as revised) and browser/root-program requirements — **(verify current)**.
- Cloud KMS/HSM product behaviours and limits — **(verify current)** with the vendor.

## Interview angles

- "Hashing vs encryption?" — Hashing is one-way fingerprinting (no key, no reversal); encryption is keyed and reversible. Passwords are hashed (slow KDF), card data is encrypted (AEAD). Guide 03 §1.
- "Why not encrypt everything with RSA?" — Speed and size: RSA encrypts ~200 bytes per operation; hybrid encryption exists precisely to avoid that. Guide 02 §3.
- "The traffic is TLS-encrypted; what can the SOC still see?" — Metadata, SNI/ALPN (subject to ECH), JA3/JA4 fingerprints, certificate telemetry, flow volumes, and endpoint/KMS logs. Guide 06 §1.

## Key takeaways

- Encryption buys confidentiality; AEAD/MAC/signatures buy integrity and authenticity; nothing buys availability except key backups and tested recovery.
- Algorithms are public; keys are the secret. Generation, custody, rotation, destruction — that is where systems fail.
- Asymmetric introduces, symmetric works, hashes fingerprint, signatures prove. Protocols choreograph all four.
- Randomness failures are silent and total: a 256-bit key from 15 bits of entropy is a 15-bit key.
- Every mechanism in this section is a chain link: weakness → verified attack → successor → residual. Learn the residuals; they are your detection list.

## Deep dive: threat models and security definitions

**In one line:** "secure" means nothing without a threat model — who attacks, with what access, against which property — and modern cryptography states guarantees as games an attacker must win.

**Attacker capabilities, weakest to strongest:** ciphertext-only (passive recording), known-plaintext (some plaintext/ciphertext pairs — headers, known files), chosen-plaintext (attacker gets encryptions of chosen messages — the ECB/BEAST setting), chosen-ciphertext (attacker gets decryptions of chosen ciphertexts — the padding-oracle/Bleichenbacher setting). A scheme secure against chosen-ciphertext attack (IND-CCA2) resists all weaker models; AEAD + OAEP + TLS 1.3 target exactly this bar. When reviewing a design, ask which model it claims: "secure against eavesdropping" (ciphertext-only) is a much weaker promise than production systems need.

**Kerckhoffs in practice — algorithm agility vs secrecy:** publishing algorithms enables public cryptanalysis (AES survived 25+ years of it), standard test vectors, and interoperable libraries. The one legitimate secret besides keys is *configuration* (which keys, which tenants), never the construction. Any proposal whose security argument includes "attackers won't know we do X" fails review on sight.

**Worked threat-model — Meridian Pay settlement file:** assets (file contents, signing key), adversaries (network MITM: chosen-ciphertext via error probing; malicious insider with DB read: ciphertext-only + metadata; quantum recorder: future Shor). Controls map: AEAD+OAEP (CCA resistance), envelope KMS (insider sees wrapped DEKs only), hybrid ML-KEM for the transport leg (recorder). Residuals accepted and detected: endpoint compromise (EDR), KMS-plane abuse (audit paging). Writing this table before choosing algorithms is the difference between cryptography and decoration.

**Entropy accounting:** security bits = min(key bits, entropy bits, algorithm strength). A 256-bit key from a 40-bit-entropy passphrase KDF without stretching is a 40-bit key. Password-derived encryption must therefore use Argon2id stretching (guide 03 §3) *and* accept that human passwords cap strength — prefer generated keys in KMS for data protection, passwords only for unlock factors combined with TPM/HSM sealing.
