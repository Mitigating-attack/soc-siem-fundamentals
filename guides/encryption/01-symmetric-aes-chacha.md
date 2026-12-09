# Symmetric Encryption: AES Modes and ChaCha20

> Part of the SOC & SIEM Fundamentals series, in the Encryption section. One shared secret key encrypts and decrypts — fast enough for bulk data, unforgiving about how you use it. This guide covers AES modes (ECB, CBC, GCM) with a worked example, ChaCha20-Poly1305, and the nonce rules that decide whether AEAD protects you or betrays you. Next: [Asymmetric Encryption and Hybrid Systems](02-asymmetric-hybrid.md).
>
> **Last verified: 2026-12.** Standards cited inline — FIPS 197 (AES), NIST SP 800-38A/D (modes/GCM), RFC 8439 (ChaCha20-Poly1305), RFC 8452 (AES-GCM-SIV). Anything tagged **(verify current)** is a moving detail to re-check against the issuing body's current publication.

**In one line:** the cipher (AES) is almost never the problem — the mode is: ECB leaks patterns, CBC leaks through oracles, GCM/ChaCha20-Poly1305 authenticate, and all of them collapse if nonces repeat.

## What you'll learn

- Block vs stream ciphers, and why a mode of operation is a security decision, not a formatting choice.
- ECB, CBC, and GCM on the same plaintext — including a full worked AES-GCM encryption with real values.
- ChaCha20-Poly1305 and when to prefer it (no AES hardware, constant-time software).
- Nonce/IV rules per mode, birthday bounds, and the forbidden attack that punishes GCM nonce reuse.
- How to choose and review AEAD in code and configuration.

## 1. Block ciphers, stream ciphers, and modes

**In one line:** AES encrypts fixed 128-bit blocks; a mode chains those blocks (or turns AES into a keystream) to encrypt real messages — and each mode leaks differently when misused.

**AES** (FIPS 197) is a 128-bit block cipher with 128/192/256-bit keys, standardised in 2001 to replace DES. It is a keyed permutation: one block in, one block out, reversible only with the key. **ChaCha20** (RFC 8439) is a stream cipher: it generates a keystream from key + nonce + counter and XORs it with plaintext, any length, no padding.

A **mode of operation** defines how blocks combine. The mode decides: does identical plaintext produce identical ciphertext (pattern leakage)? Is tampering detected (authentication)? What happens if a nonce repeats (catastrophe or degradation)? SOC relevance: "AES-256" in a vendor claim tells you nothing until mode, nonce handling, and key custody are named.

```
ECB:  C_i = E_K(P_i)                      each block alone → patterns survive
CBC:  C_i = E_K(P_i XOR C_{i-1})          chained → patterns hidden, no integrity
GCM:  C = P XOR keystream(K, nonce, ctr)  CTR + GHASH tag → confidentiality + integrity
ChaCha20-Poly1305: keystream XOR + Poly1305 tag → same AEAD contract, software-fast
```

## 2. ECB, CBC, GCM: the same plaintext, three outcomes

**In one line:** ECB preserves structure, CBC hides structure but not tampering, GCM hides structure and proves integrity — the worked example below makes each property concrete.

### ECB: the penguin problem

ECB encrypts each 16-byte block independently under the same key. Identical plaintext blocks yield identical ciphertext blocks, so an image encrypted in ECB still shows its shapes — the famous "ECB penguin" (the Linux mascot Tux remains recognisable). Structured data (database fields, headers, repeated JSON) leaks equality and frequency. **ECB is never acceptable for real data.** Its only legitimate uses are single-block operations inside other constructions.

```
Plaintext blocks:  [PAY|100|USD|...][PAY|100|USD|...][PAY|250|USD|...]
ECB ciphertext:    [ 9f3a…c1      ][ 9f3a…c1      ][ 77bd…02      ]
                   └─ equal blocks visible to anyone, no key needed
```

### CBC: chained, padded, unauthenticated

CBC XORs each plaintext block with the previous ciphertext block (the IV starts the chain), hiding patterns. Two structural weaknesses remain:

1. **No integrity.** CBC is malleable: flipping bits in C_{i-1} flips predictable bits in P_i. Without a MAC, tampering is undetected or garbles one block while silently editing the next.
2. **Padding oracles.** CBC needs PKCS#7 padding; a receiver that reveals "bad padding" vs "bad MAC" (by error or timing) becomes an oracle that decrypts ciphertext byte-by-byte — the POODLE mechanism (§6). Encrypt-then-MAC with constant-time, uniform errors mitigates; AEAD removes the class.

CBC also requires a **random, unpredictable IV** per message; predictable IVs enabled BEAST against TLS 1.0 (§6).

### GCM: AEAD — confidentiality and integrity in one pass

GCM (SP 800-38D) runs AES in counter mode for encryption and GHASH (a polynomial hash over GF(2^128)) for authentication, producing ciphertext + a 128-bit tag. **Associated data (AAD)** — context like a record ID — is authenticated but not encrypted, binding ciphertext to its context so records cannot be swapped between rows. Decryption verifies the tag *before* releasing plaintext; any altered bit fails the whole message.

#### Worked example: AES-256-GCM encrypts one Meridian Pay card field

Real AES-GCM outputs computed for this illustration with a published test-style key; **never use an example key in production**. (Same values as Thales guide 00 §2, so the two sections cross-check.)

| Input | Value | Notes |
|---|---|---|
| Key (256-bit) | `603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4` | DRBG-generated; held as a DEK wrapped under a KEK (guide 04 §4) |
| Nonce (96-bit) | `cafebabefacedbaddecaf888` | Fresh random per encryption; stored in plaintext — unique, not secret |
| Plaintext | `4111-1111-1111-1111\|EXP 12/28` (29 bytes) | Test card number/expiry |
| AAD | `meridianpay.example/card-record` | Binds ciphertext to this record context |

```
Ciphertext (29 bytes): 9316d941c277e04aa7b34b4ae6c9e2f136db11b250146a3701068a7955
Auth tag   (128-bit):  7cb16edaf35d1792b3eae8f80946380e
Stored record:         nonce ‖ ciphertext ‖ tag   (AAD context known to the app)
```

Three observations a SOC analyst should make: ciphertext length equals plaintext length (GCM leaks size; pad or bucket if size is sensitive); the nonce is stored openly (uniqueness, not secrecy, is its job); and verification precedes decryption output (a system that returns partial plaintext on tag failure has reintroduced an oracle).

> **Common misconception:** "GCM is AES, so reusing the IV is like reusing a CBC IV — a bit risky." — No. CBC IV reuse leaks limited equality information; GCM nonce reuse destroys both confidentiality (two-time pad) and authenticity (GHASH key recovery). §4 quantifies this.

## 3. ChaCha20-Poly1305: the other AEAD default

**In one line:** ChaCha20-Poly1305 (RFC 8439) gives the same AEAD contract as AES-GCM with constant-time software performance — the right choice where AES hardware acceleration is absent.

ChaCha20 generates its keystream with quarter-round ARX operations (add-rotate-XOR) — no table lookups, hence naturally resistant to cache-timing side channels that historically bit software AES. Poly1305 authenticates with a one-time key derived per message. XChaCha20-Poly1305 extends the nonce to 192 bits, making random nonce selection safe at scale (birthday bound ~2^96) — the practical fix for nonce-management anxiety in application encryption.

| Property | AES-256-GCM | ChaCha20-Poly1305 | XChaCha20-Poly1305 |
|---|---|---|---|
| Nonce | 96-bit | 96-bit | 192-bit |
| Hardware | AES-NI/ARMv8 crypto: GB/s | Fast everywhere in software | Same |
| Random-nonce safety | Rotate key well before 2^32 messages (SP 800-38D limit ~2^32 random nonces) | Same 96-bit bound | Random nonces safe practically |
| TLS 1.3 suite | Yes (128/256-GCM) | Yes | No (application layer) |
| Misuse resistance | None — reuse is fatal | None — reuse leaks keystream XOR | None, but reuse unlikely |

**AES-GCM-SIV** (RFC 8452) is the misuse-resistant variant: nonce reuse degrades to leaking only plaintext equality, not keystream or auth key. Prefer it (or XChaCha with random nonces) when nonce uniqueness cannot be centrally guaranteed — e.g., multi-writer application encryption without coordination.

## 4. Nonce and IV rules: where AEAD lives or dies

**In one line:** for GCM and ChaCha20, a repeated (key, nonce) pair reuses the keystream — XOR of two ciphertexts equals XOR of plaintexts — and in GCM additionally surrenders the authentication key.

**The two-time pad.** Keystream depends only on (key, nonce, counter). Encrypt P1 and P2 under the same pair: C1 XOR C2 = P1 XOR P2. Any known/guessable plaintext (headers, JSON keys, `{"status":"`) reveals the other message byte-for-byte. No key recovery needed; this is the Venona failure in modern dress.

**The forbidden attack (Joux).** GCM's tag is a polynomial in the secret GHASH key H, masked by a nonce-dependent value. Two tags under one nonce cancel the mask, yielding a polynomial equation whose root is H. With H, an attacker forges valid tags for arbitrary ciphertexts under that nonce — authenticity is gone, permanently, for that key/nonce pair. Böck et al. found nonce reuse live on **184 HTTPS servers in 2016** — this is not theoretical.

**Rules that prevent it:**

| Rule | Why |
|---|---|
| Prefer library-managed nonces (sealed-box APIs that generate and prepend nonces) | Removes human nonce handling entirely |
| Deterministic nonces: fixed field + invocation counter (SP 800-38D §8.2.1) | Uniqueness by construction; counters must persist across restarts |
| Random 96-bit nonces: rotate the key well before 2^32 messages | Birthday bound: collision probability grows ~n²/2^97 |
| Never derive nonces from timestamps, node IDs, or counters that reset | Deterministic-from-ID nonces repeat by design |
| One key per purpose; rekey on suspicion of reuse | Reuse under one key does not taint other keys |

CBC's rule differs: IVs must be **unpredictable** (random), because chosen-plaintext attackers exploit known IVs (BEAST). CTR/GCM/ChaCha nonces need only **uniqueness** — predictability is fine, repetition is fatal.

## 5. Choosing and reviewing AEAD

**In one line:** default to AES-256-GCM (hardware) or XChaCha20-Poly1305 (application layer); review nonce handling and tag verification before reviewing key length.

**Selection guidance:**

- **TLS/network:** negotiate TLS 1.3 AEAD suites (guide 04); prefer AES-GCM where hardware exists, ChaCha20-Poly1305 for mobile/edge.
- **Application field/file encryption:** XChaCha20-Poly1305 with random 192-bit nonces, or AES-GCM-SIV; store `nonce ‖ ciphertext ‖ tag`; bind context as AAD (tenant ID, record ID, purpose string).
- **Disk/volume:** AES-XTS (SP 800-38E) — confidentiality without per-sector tags; integrity comes from elsewhere (guide 05 §2).
- **Legacy CBC:** only inside encrypt-then-MAC with independent keys, random IVs, constant-time uniform errors — and a migration date.

**Code-review checklist (SOC/secure-review use):** nonce source and uniqueness proof; tag verified before plaintext release; AAD includes context; keys from KMS/HSM, never constants or config files; error paths return one generic failure; no ECB anywhere; key rotation before nonce bounds; test vectors from the standard, not round-trip-only tests.

> **Interview angle:** "Your GCM nonce repeats once in a billion messages — acceptable?" — No: a single repeat breaks confidentiality of both messages and authenticity under that nonce. Use 192-bit nonces or misuse-resistant AEAD if uniqueness cannot be proven.

## 6. Chain links: DES → AES; ECB → CBC → AEAD; nonce reuse → discipline

**Link 1 — DES.** **Weakness:** 56-bit key space (2^56 ≈ 7.2×10^16) small enough to exhaust. **Attack:** EFF Deep Crack (Jul 1998), a <$250,000 machine with 1,856 custom chips testing >90 billion keys/second, found a DES key in **56 hours**; with distributed.net, **22 h 15 min** in Jan 1999. **Successor:** AES (FIPS 197, 2001), 128-bit minimum. **Residual:** brute force died; key custody and mode misuse became the weak points — the rest of this guide.

**Link 2 — ECB → CBC → AEAD.** **Weakness (ECB):** block independence preserves plaintext patterns. **Attack:** pattern/frequency analysis needs no key — the ECB penguin; equality of database fields leaks directly. **Successor (CBC):** chaining hides patterns. **Weakness (CBC):** MAC-then-encrypt + distinguishable padding errors create a decryption oracle; predictable IVs enable chosen-plaintext recovery. **Attacks:** BEAST (CVE-2011-3389, TLS 1.0 CBC IV chaining, Sep 2011) and POODLE (CVE-2014-3566, Oct 2014: SSL 3.0 padding oracle plus protocol-downgrade dance, ~256 requests per byte). **Successor:** AEAD (AES-GCM SP 800-38D; ChaCha20-Poly1305 RFC 8439) — encrypt-then-authenticate by construction, no padding oracle surface. **Residual:** AEAD's nonce rule (Link 3).

**Link 3 — GCM nonce reuse.** **Weakness:** security proof assumes unique (key, nonce); reuse repeats the keystream and unmasks the GHASH polynomial. **Attack:** two-time pad (plaintext XOR) + Joux forbidden attack (H recovery → tag forgery); observed on 184 HTTPS servers (2016). **Successor:** nonce discipline (§4), 192-bit XChaCha nonces, AES-GCM-SIV misuse resistance (RFC 8452). **Residual:** distributed systems must *prove* uniqueness across restarts, clones, and writers — an engineering control, hence a SOC review item (guide 06).

## Things that change

- NIST SP 800-38D revision status and nonce-limit guidance — **(verify current)**.
- Library defaults (sealed-box APIs, GCM-SIV availability) — **(verify current)** per library release notes.

## Interview angles

- "Why is ECB bad even with AES-256?" — Mode, not cipher: equal blocks leak equality regardless of key size.
- "CBC + HMAC: encrypt-then-MAC or MAC-then-encrypt?" — Encrypt-then-MAC; MAC-then-encrypt created the padding-oracle class (POODLE/Lucky Thirteen).
- "GCM tag fails in production — return the plaintext anyway for debugging?" — Never: tag failure means tamper or bug; release nothing, log key ID + context, alert (guide 06).

## Key takeaways

- AES is the lock; the mode is how you use it. ECB leaks patterns, CBC leaks through oracles, AEAD (GCM/ChaCha20-Poly1305) gives confidentiality + integrity.
- Worked GCM: `nonce ‖ ciphertext ‖ tag`, AAD binds context, verify before releasing plaintext, ciphertext length leaks plaintext length.
- Nonce reuse in GCM/ChaCha is catastrophic (two-time pad; GCM also loses H to the forbidden attack) — 184 live servers proved it in 2016.
- DES fell to arithmetic (56 h, 1998); modern failures are discipline failures: nonces, oracles, custody.
- Review order: nonce uniqueness → tag verification → AAD → key custody → key length last.

## Deep dive: padding, oracles, and constant-time implementation

**In one line:** CBC's padding oracle and GCM's tag timing teach the same lesson — decryption must reveal exactly one bit (valid/invalid) through exactly one channel (uniform error, constant time), or attackers iterate that bit into plaintext.

**PKCS#7 padding oracle, mechanically:** CBC decryption of the last block yields plaintext ending in padding bytes (value = padding length). An attacker who modifies the penultimate ciphertext block controls the last plaintext block byte-by-byte; each guess that produces valid padding (revealed by error type or timing) confirms one byte value. ~256 requests per byte recover the block; iterate backwards. POODLE exploited SSL 3.0's undefined padding bytes (only the last byte checked) making the oracle cleaner; Lucky Thirteen (CVE-2013-0169) exploited MAC-verification timing in TLS CBC. Defence in depth for legacy CBC: encrypt-then-MAC (verify MAC before padding check), constant-time padding validation, single generic error. AEAD deletes the padding surface entirely (GCM/ChaCha need no padding).

**Constant-time rules:** tag/MAC comparisons use constant-time equality (never `==` on secrets); error paths for "bad padding", "bad tag", "bad length" return identical errors after identical work; no early-exit on first mismatched byte. Cache-timing: table-based software AES leaks key-dependent cache access (Bernstein 2005); AES-NI/ARM crypto instructions and ChaCha20's ARX design remove the table channel. SOC review cue: custom crypto code, early-return tag checks, and verbose decryption errors are findings even when algorithms are standard.

**Worked oracle arithmetic:** POODLE recovers a 16-byte cookie block in ~16×256 ≈ 4,096 requests average — minutes of scripted traffic. Detection (§06): handshake/decryption error bursts per source against CBC endpoints. If your telemetry cannot count decryption failures per source, oracle probing is invisible — instrument it.
