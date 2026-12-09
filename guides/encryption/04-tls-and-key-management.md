# TLS 1.3 and Key Management

> Part of the SOC & SIEM Fundamentals series, in the Encryption section. TLS 1.3 is where every primitive in this section meets in one handshake; key management is where real systems succeed or fail afterwards. This guide walks the handshake step by step, then covers the key lifecycle, envelope encryption, KMS/HSM roles, and rotation. Foundations cross-link: [Thales 00 — Cryptography Foundations](../thales/00-cryptography-foundations.md) §6–§9 (PKI/TLS primer, envelope encryption); this guide goes deeper rather than duplicating it. Next: [Data Protection Everywhere](05-data-protection-everywhere.md).
>
> **Last verified: 2026-12.** Standards cited inline — RFC 8446 (TLS 1.3), RFC 8996 (TLS 1.0/1.1 deprecation), RFC 5869 (HKDF), SP 800-57 (key management), SP 800-90A (DRBG), FIPS 140-3 (modules). Anything tagged **(verify current)** is a moving detail to re-check against the issuing body's current publication.

**In one line:** TLS 1.3 deleted every legacy option that history exploited — static RSA, CBC, compression, renegotiation, downgrade paths — leaving ephemeral ECDHE + AEAD + signatures; and the keys it creates must then be generated, wrapped, rotated, and destroyed under a managed lifecycle.

## What you'll learn

- The TLS 1.3 handshake message by message: ClientHello → Finished, with the key schedule (HKDF) at each step.
- TLS records: AEAD encryption, sequence-number nonces, and what metadata still leaks.
- The key lifecycle (generate → distribute → store → use → rotate → revoke → destroy) per SP 800-57.
- Envelope encryption with KMS/HSM: DEK/KEK hierarchy, crypto-shredding, and audit.
- Rotation, crypto-agility, and the downgrade/RNG chain links that forced TLS 1.3's design.

## 1. The TLS 1.3 handshake, step by step

**In one line:** one round trip: agree ephemeral keys, authenticate the server (optionally the client), derive traffic keys from the transcript, and encrypt everything after ServerHello.

```
Client                                                Server
──────                                                ──────
ClientHello
  supported_versions: TLS 1.3
  key_share: X25519 public (ephemeral)  ──────────►
  signature_algorithms, ALPN, SNI
                                                      ServerHello
                                                        key_share: X25519 public
                                                        (ECDHE → shared secret)
              ◄────────── encrypted from here ────────  {EncryptedExtensions}
                                                        {Certificate}
                                                        {CertificateVerify: sign(transcript)}
                                                        {Finished: MAC(transcript)}
  verify chain + signature + Finished
{Finished}  ────────────────────────────────────────►
Application data (AEAD records, both directions)
```

**Step by step:**

1. **ClientHello (plaintext).** Client offers TLS 1.3, cipher suites (AEAD only: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, plus rarely AES-CCM), key shares (typically X25519, increasingly hybrid X25519MLKEM768 — guide 05 §5), SNI hostname, ALPN protocols. HelloRetryRequest handles group mismatch (one extra round trip).
2. **ServerHello (plaintext).** Server picks suite + key share. Both sides compute the ECDHE shared secret. From here, handshake messages are encrypted with handshake traffic keys.
3. **Key schedule (HKDF, RFC 5869).** Early secret → handshake secret (mixed with ECDHE) → master secret; each stage derives directional keys via HKDF-Expand-Label over the **transcript hash** — every key is bound to every handshake byte, so tampering with negotiation changes keys and breaks Finished.
4. **Authentication.** Server sends Certificate (chain, guide 03 §5) and CertificateVerify: a signature (RSA-PSS or ECDSA/Ed25519) over the transcript hash — proving possession of the cert's private key *for this handshake* (replay-proof). Client validates chain, SAN, EKU, revocation/CT per policy.
5. **Finished (both sides).** HMAC over the transcript with derived keys. Mismatch = abort. This is the downgrade/tamper tripwire: any altered hello breaks Finished.
6. **Application keys.** Separate client/server traffic secrets; record nonces derive from per-direction IV XOR sequence number — uniqueness by construction, no nonce reuse possible within a connection (guide 01 §4 satisfied structurally).
7. **Optional:** client certificates (mTLS), PSK resumption (tickets; 0-RTT early data exists but is replayable — enable only for idempotent requests), post-handshake KeyUpdate (rekey without new handshake).

**What TLS 1.3 removed, and why:** static RSA key transport (no forward secrecy; Bleichenbacher surface), CBC/RC4/NULL ciphers (oracles, biases), compression (CRIME), renegotiation (injection), custom DH groups (Logjam), and version fallback dances (POODLE) — replaced by a downgrade sentinel in ServerHello random for 1.2 interop. RFC 8996 (Mar 2021) formally deprecates TLS 1.0/1.1. TLS 1.2 remains acceptable when restricted to ECDHE+AEAD suites; everything below is incident fodder.

> **Common misconception:** "TLS encrypts the handshake." — ClientHello/ServerHello (SNI, groups, suites) are plaintext in TLS 1.3; certificates and everything after ServerHello are encrypted. SNI encryption (ECH) is the in-progress fix for hostname leakage — **(verify current)** deployment status.

## 2. Records, metadata, and what the SOC still sees

**In one line:** application data travels as AEAD records (≤16 KB plaintext each) with implicit sequence nonces — content is opaque, but flow metadata, fingerprints, and endpoints remain rich SOC telemetry.

Each record: 5-byte header (type, legacy version, length) + AEAD ciphertext (inner plaintext ‖ inner type ‖ padding ‖ 16-byte tag). Padding can blunt length analysis; most stacks pad minimally, so record sizes correlate with message sizes — traffic-analysis residual the SOC can use defensively (beaconing periodicity, exfiltration volume) and must assume attackers use too.

**Visibility without decryption (guide 06 §1):** SNI/ALPN (pre-ECH), JA3/JA4 client fingerprints, certificate telemetry (passive DNS + CT), flow records (bytes, timing, duration), TLS version/suite census (find legacy stragglers), and endpoint process-to-connection mapping (EDR). Encrypted Client Hello (ECH) hides SNI inner; plan detections that survive it (flow + endpoint + DNS-over-HTTPS governance).

## 3. The key lifecycle

**In one line:** keys have a lifecycle — generation, distribution, storage, use, rotation, revocation, destruction — and every stage is an attack surface with a control (SP 800-57).

| Stage | Control | Failure it prevents |
|---|---|---|
| Generation | CSPRNG/DRBG (SP 800-90A), HSM/KMS generation for high-value keys | Predictable keys (Debian, §6) |
| Distribution | Wrap/encapsulate; never plaintext over networks | Interception, copy sprawl |
| Storage | HSM/KMS (FIPS 140-3 modules), key policies, separation of duties | Key theft from app servers/DBs |
| Use | Least-privilege decrypt permissions, per-purpose keys, audit every use | Insider/oracle abuse |
| Rotation | Scheduled + event-driven (compromise, staff exit, nonce bounds) | Long-lived key exposure window |
| Revocation | Cert revocation (OCSP/CRL), key disablement, session invalidation | Continued trust in compromised keys |
| Destruction | Zeroisation; crypto-shredding (destroy KEK → data unrecoverable) | Residual decryption of retired data |

**Key separation:** one key, one purpose. TLS traffic keys ≠ database DEKs ≠ signing keys ≠ backup keys. Compromise of one must not cascade. **Key inventory** (what keys exist, where, owned by whom, protecting what, last rotated) is the unglamorous control that makes incidents scoped instead of catastrophic — most organisations discover keys during breaches that nobody owned.

## 4. Envelope encryption, KMS, and HSMs

**In one line:** envelope encryption encrypts data under a data key (DEK) and the DEK under a key-encryption key (KEK) held in a KMS/HSM — so bulk data never depends on a key that ever leaves the vault, and rotation re-wraps DEKs instead of re-encrypting data.

```
KEK (in HSM/KMS, never exported)
 └─ wraps ─► DEK (per object/file/table; stored wrapped beside ciphertext)
              └─ AES-256-GCM ─► data   (nonce ‖ ciphertext ‖ tag ‖ wrapped-DEK)
```

**Worked flow (Meridian Pay card vault):** app requests a DEK from KMS (`GenerateDataKey`): KMS returns plaintext DEK (memory only) + wrapped DEK. App encrypts the card field (guide 01 worked example), stores `nonce‖ct‖tag‖wrapped-DEK`, zeroises the plaintext DEK. Decryption calls KMS `Decrypt(wrapped-DEK)` under IAM policy + audit; KMS logs who/when/which key — the SOC's key-use telemetry. KEK rotation re-wraps DEKs (cheap, online); DEK rotation re-encrypts data (scheduled, per-object).

**KMS vs HSM:** a KMS is the management plane (policies, audit, API, rotation automation); an HSM is the tamper-resistant hardware (FIPS 140-3 Level 3+) where KEKs live and operations execute without key export. Cloud KMS = HSM-backed service with IAM control plane; on-prem HSMs (see Thales guides 01–02 for CipherTrust-class management) suit regulated/offline roots. **Crypto-shredding:** destroying a KEK (or per-tenant DEK) renders all wrapped data unrecoverable — the compliant deletion mechanism for backups and tenant offboarding. Test it: shredding without inventory shreds the wrong things, or nothing.

> **Interview angle:** "Why not encrypt data directly with the KMS key?" — KMS APIs have size/rate limits and every call is a network dependency; envelope encryption keeps bulk crypto local and fast, KMS touches only 32-byte DEKs, and per-object DEKs limit blast radius.

## 5. Rotation and crypto-agility

**In one line:** rotation limits exposure windows; crypto-agility (algorithm/version identifiers on every ciphertext) makes the next migration — including post-quantum — a configuration change, not a rewrite.

**Rotation triggers:** schedule (KEKs annually or per policy; TLS certs ≤398 days web PKI, shorter internally), volume (GCM nonce bounds, guide 01 §4), personnel (key custodians exit), suspicion (any possible exposure — rotate first, investigate with the old key quarantined for decryption-only). **Dual-control/M-of-N** for root operations; automated rotation with dual-key windows (new writes new key, old reads old key until re-wrapped).

**Agility requirements:** store algorithm + key ID + version with every ciphertext (`v2:AES-256-GCM:key-2026-12:nonce:ct:tag`); negotiate, don't hardcode (TLS suites, HPKE suites); inventory algorithm usage continuously (find SHA-1/MD5/3DES stragglers before auditors do). The PQC migration (guide 05 §5) is the agility exam: hybrid key exchange now, signature migration next, harvest-now-decrypt-later already ticking for long-lived secrets.

## 6. Chain links: downgrade era → TLS 1.3; weak RNG → managed keys

**Link 1 — TLS downgrade/CBC era.** **Weakness:** legacy options (SSL 3.0, TLS 1.0 CBC with chained IVs, export ciphers, RSA transport, fallback dances) let attackers force the weakest common denominator. **Attacks:** BEAST (CVE-2011-3389, 2011: predictable CBC IVs recover plaintext); POODLE (CVE-2014-3566, 2014: downgrade to SSL 3.0 + padding oracle); FREAK/Logjam (2015: export-grade RSA/DH downgrades); DROWN (CVE-2016-0800, 2016: SSLv2 Bleichenbacher oracle decrypts TLS sessions sharing the RSA key); ROBOT (2017, guide 02 §6). **Successor:** TLS 1.3 (RFC 8446, 2018) — AEAD-only, ephemeral-only, encrypted handshake, downgrade sentinel; RFC 8996 retires TLS 1.0/1.1. **Residual:** TLS 1.2 legacy suites, middlebox interference, and 0-RTT replay — configuration discipline (ECDHE+AEAD only, disable <1.2) remains a SOC census item (guide 06).

**Link 2 — Weak randomness.** **Weakness:** Debian's OpenSSL patch (2006) removed entropy mixing, leaving PID-only seeding (~2^15 seeds). **Attack:** CVE-2008-0166 (announced 13 May 2008, DSA-1571): every SSH/TLS/OpenVPN/DNSSEC key generated on Debian/Ubuntu 2006–2008 was enumerable — brute-force the seed, regenerate the key. DSA signing keys used on affected systems were compromised outright (signature randomness). **Successor:** OS CSPRNG seeding (`getrandom`), SP 800-90A DRBGs, HSM/KMS generation, weak-key blacklists + forced regeneration. **Residual:** entropy failures remain silent (VM clones, early-boot generation, embedded devices) — key-generation provenance belongs in asset inventory and audit (guide 06).

**Link 3 — Unmanaged keys → envelope + lifecycle.** **Weakness:** keys in config files, databases beside data, never rotated, unknown owners. **Attack:** any single host/DB compromise yields keys + ciphertext together (encryption theatre). **Successor:** envelope encryption, KMS/HSM custody, per-purpose keys, audited use, rotation, crypto-shredding (§§3–5). **Residual:** KMS control-plane compromise (IAM) becomes the high-value target — KMS API auditing is a Tier-1 detection source (guide 06 §2).

## Things that change

- ECH standardisation/deployment and TLS 1.3 revision status — **(verify current)** with IETF.
- CA/Browser Forum validity/automation requirements; FIPS 140-3 module certificates — **(verify current)**.
- Cloud KMS features/limits (external key stores, multi-region keys) — **(verify current)** per vendor.

## Interview angles

- "Walk the TLS 1.3 handshake." — ClientHello (key_share) → ServerHello → encrypted Certificate/CertificateVerify/Finished → client Finished → AEAD records; HKDF key schedule bound to transcript; 1-RTT.
- "TLS 1.3 vs 1.2 security delta?" — Forward secrecy mandatory, AEAD-only, encrypted handshake, no renegotiation/compression/static RSA; 1.2 is safe only in ECDHE+AEAD configuration.
- "KEK rotation vs DEK rotation?" — KEK rotation re-wraps DEKs (cheap); DEK rotation re-encrypts data (expensive, scheduled per object).

## Key takeaways

- TLS 1.3 = ephemeral ECDHE + HKDF transcript-bound keys + signatures + AEAD records; every removed feature maps to a named historical attack.
- Records hide content, not metadata: SNI (pre-ECH), fingerprints, flows, and KMS logs are the SOC's encrypted-traffic telemetry.
- Keys need a lifecycle and an inventory; generation (CSPRNG/HSM), custody (KMS/HSM), rotation, and destruction are where systems fail.
- Envelope encryption: DEKs encrypt data, KEKs (never exported) wrap DEKs; rotation re-wraps, shredding deletes.
- BEAST/POODLE/DROWN forced TLS 1.3; Debian CVE-2008-0166 forced RNG discipline. Residuals — legacy suites, silent entropy failure, KMS-plane abuse — are guide 06's detection list.

## Deep dive: session resumption, 0-RTT, and key-schedule hygiene

**In one line:** TLS 1.3 resumption (PSK tickets) trades a round trip for replay and forward-secrecy nuances — enable 0-RTT only where replay is harmless, and protect ticket keys like session keys.

**Resumption mechanics:** after a full handshake, the server issues encrypted session tickets (NewSessionTicket) containing a resumption PSK. The client offers the PSK in the next ClientHello; servers may accept 0-RTT early data encrypted under early keys. Ticket-encryption keys (STEKs) must rotate frequently (hours–days) and be per-server/cluster-scoped: a leaked STEK decrypts early data and enables session forgery until rotation. Forward secrecy for resumed sessions requires mixing fresh (EC)DHE (`psk_dhe_ke` mode) — PSK-only resumption (`psk_ke`) lacks it; require `psk_dhe_ke` in policy.

**0-RTT replay:** early data is not replay-protected by the protocol (single-use tickets + server replay caches mitigate within windows). Safe: idempotent GETs. Unsafe: payments, state changes, anything where a replayed request duplicates effect. Meridian Pay policy: 0-RTT disabled on payment endpoints, allowed for static asset fetches with single-use tickets.

**Key-schedule hygiene beyond TLS:** HKDF separation (distinct labels per purpose/direction — guide 00 §5), key confirmation (Finished/MAC proves both sides derived identical keys before data flows), and rekeying (TLS KeyUpdate, IPsec rekey timers, WireGuard rekey after 2^64 messages/time) bound per-key data volume — relevant to GCM limits and to limiting single-key compromise blast radius. Any protocol deriving multiple keys from one secret without labelled separation fails review.
