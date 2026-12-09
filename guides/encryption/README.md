# Encryption: From DES to Post-Quantum

> Part of the SOC & SIEM Fundamentals series. Every way data is kept secret, proved unaltered, and tied to a sender — symmetric ciphers, public-key systems, hashes, signatures, TLS, key management, and the post-quantum transition — taught in the order the industry lived them, broken first, modern last. One fictional company, Meridian Pay (`meridianpay.example`), carries every example, so a single payment message can be traced from key exchange to AES-GCM to a TLS record to a database field.
>
> **Last verified: 2026-12.** Standards content (NIST FIPS/SP, IETF RFCs) is cited to its source in each guide. Anything tagged **(verify current)** is a draft status, product behaviour, or moving detail to re-check against the issuing body's current publication. See [Things that change](00-foundations-why-encryption.md#things-that-change) in guide 00.

**In one line:** encryption turns readable data into data only key-holders can read — and almost every real-world failure is a failure of mode, randomness, or key custody, not of the mathematics.

## Who this is for

**L1/L2 SOC analysts (monitoring).** You triage TLS anomalies, ransomware encryption, certificate alerts, and "can they read our backups?" questions. *Route:* [00](00-foundations-why-encryption.md) §1–§2 → [01](01-symmetric-aes-chacha.md) §2 → [04](04-tls-and-key-management.md) §1 → [06](06-soc-playbook.md) full.

**Security engineers (deploying).** Mode selection, TLS configuration, envelope encryption, rotation, and crypto-agility. *Route:* full ladder 00 → 06; [04](04-tls-and-key-management.md) and [05](05-data-protection-everywhere.md) as design references.

**Interviewees.** Encryption questions test whether you can separate hashing from encryption, explain why ECB leaks, and walk a TLS 1.3 handshake. *Fast route:* 00 → 01 §2 → 02 §3 → 03 §1–§2 → 04 §1 → 06 interview angles.

## Learning path

| Guide | You'll be able to… | Reading time | Prerequisite |
|---|---|---|---|
| [00 Foundations: Why Encryption](00-foundations-why-encryption.md) | CIA framing, Kerckhoffs's principle, the primitive map, randomness, one message end to end | ~35 min | None |
| [01 Symmetric Encryption: AES and ChaCha20](01-symmetric-aes-chacha.md) | ECB/CBC/GCM with a worked example, ChaCha20-Poly1305, nonce rules, AEAD selection | ~45 min | 00 |
| [02 Asymmetric Encryption and Hybrid Systems](02-asymmetric-hybrid.md) | RSA, ECC/ECDH/ECDSA, hybrid encryption, forward secrecy, key sizes | ~45 min | 00, 01 |
| [03 Hashing, Signatures and PKI](03-hashing-signatures-pki.md) | Hash vs encryption, SHA-256/HMAC, bcrypt/Argon2, signatures, certificate chain of trust | ~45 min | 00, 02 |
| [04 TLS 1.3 and Key Management](04-tls-and-key-management.md) | TLS 1.3 handshake step by step, key lifecycle, envelope encryption, KMS/HSM, rotation | ~50 min | 01, 02, 03 |
| [05 Data Protection Everywhere](05-data-protection-everywhere.md) | At rest/in transit/in use, TDE, PGP/S-MIME, Signal, IPsec/WireGuard, post-quantum ML-KEM/ML-DSA | ~45 min | 04 |
| [06 SOC Playbook: Encryption Attacks](06-soc-playbook.md) | Encrypted-traffic visibility, TLS inspection trade-offs, ransomware abuse, detections mapped to rule packs | ~45 min | 01, 04 |

## Master chain: weakness → attack → successor → residual

Every mechanism in this section is taught as a chain link: a highlighted **weakness**, the **named attack** that exploited it (with a verified incident or CVE), the **successor** fix, and the **residual weakness** the successor leaves. Guide 00 §6 maps the whole chain; each guide's §6 closes its links.

| # | Mechanism | Weakness | Attack / incident (verified) | Successor | Residual weakness | Guide |
|---|---|---|---|---|---|---|
| 1 | DES (56-bit) | Key space too small | EFF Deep Crack, Jul 1998: key found in 56 h (<$250k machine) | AES (FIPS 197, 2001) | Key custody, not key size | 01 §6 |
| 2 | AES-ECB | Identical blocks → identical ciphertext | Pattern leakage ("ECB penguin"); deterministic-codebook exposure | CBC, then AEAD | CBC gives no integrity | 01 §6 |
| 3 | CBC (MAC-then-encrypt) | Padding oracle leaks plaintext byte-by-byte | POODLE, CVE-2014-3566 (SSL 3.0); BEAST CVE-2011-3389 (TLS 1.0 IV chaining) | AEAD: AES-GCM / ChaCha20-Poly1305 | Nonce reuse is catastrophic | 01 §6 |
| 4 | AES-GCM nonce reuse | Same key+nonce → same keystream | Two-time pad + Joux forbidden attack recovers GHASH key H; found live on 184 HTTPS servers (2016) | Unique nonces, deterministic nonce construction, AES-GCM-SIV / XChaCha | Implementation must guarantee uniqueness | 01 §6 |
| 5 | RSA PKCS#1 v1.5 encryption | Padding oracle (Bleichenbacher, 1998) | ROBOT, Dec 2017: 27 of top-100 domains, incl. Facebook/PayPal (e.g. CVE-2017-6168) | RSA-OAEP; ECDHE key exchange; TLS 1.3 removes RSA key transport | OAEP implementations must be constant-time | 02 §6 |
| 6 | MD5 signatures | Practical collisions | Flame malware, 2012: MD5 chosen-prefix collision forged Microsoft code-signing cert | SHA-256 (FIPS 180-4) | Collision ≠ preimage; still retire everywhere | 03 §6 |
| 7 | SHA-1 signatures | Collision cost fell to ~2^63 | SHAttered, 23 Feb 2017: two PDFs, one SHA-1 digest (~6,500 CPU-years + ~100 GPU-years) | SHA-256 / SHA-3 | Legacy certs & Git SHA-1 transition | 03 §6 |
| 8 | TLS 1.0/1.1 + downgrade | Legacy CBC, export ciphers, fallback dance | BEAST (2011), POODLE (2014), DROWN CVE-2016-0800 (SSLv2 oracle) | TLS 1.3 (RFC 8446); RFC 8996 retires 1.0/1.1 | Middlebox ossification; 1.2 still common | 04 §6 |
| 9 | Weak RNG | Predictable keys from tiny seed space | Debian OpenSSL, CVE-2008-0166: PID-only seeding, ~2^15 seeds, 2006–2008 keys guessable | OS CSPRNG, DRBG (SP 800-90A), envelope encryption | Entropy failures are silent | 04 §6 |
| 10 | WEP (RC4) | RC4 key-scheduling + 24-bit IV reuse | Fluhrer–Mantin–Shamir, 2001: passive key recovery; aircrack-ptw <1 min | WPA2 (AES-CCMP) → WPA3 (SAE) | WPA2 KRACK-era patching; weak PSKs | 05 §6 |

## Incident index

| Incident | Year | What broke | Guide |
|---|---|---|---|
| EFF Deep Crack | 1998 | DES 56-bit brute force in 56 h | 01 §6 |
| Bleichenbacher attack | 1998 | RSA PKCS#1 v1.5 padding oracle | 02 §6 |
| Fluhrer–Mantin–Shamir | 2001 | WEP/RC4 key recovery | 05 §6 |
| Debian OpenSSL RNG | 2008 (CVE-2008-0166) | Predictable keys, 2006–2008 | 04 §6 |
| BEAST (CVE-2011-3389) | 2011 | TLS 1.0 CBC IV chaining | 04 §6 |
| Flame | 2012 | MD5 collision → forged Microsoft cert | 03 §6 |
| POODLE (CVE-2014-3566) | 2014 | SSL 3.0 padding oracle + downgrade | 01 §6, 04 §6 |
| DROWN (CVE-2016-0800) | 2016 | SSLv2 Bleichenbacher oracle vs TLS | 04 §6 |
| GCM nonce reuse in the wild | 2016 | Forbidden attack on 184 HTTPS servers | 01 §6 |
| SHAttered | 2017 | First practical SHA-1 collision | 03 §6 |
| ROBOT | 2017 | Bleichenbacher returns, 27/100 domains | 02 §6 |

## Rosetta table: same idea, different names

| Neutral term | TLS / web | Cloud KMS † | Database / storage † |
|---|---|---|---|
| Data key (encrypts data) | Session traffic keys | Data encryption key (DEK) | Database encryption key, TDE protector chain |
| Wrapping key | — (handshake-derived) | Key-encryption key (KEK) / CMK | Master key, HSM-backed key |
| Authenticated encryption | AEAD cipher suites (GCM, ChaCha20-Poly1305) | Envelope encryption with AEAD | Always Encrypted / column AEAD |
| Identity binding | X.509 certificate (SAN, chain) | Key policy + IAM principal | Certificate / credential for TDE |
| Forward secrecy | Ephemeral (EC)DHE per session | Short-lived DEKs, rotation | Per-file keys (LUKS, BitLocker) |

† Product names drift; the neutral column is the stable one. **(verify current)**

## Glossary

| Term | Meaning | Learn more |
|---|---|---|
| AEAD | Authenticated encryption with associated data: confidentiality + integrity in one primitive | [01 §2](01-symmetric-aes-chacha.md) |
| AAD | Associated data: authenticated but not encrypted context bound to a ciphertext | [01 §2](01-symmetric-aes-chacha.md) |
| CSPRNG | Cryptographically secure random number generator; the only acceptable key source | [00 §4](00-foundations-why-encryption.md) |
| DEK / KEK | Data key / key-encryption key in envelope encryption | [04 §4](04-tls-and-key-management.md) |
| ECDH / ECDSA | Elliptic-curve Diffie–Hellman (agreement) / signature algorithm | [02 §2](02-asymmetric-hybrid.md) |
| Envelope encryption | Encrypt data with a DEK, encrypt the DEK with a KEK in a KMS/HSM | [04 §4](04-tls-and-key-management.md) |
| Forward secrecy | Past sessions stay secret even if long-term keys leak later | [02 §4](02-asymmetric-hybrid.md) |
| HMAC | Keyed hash for message authentication (RFC 2104) | [03 §2](03-hashing-signatures-pki.md) |
| Hybrid encryption | Asymmetric key agreement + symmetric bulk encryption | [02 §3](02-asymmetric-hybrid.md) |
| ML-KEM / ML-DSA | Post-quantum key encapsulation (FIPS 203) / signatures (FIPS 204) | [05 §5](05-data-protection-everywhere.md) |
| Nonce | Number used once: must never repeat under the same key in GCM/ChaCha | [01 §4](01-symmetric-aes-chacha.md) |
| OAEP | Optimal asymmetric encryption padding: the RSA encryption successor to v1.5 | [02 §1](02-asymmetric-hybrid.md) |
| TDE | Transparent data encryption: database-engine encryption at rest | [05 §2](05-data-protection-everywhere.md) |

## Cross-links

- **Navigation:** [Start Here](../start-here.md) · [Authentication](../authentication/README.md) · [Thales: Cryptography Foundations](../thales/00-cryptography-foundations.md) (vendor-neutral crypto primer; TLS and PKI foundations there, depth here)
- **Detections:** [EDR & Ransomware rules](../../rules/edr-ransomware.md) · [Firewall & Network rules](../../rules/firewall-network.md) · [WAF rules](../../rules/waf-web-application.md) · [Rules Index](../../RULES_INDEX.md)
- **Presentations:** [11 — Encryption](../../presentations/11-encryption.pdf)
- **Interview practice:** [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook) (sister repo)

## Key takeaways

- Encryption gives confidentiality; AEAD, MACs, and signatures give integrity and authenticity. Never accept "encrypted" as proof of "untampered."
- Modes are security decisions: ECB leaks patterns, CBC leaks through padding oracles, GCM/ChaCha20-Poly1305 authenticate — if nonces never repeat.
- Asymmetric crypto solves key distribution and identity; symmetric crypto does the bulk work. Real systems are hybrid.
- Hashing is not encryption: hashes are one-way fingerprints; password storage needs slow, salted KDFs (Argon2id/bcrypt), never fast hashes.
- Keys fail more often than algorithms: generation, custody, rotation, and destruction decide real-world security. Detection is the last link when they fail.
