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

A SOC analyst rarely implements cryptography but constantly reasons about it: "Was the TLS private key exposed?" "Can we still decrypt the backups?" "Who signed this binary?" Without telling encryption from hashing, or a certificate from a key, you cannot scope a key incident — and most serious incidents touch keys.

Keep the four goals separate:

| Goal | Plain English | Typical primitive |
|---|---|---|
| Confidentiality | Only authorised parties can read the data | Encryption |
| Integrity | Any change is detectable | Hashes, MACs, signatures |
| Authenticity | The data really came from the claimed sender | MACs, signatures, certificates |
| Non-repudiation | The sender cannot later credibly deny it | Signatures with PKI and good key custody |

**Kerckhoffs's principle:** the algorithm is public, the key is the secret. AES (FIPS 197), SHA-2 (FIPS 180-4), and TLS 1.3 (RFC 9846, which obsoleted RFC 8446 in July 2026 as a wire-compatible revision) are published standards; security rests on keeping keys secret and using algorithms correctly. A system "secure because nobody knows how it works" is not secure, only untested. This is why the guide dwells on keys: the maths is settled, so generation, storage, rotation, and destruction are where systems fail.

> **Why keys, not algorithms, are the problem — in plain words.** The algorithm is the design of a lock in a public catalogue — anyone may study it, and that is a strength, because experts have tried to break it. The key is the one physical key cut for your door. Attackers do not steal the catalogue; they steal, copy, or guess the key. So the deciding questions are rarely "is AES strong?" but "who holds the key, where was it made, who can copy it, when was it changed, and how would we know if it leaked?" 

**Primitives are building blocks, not solutions.** TLS 1.3 combines key agreement, signatures, hashes, and AEAD (§7). "We use AES-256, so we are secure" should prompt: which mode, keys generated how, stored where, rotated when, used by whom?

## 2. Symmetric encryption

**In one line:** one shared secret key both encrypts and decrypts — fast enough for bulk data, but both sides must somehow hold the same secret.

Symmetric encryption is the workhorse for data at rest and in motion; modern hardware encrypts gigabytes per second.

**AES**, the Advanced Encryption Standard (FIPS 197), operates on 128-bit blocks with keys of 128, 192, or 256 bits. It replaced DES and Triple DES, both retired for new use. "AES-256" means a 256-bit key; the block size remains 128 bits.

> **Interview angle:** "AES-128 or AES-256?" — Both resist classical attacks; 256 offers more margin for long-lived data, 128 is faster. Key management matters far more than the choice.

**Modes of operation.** AES is a *block* cipher; a mode chains blocks to encrypt longer data. The mode is a security decision:

- **ECB** encrypts each block independently, so identical plaintext blocks yield identical ciphertext blocks and patterns leak. Never use ECB for real data.
- **CBC** chains blocks, hiding patterns, but gives confidentiality only; tampering may go undetected without a separate integrity mechanism.
- **GCM** is an *AEAD* mode — Authenticated Encryption with Associated Data — giving confidentiality *and* integrity: decryption fails if ciphertext was altered. GCM is the common modern default, including in TLS 1.3. Its critical rule: never reuse a key with the same nonce (per-message unique value); good libraries generate nonces internally. In practice you will meet three TLS 1.3 AEAD suites — AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305; the standard also defines two AES-128-CCM suites (including the 8-octet-tag variant) that are rarely negotiated outside constrained deployments.

> **Common misconception:** "Encrypted means tamper-proof." — Encryption without authentication (ECB, raw CBC) hides content but may not detect modification. Integrity requires an AEAD mode, a MAC, or a signature — check for it explicitly.

#### Worked example: AES-256-GCM encrypts one card-record field

Meridian Pay encrypts a card-record field at the application layer. Values below are real AES-GCM outputs computed for this illustration, using a published test-style key; **never use an example key in production**.

| Input | Value (illustrative) | Notes |
|---|---|---|
| Key | `603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4` (256-bit) | DRBG-generated (§8); held as a DEK wrapped under a KEK (§9), never beside the record |
| Nonce (IV) | `cafebabefacedbaddecaf888` (96-bit) | Fresh random per encryption; stored in plaintext — must be unique, not secret |
| Plaintext | `4111-1111-1111-1111\|EXP 12/28` (29 bytes: 19 + 1 + 3 + 1 + 5) | Test card number/expiry; real cardholder data falls under PCI DSS (§11) |
| Associated data (AAD) | `meridianpay.example/card-record` | Authenticated, not encrypted: binds ciphertext to this record context |

AES in counter mode produces a keystream XORed with the plaintext; GHASH over ciphertext + AAD produces the tag:

```
Ciphertext (29 bytes): 9316d941c277e04aa7b34b4ae6c9e2f136db11b250146a3701068a7955
Auth tag   (128-bit):  7cb16edaf35d1792b3eae8f80946380e
Stored record:         nonce ‖ ciphertext ‖ tag   (+ AAD context known to the app)
```

Ciphertext length equals plaintext length — GCM adds no padding, so record size leaks plaintext size.

**Decryption reverses and verifies.** Unwrap the DEK, recompute the tag, and compare *before* releasing plaintext: match → return the field; mismatch → reject the record, no partial plaintext.

**Flip one bit and watch it fail.** Change the first ciphertext byte from `93` to `92`: the recomputed tag no longer matches, decryption aborts, and the application sees "record failed integrity check," not garbled data. For the SOC, a burst of tag failures on one table means corruption or tampering — alert on the count.

**Nonce reuse is the catastrophic failure.** Encrypt `4222-2222-2222-2222|EXP 01/29` (also 29 bytes) under the *same* key and nonce: ciphertext begins `9315da42c274e349…`, because the keystream is identical. XORing the ciphertexts cancels the keystream, yielding the plaintexts' XOR; reuse also exposes the GHASH subkey, enabling forged tags — confidentiality *and* integrity break. Defences: library-generated random 96-bit nonces or a counter construction, and respect the per-key limit in SP 800-38D: with random 96-bit nonces, at most **2^32 invocations per key** (at that count the nonce-collision probability is about 1.2 × 10^-10); a deterministic construction (fixed field plus counter) avoids the random-collision bound but must guarantee the counter never repeats or wraps. Rotate the key well before either limit.

**CBC, by contrast, hides tampering.** Encrypt `AMOUNT=0000100.00;TO=MERIDIAN!!` under AES-CBC with no MAC. CBC decryption XORs each block with the previous ciphertext block (the IV first), so flipping the IV bit aligned with the `1` in `0000100` turns it into `0000000` — a controlled edit, silently accepted, because CBC has no tag to fail. Flipping a bit in ciphertext block 1 garbles plaintext block 1 but flips the same-position bit in block 2, so a targeted edit is still possible if one garbled block is tolerable. And if the decryptor reveals *why* decryption failed (bad padding vs other errors), repeated queries become a padding oracle recovering plaintext byte by byte. CBC/ECB therefore need a MAC or replacement by AEAD, and error messages must not leak which check failed.

> **SOC angle:** AEAD tag failures and nonce-reuse findings are detection-worthy. Ask any team not "AES-256?" but "which mode, who generates nonces, what is the per-key data limit?"

**The key-distribution problem.** Both parties need the *same* secret, delivered over an already-secure channel — and anywhere that key exists in plaintext, it can be copied. "Who holds which key, and how did it get there?" is the dominant operational problem. Section 3 addresses moving keys safely; §9, reducing how many need moving.

## 3. Asymmetric encryption

**In one line:** a mathematically linked key *pair* — a public key anyone may hold, a private key only the owner holds — so secrets can be established without pre-sharing one.

What the public key encrypts, only the private key decrypts. What the private key signs, anyone with the public key can verify (§5). The private key never needs to travel — exactly the property symmetric encryption lacks.

- **RSA** rests on factoring large integers; common sizes 2048, 3072, 4096 bits. RSA can do key transport and sign.
- **ECC** rests on the elliptic-curve discrete logarithm problem and matches RSA strength with far smaller keys (256-bit ECC ≈ 3072-bit RSA): ECDSA signs, ECDH/ECDHE agree keys (P-256 in FIPS 186-5); Ed25519 is another widely deployed signature scheme.

Three operational facts matter more:

1. **Asymmetric operations are slow** for bulk data. Nobody encrypts a database file directly with RSA.
2. **Real systems use hybrid encryption: key establishment plus AEAD.** Modern design establishes a shared secret with a **key-encapsulation mechanism (KEM)** — ECDH/X25519 or ML-KEM — runs it through a key-derivation function (KDF) to produce symmetric keys, and encrypts the data with an AEAD mode. HPKE (RFC 9180) is the standardised form of this pattern. Speed of symmetric, distribution of asymmetric. The older variant, encrypting a symmetric key directly under an RSA public key, is **RSA key transport** and is only acceptable with proper padding (RSA-OAEP) as a legacy mechanism; raw ("textbook") RSA encryption of a key is unsafe, and TLS 1.3 removed RSA key transport entirely because later compromise of the long-term key exposed recorded sessions (§7).
3. **Private keys are the crown jewels.** Public keys can be published; private-key compromise breaks confidentiality or authenticity completely. The HSM guide exists to answer: where does the private key live, and who can use it?

#### Worked example: hybrid key establishment, with sizes

Meridian Pay's backup system sends an archive to the recovery team, HPKE-style (X25519 + HKDF-SHA256 + AES-256-GCM): (1) the sender generates an ephemeral X25519 pair and sends the **32-byte public share** with the archive; (2) each side combines its private value with the other's public value, deriving the same 32-byte shared secret, never transmitted; (3) HKDF turns that secret into a **32-byte AEAD key**; the ciphertext is archive size plus a **16-byte tag**, and the ephemeral private value is discarded. Where a DEK itself is transported, AES Key Wrap makes a 256-bit DEK **40 bytes**; legacy RSA-3072-OAEP would make it **384 bytes**. The SOC cares about custody of the recovery team's one private key: whoever holds it opens every archive.

## 4. Hashing

**In one line:** a hash function turns any input into a fixed-size fingerprint — same input, same fingerprint; the fingerprint reveals nothing usable about the input.

A cryptographic hash maps data of any length to a fixed-length digest: SHA-256 outputs 256 bits for one byte or one terabyte. Three properties make it cryptographic: **pre-image resistance** (cannot find an input for a given hash), **second pre-image resistance** (cannot find a different input with the same hash as a given input), and **collision resistance** (cannot find any two inputs with the same hash).

**The families.** SHA-2 (FIPS 180-4) is the workhorse; SHA-3 (FIPS 202, Keccak) is the standardised alternative. MD5 and SHA-1 are retired (practical collisions) — in legacy logs treat them as weak identifiers, not integrity evidence.

> **Common misconception:** "Hashing is a form of encryption." — It is not. Encryption is reversible with the key; hashing is one-way, with no key and no "decrypt." A system storing passwords "encrypted with SHA-256" has misunderstood both primitives.

#### Worked example: avalanche, birthday bounds, and why MD5 fell

**Avalanche.** Real SHA-256 digests, computed for this guide:

```
SHA-256("Meridian Pay")  = 2e1a5cbaf908d7b83f3dd251868ade27
                           da2ad1edf38827148fa18765e406adce
SHA-256("Meridian Pay.") = a177fc0a7ce87a8c2b8498bf911fc1ba
                            a07b412b3ed381cac7da088473b422cc
```

One added full stop flips roughly half the output bits, with no visible relationship between digests — the avalanche property. A hash cannot be "edited" toward a target; there is only brute force.

**Birthday bound.** Collision resistance is weaker than digest length suggests: by the birthday paradox, finding *any* two inputs with the same *n*-bit hash takes about 2^(n/2) work, not 2^n. In plain words: you do not need to match one specific fingerprint — any two matching fingerprints break it, and matches arrive at the square root of the space. For SHA-256 that is roughly **2^128** evaluations (the 50% point is about 1.18 × 2^128 (√(2 ln 2))) — beyond any plausible attacker, hence still approved. A 128-bit hash, by contrast, offers only ~2^64 collision resistance, within reach of a well-funded attacker — before any mathematical weakness is found.

**Why MD5 fell.** MD5 (128-bit) started at ~2^64 birthday resistance, then cryptanalysis collapsed it: practical collisions (2004), then *chosen-prefix* collisions used to forge a rogue CA certificate. SHA-1 followed (collision, 2017). Collision resistance dies first — migrate before the break is practical (SP 800-131A).

> **Interview angle:** "Why is a 256-bit hash only 128-bit strong against collisions?" — The birthday bound (~2^(n/2) trials). Pre-image attacks still cost ~2^256; state which attack you mean when quoting strength.

**Integrity use.** Meridian Pay hashes each backup before writing it to `SRV-BACKUP01` (10.0.5.23) and re-hashes on restore; matching fingerprints prove it intact.

> **SOC angle:** hashes are the SOC's universal file identifier. IOCs are commonly shared as SHA-256 hashes; endpoint tools, sandboxes, and threat platforms join on them. A one-byte change produces a brand-new, unrecognised hash — hash detection is precise but brittle, which is why behaviour-based detection exists alongside it.

**Passwords.** Use a per-password **salt** plus a slow **KDF** (bcrypt, scrypt, Argon2, PBKDF2; HKDF is for key derivation, not passwords). Unsalted MD5 leaks are mass-compromise events; salted Argon2 buys time.

## 5. MACs and digital signatures

**In one line:** a MAC proves "someone holding our shared key made this"; a signature proves "the holder of *this specific private key* made this" — to anyone.

Hashing detects accidental change, but anyone can recompute a hash after altering data. Detecting deliberate tampering requires a key.

**Message authentication codes.** A MAC combines the message with a shared secret through an approved construction and outputs a tag; the receiver recomputes and compares. **HMAC** (FIPS 198-1) builds a MAC from a hash such as SHA-256. A valid MAC proves integrity and authenticity — but only to key holders, and any holder could have produced the tag. A MAC gives no non-repudiation: Meridian Pay cannot prove to a third party *which* holder created a MAC'd message.

**Digital signatures.** A common cartoon says "the signer hashes the message and transforms the hash with the private key." That picture is exact for none of the modern schemes. **RSA-PSS** encodes the hash with a random salt and mask generation (EMSA-PSS), then applies the private exponent; verification applies the public exponent and *checks the recovered encoded structure* against the message hash via the mask generation function — it does not simply "recover and compare a hash." **ECDSA** combines the message hash, the private scalar, and a fresh random *k* into a pair (r, s); verification is an equation check involving (r, s), the hash, and the public point. **EdDSA (Ed25519)** hashes the message internally together with a key-derived prefix before computing the signature; there is no separate "hash, then transform" step the caller performs. RSA signatures, ECDSA, and EdDSA are common; FIPS 186-5 standardises the approved algorithms. A valid signature proves integrity and authenticity to anyone who trusts the key's binding to an identity (§6) and, with proper key custody, supports non-repudiation.

| | MAC (HMAC) | Signature |
|---|---|---|
| Keys | One shared secret | Private signs, public verifies |
| Who can create | Any key holder | Only the private-key holder |
| Who can verify | Any key holder | Anyone with the public key |
| Non-repudiation | No | Yes (with PKI + custody) |
| Typical use | API signing, session integrity | Code signing, certificates, TLS authentication |

**What signing really proves:** whoever controlled the private key endorsed exactly those bytes — not that the signer was honest or uncompromised. A build server with a stolen key produces valid signatures on malicious code; hence code-signing keys are among the most protected, and signing is heavily logged.

Meridian Pay code-signs its mobile app; phones verify against its certificate. The SOC question is not only "is the signature valid?" but "was it produced by the authorised pipeline, at an authorised time, for an authorised build?"

#### Worked example: the same release, signed with RSA-3072 and with ECDSA P-256

Meridian Pay signs `Meridian Pay mobile app release 4.2.1` (standing in for the package hash) both ways, at comparable strength (~128-bit security):

| | RSA-3072 (RSASSA-PSS, SHA-256) | ECDSA P-256 (SHA-256) |
|---|---|---|
| Private key | 3072-bit modulus factors | 256-bit scalar (32 bytes) |
| Public key | Modulus 384 bytes; encoded SubjectPublicKeyInfo (as carried in certificates) **422 bytes** | Uncompressed point **65 bytes** (`0x04` ‖ x ‖ y; raw x‖y is 64 bytes); SubjectPublicKeyInfo encoding **91 bytes** |
| Signature size | **384 bytes** — exactly the modulus size | **64 bytes** raw (r‖s); ~70–72 bytes DER (test signature: 71) |
| Sign | Private exponentiation (CRT-accelerated); slowest operation here | One scalar multiplication; fast, constant-size output |
| Verify | Public exponentiation — fast (small public exponent) | Two scalar multiplications; sub-millisecond class in local software — an HSM verification additionally costs network round-trip and device processing, typically milliseconds |

**Signing (both):** hash the package (SHA-256), then RSA-PSS encodes the hash with a random salt (EMSA-PSS) and applies the private exponent, while ECDSA combines the hash, private scalar, and a fresh random *k* into (r, s). **Verification (both):** re-hash the package; RSA-PSS applies the public exponent and verifies the encoded structure against the hash via the mask generation function, while ECDSA checks the (r, s) equation against the public point and hash. Any changed byte changes the hash (§4 avalanche) and verification fails.

**Why ECC wins on size and speed.** Elliptic-curve discrete logarithms resist the sub-exponential attacks on factoring, so 256-bit ECC matches 3072-bit RSA with a key-size ratio of 12× (3072 ÷ 256) and a signature-size ratio of 6× (384 ÷ 64 raw bytes) — smaller certificates and handshakes (§7), faster signing. RSA remains for compatibility; RSA *verification* is very fast. ECDSA cautions: per-signature random *k* must never repeat (reuse reveals the key), and implementations must be constant-time — reasons signing keys belong in validated modules (guide 01).

For Meridian Pay, custody is the decision: the key lives in the `codesign` HSM partition (guide 01 §7), the pipeline authenticates to request signatures, and each is logged with build ID and timestamp, so "valid signature, wrong build" is detectable.

## 6. Certificates and PKI

**In one line:** a certificate is a signed statement binding a public key to an identity; PKI is the system of authorities that issue, chain, and revoke those statements.

A public key alone is just a number. Trusting that "this key belongs to `www.meridianpay.example`" requires someone already trusted to vouch for the binding. That vouching is a **certificate**: subject identity, public key, validity dates, permitted uses, and the signature of the issuing **certificate authority (CA)**. The format is X.509, profiled in RFC 5280.

Fields to recognise: **Subject Alternative Names** (validation checks SANs, not the legacy Common Name); **Issuer**; **validity period**; **key usage**; **serial number** (the revocation handle).

**Chain of trust.** A **root CA** holds a self-signed certificate trusted because it was installed in a trust store. The root signs **issuing (intermediate) CA** certificates; issuing CAs sign **leaf** certificates. Validation walks leaf → intermediate(s) → root, checking signatures, validity, and usage. A chain not terminating in a trusted root is not trusted.

**Why the root key is the crown jewel.** Its holder can mint certificates for *any* identity trusting that root, with no higher authority to appeal to. Root keys therefore live offline, are used rarely, and sit under hardware protection, multi-person authorisation, and formal ceremonies (§10) — Meridian Pay's pattern: offline root, online issuing CA, leaves for services.

> **Interview angle:** "What happens if the root CA key leaks?" — Every certificate chaining to that root becomes suspect, because fraudulent certificates are indistinguishable from real ones. Recovery means distrusting the root everywhere and re-issuing the hierarchy — an estate-wide event. Hence offline, hardware-protected, multi-person custody.

**Revocation.** A **CRL** is a signed list of revoked serials; **OCSP** (RFC 6960) answers per-certificate status. Stale CRLs, unreachable responders, and "soft-fail" clients each silently revive revoked certificates.

**Revocation failure, as a timeline.** Monday 09:00: Meridian Pay finds a web-server private key in a repository and revokes the leaf; OCSP now answers "revoked." Most clients reject it — but one caches CRLs for 24 hours and another soft-fails (proceeds if OCSP is unreachable). Tuesday 02:00: the attacker presents the revoked certificate to those two clients; both accept. The revocation was prompt; the *checking* failed. Treat revocation-check failures and soft-fail settings as findings, and confirm the estate actually rejects a revoked certificate.

> **SOC angle:** certificate telemetry is high-value monitoring: expiry within 30/14/7 days, issuance outside change windows, chains to unexpected roots, revocation-status failures, and any root/issuing key use outside a scheduled ceremony. Certificate Transparency logs let you detect mis-issuance for your domains even when you did not request the certificate.

## 7. TLS in one handshake

**In one line:** TLS 1.3 (RFC 9846, obsoleting RFC 8446) agrees fresh session keys, proves the server's identity with a certificate and a signature, then encrypts everything — and the long-term private key is used only to sign, never to decrypt traffic.

TLS protects data in motion: web traffic, APIs, database connections, syslog over TLS. TLS 1.3 (RFC 9846) is current; TLS 1.2 remains widely deployed; SSL and TLS 1.0/1.1 are deprecated and must not be used.

#### Worked example: a TLS 1.3 handshake with `www.meridianpay.example`, step by step

A browser connects to `www.meridianpay.example` (203.0.113.20); the server's long-term key lives in an HSM partition (guide 01).

1. **ClientHello (plaintext).** The client offers TLS 1.3 and AEAD suites, and sends *key shares* (ephemeral ECDHE public values, e.g. X25519), a 32-byte random, and SNI for certificate selection.
2. **ServerHello (plaintext).** The server picks the suite and one key-share group, generates its own ephemeral ECDHE pair, and returns its public share and random. Everything after this is encrypted.
3. **Shared secret (computed independently, never transmitted).** Each side combines its ephemeral private value with the other's public share (ECDHE) and derives the same secret; an observer seeing both public shares cannot. In plain words, both sides mix the shared secret with a fingerprint of everything said so far (HKDF over the secret, randoms, and transcript hash): same inputs, same *handshake keys* — and the keys are tied to this exact conversation, so tampering with any earlier message changes them.
4. **Encrypted server flight.** The server sends its certificate chain (§6), then **CertificateVerify**: a signature with its *long-term private key* over the transcript hash. **This is the HSM step** — the server holds no key; it requests the signature from the HSM partition over an authenticated session and receives signature bytes (guide 01 §4); the key never leaves the hardware and the operation is audit-logged. A **Finished** HMAC closes the flight.
5. **Client verification.** Chain to a trusted root, SAN against `www.meridianpay.example`, validity, revocation, CertificateVerify signature, Finished HMAC — any failure aborts the connection.
6. **Client Finished and session keys.** The client sends its Finished HMAC; both sides derive *application traffic keys* and HTTP flows under AES-GCM or ChaCha20-Poly1305 (§2). Ephemeral private values are discarded.

**Where the HSM sits:** only step 4 touches it, once per full handshake, for one signature; bulk encryption runs on the server with in-memory session keys. TLS HSM sizing is about *signatures per second* and latency, not bandwidth — and a compromised server can request signatures while the attacker is present (detectable, revocable) but cannot walk away with the key.

**Session resumption and ticket keys.** Most connections resume rather than repeat the full handshake: the server issues session tickets (resumption secrets encrypted under a server-side **session-ticket key**) and the client resumes with a pre-shared key (PSK), optionally mixing in fresh ECDHE. Forward secrecy for resumed sessions then depends on ticket-key custody: long-lived or widely shared ticket keys weaken the guarantee, so ticket keys need short lifetimes and disciplined fleet-wide rotation — a ticket key is a key with a cryptoperiod (§10), not a configuration string. TLS 1.3 early data (0-RTT) under a resumption PSK is replayable by design; allow it only for idempotent requests. Implementation-guide sizing counts resumed handshakes separately because a resumed handshake may need no HSM signature.

**Forward secrecy.** Session keys descend from ECDHE values generated for this connection, then destroyed. A long-term key stolen next year lets the thief impersonate the server *going forward* (until revocation) but not decrypt today's recorded traffic. TLS 1.2 RSA key transport failed exactly here; TLS 1.3 removed it.

Four properties, each a SOC-relevant fact:

- **Forward secrecy.** Session keys come from discarded ephemeral shares; stealing the long-term key later does not decrypt recorded sessions (worked example above).
- **The private key only signs.** It never decrypts traffic — so an HSM protecting a TLS key must sign fast on demand while the key never leaves the hardware (guide 01).
- **Authentication is certificate-based, not IP-based.** DNS or IP spoofing alone does not defeat TLS; a fraudulently issued certificate does — hence Certificate Transparency monitoring (§6).
- **Failure should be loud.** Expired, mismatched, untrusted, or revoked certificates should abort the handshake. Alerts on those failures — and any configuration suppressing them — are SOC signals.

> **SOC angle:** monitor (1) certificate inventory/expiry, (2) handshake-failure spikes, (3) downgrade to TLS 1.0/1.1 or weak suites. A TLS private key in a share or repository is an identity compromise: reissue with a new key pair and revoke the old certificate.


## 8. Randomness and entropy

**In one line:** every key, nonce, and ephemeral share begins as random bits; predictable randomness makes the cryptography built on it decoration.

Keys generated from predictable sources — timestamps, process IDs, poorly seeded generators — can be brute-forced by regenerating the same sequence. Historical failures of this kind have broken real products: keys that looked 256-bit strong were drawn from a space an attacker could enumerate.

- **Entropy** is unpredictability harvested from physical/system sources (hardware noise, timing jitter) — the raw material.
- A **DRBG** (SP 800-90A: Hash_DRBG, HMAC_DRBG, CTR_DRBG) expands a seeded entropy input into key-generation output. It is deterministic given its seed, so seed entropy and secrecy are everything; DRBGs are reseeded and health-tested.

**Weak randomness, quantified.** If a generator is seeded with the time in seconds, an attacker who knows the creation day faces only 86,400 candidate seeds (about 2^16.4) — the day's keys enumerate in well under a second. Even a full 32-bit seed space (about 4.29 billion) is a small search. The key looks 256-bit; its strength is the seed space. After any RNG defect, ask: how large was the seed space, over what window, and does enumerating it reproduce production keys?

Generate keys only via an approved DRBG seeded from validated entropy (OS RNG, or an HSM generator for high-value keys). Never invent randomness. Nonces need per-key uniqueness (§2); VM cloning can duplicate RNG state (platforms reseed on resume). For the SOC, RNG failures become forensic questions — which keys were generated on the affected version, do systems share keys? — deciding patching vs mass re-keying.

## 9. Key hierarchy and envelope encryption

**In one line:** keys protect keys — data is encrypted under a data key, the data key is wrapped under a key-encryption key, and that key is protected by a root key that almost never moves.

This is the core concept for everything after this guide. Envelope encryption separates *encrypting data* from *protecting the keys that encrypt data*:

| Tier | Name | Protects | Lives | Changes |
|---|---|---|---|---|
| 1 | Data-encryption key (DEK) | The data: database pages, files, backups | With the data, only in wrapped form | Per object/backup, or short rotation |
| 2 | Key-encryption key (KEK) | DEKs (wraps/unwraps them) | Key manager or HSM | Periodic rotation (months to a year typical) |
| 3 | Root / master key | KEKs | HSM, strongest custody | Rarely, by design |

**How it works.** Meridian Pay's backup system generates a fresh DEK, encrypts the archive with AES-GCM, and asks the key manager to wrap the DEK under a KEK. The wrapped DEK is stored with the archive on `SRV-BACKUP01` (10.0.5.23); the KEK never leaves the key manager. On restore, the key manager authenticates the requester, checks policy, unwraps, and the archive decrypts. Archive plus wrapped DEK yields nothing without the KEK; a compromised backup server still faces authentication, policy, and audit.

Database TDE has the same shape: pages under a database key, protected by a master key held outside the database.

**Why wrapping makes rotation cheap.** Rotating a DEK re-encrypts all its data; rotating a KEK merely re-wraps DEKs. Rotate upper tiers on schedule or suspicion; re-encrypt data only when a DEK is suspect. Blast radius is bounded: one DEK exposes one object; one KEK is recoverable by re-wrapping *provided* wrapped DEKs were not also exposed.

Wrapping uses approved constructions (AES Key Wrap, RFC 3394/5649) that detect tampering. Wrapped keys are ciphertext — safe to store, useless without the wrapping key.

**"Non-extractable" means no wrap-out at all — do not conflate it with backup.** In PKCS#11, `CKA_EXTRACTABLE = CK_FALSE` means `C_WrapKey` **must fail**: no wrapped blob leaves for the application to carry away. HSM backup/cloning (guide 01) is a separate vendor mechanism — partition contents replicated device-to-device inside a cloning domain under officer control, never exposed to the application. That distinction lets the SOC tell a legitimate clone (no application-visible blob) from exfiltration-preparation wrap-out (exactly the event to alert on).

> **Common misconception:** "Envelope encryption encrypts data twice, so it is twice as strong." — No: data is encrypted once, under the DEK. The strength is operational — cheap rotation, bounded compromise, central policy and audit at the KEK tier, and a root key guarded by hardware and multi-person control because it is used rarely.

Ask of any system: how many tiers, where does each live, what authenticates an unwrap, is it logged, what happens when a KEK rotates or is destroyed?

## 10. The key lifecycle

**In one line:** a key is born, activated, used, rotated, retired, archived, and destroyed — and every transition is a controlled, auditable event.

Algorithms get the attention; lifecycle gets the incidents (NIST SP 800-57 Part 1).

**Stages:** generation → registration/distribution → use → rotation → suspension/revocation → archiving (decrypt/verify only) → destruction with evidence. Key backup under equal or stronger controls runs across the whole life: an unrecoverable key means undecryptable data.

**Key states (SP 800-57):**

| State | Meaning | Permitted use |
|---|---|---|
| Pre-activation | Generated, not yet authorised | No protect/process use; key confirmation and distribution are permitted |
| Active | In normal service | Protect and process (encrypt/sign, decrypt/verify) |
| Suspended | Temporarily withdrawn (e.g. under investigation) | Processing only or none, per policy; reversible |
| Deactivated | Retired from protecting new data | Process only: decrypt/verify historical data |
| Compromised | Known or suspected exposure | None, except controlled recovery |
| Destroyed | Material erased | None; metadata and audit history remain |

State discipline makes rotation safe: v2 becomes Active while v1 moves to Deactivated — still decrypting yesterday's backups, barred from encrypting today's — so rotation needs no downtime.

**Cryptoperiods** cap key-use lifetime by data volume, strength margin, and compromise impact (SP 800-57 guides; policy sets numbers): session keys minutes; private signature keys a suggested 1–3 years of originator usage (CA keys are the recognised long-lived exception, which is why root/issuing cryptoperiods run to years under ceremony control); symmetric key-wrapping keys under 2 years of originator usage, with recipient (decrypt/unwrap-only) usage under originator usage plus 3 years. Quote the SP 800-57 suggested windows when you set a number, and record any deviation with its justification.

**Separation of duties and split knowledge.** No single person should create, use, and destroy a high-value key alone: *separation of duties* assigns lifecycle steps to different roles (guide 01); *split knowledge / dual control (M-of-N)* requires any M of N custodians to cooperate (e.g. 2 of 3 officers to activate a root key), evidenced by key ceremonies.

> **SOC angle:** every transition is an auditable event and a detection source: generation outside a ceremony window, activation without quorum, export-policy changes, suspension/destruction of production keys, unwrap requests from unusual requesters. Ask any key-management system for one key's complete biography — who generated it, who used it, when its state changed, when it was destroyed. If it cannot produce one, it cannot support incident response or audit.

#### Worked example: one year in the life of Meridian Pay's TDE master key

Meridian Pay's TDE master key (KEK tier, §9) runs 12 months *protecting new data*, with a longer decrypt-only tail because backups outlive rotation.

| When | Event | State (SP 800-57) | What is permitted |
|---|---|---|---|
| 2026-01-12 | **Generation ceremony.** v1 generated in the HSM under dual control; script, witnesses, audit entry recorded; wrapped backup to the backup HSM | Pre-activation | Nothing — not yet authorised |
| 2026-01-13 | **Activation** after change approval; TDE wraps new database keys under v1 | Active | Protect (wrap DEKs) and process (unwrap) |
| 2026-04-10 | **Quarterly review.** Unwraps reconciled to hosts/tickets | Active | Unchanged; evidence filed |
| 2026-07-08 | **Quarterly review.** Legacy service account found unwrapping — access removed | Active | Unchanged |
| 2026-10-06 | **Quarterly review.** Rotation rehearsed; rollback confirmed | Active | Unchanged |
| 2027-01-11 | **Rotation.** v2 generated and activated; all DEKs re-wrapped under v2 (data not re-encrypted, §9); v1 transitions in the same window | v2: Active · v1: Deactivated | v2 wraps/unwraps; v1 only *processes* (restores) |
| 2027-01-12 → 2033-01 | **Decrypt-only tail.** Pre-rotation backups still unwrap via v1; alert if v1 is asked to protect new data | v1: Deactivated | Process only |
| 2033-01-15 | **Archive review.** Last v1-era backup passes retention and is destroyed; nothing needs v1 | v1: Deactivated (archive) | Process only; nothing left |
| 2033-01-20 | **Destruction** under quorum with witness; wrapped copies destroyed in the same ceremony; certificate retained | Destroyed | None; metadata/audit remain |

Three lessons. **Rotation is a state transition, not an event**: the rule "v1 must never protect new data" makes it real. **The cryptoperiod has two clocks** — 12 months protecting, years processing — because destroying v1 at rotation would destroy pre-rotation backups. Note the honest deviation: v1's roughly six-year processing tail (seven years total) exceeds SP 800-57's suggested recipient-usage window (originator usage plus 3 years). Meridian Pay accepts this deliberately, because backup retention — not key policy preference — sets the tail; the deviation is recorded, v1 is barred from protecting new data, and every v1 unwrap in the tail is alerted on. A deviation you have written down and monitor is a decision; the same tail unexamined is drift. **Every row is evidence** (script, sign-offs, logs, certificate); a missing row gaps the key's biography (§10 SOC angle).

## 11. Standards you will hear

**In one line:** FIPS 140-3 grades how well a module protects keys, SP 800-57 governs key management, PKCS#11 and KMIP are how applications request cryptographic services, PCI rules govern payment keys, and FIPS 203/204/205 prepare for quantum computers.

**FIPS 140-3**, *Security Requirements for Cryptographic Modules*, adopts ISO/IEC 19790 with NIST modifications. It grades a module — software library to rack-mounted HSM — across eleven requirement areas (interfaces, roles/authentication, physical security, sensitive-parameter management, self-tests, and others); the overall level (1–4) equals the lowest area rating. Validation runs through the Cryptographic Module Validation Program (CMVP); the certificate record — not a datasheet — states what was validated, at what level, in which configuration.

| Level | Plain English | Typical module |
|---|---|---|
| 1 | At least one approved algorithm; no physical protection required | Software libraries |
| 2 | Tamper *evidence* (seals, coatings, locks) + role-based authentication | Modules where after-the-fact detection suffices |
| 3 | Tamper *detection and response* (zeroization on enclosure opening) + *identity-based* authentication + protected entry/output of sensitive security parameters (encrypted transfer; split-knowledge manual entry) + environmental failure protection/testing | HSMs guarding high-value keys |
| 4 | Complete envelope vs penetration from any direction + mandatory environmental-attack protection + multi-factor authentication | Modules in hostile locations |

The jump that matters is Level 2 → 3: evidence becomes response, and "acting as officer" becomes "this named officer." M-of-N quorum is a separate mechanism: the role's authentication secret is split across N PED keys and any M of them rebuild it — distinctness comes from giving each key to a different named person, not from the module recognising individuals. In plain words: Level 3 means the box destroys its keys if attacked, knows which person is operating it, and was lab-tested in exactly this configuration; the certificate is the proof. Read certificates as written: the **overall** level is the lowest rated area, and certificates list exceptions (areas marked not applicable), so "Level 3 in every area" is not how a real certificate reads. Level 3 is the common HSM target. FIPS 140-2 certificates moved to the CMVP Historical list around 2026-09-21: modules on the Historical list are not accepted for new federal procurements, while existing deployments continue under each agency's risk decision **(verify current CMVP wording)**. Always check certificate number, validated firmware, and approved-mode conditions.

> **Interview angle:** "What does FIPS 140-3 Level 3 mean?" — An accredited lab validated the module, in a specific configuration, at an overall Level 3 (the lowest rated area, with any not-applicable areas listed as exceptions on the certificate): tamper response with zeroization, identity-based operator authentication, and protected entry/output of sensitive security parameters. It describes the module, not the surrounding system — verify it on the CMVP certificate, not the brochure.

**Common Criteria** (ISO/IEC 15408) can evaluate a broader product (management, audit, access control) where FIPS 140-3 focuses on the module; the marks answer different questions.

**PCI DSS / PCI PIN.** PCI DSS requires strong cryptography with formal key management for cardholder data, including split knowledge and dual control. PCI PIN governs PIN processing, key-block protection (TR-31), and ceremonies — Meridian Pay's card-issuing team lives under these rules (guide 03).

**PKCS#11** (OASIS) is how applications use HSMs: session, authenticate, key handles, mechanisms (guide 01 §4). **KMIP** (OASIS) requests central lifecycle operations (create, get, activate, revoke, destroy) from a key manager over mutually authenticated TLS. PKCS#11: "use this key in hardware"; KMIP: "manage keys centrally" (guide 02).

**Post-quantum cryptography.** A large quantum computer running Shor's algorithm would break RSA/ECC. NIST's replacements (August 2024): **FIPS 203** (ML-KEM), **204** (ML-DSA), **205** (SLH-DSA). Today this means *crypto-agility* — inventory RSA/ECC, prefer hybrid establishment, choose PQC-ready products — because data encrypted now may be harvested for later decryption. Product PQC support is **(verify current)**.

> **SOC angle:** treat the key inventory — every key, type, state, owner, cryptoperiod, location — as a crown-jewel asset register; without it, a key-compromise incident cannot be scoped.

## 12. Where Thales fits

Thales enters where keys need a protected home and central governance: **Luna HSMs** generate, hold, and use keys without exposing them ([guide 01](01-hsm-fundamentals.md)); **CipherTrust Manager** provides policy, lifecycle, inventory, and audit above them. The following guides take Meridian Pay from concepts to a working design.

## Key takeaways

- Four goals — confidentiality, integrity, authenticity, non-repudiation — each provided by specific primitives. Name the goal before choosing the primitive.
- Kerckhoffs's principle: algorithms are public; security lives in keys and correct use. Key management, not algorithm choice, is where systems fail.
- AES-GCM moves bulk data; RSA/ECC establish and protect symmetric keys; hybrid encryption combines both. In TLS 1.3 the long-term private key only signs.
- Hashing is not encryption. SHA-2/SHA-3 fingerprint data and identify files for IOC matching; MD5/SHA-1 are retired; passwords need salts and slow KDFs.
- HMAC authenticates to key holders; signatures authenticate to anyone and support non-repudiation with proper custody. PKI (X.509, RFC 5280) binds keys to identities; the root key is the crown jewel.
- Envelope encryption (DEK → KEK → root) makes rotation cheap and compromise bounded. The SP 800-57 lifecycle turns key handling into auditable, monitorable events.
- FIPS 140-3 Level 3 = tamper response with zeroization + identity-based authentication, verified on the CMVP certificate. PKCS#11 uses HSM keys; KMIP requests central key management; FIPS 203/204/205 are the PQC successors.

## Things that change

- **FIPS 140-2 → 140-3.** 140-2 certificates moved to the CMVP Historical list around 2026-09-21 — no new federal procurements against them; existing deployments continue under agency risk decisions. Re-check CMVP status and successor dates before citing validation status **(verify current)**.
- **Algorithm approvals.** NIST revises approved algorithms, key sizes, and transition timelines (see the current SP 800-131A revision) when you set key sizes and cryptoperiods **(verify current)**.
- **PQC adoption.** FIPS 203/204/205 are final; product support, hybrid TLS, and CMVP validation of PQC modules move quickly. Treat specific product claims as **(verify current)**.
- **TLS and public PKI practice.** RFC 9846 obsoleted RFC 8446 in July 2026 (wire-compatible TLS 1.3 revision) — cite 9846 for TLS 1.3; RFC 5280 remains the X.509 profile. CA/Browser Forum requirements (certificate lifetimes, revocation) change on their own schedule **(verify current)**.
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
- IETF RFC 9846, *TLS 1.3* (obsoletes RFC 8446) — https://www.rfc-editor.org/rfc/rfc9846
- IETF RFC 9180, *Hybrid Public Key Encryption (HPKE)* — https://www.rfc-editor.org/rfc/rfc9180
- NIST SP 800-38D, *Galois/Counter Mode (GCM)* — https://csrc.nist.gov/pubs/sp/800/38/d/final
- IETF RFC 5280, *X.509 PKI Certificate and CRL Profile* — https://www.rfc-editor.org/rfc/rfc5280
- IETF RFC 6960, *OCSP* — https://www.rfc-editor.org/rfc/rfc6960
- IETF RFC 3394, *AES Key Wrap* — https://www.rfc-editor.org/rfc/rfc3394
- OASIS PKCS #11 — https://www.oasis-open.org/standards/#pkcs11
- OASIS KMIP — https://www.oasis-open.org/standards/#kmipv2.1
- PCI Security Standards Council document library — https://www.pcisecuritystandards.org/document_library/
