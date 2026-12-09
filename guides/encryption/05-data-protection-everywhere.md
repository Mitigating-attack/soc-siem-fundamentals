# Data Protection Everywhere: Rest, Transit, Use, and Post-Quantum

> Part of the SOC & SIEM Fundamentals series, in the Encryption section. Encryption must follow data through disks, databases, email, messages, and VPNs — and survive a quantum adversary already recording traffic. This guide maps controls to data states and covers the post-quantum transition (ML-KEM/ML-DSA). Next: [SOC Playbook: Encryption Attacks](06-soc-playbook.md).
>
> **Last verified: 2026-12.** Standards cited inline — SP 800-38E (XTS), RFC 9580 (OpenPGP), RFC 8551 (S/MIME), RFC 7296 (IKEv2/IPsec), FIPS 203/204/205 (PQC). Anything tagged **(verify current)** is a moving detail to re-check against the issuing body's current publication.

**In one line:** match the control to the data state — TLS/VPN for transit, AEAD/TDE for rest, field-level encryption and confidential computing for use — and start post-quantum hybrid key exchange now for anything that must stay secret for years.

## What you'll learn

- The three data states and which encryption control actually answers which threat.
- Disk/file/database encryption: AES-XTS, per-file keys, TDE and Always Encrypted-style field protection.
- Email (PGP/S-MIME), messaging (Signal protocol), and VPNs (IPsec/WireGuard) as hybrid-encryption applications.
- Post-quantum status: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), hybrid deployment, harvest-now-decrypt-later.

## 1. Three states, three control families

**In one line:** "encrypted" is meaningless without the state: transit encryption stops wiretaps, rest encryption stops stolen media, in-use protection stops the application-layer attacker — most breaches exploit the gap between states.

| State | Threat | Controls | Gap attackers use |
|---|---|---|---|
| In transit | Sniffing, MITM, downgrade | TLS 1.3, IPsec/WireGuard, SSH, DNS-over-HTTPS | Endpoint compromise; TLS inspection middleboxes |
| At rest | Stolen disk/snapshot/backup, media disposal | AES-XTS volumes, TDE, object-store SSE, field AEAD | App-layer access decrypts transparently; keys beside data |
| In use | Memory scraping, malicious insider, compromised app | Field-level AEAD (decrypt only in enclave/service), confidential computing (TEEs), tokenisation | Plaintext must exist somewhere; side channels |

**Worked trace — Meridian Pay card number lifecycle:** browser→TLS 1.3 (transit) → API decrypts in memory (use: mlock, no logging, tokenise immediately) → vault stores field AEAD ciphertext under envelope DEK (rest, application layer) → database volume AES-XTS + TDE (rest, media layer) → backups encrypted with separate backup KEK, offline copy (rest + availability). Each layer assumes the previous one can fail; the SOC monitors the *decryption events* (KMS calls, tokenisation detokenise calls) because that is where plaintext reappears.

**Tokenisation vs encryption:** tokenisation replaces the PAN with a surrogate token (vault-held mapping) — systems downstream never hold card data at all (PCI scope reduction). Encryption keeps data recoverable by key-holders. Choose per data class; combine (encrypt the vault).

## 2. Disk, file, and database encryption

**In one line:** volume encryption (AES-XTS) defeats stolen media; TDE defeats stolen database files; field-level AEAD defeats database-layer attackers — layer them, and never store keys with the data they protect.

**Disk/volume (AES-XTS, SP 800-38E):** XTS is a tweakable mode for storage sectors (no integrity tags per sector; length-preserving). LUKS2 (Linux), BitLocker (Windows), FileVault (macOS) derive volume keys from passphrases (Argon2/PBKDF2) or TPM-sealed keys. TPM sealing binds decryption to measured boot state — stolen disk in another machine stays sealed. SOC notes: pre-boot auth + recovery-key escrow (lost keys = lost data); hibernation/swap must be inside the encrypted volume.

**File/object:** per-file DEKs wrapped by KEKs (cloud SSE-KMS pattern): compromise of one DEK exposes one object; crypto-shredding per object/tenant (guide 04 §4). Client-side encryption (keys never reach the provider) vs server-side (provider holds keys; protects media, not provider-layer access) — state which threat you are buying.

**Database:** TDE (transparent data encryption) encrypts data files/logs with a database encryption key wrapped by a master key (HSM/KMS-backed) — protects stolen files/backups, transparent to queries (hence: SQL injection still reads plaintext). Column/field AEAD (Always Encrypted pattern) encrypts sensitive columns client-side; the DB engine sees ciphertext, with equality-search trade-offs (deterministic encryption leaks equality — the ECB lesson in database dress; use randomised AEAD + separate search indexes/tokens where possible). **Worked rule:** TDE for media compliance, field AEAD for card/identity fields, tokenisation where downstream systems need references, not values.

> **Common misconception:** "TDE enabled = database breach safe." — TDE answers stolen-media; a compromised app credential queries plaintext through the engine. Field-level encryption + least-privilege decrypt rights + KMS audit (guide 06) answer the app-layer case.

## 3. Email and messaging: end-to-end where possible

**In one line:** transport encryption (TLS between mail servers) protects hops; end-to-end encryption (PGP/S-MIME for email, Signal protocol for messaging) protects content from the servers themselves — with key-discovery and metadata trade-offs.

**Email:** SMTP TLS (STARTTLS, MTA-STS/DANE for policy) encrypts server-to-server hops but mail rests readable on servers. **S/MIME** (RFC 8551): X.509 certificates, hybrid encryption (AES content key wrapped to recipient cert), signatures — enterprise-friendly PKI, central directory. **OpenPGP** (RFC 9580): web-of-trust/key-server model, hybrid encryption + signatures — strong E2E, historically hard key discovery/usability. Both leak metadata (sender/recipient/subject often plaintext); both fail if endpoint keys are lost (no recovery = no mail). SOC: DKIM/SPF/DMARC authenticate domains, not content confidentiality — do not conflate (see email-phishing rules).

**Messaging — Signal protocol:** X3DH key agreement (prekeys for offline initiation) + Double Ratchet (per-message keys: forward secrecy + post-compromise security — a stolen current key neither decrypts past messages nor future ones after ratchet steps). Sealed sender reduces metadata. WhatsApp/Signal/iMessage-class systems deploy variants. SOC reality: E2E messaging content is unavailable by design; investigations pivot to endpoints, backups (encrypt them E2E or they negate the protocol), and metadata lawfully available. Key transparency (verifiable key directories) is the modern answer to server key-substitution — **(verify current)** per platform.

## 4. VPNs: IPsec and WireGuard

**In one line:** VPNs are hybrid encryption for networks: IKEv2/IPsec (enterprise, certificate-based) and WireGuard (minimal, X25519 + ChaCha20-Poly1305) both provide authenticated encrypted tunnels — configuration discipline decides security.

| Property | IPsec (IKEv2, RFC 7296) | WireGuard |
|---|---|---|
| Key exchange | IKEv2: (EC)DHE + certs/PSK, EAP | Noise IK: static X25519 identities + ephemeral |
| Data plane | ESP: AES-GCM / ChaCha20-Poly1305 | ChaCha20-Poly1305, BLAKE2s HKDF |
| Identity | X.509 certificates (PKI) | Raw public keys (manual distribution) |
| Surface | Large (options, modes) — misconfiguration-prone | ~4k lines; fixed suite (agility by versioning) |
| Roaming | MOBIKE | Native (endpoint roaming by design) |

**Worked comparison:** Meridian Pay site-to-site to its bank: IKEv2 with certificates (existing PKI, revocation, audit) + AES-256-GCM ESP + PFS rekey hourly. Remote-access for engineers: WireGuard with per-device keys, short AllowedIPs, key rotation on device change. Both: disable legacy IKEv1/PSK-only modes, enforce strong DH groups (≥P-256/X25519), log tunnel establishment + key IDs. VPN encryption protects transit; it does not authenticate the human (pair with MFA/device posture — Authentication section) nor inspect content (guide 06 §3).

## 5. Post-quantum: ML-KEM, ML-DSA, and harvest-now-decrypt-later

**In one line:** a cryptographically relevant quantum computer running Shor's algorithm breaks RSA/ECC/DH; NIST standardised ML-KEM (key establishment) and ML-DSA/SLH-DSA (signatures) in August 2024 — deploy hybrid key exchange now for long-lived secrets, because adversaries record ciphertext today to decrypt tomorrow.

**Status (verified Dec 2026):**

| Standard | Algorithm | Job | Status |
|---|---|---|---|
| FIPS 203 | ML-KEM (Kyber-derived) | Key encapsulation (replaces ECDH/RSA transport) | Final 13 Aug 2024; ML-KEM-768 default (Cat 3) |
| FIPS 204 | ML-DSA (Dilithium-derived) | Signatures | Final 13 Aug 2024; ML-DSA-65 general-purpose |
| FIPS 205 | SLH-DSA (SPHINCS+-derived) | Signatures (hash-based backup) | Final 13 Aug 2024 |
| FIPS 206 | FN-DSA (Falcon-derived) | Compact signatures | In development — **(verify current)** |
| — | HQC | Backup KEM (code-based) | Selected Mar 2025, standardisation ongoing — **(verify current)** |

NIST IR 8547 transition guidance deprecates quantum-vulnerable public-key algorithms after 2030 and disallows after 2035 **(verify current)**. Symmetric crypto survives with larger keys (Grover halves effective strength: AES-256 → ~128-bit quantum security; SHA-256 collision → ~85-bit — prefer SHA-384/512 for long-lived signatures).

**Hybrid deployment (the bridge):** TLS key exchange `X25519MLKEM768` combines classical ECDHE + ML-KEM-768: secure if *either* holds. Major browsers/servers deploy it by default **(verify current)**. Signatures migrate slower (certificates, code signing, firmware) — start with long-lived roots and firmware signing, where ML-DSA/SLH-DSA size costs (KB-scale keys/signatures) must be budgeted.

**Harvest-now-decrypt-later (HNDL) triage:** data whose secrecy lifetime exceeds the migration window (card vaults, health records, state secrets, long-term backups) is already at risk from recorded traffic. Prioritise: (1) hybrid PQ key exchange on external TLS/VPN, (2) inventory quantum-vulnerable usage (crypto-agility, guide 04 §5), (3) re-wrap long-lived archives under PQ-hybrid KEMs, (4) signature migration plan for roots/firmware. "We will migrate when quantum computers arrive" fails HNDL arithmetic: recordings made today decrypt then.

## 6. Chain links: WEP → WPA3; classical → post-quantum

**Link 1 — WEP.** **Weakness:** RC4 with 24-bit IV concatenated to the key (IV‖key into RC4 KSA), IV reuse within hours, CRC integrity (linear, forgeable). **Attack:** Fluhrer–Mantin–Shamir (2001, "Weaknesses in the Key Scheduling Algorithm of RC4"): weak IVs leak key bytes from first keystream byte (known SNAP header 0xAA); passive key recovery demonstrated within weeks (Stubblefield et al.); Klein/PTW optimisation (2007) recovered 104-bit WEP keys from ~40k frames (50%) — under a minute with injection. **Successor:** WPA2 (AES-CCMP, 802.11i) → WPA3 (SAE dragonfly handshake: forward secrecy, offline-dictionary resistance; 192-bit suite for enterprise). **Residual:** WPA2-PSK weak passphrases remain dictionary-crackable offline (PMKID/handshake capture); KRACK (2017) showed nonce-reuse via key-reinstallation in WPA2 implementations — patching + WPA3 migration + strong PSKs/802.1X are the controls. RC4 itself was prohibited in TLS by RFC 7465 (2015).

**Link 2 — Classical public-key → post-quantum.** **Weakness:** RSA/ECC/DH security rests on factoring/discrete-log — polynomial-time for Shor's algorithm. **Attack (prospective):** harvest-now-decrypt-later recording today; no public CRQC break yet — the chain link is a *scheduled* successor, unusual in this section and labelled as such. **Successor:** ML-KEM-768 hybrid key exchange (deployed), ML-DSA/SLH-DSA signatures (migrating). **Residual:** larger keys/signatures stress protocols (fragmentation, cert sizes); implementation side channels in new lattice code; dual-stack complexity during transition. Agility + inventory (guide 04 §5) decide whether migration is a project or a crisis.

## Things that change

- FIPS 206/HQC standardisation, IR 8547 dates, CNSA 2.0 timelines — **(verify current)** with NIST/NSA.
- Browser/server PQ hybrid defaults and ECH rollout — **(verify current)** per vendor.
- WPA3/802.11be enterprise guidance — **(verify current)** with Wi-Fi Alliance/IEEE.

## Interview angles

- "TDE vs field-level encryption?" — TDE protects files/media transparently (app queries still see plaintext); field AEAD protects values from the DB layer (client-side keys, search trade-offs).
- "Why hybrid PQ now if quantum computers don't exist yet?" — HNDL: recordings made today decrypt later; secrecy lifetime > migration window = already exposed.
- "WEP's fatal flaw in one sentence?" — 24-bit IV concatenated into RC4's weak KSA leaked key bytes (FMS 2001) — plus CRC "integrity" that authenticates nothing.

## Key takeaways

- State decides control: TLS/VPN (transit), XTS/TDE/field-AEAD (rest), tokenisation/TEEs/field decryption discipline (use). Layer them; monitor decryption events.
- TDE ≠ breach-proof; field AEAD + KMS audit answer app-layer attackers. Deterministic encryption leaks equality — the ECB lesson returns.
- Email/messaging E2E (PGP/S-MIME, Signal Double Ratchet) protects content from servers; metadata and backups remain the exposure.
- IPsec/IKEv2 (PKI-rich) vs WireGuard (minimal, fixed-suite): both sound when legacy modes are disabled and keys rotate.
- FIPS 203/204/205 are final (Aug 2024): deploy X25519+ML-KEM-768 hybrid now for long-lived secrets; signatures migrate next. HNDL makes "later" a breach decision.

## Deep dive: confidential computing and searchable encryption trade-offs

**In one line:** data-in-use protection (TEEs) and encrypted search both trade leakage for function — the SOC must know exactly what each leaks, because "encrypted" marketing hides the leakage profile.

**Confidential computing (TEEs):** Intel TDX / AMD SEV-SNP / ARM CCA isolate VM memory from hypervisor/host, with remote attestation (signed measurement of code+config) gating key release: KMS releases DEKs only to attested workloads. This answers cloud-operator and co-tenant threats for in-use data. Residuals: side channels (cache, speculative execution history), attestation PKI trust, and the fact that compromised *application code* inside the enclave still sees plaintext. Use for: multi-party analytics, key vaults, payment processing in cloud. Detect via attestation failures and unexpected measurements.

**Searchable / deterministic encryption leakage:** deterministic encryption (same plaintext → same ciphertext) enables equality search but leaks equality + frequency (ECB lesson). Order-preserving/revealing encryption leaks order (range queries) with known reconstruction attacks at scale. Property-preserving schemes are risk acceptances, not defaults: prefer tokenisation with search tokens, blind indexes (HMAC of normalised value under separate key, truncated to tune leakage), or enclave-side search. Document the leakage profile in the design record; the SOC monitors query patterns for reconstruction behaviour (bulk equality probes).

**Format-preserving encryption (FPE, FF1/FF3-1, SP 800-38G):** encrypts within the original format (16-digit PAN → 16-digit ciphertext) for legacy schemas. FF3-1 had practical attacks (Durak–Vaudenay 2017) leading to revised guidance — prefer FF1 with large domains or tokenisation; small-domain FPE (short PINs) is dictionary-vulnerable by construction.
