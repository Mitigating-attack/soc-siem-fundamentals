# Thales: Key Management and HSMs with CipherTrust Manager and Luna

> Part 21 of the SOC & SIEM Fundamentals series. Key management and HSMs from first principles: cryptography foundations, HSMs, CipherTrust Manager and the Luna family, ten use cases, implementation with SIEM monitoring, and troubleshooting/interview prep. One fictional company, Meridian Pay (`meridianpay.example`), carries every example, so concepts accumulate into a complete estate.
>
> **Last verified: 2026-12.** Product details tagged † / (verify current) — models, versions, licensing mechanics, log formats — must be checked against current vendor documentation. Standards content (NIST, RFC, OASIS) is cited to its source in each guide.

**In one line:** the safest key is one that never leaves hardware, managed by a system whose every action your SOC can see.

## Who this is for

**L1/L2 SOC analysts (monitoring).** Incidents will ask you "was the key exposed?"; your SIEM ingests HSM logs regardless. *Route:* [00](00-cryptography-foundations.md) §1, §9–§10 → [01](01-hsm-fundamentals.md) §8, §12 → [04](04-implementation.md) §8–§9 → [05](05-troubleshooting-and-interview.md) Part A.

**Security engineers (deploying).** Root-of-trust choices, ceremonies, HA/backup, migration, upgrades. *Route:* full ladder 00 → 05; [02](02-ciphertrust-manager.md) + [03](03-use-cases.md) as design references, 04 §3–§7 as delivery checklist.

**Interviewees.** Key management tests systems understanding, not slogans. *Fast route:* 00 key ideas (§2–§3, §6–§7, §9–§11) → 01 → 03 → 05 Parts B–C; then deepen with the full ladder.

## Learning path

| Guide | You'll be able to… | Reading time | Prerequisite |
|---|---|---|---|
| [00 Cryptography Foundations](00-cryptography-foundations.md) | Symmetric/asymmetric crypto, hashing, signatures, PKI, TLS, envelope encryption, key lifecycle | ~50 min | None |
| [01 HSM Fundamentals](01-hsm-fundamentals.md) | HSM guarantees, PKCS#11, roles, partitions, export/cloning, HA, Luna positioning † | ~45 min | 00 |
| [02 CipherTrust Manager](02-ciphertrust-manager.md) | Architecture, domains, policies, KMIP, connectors, clustering † | ~50 min | 00, 01 |
| [03 Use Cases](03-use-cases.md) | Ten problems (TDE, TLS, signing, PKI, BYOK/HYOK, files, secrets, payments, backup, and the banking end-to-end) → patterns + SOC angles | ~50 min | 01, 02 |
| [04 Implementation](04-implementation.md) | Phase 0, deployment, ceremonies, HA/backup/DR, migration, upgrades, SIEM monitoring (D1–D3) | ~55 min | 02, 03 |
| [05 Troubleshooting and Interview](05-troubleshooting-and-interview.md) | Fourteen failure-mode runbooks; 40+ interview questions in three tiers | ~45 min | 04; 00–03 |

## Rosetta table: same idea, different names

Cloud-KMS terms marked † (providers rename often; verify current).

| Neutral term | Thales term | Cloud-KMS term † |
|---|---|---|
| Key manager / key-management system | CipherTrust Manager † | KMS / Key Vault / Cloud KMS † |
| External key manager (cloud calls out) | CipherTrust Cloud Key Manager (HYOK/EKM patterns) † | External key store / external key manager † |
| HSM partition | Luna partition † | (provider HSM pools; no direct equivalent) † |
| PKCS#11 slot / token | Partition exposed as a token † | — |
| Security Officer | HSM Security Officer / Partition SO † | (IAM admin roles) † |
| Crypto Officer / key custodian | Crypto Officer † | Key administrator † |
| Crypto User | Crypto User † | Key user / cryptographic operator † |
| Key-encryption key (KEK) | Wrapping key / master key † | Key-encryption key † |
| Bring your own key | BYOK (import) † | BYOK / imported key material † |
| Hold your own key | HYOK / external key † | HYOK / external key store † |
| Key ceremony quorum | M-of-N quorum authentication (PED variants) † | (quorum approval in some services) † |

## Product map (families, one-line roles)

Every row is † (verify current). Describe, don't rank: roles, not recommendations.

| Family | One-line role |
|---|---|
| CipherTrust Manager † | Central key manager: lifecycle, policy, domains, audit, HSM root of trust |
| CipherTrust Transparent Encryption † | File/volume encryption agent with access policies |
| CipherTrust Cloud Key Manager † | Cloud key lifecycle: BYOK/HYOK for cloud KMS/SaaS |
| Database / application connectors † | TDE agents, EKM providers, data protection, tokenization |
| Secrets management † | Central application secrets/credentials |
| Luna Network HSM 7 † | Network HSM (password A700/A750/A790, PED S700/S750/S790; FIPS 140-3 L3, CMVP #4684) |
| Luna PCIe HSM 7 † | Card-form HSM for server-local operations |
| Luna Backup HSM † | Offline cloned-partition backup/restore device |
| Luna Cloud HSM † | Cloud-delivered HSM service |
| payShield † | Payment HSM: PIN, card issuance, payment ceremonies |

## Glossary

One line each, linked to the teaching section.

| Term | Meaning | Learn more |
|---|---|---|
| AEAD | Encryption that also authenticates (e.g. AES-GCM) | [00 §2](00-cryptography-foundations.md) |
| Auditor | Reads the secure audit log; cannot use keys | [01 §6](01-hsm-fundamentals.md) |
| BYOK | Bring your own key: generate externally, import into a cloud KMS | [03 UC5](03-use-cases.md) |
| Certificate (X.509) | Signed public-key-to-identity binding | [00 §6](00-cryptography-foundations.md) |
| Cloning (HSM) | Copying partitions between HSMs for HA/backup under policy | [01 §8](01-hsm-fundamentals.md) |
| Crypto Officer | HSM role that manages keys in a partition | [01 §6](01-hsm-fundamentals.md) |
| Cryptoperiod | Maximum authorised lifetime of a key version | [00 §10](00-cryptography-foundations.md) |
| DEK | Data-encryption key: encrypts the data itself | [00 §9](00-cryptography-foundations.md) |
| Domain | Tenant boundary for keys/users/policies | [02 §6](02-ciphertrust-manager.md) |
| Dual control | Operation requires two (or M-of-N) people | [00 §10](00-cryptography-foundations.md) |
| EKM | Database master key held outside the database | [03 UC1](03-use-cases.md) |
| Envelope encryption | Wrapping DEKs with KEKs; cheap rotation | [00 §9](00-cryptography-foundations.md) |
| Extractability | Key attribute controlling whether plaintext export is allowed | [01 §8](01-hsm-fundamentals.md) |
| FIPS 140-3 | Module validation standard; L3 = identity auth + tamper response | [00 §11](00-cryptography-foundations.md) |
| Forward secrecy | Long-term-key compromise can't decrypt past sessions | [00 §7](00-cryptography-foundations.md) |
| HA group | HSMs with cloned partitions, client failover | [01 §9](01-hsm-fundamentals.md) |
| Hashing | One-way fingerprinting; not encryption | [00 §4](00-cryptography-foundations.md) |
| HMAC | Keyed hash authenticating messages (shared key) | [00 §5](00-cryptography-foundations.md) |
| HSM | Tamper-resistant hardware generating/holding/using keys | [01 §3](01-hsm-fundamentals.md) |
| HYOK | Hold your own key: cloud calls out to your key infrastructure | [03 UC5](03-use-cases.md) |
| KEK | Key-encryption key: wraps other keys | [00 §9](00-cryptography-foundations.md) |
| Key ceremony | Scripted, witnessed, evidenced high-value key procedure | [04 §4](04-implementation.md) |
| Key lifecycle | Generate → use → rotate → revoke → archive → destroy | [00 §10](00-cryptography-foundations.md) |
| KMIP | OASIS client–server key protocol (port 5696) | [02 §8](02-ciphertrust-manager.md) |
| Non-extractable key | Usable only in-boundary; export forbidden | [01 §8](01-hsm-fundamentals.md) |
| Partition | Logical HSM: own keys, roles, policies | [01 §7](01-hsm-fundamentals.md) |
| PKCS#11 | Local API for apps to use tokens/HSMs | [01 §4](01-hsm-fundamentals.md) |
| PKI | CAs, trust chains, revocation (CRL/OCSP) | [00 §6](00-cryptography-foundations.md) |
| Quorum (M-of-N) | Officer threshold authorising an operation | [01 §6](01-hsm-fundamentals.md) |
| Re-key vs re-wrap | Replace data keys (re-encrypt data) vs replace wrapping keys only | [04 §6](04-implementation.md) |
| Root of trust | Anchor all other trust derives from | [02 §3](02-ciphertrust-manager.md) |
| Secure audit log | Tamper-evident, auditor-controlled HSM record | [01 §12](01-hsm-fundamentals.md) |
| Security Officer | Initialises/administers device and partitions | [01 §6](01-hsm-fundamentals.md) |
| Split knowledge | Secret divided so no one person holds the whole | [00 §10](00-cryptography-foundations.md) |
| TDE | Database encryption of data at rest | [03 UC1](03-use-cases.md) |
| TLS 1.3 | Transport security; private key signs handshake | [00 §7](00-cryptography-foundations.md) |
| Tokenization | Sensitive values → tokens; vault holds mapping | [02 §9](02-ciphertrust-manager.md) |
| Wrapping | Encrypting a key with another key | [00 §9](00-cryptography-foundations.md) |
| Zeroization | Tamper-triggered in-boundary key destruction | [01 §3](01-hsm-fundamentals.md) |

## Cross-links

- **Navigation:** [Start Here](../start-here.md) · [SIEM Platforms](../siem-platforms/README.md) (canonical Night Shift facts for guide 04 §9)
- **Log onboarding:** [Log Sources](../05-log-sources-and-integration.md) · [Syslog](../06-syslog.md) · [Parsing](../03-parsing.md) · [Normalization](../04-normalization.md) · [Detection Rules](../07-detection-rules-explained.md)
- **Detections:** [Rules Index](../../RULES_INDEX.md) (137 + 44; D1–D3 are worked examples, not a pack) · [Azure rules](../../rules/azure.md) (SOC-AZ-002) · [Sigma pack](../../sigma/README.md)
- **Presentations:** [08 — Thales Foundations: Crypto + HSM](../../presentations/08-thales-foundations-crypto-hsm.pdf) · [09 — CipherTrust Manager in Practice](../../presentations/09-ciphertrust-manager-in-practice.pdf)
- **Interview practice:** [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook) (sister repo)

## Key takeaways

- Algorithms are public; the hard problems are key custody, lifecycle and monitoring.
- Durable shape = tiers: DEKs with data, clustered key manager, HSM HA group as root of trust, offline backup.
- HA ≠ backup; ceremonies ≠ theatre; BYOK ≠ a boundary against the provider.
- Monitoring is implementation: five sources, field mapping, silence detection, D1–D3.

## Things that change

- **Versions:** CipherTrust Manager 2.23.x LTS (feature releases to 2.24 at verification; verify current), Luna 7 firmware/client (Luna 8 launched Aug 2026, FIPS assessment in progress) — each guide states its verification point.
- **Certifications:** Luna 7 FIPS 140-3 L3 (CMVP #4684) is firmware-specific; FIPS 140-2 certs keep moving to the historical list.
- **Naming/licensing:** connector and cloud naming, licensing mechanics (verify current); no prices.
- **SIEM support:** built-in parsers/DSMs/decoders (verify current); guide 04 §8(f) assumes custom parsing.

## Further reading (official)

- Thales CipherTrust Manager documentation: <https://docs-cybersec.thalesgroup.com/bundle/v2.23-cdsp-cm/> (version-pinned; verify current)
- Thales Luna HSM 7 documentation: <https://thalesdocs.com/gphsm/luna/7/>
- NIST SP 800-57 Part 1, *Recommendation for Key Management*; FIPS 140-3 and the CMVP validated-modules list: <https://csrc.nist.gov/projects/cryptographic-module-validation-program>
- RFC 8446 (TLS 1.3), RFC 5280 (X.509), OASIS KMIP specification.
