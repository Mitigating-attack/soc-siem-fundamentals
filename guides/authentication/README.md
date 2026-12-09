# Authentication: From Passwords to Passkeys

> Part 25 of the SOC & SIEM Fundamentals series. Every way a system checks "are you who you claim to be?" — passwords, one-time codes, biometrics, certificates, Kerberos, federation, and passkeys — taught in the order the industry lived them, traditional first, modern last. One fictional company, Meridian Pay (`meridianpay.example`), carries every example, so a single login can be traced from a typed password to a Kerberos ticket to a cloud token.
>
> **Last verified: 2026-12.** Standards content (NIST SP 800-63-4, IETF RFCs, OASIS SAML, W3C WebAuthn, FIDO) is cited to its source in each guide. Anything tagged **(verify current)** is a draft status, product behaviour, or moving detail to re-check against the issuing body's current publication. See [Things that change](00-foundations-and-factors.md#things-that-change) in guide 00.

**In one line:** authentication is how a system decides you are who you claim to be — and almost every modern intrusion begins by defeating, stealing, or replaying that decision.

## Who this is for

**L1/L2 SOC analysts (monitoring).** Most alerts you triage are authentication events: failed logons, impossible travel, MFA prompts, token use. *Route:* [00](00-foundations-and-factors.md) §1–§3 → [01](01-passwords-otp-biometrics.md) §1–§2 → [03](03-kerberos-and-ntlm.md) §4 → [06](06-soc-playbook.md) full.

**Security engineers (deploying).** Factor selection, federation design, phishing-resistant rollout, and the migration path off passwords and NTLM. *Route:* full ladder 00 → 06; [02](02-mfa-and-certificates.md) and [05](05-fido2-passkeys-modern.md) as design references.

**Interviewees.** Authentication questions test whether you understand systems, not slogans: "OAuth vs OIDC?", "How does Kerberos work?", "Why are passkeys phishing-resistant?" *Fast route:* 00 → 03 §1–§2 → 04 §3–§4 → 05 §1–§2 → 06 interview angles.

## Learning path

| Guide | You'll be able to… | Reading time | Prerequisite |
|---|---|---|---|
| [00 Foundations and Factors](00-foundations-and-factors.md) | Authentication vs authorization, the factor families, NIST AAL1–3, sessions vs authentication events, one login traced end to end | ~35 min | None |
| [01 Passwords, OTPs and Biometrics](01-passwords-otp-biometrics.md) | Password storage (salt + slow KDF), stuffing vs spraying vs brute force, HOTP/TOTP, why SMS is restricted, biometrics and FAR/FRR | ~45 min | 00 |
| [02 MFA and Certificates](02-mfa-and-certificates.md) | MFA combinations, MFA fatigue and number matching, X.509 and PKI, mutual TLS, smart-card logon | ~40 min | 00, 01 |
| [03 Kerberos and NTLM](03-kerberos-and-ntlm.md) | The AS/TGS/AP exchanges, golden and silver tickets, Kerberoasting, NTLM relay and pass-the-hash, AD events 4624/4625/4768/4769/4771/4776 | ~50 min | 00 |
| [04 SAML, OAuth 2.0 and OpenID Connect](04-saml-oauth-oidc.md) | Federation vs delegation vs authentication, SAML SSO flow, OAuth authorization-code + PKCE, ID tokens vs access tokens | ~50 min | 00, 02 |
| [05 FIDO2, Passkeys and Modern Authentication](05-fido2-passkeys-modern.md) | WebAuthn ceremonies, attestation, origin binding, synced vs device-bound passkeys, passwordless, risk-based and Zero Trust identity | ~45 min | 02, 04 |
| [06 SOC Playbook: Authentication Attacks](06-soc-playbook.md) | Twelve attack patterns with log signatures, detection ideas mapped to this repo's rule packs, and triage questions | ~45 min | 01, 03, 04 |

## Rosetta table: same idea, different names

| Neutral term | Windows / Active Directory | Cloud identity (Entra ID / Google / Okta) † | Web / federation standard |
|---|---|---|---|
| Identity provider (IdP) | Domain controller (KDC) | Entra ID tenant, Google Workspace, Okta org | SAML IdP; OAuth authorization server; OIDC provider (OP) |
| Relying party / service | Member server, file share, app server | Enterprise app, SaaS app | SAML SP; OAuth client + resource server; OIDC RP |
| Proof of login | Kerberos ticket (TGT, service ticket) | Sign-in session, refresh token | SAML assertion; ID token; session cookie |
| Proof of access rights | Service ticket + PAC (group SIDs) | Access token with scopes/roles | OAuth access token (bearer, RFC 6750) |
| Second factor | Windows Hello, smart card (PKINIT) | Authenticator app push, FIDO2 security key | WebAuthn assertion (user verification) |
| Account lockout / throttling | Account lockout policy (event 4740) | Smart lockout, risk policies † | Verifier rate limiting (SP 800-63B) |
| Directory of accounts | Active Directory (NTDS.dit) | Cloud directory / user store | — (each IdP owns its store) |

† Product names and feature labels drift; the neutral column is the stable one. **(verify current)**

## Mechanism map (the whole section on one table)

| Mechanism | Factor | Phishing-resistant? | Guide |
|---|---|---|---|
| Password | Know | No | 01 §1 |
| PIN (device-local unlock) | Know | N/A — never leaves the device | 01 §1 |
| Security questions | Know (weak) | No | 01 §1 |
| SMS / voice OTP | Have (restricted) | No | 01 §2 |
| TOTP / HOTP app code | Have | No | 01 §2 |
| Push approval (tap Approve) | Have | No — fatigue-prone | 02 §1 |
| Push with number matching | Have | Stronger, still not phishing-proof | 02 §1 |
| Fingerprint / face unlock | Are (local) | N/A — unlocks a key on-device | 01 §3 |
| Smart card / certificate logon | Have (+ Know PIN) | Yes, with PIN and proper validation | 02 §3 |
| Kerberos ticket | Have (ticket) | Ticket theft is the attack, not phishing | 03 §1 |
| SAML assertion | Federation proof | Depends on IdP MFA; assertion theft possible | 04 §1 |
| OAuth access token | Delegated access | Token theft / consent phishing | 04 §2 |
| Passkey (WebAuthn) | Have + Are/Know (local UV) | Yes — origin-bound by design | 05 §1–§2 |

## Glossary

One line each, linked to the teaching section.

| Term | Meaning | Learn more |
|---|---|---|
| AAL | Authentication Assurance Level (NIST): how strong the sign-in proof is, 1–3 | [00 §4](00-foundations-and-factors.md) |
| Access token | OAuth credential presented to an API to prove delegated access | [04 §2](04-saml-oauth-oidc.md) |
| AiTM | Adversary-in-the-middle: live proxy phishing that steals session cookies/tokens | [06 §5](06-soc-playbook.md) |
| Assertion | Signed SAML statement from IdP to SP about a user | [04 §1](04-saml-oauth-oidc.md) |
| Attestation | WebAuthn registration proof of what authenticator created a credential | [05 §1](05-fido2-passkeys-modern.md) |
| Credential stuffing | Trying breached username/password pairs at scale | [01 §1](01-passwords-otp-biometrics.md) |
| FAR / FRR | False accept / false reject rate of a biometric matcher | [01 §3](01-passwords-otp-biometrics.md) |
| FIDO2 | WebAuthn (browser API) + CTAP (authenticator protocol) | [05 §1](05-fido2-passkeys-modern.md) |
| Golden ticket | Forged Kerberos TGT signed with the stolen `krbtgt` key | [03 §2](03-kerberos-and-ntlm.md) |
| ID token | OIDC signed JWT proving who authenticated, for the client | [04 §3](04-saml-oauth-oidc.md) |
| KDC | Kerberos Key Distribution Center (on domain controllers) | [03 §1](03-kerberos-and-ntlm.md) |
| Kerberoasting | Requesting service tickets to crack service-account passwords offline | [03 §2](03-kerberos-and-ntlm.md) |
| MFA fatigue | Flooding a user with push prompts until one is approved | [02 §1](02-mfa-and-certificates.md) |
| mTLS | Mutual TLS: both sides present certificates | [02 §3](02-mfa-and-certificates.md) |
| NTLM relay | Forwarding a victim's NTLM authentication to another server | [03 §3](03-kerberos-and-ntlm.md) |
| Passkey | Discoverable WebAuthn credential, often synced across devices | [05 §2](05-fido2-passkeys-modern.md) |
| Password spraying | Few common passwords tried against many accounts | [01 §1](01-passwords-otp-biometrics.md) |
| PKCE | Proof Key for Code Exchange: binds an OAuth code to its client | [04 §2](04-saml-oauth-oidc.md) |
| PKINIT | Kerberos pre-authentication with certificates (smart-card logon) | [02 §3](02-mfa-and-certificates.md) |
| Refresh token | Long-lived OAuth token exchanged for new access tokens | [04 §2](04-saml-oauth-oidc.md) |
| RP ID | WebAuthn relying-party identifier (domain) a credential is bound to | [05 §1](05-fido2-passkeys-modern.md) |
| Service ticket | Kerberos ticket granting access to one service (SPN) | [03 §1](03-kerberos-and-ntlm.md) |
| SPN | Service Principal Name: the Kerberos name of a service | [03 §1](03-kerberos-and-ntlm.md) |
| TGT | Ticket-granting ticket: the Kerberos "master ticket" from logon | [03 §1](03-kerberos-and-ntlm.md) |
| TOTP | Time-based one-time password (RFC 6238) | [01 §2](01-passwords-otp-biometrics.md) |
| User verification (UV) | Local biometric/PIN check that unlocks a WebAuthn credential | [05 §1](05-fido2-passkeys-modern.md) |

## Cross-links

- **Navigation:** [Start Here](../start-here.md) · [SIEM Platforms](../siem-platforms/README.md) · [Thales: Key Management](../thales/README.md) (certificates and PKI foundations in [Thales 00 §6](../thales/00-cryptography-foundations.md))
- **Detections:** [Active Directory rules](../../rules/active-directory.md) (Kerberoasting, AS-REP roasting, golden ticket, spraying, NTLM relay) · [Entra ID rules](../../rules/entra-id.md) (spraying, brute force, MFA fatigue, token replay, consent grants, device-code abuse) · [Windows rules](../../rules/windows.md) (brute force → success) · [Rules Index](../../RULES_INDEX.md)
- **Presentations:** [10 — Types of Authentication](../../presentations/10-types-of-authentication.pdf)
- **Interview practice:** [SOC Interview Playbook](https://github.com/Mitigating-attack/soc-interview-playbook) (sister repo)

## Key takeaways

- Authentication proves *who*; authorization decides *what they may do*; the SOC watches both, but identity attacks start with the first.
- Factors fail differently: passwords are phished and stuffed, OTPs are relayed, pushes are fatigued, tickets and tokens are stolen. Know each failure mode by name.
- Phishing resistance is a protocol property (origin binding, channel binding), not a user-training outcome. Passkeys and certificate logon have it; codes and tap-Approve do not.
- Kerberos and federation move the secret off the wire and into tickets, assertions, and tokens — which become the things attackers steal. Protect and monitor the artefacts, not just the login form.
- Every mechanism in this section produces logs. Guide 06 turns them into detections mapped to this repo's rule packs.
