# Authentication Foundations and Factors

> Part of the SOC & SIEM Fundamentals series, in the Authentication section. This is the vendor-neutral foundations guide: what authentication is, the factor families every mechanism belongs to, how NIST grades sign-in strength, and one login traced through four mechanisms at once. Next: [Passwords, OTPs and Biometrics](01-passwords-otp-biometrics.md).
>
> **Last verified: 2026-12.** Standards cited inline — NIST SP 800-63-4 (final July 2025), IETF RFCs, OASIS, W3C/FIDO. Anything tagged **(verify current)** is a draft status or moving detail to re-check against the issuing body's current publication. See [Things that change](#things-that-change).

**In one line:** authentication answers "are you who you claim to be?" — everything else in identity security builds on how honestly that question was answered.

## What you'll learn

- The difference between identification, authentication, authorization, and accounting — and why confusing them breaks both designs and investigations.
- The three classic factor families (know / have / are), plus the context signals (where / when / how) modern systems add.
- What NIST SP 800-63-4 means by AAL1, AAL2, and AAL3, in plain words.
- The difference between an authentication *event* and a *session* — and why attackers steal sessions.
- One Meridian Pay login traced end to end: password → MFA → Kerberos ticket → OAuth token, with the log each step leaves behind.

The running example is **Meridian Pay**, a fictional payments company (`meridianpay.example`): a hybrid estate with on-premises Active Directory (domain controllers `DC01`/`DC02`, file server `SRV-FILE01`), Microsoft 365 and Entra ID for cloud identity, a customer web app at `www.meridianpay.example` (203.0.113.20), and 400 staff. Priya, a payments operations analyst, is our example user.

## 1. Four words that must not be confused

**In one line:** identification claims a name, authentication proves it, authorization grants permissions, accounting records what happened.

| Term | Plain English | Example at Meridian Pay |
|---|---|---|
| Identification | Claiming an identity: "I am priya.ops" | Typing a username; presenting a card |
| Authentication (AuthN) | Proving the claim with evidence | Password + authenticator-app approval |
| Authorization (AuthZ) | Deciding what the proven identity may do | Priya may view payment queues, not approve refunds |
| Accounting / auditing | Recording who did what, when | Sign-in logs, ticket requests, API calls in the SIEM |

A system can authenticate perfectly and authorize badly (Priya proves who she is, then the app lets her approve her own refunds). It can also authorize carefully on top of broken authentication (perfect permission checks for an attacker logged in as Priya). The SOC cares about both, but they fail — and are detected — differently: authentication failures look like guessing, fatigue, and token theft; authorization failures look like privilege escalation and policy change.

> **Common misconception:** "We have MFA, so our access control is done." — MFA strengthens authentication only. It says nothing about whether the authenticated user should hold the permissions they hold, or whether a stolen session token can skip MFA entirely (§5).

**Identity proofing is not authentication.** Proofing (NIST IAL, SP 800-63A) establishes that a real person exists and binds them to an account at enrolment — checking documents, for example. Authentication (AAL, SP 800-63B) later proves the returning user controls the authenticators bound to that account. A help-desk password reset is a re-proofing event wearing an authentication costume, which is why social-engineered resets bypass strong MFA: the attacker attacks the binding, not the factor.

## 2. The factor families

**In one line:** every authenticator proves one of three things — something you know, something you have, or something you are — and strong authentication combines *different* families.

| Family | Proves | Examples | Classic failure |
|---|---|---|---|
| Something you **know** | Knowledge of a secret | Password, PIN, security-question answer | Phishing, reuse, guessing, database leak |
| Something you **have** | Possession of an object or key | Phone with TOTP app, hardware token, smart card, passkey private key | Theft, SIM swap, relay, malware on the device |
| Something you **are** | A bodily characteristic | Fingerprint, face, voice | Spoofing (presentation attack), cannot be re-issued |

Two more signal families are not factors but increasingly decide outcomes (§6, guide 05):

- **Somewhere you are** — IP reputation, geolocation, network (office LAN vs foreign ASN).
- **Something about the context** — device health, time of day, behaviour pattern, risk score.

**Independence is the point of MFA.** Two passwords are not two factors; a password and an SMS code to the same phished phone session are barely two. NIST SP 800-63B-4 defines AAL2 as proof of *two distinct* factors. A password typed into a fake page plus a TOTP code typed into the same fake page gives the attacker both, in real time — the factors were distinct, the *channel* was shared and hostile. Phishing resistance (guide 05) exists to fix exactly this: the proof is bound to the genuine origin so a fake page cannot collect a usable response.

> **Interview angle:** "Is a fingerprint on a phone a second factor?" — It depends what it unlocks. If the fingerprint locally unlocks a private key that signs a challenge (passkey, Windows Hello), the pair is *have* (the key/device) + *are* (the biometric check), and the biometric never leaves the device. If a server compares your fingerprint centrally, it is a single *are* factor with a template-storage problem (guide 01 §3).

## 3. Authenticators vs credentials vs tokens

**In one line:** an authenticator is the thing you use to prove yourself; a credential is the secret or key material behind it; a token is what you receive afterwards so you do not have to prove yourself again on every click.

- **Authenticator** — the mechanism/device: password entry, TOTP app, security key, smart card. NIST SP 800-63B-4 enumerates seven authenticator types: password, look-up secret (e.g. printed backup codes), out-of-band device, single-factor OTP, multi-factor OTP, single-factor cryptographic, multi-factor cryptographic.
- **Credential** — the bound secret: the password hash on the server, the TOTP seed, the private key in the authenticator.
- **Session / token** — the artefact issued after successful authentication: a session cookie, Kerberos ticket, SAML assertion, OAuth access/refresh token. Tokens have lifetimes, scopes, and theft value (§5).

Keeping the three separate explains whole attack classes: credential stuffing attacks *credentials*, MFA fatigue attacks the *authenticator interaction*, token replay attacks *sessions*. Each has different logs and different fixes.

## 4. How strong is strong enough? NIST AAL1–AAL3

**In one line:** NIST SP 800-63-4 grades authentication assurance in three levels — AAL1 basic, AAL2 high (two factors, phishing-resistant option offered), AAL3 very high (hardware-bound, phishing-resistant, non-exportable key).

SP 800-63-4 (final 31 July 2025, superseding SP 800-63-3) is the current revision. The authentication volume, SP 800-63B-4, defines:

| | AAL1 | AAL2 | AAL3 |
|---|---|---|---|
| Confidence | Basic | High | Very high |
| Factors | Single factor allowed; MFA should be offered | Two distinct factors required | Two factors, one a cryptographic authenticator |
| Phishing resistance | Not required | Verifier **shall offer** at least one phishing-resistant option | Phishing-resistant authenticator required |
| Key exportability | — | Syncable authenticators (synced passkeys) allowed | Private key must be **non-exportable** (hardware-bound); synced passkeys not allowed |
| Reauthentication | Periodic | Overall ≤ 24 h, inactivity ≤ 1 h (should) | Overall ≤ 12 h (shall), inactivity ≤ 15 min (should) |
| Typical fit | Low-risk consumer accounts | Workforce SSO, banking customers | Privileged/admin access, high-value transactions |

Two definitions from SP 800-63B-4 do heavy lifting in this section:

- **Phishing resistance** — the protocol keeps secrets from an impostor relying party *without relying on the user's vigilance*, via verifier-name (origin) binding or channel binding. Codes a user can read and type are never phishing-resistant, because the user can be induced to type them into the wrong place.
- **Restricted authenticator** — exactly one exists: out-of-band delivery over the PSTN (SMS/voice). Restricted means *allowed with obligations* — risk assessment, a non-restricted alternative offered, user notice, and a migration plan — not banned. Guide 01 §2 covers why.

IAL (proofing) and FAL (federation) are selected independently of AAL; a service can be IAL1 + AAL2 + FAL2. For SOC purposes, AAL is the dial that decides which log patterns are attacks: at AAL2, a password-only success on a protected app is itself a finding.

> **SOC angle:** record the *assurance level actually achieved* per sign-in (which factors, which authenticator type) in your normalized logs. "Successful login" without the factor detail cannot distinguish Priya with a passkey from an attacker with a stuffed password and a fatigued push approval.

## 5. Authentication events vs sessions

**In one line:** authentication is a moment; a session is the hours afterwards — and stealing the session artefact skips the moment entirely.

After authentication succeeds, systems issue something reusable so the user is not challenged on every request:

| Artefact | Issued by | Lifetime (typical) | Stolen-artefact attack |
|---|---|---|---|
| Session cookie | Web app | Minutes–hours (idle/absolute timeouts) | Session hijacking, AiTM cookie theft |
| Kerberos TGT / service ticket | KDC (domain controller) | TGT ~10 h default in AD † | Pass-the-ticket, golden ticket |
| SAML assertion | IdP | Minutes (single use) | Assertion theft/replay if validity checks fail |
| OAuth access token | Authorization server | Minutes–1 h typical | Bearer-token replay from another host |
| OAuth refresh token | Authorization server | Hours–days, rotating | Long-lived access until revoked |

† Defaults vary by policy and version **(verify current)**.

The defensive consequences: bind tokens where possible (device binding, sender-constrained tokens, token binding), keep lifetimes short with rotation, revoke on risk signals (password change, impossible travel, device loss), and log *token use* — source IP, device, ASN — not only token issuance. Guide 06 §5 (token theft/replay, AiTM) is built on this table.

## 6. One login, four mechanisms (worked example)

**In one line:** Priya's 09:02 sign-in exercises a password, an MFA push, Kerberos, and OAuth in under a minute — and leaves four different logs.

Priya starts her day at Meridian Pay HQ (203.0.113.10 egress):

```
09:02:11  Priya opens the payments portal (Entra ID sign-in)
          1. Password  -> verified against salted Argon2id hash (guide 01 §1)
          2. MFA push  -> number matching: portal shows "42",
                          Priya taps 42 in the authenticator app (guide 02 §1)
          Result: Entra ID sign-in log: success, MFA satisfied, AAL2-equivalent
09:02:40  Portal calls the payments API on Priya's behalf
          3. OAuth 2.0 authorization-code + PKCE -> access token (45 min)
             + rotating refresh token; OIDC ID token names Priya (guide 04)
          Result: token issuance log: client, scope "payments.read", device ID
09:03:05  Priya opens \\SRV-FILE01\statements from her domain-joined laptop
          4. Kerberos: TGT from morning logon (4768 at 08:58) ->
             service ticket for CIFS/SRV-FILE01 (4769) -> AP exchange (guide 03)
          Result: DC logs 4769 (AES 0x12); SRV-FILE01 logs 4624 type 3, Kerberos
09:03:20  Portal session cookie set (HttpOnly, Secure, SameSite)
          Result: web log: session created, bound to device certificate
```

Read the trace as an attacker would. The password can be stuffed; the push can be fatigued (number matching raises the bar); the access token can be replayed from another IP until it expires; the Kerberos service ticket can be passed to another host. Each artefact has a different lifetime, a different log, and a different detection in guide 06. The strongest single upgrade in the trace: replace steps 1–2 with a passkey (guide 05) and the phishing and stuffing paths close, while token protections still matter for steps 3–4.

## 7. The chain: weakness → attack → successor fix

**In one line:** each generation fixed the previous generation's worst failure — after a named attack proved it in public — and introduced a new artefact to steal.

| Mechanism | Weakness | Attack that exploited it (verified) | Successor fix | Residual weakness |
|---|---|---|---|---|
| Passwords | Reusable secret; fast/unsalted storage cracks in bulk | Credential stuffing (23andMe 2023); spraying (Midnight Blizzard 2023); LinkedIn 2012 unsalted SHA-1 leak | Salted slow KDFs, breach screening, MFA | Codes/pushes relayable, fatigable |
| SMS OTP | Code crosses the PSTN; number stealable | SIM swap (Twitter CEO account, Aug 2019) | TOTP/push; NIST restricts PSTN | Real-time relay (AiTM) |
| Push MFA | Blind tap-Approve | MFA fatigue (Uber, Sep 2022) | Number matching | Proxy coaches the number; session stolen |
| OTP + sessions | Bearer session artefacts | AiTM cookie theft (Evilginx2 campaign, >10k orgs, 2021–22) | Passkeys; token binding, CAE | Recovery/sync targeted |
| NTLM | Hash = credential; relayable | PetitPotam relay to AD CS (CVE-2021-36942) | Kerberos default; signing/EPA | Tickets stolen/forged |
| Kerberos | Bearer tickets; `krbtgt` forges all | Kerberoasting + Golden Ticket (Mimikatz era, 2014) | AES-only, gMSA, `krbtgt` discipline | IdP signing keys targeted |
| SAML | One signing key vouches for all | Golden SAML (SolarWinds, 2020) | Key custody, reconciliation, OIDC | Token/consent abuse |
| Biometrics (central) | Spoofable; templates irrevocable | CCC Touch ID spoof (2013); BioStar 2 leak (2019) | Local UV unlocking hardware keys | Fallback paths attacked |
| Passkeys | Recovery/sync complexity | Recovery social engineering; sync-account takeover | Risk-based + continuous auth, device trust | Endpoint session riding |

The rest of this section walks the chain in order — each guide carries its own weakness → attack → successor block — and guide 06 §1 gives the full chain with sources and detection mapping.

## Key takeaways

- Identification claims, authentication proves, authorization permits, accounting records. Name which one failed before writing a detection.
- Factors: know / have / are. MFA means *distinct* families; phishing resistance is a protocol property (origin/channel binding), not user carefulness.
- NIST SP 800-63-4 (2025): AAL2 = two factors + a phishing-resistant option offered; AAL3 = phishing-resistant, non-exportable hardware key. SMS/PSTN is the one *restricted* authenticator.
- Sessions and tokens are the prize after login. Log token use, bind and rotate tokens, revoke on risk.
- One real login chains several mechanisms. Trace the whole chain; attackers only need the weakest artefact in it.

## Things that change

- **NIST SP 800-63 revision.** SP 800-63-4 (31 July 2025) superseded SP 800-63-3; older guidance quoting 800-63B (2017) — including "SMS deprecated" shorthand — is out of date. Cite the -4 volumes **(verify current)**.
- **OAuth 2.1.** Still an IETF Internet-Draft (draft-ietf-oauth-v2-1-16, September 2026), not an RFC; its removals (implicit, password grant) and mandatory PKCE are already implemented by major providers. Treat "OAuth 2.1" claims as draft-aligned **(verify current)**.
- **Passkey sync and recovery.** Platform sync fabrics, credential-manager behaviour, and recovery flows change frequently; AAL placement of synced passkeys (AAL2, not AAL3) is the stable anchor **(verify current)**.
- **Product defaults.** Ticket lifetimes, lockout thresholds, token lifetimes, and MFA prompts are policy, not protocol. Always read the tenant/domain policy before quoting a number **(verify current)**.

## Interview angles

**Q1. "Authentication vs authorization — one example of each failing."** Authentication failure: an attacker with Priya's stuffed password and a fatigued push approval signs in as Priya. Authorization failure: Priya, correctly authenticated, can approve refunds above her limit because a role was mis-assigned. Different logs, different fixes: phishing-resistant MFA and token binding for the first; least-privilege review and policy-change detection for the second.

**Q2. "What does AAL2 require that AAL1 does not?"** Two distinct factors, approved cryptography, and — new emphasis in SP 800-63B-4 — the verifier must offer at least one phishing-resistant option. AAL1 permits a single factor (a password alone) while recommending MFA be offered.

**Q3. "Why do attackers steal session cookies instead of passwords?"** A session cookie or refresh token is post-authentication proof: presenting it skips the password *and* MFA. AiTM phishing kits proxy the real login, let the victim complete MFA, and harvest the resulting cookie. Defences: short lifetimes, device/session binding, token revocation on risk, and phishing-resistant authentication that gives the proxy nothing reusable.

**Q4. "Is SMS OTP banned by NIST?"** No. SP 800-63B-4 names PSTN out-of-band as the one *restricted* authenticator: allowed, but the organisation must assess and accept the risk, offer a non-restricted alternative, notify users, and maintain a migration plan. "Restricted" is an obligation, not a prohibition.

## Further reading

Official sources only:

- NIST SP 800-63-4, *Digital Identity Guidelines* — https://csrc.nist.gov/pubs/sp/800/63/4/final
- NIST SP 800-63B-4, *Authentication and Authenticator Management* — https://csrc.nist.gov/pubs/sp/800/63/b/4/final
- NIST SP 800-63A-4, *Identity Proofing and Enrollment* — https://csrc.nist.gov/pubs/sp/800/63/a/4/final
- NIST SP 800-63C-4, *Federation and Assertions* — https://csrc.nist.gov/pubs/sp/800/63/c/4/final
- IETF RFC 6749, *OAuth 2.0 Authorization Framework* — https://www.rfc-editor.org/rfc/rfc6749
- IETF RFC 9700, *OAuth 2.0 Security Best Current Practice* — https://www.rfc-editor.org/rfc/rfc9700
- W3C, *Web Authentication (WebAuthn) Level 3* — https://www.w3.org/TR/webauthn-3/
- FIDO Alliance, *FIDO2 specifications* — https://fidoalliance.org/fido2/
