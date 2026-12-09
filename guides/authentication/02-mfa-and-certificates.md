# MFA and Certificates

> Part of the SOC & SIEM Fundamentals series, in the Authentication section. How factors combine into multi-factor authentication, how push MFA is attacked and hardened, and how X.509 certificates and PKI authenticate users, devices, and services — including mutual TLS and smart-card logon. Previous: [Passwords, OTPs and Biometrics](01-passwords-otp-biometrics.md). Next: [Kerberos and NTLM](03-kerberos-and-ntlm.md).
>
> **Last verified: 2026-12.** Standards cited inline — NIST SP 800-63B-4, RFC 5280 (X.509), RFC 8446/9846 (TLS 1.3), RFC 4556 (PKINIT). Certificate and PKI foundations are taught in [Thales guide 00 §6–§7](../thales/00-cryptography-foundations.md); this guide covers their authentication use. Anything tagged **(verify current)** is a moving detail to re-check against the issuing body's current publication.

**In one line:** MFA combines independent proofs so one stolen secret is not enough — and certificates replace shared secrets with signatures a phisher cannot relay.

## What you'll learn

- What counts as MFA (distinct factor families) and the combinations that meet AAL2/AAL3.
- Push-notification MFA, MFA fatigue (push bombing), and the number-matching defence.
- How X.509 certificates bind keys to identities, and how chain validation and revocation decide trust.
- Mutual TLS: both sides authenticate with certificates.
- Smart-card logon to Active Directory via PKINIT, and what the SOC sees when it happens.

Running example: Meridian Pay (`meridianpay.example`) — Priya's portal sign-in, the payments API, and the admin smart cards.

## 1. MFA: combining factors honestly

**In one line:** multi-factor authentication requires proof from two or more *distinct* factor families, so compromising one proof does not compromise the sign-in.

**2FA vs MFA.** Two-factor authentication is MFA with exactly two factors. The label matters less than the independence: password + TOTP (know + have) is MFA; password + security question (know + know) is one factor with extra steps; password + push approval on the same phone the password was typed into is MFA on paper with a shared-channel weakness in practice.

| Combination | Families | Meets | Weakness that remains |
|---|---|---|---|
| Password + TOTP app | Know + Have | AAL2 | Live relay (AiTM) takes both |
| Password + SMS code | Know + Have (restricted) | AAL2 with obligations | Relay + SIM swap |
| Password + push (tap Approve) | Know + Have | AAL2 | MFA fatigue; blind approval |
| Password + push with number matching | Know + Have | AAL2, hardened | AiTM can still coach the number |
| Smart card + PIN | Have + Know | AAL2/AAL3 | Endpoint malware rides the session |
| Passkey with user verification | Have + Are/Know (local) | AAL2 (synced) / AAL3 (device-bound) | Recovery/sync-fabric risk |
| Password + biometric server check | Know + Are | Depends on implementation | Template breach; probabilistic match |

**Step-up authentication** applies MFA selectively: a password (or existing session) suffices for low-risk actions, and a fresh factor is demanded for sensitive ones — changing payout bank details, exporting data, elevating privilege. Step-up is where MFA earns its keep in mature estates: friction lands on the dangerous action, not on every page view. NIST reauthentication timeouts (guide 00 §4) bound how long a session may coast before fresh proof is required.

**Recovery is part of MFA.** Backup codes (look-up secrets), alternate authenticators, and help-desk resets decide real-world strength. An estate with passkeys everywhere and a help desk that resets MFA on a phone call has phone-call security. Log and alert on every factor enrolment, removal, and reset (guide 06 §3).

### Push MFA and MFA fatigue

Push MFA sends an approval prompt to a registered authenticator app:

```
User enters password at portal
Portal -> IdP: primary auth OK, MFA required
IdP -> push service -> Priya's phone: "Approve sign-in? [Approve] [Deny]"
Priya taps Approve -> IdP completes sign-in, issues session/token
```

The failure mode is human: an attacker with Priya's password (stuffed, phished) triggers prompts repeatedly — at 02:00, during meetings, ten in a row — until Priya taps Approve to make it stop, or approves reflexively. This is **MFA fatigue / push bombing** (MITRE T1621, MFA Request Generation). The password was the only real barrier; the push became a nuisance to dismiss.

**Number matching** hardens the prompt: the sign-in screen shows a two-digit number and the app requires tapping that exact number (or typing it). A blind tap no longer suffices — the approver must be looking at the sign-in screen. Supporting controls: show application name and sign-in location/IP in the prompt, rate-limit prompts per account, alert on repeated denials, and offer phishing-resistant methods (passkeys, security keys) so push is not the only option. Number matching raises fatigue cost sharply but is not phishing-proof: an AiTM proxy can display the real number to the victim. Only origin-bound proof (guide 05) closes that path.

> **SOC angle:** the fatigue signature is a burst of MFA prompts with denials/timeouts followed by one approval, often at odd hours, from an unusual source IP/ASN, shortly after a password success. Detection: ≥3 denied/expired prompts then approval within an hour, per user — the repo's [Entra ID rule 4](../../rules/entra-id.md) (T1621). Triage question one: "Did you approve a prompt you did not initiate?" — asked fast, before the session is used.

**Worked example — Meridian Pay, 01:47.** Priya's account: password success from 198.51.100.44 (foreign ASN), then 7 push prompts in 6 minutes — 6 denied/expired, the 7th approved. Number matching was not yet enforced for her group. The SOC revokes sessions, forces password reset, and calls Priya: she approved "to stop the buzzing." Findings: password was in a breached corpus (stuffing), push fatigue completed the bypass. Fixes shipped: number matching enforced tenant-wide, prompt rate-limiting, breached-password screening at login, passkey enrolment for payments-ops. The detection that caught it: Entra ID rule 4.

## 2. Certificates and PKI for authentication

**In one line:** a certificate is a CA-signed statement binding a public key to an identity; authentication is proving possession of the matching private key by signing a challenge.

The cryptography is taught in [Thales guide 00 §5–§6](../thales/00-cryptography-foundations.md) (signatures, X.509 fields, chains, CRL/OCSP). The authentication-specific points:

- **Proof of possession:** the verifier sends a random challenge (or the TLS handshake transcript); the holder signs with the private key; anyone with the certificate's public key verifies. The private key never travels and cannot be phished out of the user — there is nothing to type.
- **Identity binding:** the certificate's Subject Alternative Names and key-usage extensions state *who* and *for what*. A TLS server certificate authenticates a DNS name; a client certificate authenticates a user or device; a code-signing certificate authenticates a publisher. Validation must check chain to a trusted root, validity period, key usage, SAN match, and revocation status — skipping any one check converts PKI into decoration.
- **Revocation is the emergency brake:** CRLs (signed lists of revoked serials) and OCSP (per-certificate status, RFC 6960). Soft-fail clients that proceed when OCSP is unreachable silently revive revoked certificates; treat revocation-check failures as findings.
- **Private-key custody decides strength:** a certificate whose key sits in a file on a laptop is a copyable credential; the same certificate with the key in a smart card or TPM (non-exportable) is possession proof. This is the AAL3 line: non-exportable, hardware-bound keys.

### Where certificate authentication is used

| Use | Who proves | To whom | Notes |
|---|---|---|---|
| TLS server authentication | Web/API server | Browser/client | SAN = DNS name; CT logs detect mis-issuance |
| Mutual TLS (mTLS) | Both endpoints | Each other | Service-to-service, KMIP, device identity |
| Smart-card logon (PKINIT) | User (card + PIN) | Domain controller | Kerberos pre-auth with certificate (§3) |
| Wi-Fi / VPN (EAP-TLS) | Device/user | Network (RADIUS) | Certificate per device; no shared PSK |
| Code signing | Publisher | OS/installer | Authenticates origin, not safety |

## 3. Mutual TLS and smart-card logon

**In one line:** in mTLS the client also presents a certificate and signs the handshake, so the server authenticates the client cryptographically instead of trusting a password or IP address.

### mTLS flow (TLS 1.3 shape)

```
Client -> Server: ClientHello (key shares, SNI)
Server -> Client: ServerHello, Certificate (server cert), CertificateRequest,
                  CertificateVerify (signature), Finished
Client: verify server chain/SAN/revocation/signature
Client -> Server: Certificate (client cert), CertificateVerify (signature
                  over transcript with client private key), Finished
Server: verify client chain to its trust store, usage, revocation,
        map certificate identity -> authorization policy
Both: application data under session keys
```

Meridian Pay's payments API requires mTLS from partner systems: each partner holds a client certificate from Meridian's issuing CA, the API maps certificate subject → partner identity → permitted scopes. No API keys to leak, no passwords to stuff; a stolen partner laptop still faces the key-custody question (key in TPM vs file), and revocation cuts a partner off in one CRL/OCSP update. The SOC logs certificate serial, issuer, and validation failures — a burst of handshake failures with revoked/expired certificates is either an outage or probing; both deserve a ticket.

### Smart-card logon: PKINIT

Windows smart-card logon replaces the password-based Kerberos pre-authentication with a certificate signature (PKINIT, RFC 4556):

```
1. User inserts card, enters PIN -> card unlocks private key (local check)
2. Workstation -> KDC: AS-REQ with PKINIT pre-auth data
   (signature over request data with card key + client certificate)
3. KDC validates certificate chain to trusted root, maps cert -> AD account
   (via UPN SAN / explicit mapping), checks revocation
4. KDC returns AS-REP: TGT as usual (guide 03) -> normal Kerberos session
5. DC logs 4768 with certificate fields populated (issuer, thumbprint)
```

The password never exists in this flow; the PIN only unlocks the card locally and is rate-limited by the card. Attack surface moves to: card theft + PIN observation, certificate-mapping misconfiguration (weak mappings that let any trusted-CA certificate impersonate an account), and PKI compromise. Detection: 4768 events with certificate fields from unusual workstations, smart-card logons for accounts that normally use passwords, and certificate-mapping changes in AD.

> **SOC angle:** certificate authentication shifts your monitoring from "who typed what" to PKI hygiene: issuance outside change windows, certificates for privileged identities from unexpected CAs, expiry cliffs (30/14/7-day alerts), revocation-status failures, and client-certificate identities appearing from new source networks. Certificate Transparency logs catch public mis-issuance for your domains even when you did not request the certificate.

## 4. MFA + certificates: the assurance ladder

| Rung | Pattern | AAL | SOC watch item |
|---|---|---|---|
| 1 | Password only | AAL1 | Stuffing/spraying success |
| 2 | Password + SMS/TOTP | AAL2 (SMS restricted) | Relay/AiTM, SIM swap |
| 3 | Password + number-matching push | AAL2 hardened | Fatigue bursts, denial-then-approval |
| 4 | Certificate (smart card) + PIN | AAL2–AAL3 | Cert mapping changes, PKI issuance anomalies |
| 5 | Passkey, device-bound + UV | AAL3 | Recovery events, new credential enrolment |
| 6 | Passkey, synced + UV | AAL2 | Sync-fabric account compromise, recovery |

Climbing the ladder removes attacker options in order: guessing → relay → fatigue → phishing → server-side secret theft. What remains at the top is endpoint/session compromise and recovery-path abuse — which is why guide 05 pairs passkeys with device trust and continuous evaluation.

## Weakness → Attack → Successor (this guide's chain links)

| Mechanism | Weakness | Attack (verified example) | Successor fix | Residual weakness |
|---|---|---|---|---|
| Push MFA (tap Approve) | Approval needs no view of the sign-in screen | MFA fatigue: Uber, 15 Sep 2022 — bought contractor password, repeated Duo prompts until one was approved (Uber security update, 19 Sep 2022) | Number matching + prompt context + rate limits | AiTM proxy coaches the number |
| OTP/push + session cookies | Session artefact is a bearer token | AiTM theft: Evilginx2 campaign targeting >10,000 organisations from Sep 2021 — MFA completed, cookie stolen, authentication skipped (Microsoft, Jul 2022) | Phishing-resistant passkeys (guide 05); token binding/CAE | Recovery/sync attacks |
| Certificates with file-held keys | Private key copyable from endpoint | Key theft from servers/endpoints turns cert auth into a reusable credential (the custody failure behind many PKI incidents) | Non-exportable hardware keys (smart card/TPM), short lifetimes, revocation discipline | Endpoint malware rides live sessions |

## Key takeaways

- MFA = distinct factor families. Password + question is not MFA; password + TOTP is; independence and channel binding decide real strength.
- Push MFA fails by fatigue (T1621). Number matching, prompt context, rate limits, and denial-then-approval detection are the layered answer; passkeys remove the class.
- Certificates authenticate by signature, not shared secret: chain, SAN, usage, validity, and revocation checks are all mandatory; key custody (file vs hardware) sets the assurance.
- mTLS authenticates services and devices to each other; smart-card PKINIT authenticates users to AD without a password ever existing.
- Recovery and enrolment events are authentication events. Alert on factor adds, resets, and mapping changes with the same seriousness as failed logons.

## Things that change

- **Number-matching defaults.** Major IdPs have moved number matching from opt-in to default/enforced for push MFA; tenant settings drift — verify your enforcement state rather than assuming it **(verify current)**.
- **Certificate lifetimes and automation.** Public CA/Browser Forum lifetimes keep shortening and internal PKI automation (ACME) spreads; expiry monitoring windows must adapt **(verify current)**.
- **Smart-card mapping rules.** AD certificate-mapping hardening (strong mappings, KB5014754 lineage) changed what counts as a valid mapping; legacy weak mappings are findings **(verify current)**.
- **TLS revisions.** TLS 1.3 is current (RFC 9846 obsoleted RFC 8446 in July 2026, wire-compatible); TLS 1.0/1.1 must not be used. mTLS designs should assume 1.3 **(verify current)**.

## Interview angles

**Q1. "How does MFA fatigue work, and how do you stop it?"** The attacker holds the password and spams push prompts until the user approves from annoyance or reflex (T1621). Defences: number matching (approver must read the sign-in screen), prompt context (app + location), per-account prompt rate limits, alerting on denial-bursts-then-approval, breached-password screening to starve the first factor, and phishing-resistant options (passkeys/security keys) that remove the approvable prompt entirely.

**Q2. "mTLS vs API keys for service authentication?"** API keys are bearer secrets: copyable, leakable, identical from any host. mTLS proves possession of a private key bound to a certificate identity, supports revocation and expiry, and never sends the secret. Costs: PKI lifecycle (issuance, rotation, revocation checking) and key-custody discipline. For partner and service-to-service calls at any scale, mTLS with short-lived certificates is the stronger default.

**Q3. "What does the KDC check in smart-card logon?"** PKINIT: the AS-REQ carries a signature made with the card's private key plus the client certificate. The KDC validates the chain to a trusted root, checks revocation and key usage, maps the certificate to an AD account (UPN SAN or explicit strong mapping), and only then issues the TGT. The PIN never leaves the card; it unlocks the key locally under card-enforced retry limits.

**Q4. "A valid certificate was presented but authentication should still fail — when?"** Expired or not-yet-valid period, wrong key usage (a server-auth cert used for client auth), SAN/identity mismatch, revoked serial, chain to an untrusted root, or a mapping that does not bind that certificate to the claimed account. Validity is a conjunction of checks; "the signature verifies" alone proves only key possession, not identity authorisation.

## Further reading

Official sources only:

- NIST SP 800-63B-4, *Authentication and Authenticator Management* — https://csrc.nist.gov/pubs/sp/800/63/b/4/final
- IETF RFC 5280, *X.509 PKI Certificate and CRL Profile* — https://www.rfc-editor.org/rfc/rfc5280
- IETF RFC 9846, *TLS 1.3* — https://www.rfc-editor.org/rfc/rfc9846
- IETF RFC 4556, *PKINIT* — https://www.rfc-editor.org/rfc/rfc4556
- IETF RFC 6960, *OCSP* — https://www.rfc-editor.org/rfc/rfc6960
- Microsoft Learn, *Certificate mapping and smart-card logon* — https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/kb5014754-certificate-based-authentication-changes
- MITRE ATT&CK, *T1621 MFA Request Generation* — https://attack.mitre.org/techniques/T1621/
