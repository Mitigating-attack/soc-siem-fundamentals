# FIDO2, Passkeys and Modern Authentication

> Part of the SOC & SIEM Fundamentals series, in the Authentication section. The phishing-resistant generation: FIDO2/WebAuthn and passkeys, then the modern layer built around them — passwordless design, risk-based and adaptive authentication, continuous evaluation, device trust, and Zero Trust identity. Previous: [SAML, OAuth 2.0 and OpenID Connect](04-saml-oauth-oidc.md). Next: [SOC Playbook](06-soc-playbook.md).
>
> **Last verified: 2026-12.** Standards cited inline — W3C WebAuthn Level 3, FIDO CTAP2, NIST SP 800-63B-4 (syncable authenticators), NIST SP 800-207 (Zero Trust). Platform passkey behaviour changes frequently; anything tagged **(verify current)** must be re-checked against current platform/FIDO documentation.

**In one line:** a passkey signs a challenge bound to the real site's origin, so there is no secret to type, phish, stuff, or leak — the first mainstream authentication that is phishing-resistant by construction.

## What you'll learn

- The WebAuthn registration (attestation) and authentication (assertion) ceremonies, step by step.
- Why origin binding (RP ID) makes passkeys phishing-resistant, and what attestation does and does not prove.
- Synced vs device-bound passkeys, and their NIST AAL placement (AAL2 vs AAL3).
- Passwordless design that does not collapse at recovery.
- Risk-based/adaptive authentication, continuous access evaluation, device trust, and the Zero Trust identity pillar.

Running example: Meridian Pay (`meridianpay.example`) rolls passkeys to payments-ops first, then the customer portal.

## 1. FIDO2 and WebAuthn: the ceremonies

**In one line:** FIDO2 = WebAuthn (the W3C browser/platform API between site and device) + CTAP2 (the protocol between browser and external authenticators); a passkey is a discoverable WebAuthn credential.

### Roles and vocabulary

- **Relying party (RP)** — the site/app; identified by an **RP ID**, a registrable domain (e.g. `meridianpay.example`). Credentials are cryptographically scoped to the RP ID.
- **Authenticator** — holds the private key: platform authenticators (phone secure enclave, Windows Hello/TPM) or roaming authenticators (USB/NFC security keys).
- **Client** — browser/OS mediating between RP and authenticator; enforces origin rules.
- **Credential** — a per-RP key pair + credential ID. The server stores the **public key**; the private key never leaves the authenticator (or its sync fabric, §2).
- **User verification (UV)** — local biometric/PIN check unlocking the credential. **User presence (UP)** — a touch/gesture proving a human is there. UV is what makes a passkey multi-factor (have + are/know).

### Registration (attestation ceremony)

```
1. Priya (already signed in) chooses "Create passkey" on meridianpay.example
2. Server -> browser: creation options
     challenge (random, single-use), RP ID, user handle,
     pubKeyCredParams (ES256/EdDSA/RS256), authenticatorSelection
     (residentKey: required for passkey), attestation: none|direct
3. Browser checks origin vs RP ID; authenticator prompts UV (face/PIN)
4. Authenticator generates key pair; stores private key + user handle
5. Authenticator -> browser -> server: attestation object
     { credential ID, public key, AAGUID (authenticator model),
       attestation statement (signature over challenge + RP ID hash...) }
6. Server verifies challenge, origin, RP ID hash, attestation (if required);
   stores { credential ID, public key, signCount, transports, backup flags }
```

**Attestation** proves *what kind of authenticator* created the credential (model-level, via AAGUID and an attestation certificate chain to FIDO metadata). Enterprises use it to require certified hardware keys for admins. Consumer services usually request `attestation: none` for privacy and compatibility. Attestation never proves who the human is — enrolment binding (the already-authenticated session in step 1) does that.

### Authentication (assertion ceremony)

```
1. Priya opens meridianpay.example -> "Sign in with passkey"
2. Server -> browser: request options { challenge, RP ID, allowCredentials: [] }
3. Browser offers credentials scoped to this RP ID only;
   on a lookalike domain (meridianpay-secure.example) NO credential matches
4. Authenticator: UV (face/PIN) -> signs:
     authenticatorData (RP ID hash, flags UP/UV, signCount)
     + hash(clientDataJSON: challenge, origin, type)
5. Server verifies: signature with stored public key, challenge freshness,
   origin == expected, RP ID hash, UV flag if required, signCount increase
6. Session issued; server records auth method = passkey, UV = true
```

**Why this is phishing-resistant:** the browser will only use the credential on origins matching the RP ID, and the signed data includes the origin and the server's fresh challenge. A phishing page cannot obtain a signature usable at the real RP, and a relayed signature fails origin/challenge checks. No user vigilance is involved — the property holds even if Priya is tired, rushed, or fooled by pixel-perfect branding. SP 800-63B-4 names WebAuthn as the example of a phishing-resistant protocol.

**What the server stores is safe to leak:** public keys and credential IDs. A database breach yields nothing that can authenticate — the inversion of the password-hash problem (guide 01 §1). Clone detection uses the signature counter (a cloned authenticator's counter diverges) where supported **(verify current platform behaviour)**.

> **SOC angle:** passkey telemetry is enrolment-centric. Alert on: new credential registration (especially after password-only sessions or help-desk resets), credential deletion + re-registration bursts, sign-ins where UV=false on UV-required policies, and AAGUID changes for privileged users (new authenticator model = new device story to verify). A passkey sign-in from a new device is normal (sync); a passkey *registration* at 03:00 after a password reset is an incident until proven otherwise.

## 2. Passkeys: synced vs device-bound

**In one line:** a passkey is a discoverable WebAuthn credential; *synced* passkeys replicate through the user's credential-manager cloud (AAL2), *device-bound* passkeys never leave their hardware (AAL3-capable).

| | Synced passkey | Device-bound passkey |
|---|---|---|
| Private key | Replicated via end-to-end-encrypted sync fabric (platform keychain / password manager) | Generated in and never leaves one authenticator (security key, TPM) |
| Recovery | New device signs into sync account → passkeys return | Lose the key → use backup key / recovery flow |
| NIST AAL (SP 800-63B-4) | Up to **AAL2** (keys are exportable by design) | **AAL3** capable (non-exportable key) |
| Main risk | Sync-account compromise becomes credential compromise | Lockout; enrolment discipline |
| Best fit | Customers, general workforce | Admins, high-value approvals, regulated roles |

SP 800-63B-4 Appendix B sets sync-fabric requirements (approved cryptography, encrypted storage, AAL2-equivalent protection of sync access). The SOC translation: for synced passkeys, the *sync account* (Apple/Google/password-manager account) joins your identity attack surface — its MFA and recovery posture are now part of your authentication assurance.

**Cross-device sign-in** (phone approves laptop sign-in via QR + Bluetooth proximity) keeps the private key on the phone while the laptop receives the assertion — proximity proof resists remote relay. It is the bridge that lets one phone passkey serve many screens **(verify current platform flows)**.

## 3. Passwordless, designed honestly

**In one line:** passwordless means no password in the sign-in path — and the recovery path must be designed to the same standard, or it becomes the password.

A passwordless rollout that survives contact with reality:

1. **Enrol passkeys inside authenticated sessions** (step-up first), with attestation policy by role: synced allowed for workforce, device-bound required for admins.
2. **Keep a phishing-resistant fallback:** second passkey/security key, then time-boxed recovery codes (look-up secrets) — never "email me a link and reset everything" for privileged accounts.
3. **Harden account recovery as re-proofing:** help-desk identity verification proportional to account value, cooling-off periods for sensitive changes, notifications to existing devices on any credential change.
4. **Remove the password only after coverage:** measure passkey enrolment and successful passkey sign-in rates; disable password sign-in per cohort when recovery volume proves the fallback works.
5. **Monitor the seams:** registrations, recoveries, fallback use, and sync-account signals are the new authentication logs (guide 06 §6).

Meridian Pay's sequence: payments-ops (device-bound keys, AAL3 for payout approval), then all staff (synced passkeys, AAL2), then customers (synced passkeys with password fallback during transition). Password sign-in for staff is disabled only after two clean recovery drills.

## 4. Risk-based, adaptive and continuous authentication

**In one line:** modern systems score every sign-in (and keep scoring the session), stepping up or revoking when context turns hostile — authentication becomes a continuous decision, not a morning ceremony.

**Risk signals** typically include: source IP/ASN reputation, geolocation and impossible travel, device identity and health (managed, compliant, jailbroken), sign-in velocity, credential-leak matches, behaviour (typing, navigation), and threat intel. **Adaptive policy** maps risk to action:

| Risk | Action |
|---|---|
| Low (known device, office network) | Allow; maybe no prompt (existing session) |
| Medium (new device or city) | Step up: fresh MFA/passkey UV |
| High (leaked credential, Tor exit, impossible travel) | Block or require phishing-resistant proof + password reset |
| Session turns risky mid-flight | Revoke/reauthenticate (continuous access evaluation) |

**Continuous access evaluation (CAE)** lets resource providers react to revocation and risk events in near-real time instead of waiting for token expiry — closing the stolen-token window that guide 04 §5 exploits. **Continuous authentication** goes further, re-verifying signals (device posture, behaviour) throughout the session. Both depend on signal quality: garbage device inventory produces garbage risk scores, and over-blocking trains users to route around controls.

> **SOC angle:** risk engines are detection systems — tune them like detections. Measure step-up rate, block rate, and confirmed-compromise rate per signal; a signal that never fires or always fires is decoration. Feed SOC verdicts back (confirmed AiTM ASN → risk input), and log the *decision inputs*, not only the outcome, or investigations cannot reconstruct why a sign-in was allowed.

## 5. Device trust and Zero Trust identity

**In one line:** Zero Trust (NIST SP 800-207) removes implicit trust from network location; every request is authenticated and authorized using identity *and* device *and* context.

The identity pillar in practice:

- **Strong identity proof per request:** phishing-resistant authentication (passkeys/certificates), short-lived tokens, sender-constrained where possible.
- **Device identity:** certificates or platform keys per device (TPM-backed), compliance posture (disk encryption, EDR healthy, OS patched) evaluated at sign-in and continuously.
- **Policy engine:** decisions combine user risk, device compliance, resource sensitivity, and context — "Priya + managed laptop + office network → payments.read; Priya + unknown device → step-up or deny."
- **Least privilege + just-in-time elevation:** standing admin rights replaced by time-boxed, approved elevation with fresh phishing-resistant proof.

Device trust converts stolen credentials into insufficient proof: the attacker needs Priya's passkey *and* a compliant device identity. Its failure mode is inventory drift — unmanaged devices quietly granted exceptions. The SOC watches exception lists, device-certificate issuance, and compliance-state flips with the same care as factor enrolments.

**The modern stack, assembled (Meridian Pay target state):** passkeys (device-bound for admins) → OIDC to apps with short, sender-constrained tokens → device certificates + compliance in every policy decision → CAE revocation on risk → SOC monitoring enrolments, recoveries, token use, and policy exceptions. Passwords survive only as a customer fallback during migration, screened against breach corpora and wrapped in risk-based step-up.

## Weakness → Attack → Successor (this guide's chain links)

| Mechanism | Weakness | Attack (verified example) | Successor fix | Residual weakness |
|---|---|---|---|---|
| OTP/push MFA (predecessor) | Typed/tapped proofs relay through proxies | AiTM session theft: Evilginx2 campaign, >10,000 organisations targeted from Sep 2021 (Microsoft, Jul 2022) | FIDO2/passkeys: origin-bound signatures, nothing to relay | Recovery becomes the bypass |
| Device-bound passkeys | Lost key = lockout; recovery is the soft path | Help-desk/recovery social engineering (the standing bypass once phishing fails) | Synced passkeys + proportional re-proofing + enrolment notifications | Sync-account compromise |
| Synced passkeys | Private keys replicate through a cloud fabric (exportable by design → AAL2 cap) | Sync-account takeover inherits every synced credential | Device-bound keys for high-value roles; AAL2+ on sync accounts; risk-based step-up | Signal evasion (residential proxies) |
| Risk-based auth alone | Scores are only as good as signals | Low-and-slow spraying via residential proxies (Midnight Blizzard, 2023) evaded naive IP signals | Device trust + CAE + phishing-resistant proof underneath the score | Endpoint/session compromise |

## Key takeaways

- WebAuthn: server challenge → authenticator signs (origin + challenge + RP ID hash) after local UV → server verifies with the stored public key. Origin binding is the phishing resistance; nothing typed can be relayed.
- Attestation identifies the authenticator model for policy; enrolment binding identifies the human. Server-side storage is public keys only — breach-safe by design.
- Synced passkeys cap at AAL2 (exportable keys); device-bound passkeys reach AAL3. The sync account becomes part of your attack surface.
- Passwordless succeeds or fails at recovery. Design fallback and help-desk re-proofing to the same assurance as sign-in.
- Risk-based + continuous evaluation + device trust turn authentication into a per-request decision; the SOC tunes signals and watches enrolment/recovery seams.

## Things that change

- **WebAuthn levels and platform features.** WebAuthn Level 3 is a W3C Recommendation (2026); conditional UI, related-origins, and credential-management APIs keep evolving — build against current platform docs **(verify current)**.
- **Sync-fabric behaviour.** Credential-manager sync, sharing, and recovery flows change per platform release; AAL placement (synced ≤ AAL2) is the stable anchor **(verify current)**.
- **Attestation policy.** FIDO metadata and enterprise attestation requirements shift; AAGUID-based allowlists need maintenance **(verify current)**.
- **Risk/CAE signals.** IdP risk models and CAE coverage are product-specific and revised often; validate which events actually revoke sessions in your tenant **(verify current)**.

## Interview angles

**Q1. "Why are passkeys phishing-resistant when TOTP is not?"** TOTP produces a bearer code the user types anywhere; a proxy relays it in real time. A passkey signs a fresh server challenge together with the origin, and the browser only invokes the credential for its RP ID. The phishing origin gets no usable signature, and a relayed assertion fails origin/challenge verification. Resistance is enforced by the protocol and browser, not by user attention.

**Q2. "Synced vs device-bound passkeys — when each?"** Synced: usability and recovery win; keys are exportable through the sync fabric, capping assurance at AAL2 per SP 800-63B-4; fit for customers and general workforce. Device-bound: non-exportable hardware keys reach AAL3; fit for admins and high-value approvals, at the cost of backup-key discipline. Many estates run both, by role.

**Q3. "What breaks first in a passwordless rollout?"** Recovery. Enrolment is easy to demo; the lost-phone, new-laptop, locked-out-exec paths decide whether users (and attackers) route around the system. Design phishing-resistant fallbacks, proportional help-desk re-proofing, notifications on credential change, and measure recovery volume before disabling passwords.

**Q4. "What does Zero Trust change about authentication?"** Location stops being evidence. Every request carries identity proof (phishing-resistant), device identity/compliance, and context into a policy decision, with continuous re-evaluation and rapid revocation. Authentication shifts from a login event to a per-request, risk-scored decision — and the SOC's job shifts to signal quality, enrolment/recovery monitoring, and exception hygiene.

## Further reading

Official sources only:

- W3C, *Web Authentication: An API for accessing Public Key Credentials (WebAuthn) Level 3* — https://www.w3.org/TR/webauthn-3/
- FIDO Alliance, *FIDO2 / CTAP specifications* — https://fidoalliance.org/fido2/
- FIDO Alliance, *Passkeys* — https://fidoalliance.org/passkeys/
- NIST SP 800-63B-4, *Authentication and Authenticator Management* (incl. Appendix B, syncable authenticators) — https://csrc.nist.gov/pubs/sp/800/63/b/4/final
- NIST SP 800-207, *Zero Trust Architecture* — https://csrc.nist.gov/pubs/sp/800/207/final
- Microsoft Learn, *Conditional Access and continuous access evaluation* — https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation
