# Passwords, OTPs and Biometrics

> Part of the SOC & SIEM Fundamentals series, in the Authentication section. The three classic factor families in depth: what you know (passwords, PINs, security questions), what you have (one-time codes, tokens, smart cards), and what you are (biometrics) — how each works, how each fails, and what each writes to your logs. Previous: [Foundations and Factors](00-foundations-and-factors.md). Next: [MFA and Certificates](02-mfa-and-certificates.md).
>
> **Last verified: 2026-12.** Standards cited inline — NIST SP 800-63B-4, RFC 4226 (HOTP), RFC 6238 (TOTP), RFC 9106 (Argon2), OWASP guidance. Anything tagged **(verify current)** is a moving detail to re-check against the issuing body's current publication.

**In one line:** passwords fail by being shared and guessed, codes fail by being relayed, biometrics fail by being copied — design and detection start from those three sentences.

## What you'll learn

- How passwords must be stored (per-password salt + slow KDF) and why fast hashes turn a database leak into a mass compromise.
- The three password-guessing shapes — brute force, password spraying, credential stuffing — and how their log signatures differ.
- How HOTP and TOTP actually compute a code, and why SMS delivery is NIST's one *restricted* authenticator.
- Hardware tokens and smart cards: what "possession" proves and what it does not.
- Biometrics honestly: FAR/FRR, liveness, template storage, and why a fingerprint is an identifier, not a secret.

Running example: Meridian Pay (`meridianpay.example`) — Priya in payments operations, the customer portal, and the SOC watching both.

## 1. Something you know: passwords, PINs, security questions

**In one line:** a password is a shared secret the user types and the server must never store in recoverable form.

### How password verification works

The server never stores the password. At enrolment it stores a *verifier*: the output of a deliberately slow, salted key-derivation function (KDF). At login it recomputes and compares.

```
Enrol:  salt = 16 random bytes
        verifier = Argon2id(password, salt, memory=64 MiB, iterations=3, lanes=4)
        store: { user, salt, parameters, verifier }
Login:  candidate = Argon2id(typed_password, stored_salt, stored_parameters)
        accept iff candidate == verifier   (constant-time compare)
```

Three properties do the work:

- **Salt** (unique per password, stored in plaintext) defeats precomputation: identical passwords produce unrelated verifiers, and rainbow tables become useless.
- **Slow KDF** (Argon2id per RFC 9106; bcrypt and scrypt are the established alternatives; PBKDF2 where FIPS-validated modules are required) makes each guess expensive — tuned so one verification costs ~0.25–1 s of server time, which is invisible at login and ruinous across a stolen database.
- **No fast hashes.** SHA-256 verifies a guess in microseconds; a leaked unsalted SHA-256 (or MD5) password database falls to commodity GPU cracking in bulk. A fast hash is a fingerprint (Thales guide 00 §4), not a password store.

NIST SP 800-63B-4 password rules in brief: minimum 8 characters for user-chosen passwords (15 for single-factor-only use at AAL1 contexts in -4 guidance — read the volume for your case), maximum at least 64, allow paste and all printable characters, screen new passwords against known-breached and common-password lists, and do **not** force periodic rotation without evidence of compromise. Composition rules ("one uppercase, one symbol") are discouraged; length and blocklists do the work.

**PINs** are short numeric secrets with a different security model: a device PIN (phone unlock, smart-card PIN) is verified *locally* by hardware that rate-limits attempts and wipes or locks after a small number of failures. A 6-digit PIN is safe against a thief holding the phone (10 guesses, then lockout) and worthless if the verifier allows unlimited online guesses. Same digits, opposite conclusions — the verifier's throttling *is* the security.

**Security questions** ("mother's maiden name") are knowledge-based authentication with answers that are low-entropy, researchable, and shared across sites. SP 800-63B-4 does not list them among permitted authenticator types for AAL2/AAL3 use. Treat them as a recovery anti-pattern: any account recoverable by security question is only as strong as the answer's guessability.

### The three guessing shapes (know these cold)

| Attack | Shape | Log signature | Primary defence |
|---|---|---|---|
| Brute force (guessing) | Many passwords → **one** account | High failure count, one username, one/few sources; 4625 bursts, 4771 0x18 | Throttling, lockout/smart lockout, breached-password screening |
| Password spraying | Few common passwords → **many** accounts | Low failures per account, many usernames, often distributed sources; stays under lockout thresholds | Per-source and per-tenant throttling, MFA, common-password blocklist |
| Credential stuffing | Breached username/password **pairs** → many sites | Success rate above guessing baseline; user-agent/IP anomalies; pairs match known breaches | Breached-pair screening at login, MFA/passkeys, bot management |

MITRE ATT&CK: T1110.001 (password guessing), T1110.003 (spraying), T1110.004 (credential stuffing). The repo's detections: [Entra ID rules 2–3](../../rules/entra-id.md), [Active Directory rule 11](../../rules/active-directory.md), [Windows brute-force-then-success](../../rules/windows.md).

> **SOC angle:** count failures *three ways* — per account (catches brute force), per source across accounts (catches spraying), and success-after-failures per account+source (catches the one that worked). A spray tuned to 1–2 attempts per account is invisible to per-account thresholds by design; per-source aggregation is the detection, not a tuning nicety. Guide 06 §1 works the numbers.

**Worked example — Meridian Pay, 02:14.** The SIEM shows 412 failed portal logins in 10 minutes: 398 distinct usernames, max 2 failures per username, sources across 60 residential IPs, password field lengths clustering at 8–10 characters. Verdict: spraying (not brute force — no account is being hammered; not stuffing — failure rate is ~100%, stuffed pairs would show successes). Response: tenant-level throttling review, confirm MFA coverage on the targeted accounts, hunt for any success from those sources in the following 24 h. The pattern matches Entra ID rule 2 (T1110.003).

### Strengths and weaknesses

- **Strengths:** universal, no hardware, revocable (change the password), understood by every user.
- **Weaknesses:** phishable, reusable across sites, guessable, leaked in breaches, typed into hostile pages. A password proves knowledge of a secret that may be known to many.
- **SOC logs:** authentication success/failure with reason codes (Windows 4624/4625 + SubStatus, Kerberos 4771 0x18, Entra sign-in `errorCode` 50126 invalid credentials), lockouts (4740), password changes/resets (4723/4724), breached-password screening hits.

## 2. Something you have: one-time codes, tokens, smart cards

**In one line:** a one-time code proves possession of a device or seed at this moment — and can be relayed by anyone who can see it in time.

### HOTP and TOTP (the authenticator-app codes)

HOTP (RFC 4226) and TOTP (RFC 6238) share one construction: HMAC over a moving factor with a shared secret seed.

```
HOTP:  counter C increments per use
       HS = HMAC-SHA-1(seed, C as 8-byte big-endian)
       code = dynamic_truncate(HS) mod 10^6        (typically 6 digits)
TOTP:  C = floor(unix_time / 30)                  (30-second step)
       same construction; verifier accepts C-1, C, C+1 for clock skew
```

Enrolment: the server generates a random seed (≥128 bits recommended), shows it once as a QR code (`otpauth://` URI), and stores it encrypted server-side. The phone stores the seed in the authenticator app. Neither side ever transmits the seed again; both compute the same code independently. Verifier duties (SP 800-63B-4): accept each code **once** (replay resistance), throttle failed attempts (≤100 consecutive failures before disablement in NIST's model), keep the acceptance window tight, and protect the seed database — a stolen seed database clones every user's second factor.

**Why TOTP is not phishing-resistant:** the code is a bearer secret the user reads and types. An AiTM proxy relays it to the real site within its 30-second life and harvests the resulting session. TOTP stops *offline* password attacks (stuffing, spraying) cold — the attacker lacks the seed — and does nothing against a live proxy. That asymmetry is the whole OTP story: excellent against bulk credential attacks, transparent to real-time phishing.

### SMS and voice OTP: the restricted authenticator

SMS OTP delivers the code over the public telephone network (PSTN). SP 800-63B-4 §3.2.9 names PSTN out-of-band as the **one restricted authenticator**: permitted only with a documented risk assessment, a non-restricted alternative offered, user risk notice, and a migration plan. The weaknesses are structural:

- **SIM swap / port-out fraud:** the attacker convinces or bribes a carrier process to move the number; codes now arrive on the attacker's SIM.
- **Interception:** SS7-era signalling attacks and malware on the handset can read messages; SMS is not end-to-end encrypted.
- **Relay:** like TOTP, the code can be phished and replayed in real time.
- **Number recycling:** abandoned numbers are reissued; yesterday's MFA number is a stranger's phone today.

Verifier obligations include confirming the number is bound to a specific physical device, treating number change as new-authenticator binding, and considering SIM-change/porting risk signals before sending. Email and VoIP are not acceptable out-of-band channels at all (they prove account access, not device possession).

### Hardware tokens and smart cards

- **OTP hardware tokens** (key-fob displays) are HOTP/TOTP in dedicated hardware: the seed never touches a general-purpose OS. Same relay weakness as app TOTP; better malware resistance.
- **Smart cards** hold a private key and X.509 certificate in a chip; authentication is a signature over a challenge (guide 02 §3), unlocked by a PIN. Nothing typed can be relayed — the card signs only for the genuine protocol endpoint. This is the bridge from "codes" to "cryptographic possession."
- **FIDO security keys** are the modern form: WebAuthn credentials in hardware (guide 05), phishing-resistant by origin binding.

| Mechanism | Secret leaves device? | Relayable by phisher? | Server stores | If server DB leaks |
|---|---|---|---|---|
| Password | Yes (typed) | Yes | Salted slow-KDF verifier | Offline cracking campaign |
| TOTP app | Code only (seed stays) | Yes, within window | Encrypted seed | Every factor cloned |
| SMS OTP | Code via PSTN | Yes + SIM swap | Phone number | Numbers known; carrier is the target |
| Smart card | No (signature only) | No | Public key / certificate | Nothing usable |
| Passkey | No (signature only) | No | Public key | Nothing usable |

> **SOC angle:** OTP logs should record authenticator type, attempt count, and delivery channel. Alert on: OTP attempt bursts (code guessing — a 6-digit code with weak throttling is a 1-in-10^6 lottery with unlimited tickets), factor enrolment/removal events (an attacker who adds their own TOTP seed owns the account), and number-change followed by sensitive action (SIM-swap shape).

## 3. Something you are: biometrics

**In one line:** a biometric compares a fresh sample to an enrolled template and answers with a probability, not a secret — you cannot change your face after a breach.

### How it works

```
Enrol:  capture samples -> extract features -> store TEMPLATE (not the raw image)
Verify: capture sample -> extract features -> similarity score vs template
        accept iff score >= threshold
```

The threshold trades the two error rates against each other:

- **FAR (false accept rate):** impostor accepted. Lower threshold → higher FAR.
- **FRR (false reject rate):** genuine user rejected. Lower threshold → lower FRR.
- **EER (equal error rate):** the threshold where FAR = FRR; a single-number summary for comparing systems, never the operating point for high-security use (which biases hard toward low FAR).

**Liveness / presentation-attack detection (PAD)** checks the sample comes from a live person present now — depth, texture, challenge-response movement — against photos, recordings, masks, and synthetic media. A matcher without PAD authenticates photographs.

**Template storage** decides the blast radius. The safe pattern (phones, Windows Hello, passkeys) keeps templates and keys in device secure hardware, matches locally, and releases only a cryptographic proof (guide 05). Central template databases create an irrevocable breach asset: passwords rotate, fingerprints do not. Templates must be protected as sensitive data, ideally transformed/cancellable, and never treated as secrets — fingerprints are left on every glass.

**Where biometrics belong:** as a *local user-verification* gesture that unlocks a cryptographic credential (have + are), or as one signal among several. As a standalone remote factor they are weak: the "secret" is public, the match is probabilistic, and replay of a captured sample must be prevented by the protocol, not assumed away.

> **Interview angle:** "Are biometrics more secure than passwords?" — Different failure physics. A password is a revocable secret with exact matching; a biometric is an irrevocable identifier with probabilistic matching. Locally unlocking a hardware key, biometrics are excellent (convenience + possession). As a server-checked secret, they are poor: you cannot re-issue a face, and FAR is never zero.

> **SOC angle:** biometric systems log match scores, PAD results, and fallback use. Watch the *fallback path*: attackers attack the weakest permitted route (biometric → PIN → help-desk reset). A spike in fallback-to-PIN or template re-enrolment events is an identity-attack signal, not a usability metric.

## 4. Choosing among the three families

| Question | Password | TOTP | SMS | Smart card / passkey | Biometric (local UV) |
|---|---|---|---|---|---|
| Stops stuffing/spraying? | No (it is the target) | Yes | Yes | Yes (no password to stuff) | With a key: yes |
| Stops live phishing/AiTM? | No | No | No | Yes | With a key: yes |
| Server breach impact | Cracking campaign | Factor cloning | Low direct | None usable | None (local) |
| Revocable after compromise? | Yes | Yes (re-seed) | Yes (re-bind) | Yes (revoke cert/key) | No |
| User friction | Medium | Medium | Low | Low–medium | Lowest |
| NIST posture | AAL1 alone; AAL2 with 2nd factor | AAL2 component | Restricted | AAL2/AAL3 (passkey sync caveat) | UV for crypto authenticators |

The pattern to teach: move right across the table as assurance needs rise, and never let a strong factor be undermined by a weak recovery path.

## Weakness → Attack → Successor (this guide's chain links)

| Mechanism | Weakness | Attack (verified example) | Successor fix | Residual weakness |
|---|---|---|---|---|
| Password storage (fast/unsalted) | Leaked hashes crack in bulk | LinkedIn, June 2012: unsalted SHA-1 passwords leaked (6.5M initially; 167M records surfaced in 2016) | Per-password salt + Argon2id/bcrypt; breach screening | Passwords still phishable/reused |
| Password-only sign-in | One guessed secret = access | Credential stuffing: 23andMe 2023 (~14k accounts → ~6.9M people exposed; UK ICO fine £2.31m). Spraying: Midnight Blizzard, Nov 2023 (legacy test account, no MFA) | MFA (guide 02); smart lockout | Relay/fatigue against MFA |
| SMS OTP | PSTN delivery; number can be re-issued to an attacker | SIM swap: Twitter CEO @jack, 30 Aug 2019 (Twitter: number compromised via mobile-provider oversight) | TOTP/push; NIST restricted status with obligations | Real-time relay of typed codes |
| Server-checked biometrics | Probabilistic, spoofable, irrevocable templates | CCC defeated iPhone 5s Touch ID with a fake fingerprint (2013), reproduced a minister's fingerprint from photos (2014); BioStar 2/Suprema exposed ~28M records incl. >1M fingerprints (Aug 2019) | Local UV unlocking hardware keys (guide 05) | Fallback/recovery abuse |

## Key takeaways

- Store passwords with per-password salts and a slow KDF (Argon2id/bcrypt/scrypt; PBKDF2 for FIPS contexts). Fast hashes (MD5/SHA-256) are breach accelerants.
- Brute force hammers one account, spraying whispers across many, stuffing replays breaches. Detect per-account, per-source, and success-after-failure — all three.
- TOTP/HOTP stop offline credential attacks and fold to live relay. SMS adds SIM-swap and interception risk and is NIST's one restricted authenticator.
- Smart cards and passkeys sign challenges; nothing typed can be relayed, and a server breach yields only public keys.
- Biometrics are probabilistic identifiers, not secrets: FAR/FRR trade-offs, PAD, and local-only matching are the safe pattern; fallbacks are the attack surface.

## Things that change

- **KDF parameters.** OWASP and NIST guidance on Argon2id/bcrypt/PBKDF2 work factors rises with hardware; re-tune parameters and re-hash on login **(verify current)**.
- **SMS restriction posture.** SP 800-63B-4 keeps PSTN restricted with obligations; carrier and platform policies on SMS MFA shift — re-check before designing around SMS **(verify current)**.
- **Biometric PAD standards.** ISO/IEC 30107 presentation-attack testing and platform biometric policies evolve; vendor FAR claims are meaningless without the test conditions **(verify current)**.
- **Breached-password corpora.** Screening lists (e.g. Pwned Passwords) grow; a password clean at enrolment may be breached later — screen at login too, with privacy-preserving lookup **(verify current)**.

## Interview angles

**Q1. "How should passwords be stored, and why not SHA-256?"** Per-password random salt plus a slow, memory-hard KDF (Argon2id preferred; bcrypt/scrypt acceptable; PBKDF2 where FIPS modules require it), parameters stored with the verifier, constant-time comparison. SHA-256 is fast by design — billions of guesses per second against a leaked database. Slowness is the defence; the salt kills precomputation.

**Q2. "Spraying vs stuffing — how do you tell them apart in logs?"** Spraying: many usernames, 1–2 failures each, near-zero successes, common-password shape. Stuffing: username/password pairs from breaches, measurable success rate, often residential-proxy sources and bot-like client fingerprints. Both are T1110 sub-techniques (.003 vs .004) with different responses: throttling + MFA coverage for spraying; breached-pair screening and forced resets for stuffed successes.

**Q3. "Is TOTP phishing-resistant?"** No. The code is a short-lived bearer secret the user types; an AiTM proxy relays it within its validity window and steals the session. TOTP defeats offline attacks (stuffing, spraying, password-only compromise) because the seed never leaves the device. Phishing resistance requires origin-bound proof — WebAuthn/passkeys or certificate authentication.

**Q4. "Why is SMS MFA 'restricted' rather than banned?"** SP 800-63B-4 permits PSTN out-of-band with obligations — risk assessment and acceptance, a non-restricted alternative, user notice, migration plan — because for some populations it is the only reachable factor. The risks (SIM swap, interception, recycling) must be owned explicitly, not ignored.

## Further reading

Official sources only:

- NIST SP 800-63B-4, *Authentication and Authenticator Management* — https://csrc.nist.gov/pubs/sp/800/63/b/4/final
- IETF RFC 4226, *HOTP* — https://www.rfc-editor.org/rfc/rfc4226
- IETF RFC 6238, *TOTP* — https://www.rfc-editor.org/rfc/rfc6238
- IETF RFC 9106, *Argon2* — https://www.rfc-editor.org/rfc/rfc9106
- OWASP, *Password Storage Cheat Sheet* — https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP, *Multifactor Authentication Cheat Sheet* — https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
- MITRE ATT&CK, *T1110 Brute Force* — https://attack.mitre.org/techniques/T1110/
