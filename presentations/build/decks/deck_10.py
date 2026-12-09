"""Deck 10 — Authentication: Passwords to Passkeys.

Outline: guides/authentication/README.md learning path, with the
weakness -> attack -> successor chain as the spine (slides 23-27).
Speaker notes end with the guide file + section. Incident facts are
the verified set cited in guide 06 section 1.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
import theme as T
from deck_10_notes import NOTES

SHORT = "10 · Authentication"
TOTAL = 34
G00 = "guides/authentication/00-foundations-and-factors.md"
G01 = "guides/authentication/01-passwords-otp-biometrics.md"
G02 = "guides/authentication/02-mfa-and-certificates.md"
G03 = "guides/authentication/03-kerberos-and-ntlm.md"
G04 = "guides/authentication/04-saml-oauth-oidc.md"
G05 = "guides/authentication/05-fido2-passkeys-modern.md"
G06 = "guides/authentication/06-soc-playbook.md"
GR = "guides/authentication/README.md"


def note(i):
    return NOTES[i - 1]


def divider(prs, nxt, part, title, learn, idx):
    s = T.content_slide(prs, title, SHORT, nxt(), TOTAL, note(idx)[0], note(idx)[1])
    T._text(s, T.W - T.MARGIN - 4.6, T.CONTENT_Y + 0.4, 4.6, 2.2, f"{part:02d}",
            size=110, color=T.SURFACE_ALT, bold=True, align=PP_ALIGN.RIGHT)
    T._text(s, T.MARGIN, T.CONTENT_Y + 1.1, 7.5, 0.5, f"PART {part}",
            size=18, color=T.ACCENT, bold=True)
    T._text(s, T.MARGIN, T.CONTENT_Y + 1.75, 7.5, 1.2, learn, size=20, color=T.MUTED, line_spacing=1.2)
    return s


def two_col(slide, left_head, left_items, right_head, right_items):
    gap = 0.35
    w = (T.CONTENT_W - gap) / 2
    h = T.CONTENT_H - 0.4
    for i, (head, items, hcol) in enumerate([
            (left_head, left_items, T.ACCENT), (right_head, right_items, T.MUTED)]):
        x = T.MARGIN + i * (w + gap)
        T._box(slide, x, T.CONTENT_Y + 0.2, w, h, radius=0.05)
        T._text(slide, x + 0.3, T.CONTENT_Y + 0.42, w - 0.6, 0.5, head,
                size=19, color=hcol, bold=True)
        paras = [[("▸ ", {"color": hcol, "bold": True}), (it, {})] for it in items]
        T._text(slide, x + 0.3, T.CONTENT_Y + 1.05, w - 0.55, h - 1.25, paras,
                size=16.5, space_after=11, line_spacing=1.14)
    T.set_alt(slide.shapes[-1], f"Two columns: {left_head} versus {right_head}")


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "10", "Passwords to Passkeys",
                  "Authentication: every login method, the attack that broke it, and what replaced it — traditional to modern, with the SOC detections for each link",
                  note(1)[0], note(1)[1],
                  metrics=[("6.5M", "unsalted hashes leaked", "LinkedIn, June 2012"),
                           ("14K → 6.9M", "stuffed accounts → people exposed", "23andMe, 2023"),
                           ("10,000+", "orgs targeted, one campaign", "Evilginx2 AiTM, 2021–22")])
    n = 1

    # 2 — Agenda
    s = T.content_slide(prs, "Agenda", SHORT, nxt(), TOTAL, note(2)[0], note(2)[1],
                        purpose="Seven parts, one chain")
    T.quote(s, "Every fix moved the weak point. Detection is the last link.",
            T.MARGIN, T.CONTENT_Y + 0.2, T.CONTENT_W, size=22)
    T.card_grid(s, [
        ("Part 1 · Foundations", "Factors, AAL1–3, phishing resistance."),
        ("Part 2 · Classic factors", "Passwords, OTPs, biometrics — how each fails."),
        ("Part 3 · Enterprise protocols", "NTLM, Kerberos, certificates, federation."),
        ("Part 4 · The chain", "Weakness → attack → successor, 2012 → 2023."),
        ("Part 5 · Passkeys + SOC", "Origin binding, AAL placement, detections."),
    ], cols=2, y=T.CONTENT_Y + 1.5, h=1.02)

    # 3 — Front door
    s = T.content_slide(prs, "The front door is the breach", SHORT, nxt(), TOTAL, note(3)[0], note(3)[1],
                        purpose="Attackers log in; they rarely break in")
    T.quote(s, "Attackers don't break in. They log in.",
            T.MARGIN, T.CONTENT_Y + 0.3, T.CONTENT_W, size=26)
    T.bullets(s, [
        ("Midnight Blizzard, Nov 2023: ", "password spraying against a legacy Microsoft test-tenant account with no MFA reached senior-leadership email (Microsoft disclosure, Jan 2024)."),
        ("The pattern: ", "valid credentials + one weak link (no MFA, relayable code, stolen token) beats perimeter controls."),
        ("This deck: ", "each mechanism, its highlighted weakness, the verified attack that exploited it, and the successor fix."),
    ], y=T.CONTENT_Y + 1.9, size=19, gap=9)

    # 4 — AuthN vs AuthZ
    s = T.content_slide(prs, "Authentication vs authorization vs accounting", SHORT, nxt(), TOTAL, note(4)[0], note(4)[1])
    T.table(s, ["Term", "Question it answers", "Failure looks like"], [
        ["Identification", "Who do you claim to be?", "Username enumeration"],
        ["Authentication", "Prove it", "Stuffing, fatigue, token theft"],
        ["Authorization", "What may you do?", "Privilege escalation, policy abuse"],
        ["Accounting", "Who did what, when?", "Missing logs, cleared audit trails"],
    ], col_widths=[1.4, 2.2, 2.4], font=15, header_font=15.5, row_h=0.62,
        alt="Identification, authentication, authorization and accounting with their failure shapes")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.35, T.CONTENT_W, 0.8,
            "Identity proofing (IAL) binds a person to an account at enrolment; authentication (AAL) proves the returning user controls its authenticators. Help-desk resets attack the binding.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 5 — Factors
    s = T.content_slide(prs, "Three factors, plus signals", SHORT, nxt(), TOTAL, note(5)[0], note(5)[1])
    T.card_grid(s, [
        ("Know", "Password, PIN, security answer. Fails by phishing, reuse, guessing, leaks."),
        ("Have", "Phone/TOTP seed, token, smart card, passkey key. Fails by theft, SIM swap, relay."),
        ("Are", "Fingerprint, face, voice. Probabilistic; spoofable; cannot be re-issued."),
        ("Signals (not factors)", "Where, device health, behaviour, risk score. Decide step-up and revocation."),
    ], cols=2, h=1.95)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.45, T.CONTENT_W, 0.7,
            "MFA = distinct families. Two passwords are not two factors; a password + code typed into the same fake page share one hostile channel.",
            size=16.5, color=T.MUTED)

    # 6 — AAL
    s = T.content_slide(prs, "Assurance levels: NIST AAL1–AAL3", SHORT, nxt(), TOTAL, note(6)[0], note(6)[1],
                        purpose="SP 800-63-4, final July 2025")
    T.table(s, ["", "AAL1", "AAL2", "AAL3"], [
        ["Confidence", "Basic", "High", "Very high"],
        ["Factors", "Single factor allowed", "Two distinct factors", "Two factors, one cryptographic"],
        ["Phishing resistance", "Not required", "Option must be offered", "Required"],
        ["Key exportability", "—", "Synced passkeys allowed", "Non-exportable hardware key"],
        ["Typical fit", "Low-risk accounts", "Workforce SSO", "Admin / high-value approval"],
    ], col_widths=[1.5, 1.5, 1.9, 1.9], font=14.5, header_font=15,
        alt="NIST AAL1 to AAL3: confidence, factors, phishing resistance, key exportability")
    T.caution_badge(s, T.W - T.MARGIN - 2.0, 0.5)

    # 7 — Phishing resistance
    s = T.content_slide(prs, "What “phishing-resistant” actually means", SHORT, nxt(), TOTAL, note(7)[0], note(7)[1])
    T.flow(s, ["Fake site\nasks for proof", "Typed code /\ntap Approve", "Attacker relays\nin real time", "Real site\naccepts"],
           y=T.CONTENT_Y + 0.6, active=2, alt="Relayable proof: fake site collects a code and relays it to the real site")
    T.flow(s, ["Fake site\nasks for proof", "Origin check\n(RP ID)", "No credential\nfor this origin", "Nothing\nto relay"],
           y=T.CONTENT_Y + 2.7, active=2, alt="Phishing-resistant proof: origin binding means no credential exists for the fake origin")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.7,
            "SP 800-63B-4: the protocol keeps secrets from an impostor without relying on user vigilance. Codes users can read and type are never phishing-resistant.",
            size=16.5, color=T.MUTED)

    # 8 — Password storage
    s = T.content_slide(prs, "Password storage: salt + slow KDF", SHORT, nxt(), TOTAL, note(8)[0], note(8)[1])
    T.flow(s, ["Password\n(typed once)", "+ unique\n16-byte salt", "Argon2id\n(slow, memory-hard)", "Verifier\nstored"],
           y=T.CONTENT_Y + 0.6, active=2, alt="Password storage flow: password plus unique salt through Argon2id to a stored verifier")
    T.bullets(s, [
        ("Salt ", "kills precomputation: identical passwords → unrelated verifiers."),
        ("Slow KDF ", "(Argon2id RFC 9106; bcrypt/scrypt; PBKDF2 for FIPS) makes each guess expensive — ~0.25–1 s per verification."),
        ("Fast hashes ", "(MD5/SHA-256) are fingerprints, not password stores: billions of guesses per second after a leak."),
        ("Screen ", "new passwords against breached/common lists; no forced rotation without compromise evidence."),
    ], y=T.CONTENT_Y + 2.7, size=17.5, gap=7)

    # 9 — Worked LinkedIn
    s = T.content_slide(prs, "Worked: LinkedIn 2012 vs Argon2id", SHORT, nxt(), TOTAL, note(9)[0], note(9)[1],
                        purpose="Same leak, opposite outcomes")
    T.table(s, ["", "LinkedIn 2012 (unsalted SHA-1)", "Salted Argon2id (today)"], [
        ["Leak", "6.5M hashes posted June 2012; 167M records surfaced 2016", "Database + salts + parameters"],
        ["Attacker cost", "Rainbow tables + GPU: bulk cracking in hours–days", "~0.25–1 s and 64 MiB per guess, per password"],
        ["Same password, two users", "Identical hashes — crack once, own both", "Unrelated verifiers"],
        ["Blast radius", "Mass compromise + reuse fuel for stuffing", "Time to force resets; strong passwords hold"],
    ], col_widths=[1.3, 2.4, 2.4], font=14.5, header_font=15, row_h=0.62,
        alt="LinkedIn 2012 unsalted SHA-1 leak versus salted Argon2id storage economics")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.35, T.CONTENT_W, 0.8,
            "Storage fixes cracking. It cannot fix reuse — that is the next slide, and the reason MFA exists.",
            size=16.5, color=T.MUTED)

    # 10 — Guessing shapes
    s = T.content_slide(prs, "Cracking, spraying, stuffing", SHORT, nxt(), TOTAL, note(10)[0], note(10)[1])
    T.card_grid(s, [
        ("Brute force · T1110.001", "Many passwords → one account. Log: 4625 bursts per account+source. Defence: throttling, lockout."),
        ("Spraying · T1110.003", "Few passwords → many accounts. Log: 4771/4776 across accounts, stays under lockout. Defence: per-source aggregation, MFA."),
        ("Stuffing · T1110.004", "Breached pairs replayed. Log: measurable success rate, bot fingerprints. Defence: breached-pair screening, MFA/passkeys."),
        ("Detect all three", "Per-account, per-source, and success-after-failures counts. One threshold misses two shapes by design."),
    ], cols=2, h=2.2)

    # 11 — TOTP
    s = T.content_slide(prs, "TOTP under the hood", SHORT, nxt(), TOTAL, note(11)[0], note(11)[1],
                        purpose="RFC 4226 (HOTP) · RFC 6238 (TOTP)")
    T.code_panel(s, "TOTP construction (both sides compute independently)",
                 "C    = floor(unix_time / 30)          # 30-second step\n"
                 "HS   = HMAC-SHA-1(seed, C as 8-byte big-endian)\n"
                 "code = dynamic_truncate(HS) mod 10^6  # 6 digits\n"
                 "verifier: accept C-1, C, C+1 once each; throttle failures\n"
                 "# seed: >=128-bit random, shown once as QR, stored encrypted",
                 T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, 2.1, size=14)
    T.bullets(s, [
        ("Stops ", "offline attacks cold: stuffing and spraying lack the seed."),
        ("Folds to ", "live relay: the code is a bearer secret typed anywhere (AiTM, slide 27)."),
        ("SMS variant: ", "same code over the PSTN — NIST's one restricted authenticator (SIM swap, interception, recycling)."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 12 — Biometrics
    s = T.content_slide(prs, "Biometrics: templates, FAR/FRR, liveness", SHORT, nxt(), TOTAL, note(12)[0], note(12)[1])
    T.table(s, ["Concept", "Plain English", "SOC consequence"], [
        ["Template", "Feature set from enrolment samples (not the photo)", "Central stores are irrevocable breach assets"],
        ["FAR / FRR", "False accepts vs false rejects; threshold trades them", "High security = low FAR operating point"],
        ["PAD (liveness)", "Proves a live person, not a photo/mask", "Without PAD you authenticate photographs"],
        ["Local UV", "Match on-device, release a key signature", "Safe pattern: passkeys, Windows Hello"],
    ], col_widths=[1.3, 2.4, 2.4], font=14.5, header_font=15, row_h=0.62,
        alt="Biometric concepts: template, FAR/FRR, liveness, local user verification")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.35, T.CONTENT_W, 0.9,
            "Verified failures: CCC defeated iPhone 5s Touch ID with a fake fingerprint (2013) and reproduced a minister's print from photos (2014); BioStar 2 exposed ~28M records incl. >1M fingerprints (2019). Watch the fallback path.",
            size=16, color=T.MUTED, line_spacing=1.15)

    # 13 — MFA ranked
    s = T.content_slide(prs, "MFA ranked by phishing resistance", SHORT, nxt(), TOTAL, note(13)[0], note(13)[1])
    T.table(s, ["Combination", "AAL", "Phishing-resistant?", "Remaining weakness"], [
        ["Password + SMS code", "AAL2 (restricted)", "No", "Relay + SIM swap"],
        ["Password + TOTP app", "AAL2", "No", "Live relay (AiTM)"],
        ["Password + push, number matching", "AAL2 hardened", "No", "Proxy coaches the number"],
        ["Smart card + PIN", "AAL2–AAL3", "Yes", "Endpoint session riding"],
        ["Passkey + UV (synced / device-bound)", "AAL2 / AAL3", "Yes", "Recovery / sync fabric"],
    ], col_widths=[2.2, 1.2, 1.4, 2.0], font=14.5, header_font=15,
        alt="MFA combinations ranked: SMS, TOTP, number-matching push, smart card, passkey")

    # 14 — Push + number matching
    s = T.content_slide(prs, "Push MFA and number matching", SHORT, nxt(), TOTAL, note(14)[0], note(14)[1],
                        purpose="Uber, 15 Sep 2022: fatigue in production")
    T.flow(s, ["Password\nsuccess", "Push prompts\n×7 in 6 min", "6 denied /\nexpired", "7th approved\n(fatigue)"],
           y=T.CONTENT_Y + 0.6, active=3, alt="MFA fatigue: repeated push prompts ending in an approval")
    T.bullets(s, [
        ("Uber 2022: ", "bought contractor password (infostealer) + repeated Duo prompts until approval; Lapsus$ (Uber security update, 19 Sep 2022)."),
        ("Number matching: ", "approver must tap the number shown on the sign-in screen — blind taps stop working."),
        ("Detection: ", "≥3 denied/expired prompts then approval within 1 h (Entra ID rule 4, T1621). Ask fast: “Did you approve that?”"),
    ], y=T.CONTENT_Y + 2.7, size=17.5, gap=7)

    # 15 — Certificates
    s = T.content_slide(prs, "Certificates, mTLS and smart-card logon", SHORT, nxt(), TOTAL, note(15)[0], note(15)[1])
    T.flow(s, ["CSR +\nkey pair", "CA issues\nX.509 cert", "Sign challenge\n(private key)", "Verify chain,\nSAN, revocation"],
           y=T.CONTENT_Y + 0.6, active=2, alt="Certificate authentication: key pair, CA issuance, challenge signature, validation")
    T.bullets(s, [
        ("Proof of possession: ", "sign a challenge; the key never travels and cannot be typed into a fake page."),
        ("mTLS: ", "both endpoints present certificates — service identity without shared secrets."),
        ("PKINIT: ", "smart-card signature replaces Kerberos password pre-auth; 4768 carries certificate fields."),
        ("Custody is assurance: ", "key in a file = copyable credential; key in card/TPM = AAL3-grade possession."),
    ], y=T.CONTENT_Y + 2.7, size=17.5, gap=7)

    # 16 — NTLM
    s = T.content_slide(prs, "NTLM: challenge-response and relay", SHORT, nxt(), TOTAL, note(16)[0], note(16)[1],
                        purpose="PetitPotam CVE-2021-36942")
    T.flow(s, ["NEGOTIATE", "CHALLENGE\n(8-byte nonce)", "AUTHENTICATE\n(hash response)", "DC validates\n(4776)"],
           y=T.CONTENT_Y + 0.6, active=2, alt="NTLM flow: negotiate, challenge, authenticate, domain-controller validation")
    T.bullets(s, [
        ("Pass-the-hash: ", "the NT hash is the credential — steal it, authenticate, no cracking (T1550.002)."),
        ("Relay: ", "nothing binds the proof to the intended target; coercion (PetitPotam, Jul 2021) forced a DC to authenticate and relayed it to AD CS for a DC certificate."),
        ("Fixes: ", "SMB signing, LDAP signing + EPA, patch coercion paths, restrict NTLM; 4776 is the log."),
    ], y=T.CONTENT_Y + 2.7, size=17.5, gap=7)

    # 17 — Kerberos exchanges
    s = T.content_slide(prs, "Kerberos in three exchanges", SHORT, nxt(), TOTAL, note(17)[0], note(17)[1],
                        purpose="AS → TGS → AP (RFC 4120)")
    T.flow(s, ["AS: prove password\n→ TGT (4768)", "TGS: trade TGT\n→ service ticket (4769)", "AP: present ticket\n→ 4624 type 3"],
           y=T.CONTENT_Y + 0.7, active=1, alt="Kerberos three exchanges: AS issues the TGT, TGS issues the service ticket, AP presents it")
    T.bullets(s, [
        ("The service never calls the KDC: ", "it trusts the ticket because only the KDC could encrypt it under the service key."),
        ("PAC carries groups: ", "ticket group SIDs become the access token — forged tickets carry forged membership."),
        ("krbtgt key: ", "encrypts every TGT. Its theft is domain compromise (slide 19)."),
    ], y=T.CONTENT_Y + 2.8, size=17.5, gap=7)

    # 18 — Worked logon
    s = T.content_slide(prs, "Worked: one file-share logon, three logs", SHORT, nxt(), TOTAL, note(18)[0], note(18)[1])
    T.table(s, ["Step", "Event", "Fields that carry signal"], [
        ["AS: TGT requested", "4768 (DC)", "PreAuthType (0 = roasting), encryption 0x12 AES / 0x17 RC4, client address"],
        ["TGS: service ticket", "4769 (DC)", "ServiceName (SPN), encryption type, failure code"],
        ["Pre-auth failed", "4771 (DC)", "0x18 bad password, 0x12 locked — spray shape"],
        ["NTLM validation", "4776 (DC)", "Status 0xC000006A/64/234, workstation (forgeable)"],
        ["AP: logon at service", "4624 type 3 (host)", "AuthenticationPackage = Kerberos, IpAddress"],
        ["Lockout", "4740 (DC)", "Account + caller computer"],
    ], col_widths=[1.6, 1.3, 3.2], font=14.5, header_font=15, row_h=0.55,
        alt="Kerberos logon mapped to events 4768, 4769, 4771, 4776, 4624 and 4740")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.05, T.CONTENT_W, 0.7,
            "Join DC ticket events to host logons on user + service + time. Absence is evidence: 4624 without 4769 = silver-ticket shape.",
            size=16.5, color=T.MUTED)

    # 19 — Ticket attacks
    s = T.content_slide(prs, "Ticket attacks: roast, forge, pass", SHORT, nxt(), TOTAL, note(19)[0], note(19)[1],
                        purpose="Mimikatz era, 2014")
    T.card_grid(s, [
        ("Kerberoasting · T1558.003", "Request RC4 service tickets, crack offline. Tell: 4769 + 0x17, many SPNs. Fix: AES-only, gMSA."),
        ("AS-REP roasting · T1558.004", "Pre-auth disabled → crackable AS-REP. Tell: 4768 PreAuthType 0. Fix: pre-auth everywhere."),
        ("Golden ticket · T1558.001", "Forged TGT from stolen krbtgt key (Delpy & Duckwell, Black Hat 2014). Fix: double krbtgt reset."),
        ("Silver ticket · T1558.002", "Forged service ticket from one service key. Tell: 4624 with no 4769. Fix: rotate service keys."),
    ], cols=2, h=2.2)

    # 20 — SAML
    s = T.content_slide(prs, "Federation: SAML single sign-on", SHORT, nxt(), TOTAL, note(20)[0], note(20)[1])
    T.flow(s, ["User → SP\n(no session)", "Redirect to IdP\n(AuthnRequest)", "IdP authenticates\n(passkey/MFA)", "Signed assertion\n→ SP session"],
           y=T.CONTENT_Y + 0.6, active=3, alt="SAML SSO flow: service provider redirects to identity provider, signed assertion returns")
    T.bullets(s, [
        ("Assertion carries: ", "subject, audience, 5-minute validity, auth methods, attributes — signed by the IdP key."),
        ("Validation is the boundary: ", "signature over the consumed element, audience, recipient, time, replay — signature-wrapping lives here."),
        ("Golden SAML: ", "stolen signing key forges anyone (SolarWinds 2020, CISA AA20-352A). Reconcile issuance ↔ consumption."),
    ], y=T.CONTENT_Y + 2.7, size=17.5, gap=7)

    # 21 — OAuth vs OIDC
    s = T.content_slide(prs, "OAuth delegates. OIDC authenticates.", SHORT, nxt(), TOTAL, note(21)[0], note(21)[1])
    T.table(s, ["", "OAuth 2.0 access token", "OIDC ID token"], [
        ["Audience", "The API (resource server)", "The client (relying party)"],
        ["Proves", "Bearer may call scoped APIs", "This user authenticated, when, how"],
        ["Sent to", "APIs only", "Client only — never to APIs"],
        ["Classic misuse", "Client parses it as identity proof", "API accepts it as access proof"],
    ], col_widths=[1.4, 2.3, 2.3], font=14.5, header_font=15, row_h=0.62,
        alt="Access token versus ID token: audience, proof, destination, misuse")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.35, T.CONTENT_W, 0.9,
            "Authorization code + PKCE is the default flow; implicit and password grants are retired (RFC 9700). OAuth 2.1 is still an IETF draft.",
            size=16.5, color=T.MUTED)
    T.caution_badge(s, T.W - T.MARGIN - 2.0, 0.5)

    # 22 — Worked ID token
    s = T.content_slide(prs, "Worked: decode an ID token", SHORT, nxt(), TOTAL, note(22)[0], note(22)[1],
                        purpose="Five checks, every time")
    T.code_panel(s, "ID token (JWT) — claims the client must validate",
                 "{\n"
                 "  \"iss\": \"https://login.meridianpay.example\",\n"
                 "  \"sub\": \"88421193\",  \"aud\": \"meridian-portal-client\",\n"
                 "  \"exp\": 1765310400,  \"auth_time\": 1765309920,\n"
                 "  \"amr\": [\"pwd\", \"mfa\"],  \"nonce\": \"n-0S6_WzA2Mj\"\n"
                 "}\n"
                 "verify: signature (JWKS) · iss · aud == my client_id · exp · nonce",
                 T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, 2.5, size=13.5)
    T.bullets(s, [
        ("Key accounts on sub, ", "never on email claims (they change and get reassigned)."),
        ("aud mismatch = reject: ", "a token minted for another app must not log anyone into yours."),
    ], y=T.CONTENT_Y + 3.0, size=17.5, gap=7)

    # 23 — Chain timeline
    s = T.content_slide(prs, "Why did we move on?", SHORT, nxt(), TOTAL, note(23)[0], note(23)[1],
                        purpose="Ten verified incidents, 2012 → 2023")
    T.timeline(s, [
        ("2012", "LinkedIn unsalted SHA-1"),
        ("2014", "Golden Ticket (Mimikatz)"),
        ("2019", "Dorsey SIM swap · BioStar 2"),
        ("2020", "Golden SAML (SolarWinds)"),
        ("2021", "PetitPotam · Evilginx2 AiTM"),
        ("2022", "Uber MFA fatigue"),
        ("2023", "23andMe stuffing · Midnight Blizzard"),
    ], y=T.CONTENT_Y + 1.1, alt="Authentication incident timeline 2012 to 2023")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.1, T.CONTENT_W, 1.2,
            "Each successor mechanism exists because the previous link's weakness was exploited in public. The next four slides walk the chain link by link: weakness → attack → successor fix → residual weakness.",
            size=18, color=T.TEXT, line_spacing=1.2)

    # 24 — Chain 1
    s = T.content_slide(prs, "Chain 1: stored secrets", SHORT, nxt(), TOTAL, note(24)[0], note(24)[1])
    T.flow(s, ["Unsalted SHA-1\nLinkedIn 2012", "Salted slow KDF\nArgon2id", "Reuse survives\n23andMe 2023", "MFA\n(second factor)"],
           y=T.CONTENT_Y + 0.7, active=2, alt="Chain 1: unsalted hashes to slow KDFs to reuse and stuffing to MFA")
    T.bullets(s, [
        ("Weakness: ", "fast, unsalted storage cracks in bulk; passwords are reused across sites."),
        ("Attacks: ", "LinkedIn 2012 (6.5M hashes; 167M records by 2016) · 23andMe stuffing 2023 (~14K accounts → ~6.9M people) · Midnight Blizzard spraying 2023."),
        ("Successor: ", "Argon2id + breach screening + MFA. Residual: MFA proofs can be relayed or fatigued (Chain 2)."),
    ], y=T.CONTENT_Y + 2.8, size=17.5, gap=7)

    # 25 — Chain 2
    s = T.content_slide(prs, "Chain 2: second factors", SHORT, nxt(), TOTAL, note(25)[0], note(25)[1])
    T.flow(s, ["SMS OTP\nSIM swap 2019", "Push MFA\nUber fatigue 2022", "Number\nmatching", "Proxy relays\nthe number"],
           y=T.CONTENT_Y + 0.7, active=1, alt="Chain 2: SMS SIM swap to push fatigue to number matching to proxy relay")
    T.bullets(s, [
        ("Weakness: ", "codes ride a stealable number; approvals need no view of the sign-in screen."),
        ("Attacks: ", "Dorsey SIM swap (Aug 2019) · Uber MFA fatigue (Sep 2022). Biometrics side branch: CCC Touch ID spoof 2013, BioStar 2 template leak 2019 → local-only matching."),
        ("Successor: ", "number matching + context + rate limits. Residual: an AiTM proxy coaches the number (Chain 4)."),
    ], y=T.CONTENT_Y + 2.8, size=17.5, gap=7)

    # 26 — Chain 3
    s = T.content_slide(prs, "Chain 3: enterprise trust", SHORT, nxt(), TOTAL, note(26)[0], note(26)[1])
    T.flow(s, ["NTLM relay\nPetitPotam 2021", "Kerberos\nAES + gMSA", "Golden Ticket\nkrbtgt theft", "Golden SAML\nSolarWinds 2020"],
           y=T.CONTENT_Y + 0.7, active=3, alt="Chain 3: NTLM relay to Kerberos hardening to golden ticket to Golden SAML")
    T.bullets(s, [
        ("Weakness: ", "relayable NTLM proofs; bearer tickets; one signing key vouches for everyone."),
        ("Attacks: ", "PetitPotam CVE-2021-36942 (DC coerced → AD CS certificate) · Golden Ticket (2014) · Golden SAML (SVR stole AD FS signing cert, CISA AA20-352A)."),
        ("Successor: ", "signing/EPA, AES-only, krbtgt discipline, HSM key custody. Residual: tokens and consent (guide 04 §5)."),
    ], y=T.CONTENT_Y + 2.8, size=17.5, gap=7)

    # 27 — Chain 4
    s = T.content_slide(prs, "Chain 4: the proxy and the fix", SHORT, nxt(), TOTAL, note(27)[0], note(27)[1])
    T.flow(s, ["AiTM proxy\nEvilginx2", "MFA succeeds\ncookie stolen", "Passkeys\norigin-bound", "Residual:\nrecovery + sessions"],
           y=T.CONTENT_Y + 0.7, active=2, alt="Chain 4: AiTM proxy steals the session, passkeys bind proof to origin, recovery remains")
    T.bullets(s, [
        ("Weakness: ", "typed/tapped proofs relay through a live proxy; the session cookie skips authentication entirely."),
        ("Attack: ", "Evilginx2 campaign targeting >10,000 organisations from Sep 2021 (Microsoft, Jul 2022) — BEC within minutes of theft."),
        ("Successor: ", "FIDO2/passkeys — nothing relayable exists. Residual: enrolment, recovery, sync fabric, live-session riding."),
    ], y=T.CONTENT_Y + 2.8, size=17.5, gap=7)

    # 28 — Origin binding
    s = T.content_slide(prs, "Origin binding: the fake site gets nothing", SHORT, nxt(), TOTAL, note(28)[0], note(28)[1])
    T.flow(s, ["meridianpay.example\nRP ID match", "UV: face / PIN\n(local)", "Sign challenge\n+ origin", "Server verifies\npublic key"],
           y=T.CONTENT_Y + 0.6, active=2, alt="WebAuthn assertion: RP ID match, local user verification, signed challenge, server verification")
    T.flow(s, ["meridianpay-secure.example\nlookalike", "No credential\nfor this RP ID", "Browser refuses", "Nothing\nto relay"],
           y=T.CONTENT_Y + 2.7, active=2, alt="Lookalike domain: no credential matches the RP ID, browser refuses")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.7,
            "The signed data includes origin + fresh challenge. Resistance holds even if the user is fooled by perfect branding.",
            size=16.5, color=T.MUTED)

    # 29 — Synced vs device-bound
    s = T.content_slide(prs, "Passkeys: synced vs device-bound", SHORT, nxt(), TOTAL, note(29)[0], note(29)[1])
    T.table(s, ["", "Synced passkey", "Device-bound passkey"], [
        ["Private key", "Replicates via encrypted sync fabric", "Never leaves one authenticator"],
        ["NIST AAL", "Up to AAL2 (exportable by design)", "AAL3-capable (non-exportable)"],
        ["Recovery", "Sign into sync account on new device", "Backup key / recovery flow"],
        ["Main risk", "Sync-account takeover", "Lockout; enrolment discipline"],
        ["Best fit", "Customers, workforce", "Admins, high-value approvals"],
    ], col_widths=[1.4, 2.4, 2.4], font=14.5, header_font=15, row_h=0.58,
        alt="Synced versus device-bound passkeys: key handling, AAL, recovery, risk, fit")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.65, T.CONTENT_W, 0.7,
            "Biometrics are the local unlock (UV), never the transmitted proof. Server breach yields public keys only.",
            size=16.5, color=T.MUTED)

    # 30 — What passkeys don't fix
    s = T.content_slide(prs, "What passkeys don't fix", SHORT, nxt(), TOTAL, note(30)[0], note(30)[1])
    T.card_grid(s, [
        ("Recovery", "Help-desk resets become the bypass. Re-proof proportionally; notify existing devices; cooling-off periods."),
        ("Downgrade", "Password/SMS fallback left enabled = weakest link restored. Disable per cohort after recovery drills."),
        ("Session theft", "Post-auth cookies/tokens still ride. Short lifetimes, token binding, CAE revocation."),
        ("Endpoint malware", "Live sessions on compromised devices. Device trust + EDR + step-up for sensitive actions."),
    ], cols=2, h=2.2)

    # 31 — SOC detection map
    s = T.content_slide(prs, "SOC detection map", SHORT, nxt(), TOTAL, note(31)[0], note(31)[1],
                        purpose="Cover your current chain link first")
    T.table(s, ["Attack", "Log source", "Signal"], [
        ["Spraying", "Entra sign-in / 4771 / 4776", "Many accounts per source; success-after-spray"],
        ["MFA fatigue", "IdP MFA logs", "Denials burst → approval (T1621)"],
        ["Kerberoasting", "4769 (DC)", "RC4 0x17, many SPNs, one requester"],
        ["Golden SAML", "SP + IdP logs", "Assertion with no matching issuance"],
        ["Token replay", "Token use logs", "Same token, new ASN/device mid-lifetime"],
        ["Enrolment abuse", "IdP audit", "New factor/passkey after risky sign-in"],
    ], col_widths=[1.5, 2.0, 2.7], font=14.5, header_font=15,
        alt="Detection map: attack, log source and signal for six authentication attacks")

    # 32 — Worked triage
    s = T.content_slide(prs, "Worked triage: spray → fatigue → inbox rule", SHORT, nxt(), TOTAL, note(32)[0], note(32)[1])
    T.timeline(s, [
        ("03:00", "Spray: 140 accounts, 1 source ASN"),
        ("03:21", "One password success (svc-backup)"),
        ("03:22", "6 push denials, then approval"),
        ("03:24", "Mailbox forwarding rule created"),
        ("03:31", "Sessions revoked; account disabled"),
    ], y=T.CONTENT_Y + 0.9, alt="Worked triage timeline from spray to containment")
    T.bullets(s, [
        ("Contain first: ", "revoke sessions/tokens, disable account — password reset alone ends nothing token-shaped."),
        ("Then hunt: ", "mailbox rules, data access, factor enrolments, other spray successes in 7 days."),
        ("Fix the link: ", "number matching, MFA on service accounts, breached-password screening, spray aggregation."),
    ], y=T.CONTENT_Y + 2.9, size=17.5, gap=7)

    # 33 — Takeaways
    s = T.content_slide(prs, "Takeaways", SHORT, nxt(), TOTAL, note(33)[0], note(33)[1])
    T.quote(s, "Every fix leaves a residual. Detection is the last link.",
            T.MARGIN, T.CONTENT_Y + 0.25, T.CONTENT_W, size=24)
    T.bullets(s, [
        ("Phishing resistance is a protocol property ", "— origin/channel binding, not user carefulness (SP 800-63B-4)."),
        ("Protect the artefacts: ", "tickets, assertions, tokens, sessions — and the keys that mint them (krbtgt, IdP signing)."),
        ("Detect by shape: ", "per-account, per-source, per-token, per-enrolment. Absence (logon without ticket) is evidence."),
        ("Climb the ladder by role: ", "number matching → synced passkeys (AAL2) → device-bound (AAL3) + device trust + CAE."),
    ], y=T.CONTENT_Y + 1.75, size=18.5, gap=8)

    # 34 — Closing
    s = T.content_slide(prs, "Closing", SHORT, nxt(), TOTAL, note(34)[0], note(34)[1])
    T.card_grid(s, [
        ("Repo", "github.com/Mitigating-attack/soc-siem-fundamentals — guides/authentication/ (7 guides + index, Part 22)."),
        ("Go deeper", "Rule packs: Active Directory (Kerberoasting, golden ticket, relay) · Entra ID (spraying, fatigue, token replay, consent)."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md. Sigma conversions for auth rules welcome."),
        ("Interview angle", "“Why are passkeys phishing-resistant when TOTP is not?” — practise the origin-binding answer aloud."),
    ], cols=2, h=2.0)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.5, T.CONTENT_W, 0.7,
            "Deck map: 08–09 Thales · 10 Authentication · Next: Encryption. Sister repo: soc-interview-playbook. Licence: MIT.",
            size=16, color=T.MUTED)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
