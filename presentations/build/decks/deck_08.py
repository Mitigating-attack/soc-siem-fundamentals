"""Deck 08 — Thales Foundations: Crypto + HSM.

Outline: guides/thales/DESIGN.md §5 (Deck 08), expanded with the
worked examples from guides 00 and 01. Speaker notes end with the
source file + section. Night Shift values, where used, are canonical.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
import theme as T

SHORT = "08 · Thales Foundations"
TOTAL = 24
G00 = "guides/thales/00-cryptography-foundations.md"
G01 = "guides/thales/01-hsm-fundamentals.md"


def divider(prs, nxt, part, title, learn, notes, source):
    s = T.content_slide(prs, title, SHORT, nxt(), TOTAL, notes, source)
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


def qa_cards(slide, pairs):
    y = T.CONTENT_Y + 0.25
    h = (T.CONTENT_H - 0.75) / 2
    for i, (q, a) in enumerate(pairs):
        yy = y + i * (h + 0.3)
        T._box(slide, T.MARGIN, yy, T.CONTENT_W, h, radius=0.06)
        T._text(slide, T.MARGIN + 0.3, yy + 0.2, T.CONTENT_W - 0.6, 0.55,
                f"Q{i + 1}.  {q}", size=18, color=T.ACCENT, bold=True)
        T._text(slide, T.MARGIN + 0.3, yy + 0.85, T.CONTENT_W - 0.6, h - 1.0,
                a, size=16, color=T.TEXT, line_spacing=1.18)
    T.set_alt(slide.shapes[-1], "Interview Q&A cards: " + " | ".join(q for q, _ in pairs))


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "08", "Thales Foundations: Crypto + HSM",
                  "The cryptography every key-management conversation assumes — and why the safest key never leaves hardware",
                  "Welcome to the Thales foundations deck. In about twenty-five minutes we build the vocabulary every key-management conversation assumes: encryption, hashing, signatures, certificates, TLS, key hierarchies and the key lifecycle. Then we answer the hardware question: why an HSM exists, what it can do, who may use it, and how its keys are backed up without ever becoming files. One fictional company, Meridian Pay, carries every example, and every slide names its guide section in these notes so each claim can be checked.",
                  f"{G00} (intro) + {G01} (intro)", metrics=[("2", "Thales products", "CipherTrust Manager + Luna HSM"), ("9", "use cases", "TDE to payments"), ("3", "SIEM detections", "worked examples")])
    n = 1

    # 2 — Why a SOC cares about keys
    s = T.content_slide(prs, "Why a SOC cares about keys", SHORT, nxt(), TOTAL,
        "A SOC analyst rarely implements cryptography, but constantly reasons about it. Three questions decide the blast radius of serious incidents. Was the TLS private key exposed, or only the server that could request signatures? Can we still decrypt the backups, or did the key die with the host? Who signed this binary, and was it the authorised pipeline? Without telling encryption from hashing, or a certificate from a key, you cannot scope a key incident. Kerckhoffs's principle frames the whole deck: the algorithm is public, the key is the secret, so key custody is where systems fail.",
        f"{G00} §1",
        purpose="The algorithm is public; the key is the secret")
    T.quote(s, "Was the key exposed? Can we still decrypt? Who signed this?",
            T.MARGIN, T.CONTENT_Y + 0.25, T.CONTENT_W, size=23)
    T.card_grid(s, [
        ("TLS key exposed?", "A copied key file means permanent impersonation. A key that never left hardware means bounded, logged, revocable abuse of use rights."),
        ("Decrypt the backups?", "Backups outlive servers. The answer depends on where the wrapping keys live, whether they were exported, and when the last restore drill passed."),
        ("Who signed this?", "A valid signature proves the private-key holder endorsed those bytes. The SOC question is whether the authorised pipeline, at an authorised time, produced it."),
    ], cols=3, y=T.CONTENT_Y + 1.7, h=3.2)

    # 3 — Meet Meridian Pay
    s = T.content_slide(prs, "Meet Meridian Pay", SHORT, nxt(), TOTAL,
        "Meridian Pay is the running example for the whole Thales section: a mid-size payments company, fictional, on documentation addresses only. It holds cardholder data in Oracle and SQL Server databases, serves customers at www.meridianpay.example, runs an internal PKI with an offline root, code-signs a mobile app, runs one public-cloud workload, backs up nightly to SRV-BACKUP01, and issues cards that need PIN processing. Each later guide adds one piece of infrastructure. By the implementation guide you will have built its whole key-management estate, so keep this estate map in mind throughout.",
        f"{G00} §1 + guides/thales/DESIGN.md §1.2")
    T.card_grid(s, [
        ("Card databases", "Oracle + SQL Server holding cardholder data. TDE master keys are the first thing to move out of local wallets."),
        ("Web tier", "www.meridianpay.example (203.0.113.20). TLS private key must sign handshakes without living as a file."),
        ("Internal PKI", "Offline root CA, online issuing CA. The root key is the crown jewel: used rarely, under ceremony."),
        ("Mobile app", "Code-signed releases. Signing keys are among the most valuable keys the company owns."),
        ("One public cloud", "Workloads encrypted under provider KMS. Auditors ask: who controls the keys — us or the provider?"),
        ("Backups + cards", "Nightly backups to SRV-BACKUP01 (10.0.5.23); a card-issuing team that needs PIN processing on a payment HSM."),
    ], cols=3)

    # 4 — Divider Part 1
    divider(prs, nxt, 1, "Part 1 — Crypto in 15 minutes",
            "What you will learn: the four security goals, the primitives that deliver them, and the key hierarchy everything else builds on.",
            "Part one is cryptography from first principles, vendor-neutral throughout. We separate the four security goals, then meet symmetric and asymmetric encryption, hashing, MACs and signatures, certificates, and one TLS handshake. The last three slides carry the section: keys protecting keys, the key lifecycle, and FIPS levels. If a term in part two feels new, the definition is back here — guide 00 is written so the later guides never have to stop and define a crypto term.",
            f"{G00} §1–§11")

    # 5 — Four security goals
    s = T.content_slide(prs, "Four security goals", SHORT, nxt(), TOTAL,
        "Cryptography answers four different questions, and confusing them causes real design errors. Confidentiality: only authorised parties can read the data — encryption delivers it. Integrity: any change is detectable — hashes, MACs and signatures deliver it. Authenticity: the data really came from the claimed sender — MACs, signatures and certificates deliver it. Non-repudiation: the sender cannot later credibly deny it — signatures with PKI and good key custody deliver it. Note the pattern: no single primitive gives all four. TLS combines several. When someone says we use AES-256 so we are secure, ask which goal, which mode, and where the keys live.",
        f"{G00} §1")
    T.table(s, ["Goal", "Plain English", "Typical primitive"], [
        ["Confidentiality", "Only authorised parties can read the data", "Encryption (AES-GCM, ChaCha20-Poly1305)"],
        ["Integrity", "Any change is detectable", "Hashes, MACs, signatures, AEAD tags"],
        ["Authenticity", "The data really came from the claimed sender", "MACs, signatures, certificates"],
        ["Non-repudiation", "The sender cannot later credibly deny it", "Signatures with PKI + good key custody"],
    ], col_widths=[1.4, 2.4, 2.4], font=16, header_font=16, row_h=0.72,
        alt="Four security goals, plain-English meanings, and the primitives that deliver them")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.75, T.CONTENT_W, 0.6,
            "No single primitive gives all four. “We use AES-256” should prompt: which mode, keys generated how, stored where, rotated when?",
            size=17, color=T.MUTED)

    # 6 — Symmetric vs asymmetric + AES-GCM mini
    s = T.content_slide(prs, "Symmetric vs asymmetric — and one AES-GCM record", SHORT, nxt(), TOTAL,
        "Symmetric encryption uses one shared secret key both ways: fast enough for bulk data, but both sides must somehow hold the same secret — the key-distribution problem. Asymmetric encryption uses a key pair: the public key can be published, the private key never travels, but the operations are slow. Real systems combine them: asymmetric methods establish or wrap a symmetric key, and AES does the bulk work. The worked example encrypts one card-record field with AES-256-GCM. Key plus a fresh 96-bit nonce produce ciphertext the same length as the plaintext, plus a 128-bit authentication tag. Flip one ciphertext bit and verification fails before any plaintext is released. Never reuse a key with the same nonce.",
        f"{G00} §2 + §3")
    T.card_grid(s, [
        ("Symmetric — one shared key", "AES-128/192/256, 128-bit blocks. Gigabytes per second in hardware. Problem: delivering the same secret to both sides, and every plaintext copy can be stolen."),
        ("Asymmetric — a key pair", "RSA 2048–4096; ECC: 256-bit ≈ 3072-bit RSA. Slow for bulk data. Used to establish or wrap symmetric keys and to sign. Hybrid encryption is the real pattern."),
    ], cols=2, y=T.CONTENT_Y + 0.15, h=1.95)
    T.code_panel(s, "AES-256-GCM · one card-record field (illustrative test key — never in production)",
                 "key    603deb10…914dff4        (256-bit DEK, wrapped under a KEK)\nnonce  cafebabefacedbaddecaf888  (96-bit, fresh per record, not secret)\nplain  4111-1111-1111-1111|EXP 12/28   (29 bytes)\ncipher 9316d941c277e04aa7b34b4ae6c9e2f136db11b250146a3701068a7955\ntag    7cb16edaf35d1792b3eae8f80946380e   (128-bit; flip 93→92 and it fails)\nstored nonce || ciphertext || tag   ·   AAD: meridianpay.example/card-record",
                 T.MARGIN, T.CONTENT_Y + 2.35, T.CONTENT_W, 2.55, size=13.5)

    # 7 — Hashing
    s = T.content_slide(prs, "Hashing is not encryption", SHORT, nxt(), TOTAL,
        "A hash function turns any input into a fixed-size fingerprint: same input, same fingerprint, and the fingerprint reveals nothing usable about the input. Encryption is reversible with the key; hashing is one-way, with no key and no decrypt. The avalanche example shows real SHA-256 digests: adding one full stop flips roughly half the output bits, with no visible relationship. Collision resistance follows the birthday bound, about two to the power of n over two, so SHA-256 offers roughly two to the one hundred and twenty-eighth collision resistance. MD5 and SHA-1 are retired after practical collisions. For passwords, use a per-password salt plus a slow KDF such as Argon2 — never a bare hash.",
        f"{G00} §4")
    T.code_panel(s, "SHA-256 avalanche — one added full stop",
                 "SHA-256(\"Meridian Pay\")  = 2e1a5cbaf908d7b83f3dd251868ade27\n                           da2ad1edf38827148fa18765e406adce\nSHA-256(\"Meridian Pay.\") = a177fc0a7ce87a8c2b8498bf911fc1b\n                           aa07b412b3ed381cac7da088473b422cc",
                 T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, 1.85, size=14)
    T.bullets(s, [
        ("One-way fingerprint: ", "pre-image, second pre-image and collision resistance. Anyone can recompute a hash, so hashing alone does not stop tampering."),
        ("Birthday bound: ", "collisions cost ≈ 2^(n/2) — SHA-256 ≈ 2^128. MD5 fell (practical collisions, then chosen-prefix); SHA-1 followed in 2017. Both retired."),
        ("SOC use: ", "hashes are the universal file identifier in IOCs — precise but brittle: one changed byte, one new hash. Passwords need salt + slow KDF (Argon2, bcrypt)."),
    ], y=T.CONTENT_Y + 2.3, size=18, gap=8)

    # 8 — Signatures vs MACs
    s = T.content_slide(prs, "Signatures vs MACs", SHORT, nxt(), TOTAL,
        "Hashing detects accidental change, but anyone can recompute a hash after altering data. Detecting deliberate tampering requires a key. A MAC combines the message with a shared secret: any key holder can create or verify a tag, so a MAC proves someone holding our key made this — to key holders only, with no non-repudiation. A signature uses a private key to sign and the public key to verify: only the private-key holder can create it, anyone can verify, and with PKI plus custody it supports non-repudiation. The size comparison matters in practice: an RSA-3072 signature is 384 bytes; ECDSA P-256 is 64 bytes raw, at comparable strength. Signing proves whoever controlled the private key endorsed exactly those bytes — not that the signer was honest.",
        f"{G00} §5")
    T.table(s, ["", "MAC (HMAC)", "Signature"], [
        ["Keys", "One shared secret", "Private signs, public verifies"],
        ["Who can create", "Any key holder", "Only the private-key holder"],
        ["Who can verify", "Any key holder", "Anyone with the public key"],
        ["Non-repudiation", "No", "Yes (with PKI + custody)"],
        ["Typical use", "API signing, session integrity", "Code signing, certificates, TLS"],
    ], col_widths=[1.2, 2.2, 2.2], font=15, header_font=15.5, row_h=0.52,
        alt="MAC versus signature: keys, creation, verification, non-repudiation, typical use")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.6, T.CONTENT_W, 1.3,
            "Same release, comparable strength (~128-bit): RSA-3072 signature 384 bytes · ECDSA P-256 signature 64 bytes raw (public key 65 bytes).  ECC wins on size and signing speed; RSA verification is very fast.\nWhat signing proves: the private-key holder endorsed exactly those bytes — custody is the decision.",
            size=17, color=T.TEXT, line_spacing=1.2)

    # 9 — PKI chain of trust
    s = T.content_slide(prs, "PKI: the chain of trust", SHORT, nxt(), TOTAL,
        "A public key alone is just a number. A certificate is a signed statement binding a public key to an identity: subject, public key, validity dates, permitted uses, and the issuing authority's signature, in X.509 format. Validation walks from the leaf through issuing intermediates to a root already in the trust store, checking signatures, validity and usage; check the Subject Alternative Names, not the legacy Common Name. The root key is the crown jewel: its holder can mint certificates for any identity trusting that root. So Meridian Pay keeps the root offline, used rarely, under hardware protection and multi-person ceremonies, while issuing CAs work online. Revocation runs through CRLs and OCSP — and soft-fail clients silently revive revoked certificates.",
        f"{G00} §6")
    T.flow(s, ["Root CA\n(self-signed, offline)", "Issuing CA\n(signs daily, online)", "Leaf certificate\nwww.meridianpay.example", "Validator\nchain · SAN · validity · revocation"],
           y=T.CONTENT_Y + 0.7, active=0, alt="PKI chain of trust from root CA through issuing CA and leaf to the validator")
    T.bullets(s, [
        ("Root leaks = estate event: ", "every certificate under it becomes suspect; recovery means distrusting the root everywhere and re-issuing the hierarchy."),
        ("Revocation must be checked: ", "CRL + OCSP; stale CRLs and soft-fail settings revive revoked certificates. Confirm the estate actually rejects one."),
        ("SOC telemetry: ", "expiry at 30/14/7 days, issuance outside change windows, chains to unexpected roots, any root-key use outside a ceremony."),
    ], y=T.CONTENT_Y + 2.9, size=18, gap=8)

    # 10 — TLS 1.3
    s = T.content_slide(prs, "TLS 1.3: where the private key is used", SHORT, nxt(), TOTAL,
        "TLS 1.3 agrees fresh session keys, proves the server's identity with a certificate and a signature, then encrypts everything — and the long-term private key is used only to sign, never to decrypt traffic. Walk the handshake: the client offers key shares; the server picks a suite and returns its own ephemeral share; both sides derive the same secret independently, never transmitted. Then the server sends its certificate chain and CertificateVerify, a signature with its long-term private key over the transcript hash. That signature is the HSM step: the server requests it and receives signature bytes; the key never leaves the hardware. Forward secrecy follows: session keys descend from discarded ephemeral shares, so a key stolen next year cannot decrypt today's recorded traffic.",
        f"{G00} §7")
    T.flow(s, ["ClientHello\nkey shares + SNI", "ServerHello\nsuite + share", "Shared secret\nECDHE → HKDF", "CertificateVerify\n★ HSM signs transcript", "Session keys\nAEAD traffic"],
           y=T.CONTENT_Y + 0.7, active=3, alt="TLS 1.3 handshake flow with the CertificateVerify HSM signature step highlighted")
    T.bullets(s, [
        ("Only step 4 touches the HSM, ", "once per full handshake, for one signature. TLS HSM sizing is signatures per second and latency, not bandwidth."),
        ("Forward secrecy: ", "ephemeral shares are discarded; a stolen long-term key impersonates going forward until revoked, but cannot decrypt recorded sessions."),
        ("Failure should be loud: ", "expired, mismatched or revoked certificates abort the handshake. A TLS key in a repository is an identity compromise — reissue and revoke."),
    ], y=T.CONTENT_Y + 2.9, size=18, gap=8)

    # 11 — Keys protecting keys
    s = T.content_slide(prs, "Keys protecting keys", SHORT, nxt(), TOTAL,
        "This is the core concept for everything after this deck. Data is encrypted under a data-encryption key, the DEK. The DEK is wrapped under a key-encryption key, the KEK. The KEK is protected by a root key that almost never moves. Meridian Pay's backup system generates a fresh DEK, encrypts the archive, and asks the key manager to wrap the DEK; the wrapped DEK travels with the archive, the KEK never leaves the manager. Why wrapping matters operationally: rotating a DEK re-encrypts all its data, but rotating a KEK merely re-wraps DEKs — cheap rotation, bounded compromise, central policy and audit. And one distinction the SOC must keep: non-extractable means no wrap-out at all; C_WrapKey must fail. HSM cloning is a separate device-to-device mechanism.",
        f"{G00} §9")
    T.flow(s, ["Data\nDB pages · files · backups", "DEK\nencrypts the data", "KEK\nwraps DEKs", "Root / master key\nHSM, strongest custody"],
           y=T.CONTENT_Y + 0.7, active=3, alt="Envelope encryption hierarchy: data under DEK, DEK wrapped by KEK, KEK protected by root key")
    T.bullets(s, [
        ("Rotation is cheap at the top: ", "re-wrap DEKs under a new KEK; re-encrypt data only when a DEK itself is suspect. One DEK exposes one object."),
        ("Wrapped keys are ciphertext: ", "safe to store beside the data, useless without the wrapping key. AES Key Wrap detects tampering."),
        ("Non-extractable ≠ backup: ", "CKA_EXTRACTABLE = false means wrap-out must fail. Cloning/backup inside a domain is separate — tell a legitimate clone from exfiltration prep."),
    ], y=T.CONTENT_Y + 2.9, size=18, gap=8)

    # 12 — Lifecycle
    s = T.content_slide(prs, "The key lifecycle — and one rotation", SHORT, nxt(), TOTAL,
        "Algorithms get the attention; lifecycle gets the incidents. A key is generated, registered, used, rotated, suspended or revoked, archived for decrypt-only use, and destroyed with evidence — NIST SP 800-57 names the states from pre-activation through destroyed. State discipline makes rotation safe without downtime. Meridian Pay's TDE master key shows the shape: version one protects new data for twelve months; at rotation, version two becomes active and every DEK is re-wrapped, while version one moves to deactivated — still unwrapping old backups, barred from protecting new data. The cryptoperiod has two clocks, because destroying version one at rotation would destroy pre-rotation backups. Every transition is an auditable event and a detection source.",
        f"{G00} §10")
    T.chevrons(s, ["Generate", "Register", "Use", "Rotate", "Suspend / revoke", "Archive", "Destroy"],
               y=T.CONTENT_Y + 0.35, active=3, alt="Key lifecycle stages from generation to destruction")
    T.bullets(s, [
        ("Rotation is a state transition: ", "v2 Active wraps new DEKs; v1 Deactivated only processes (restores). “v1 must never protect new data” makes it real."),
        ("Two clocks: ", "12 months protecting, years processing while backups live. Destruction waits for retention evidence, under quorum, with a certificate."),
        ("SOC angle: ", "generation outside a ceremony, activation without quorum, export-policy changes, destruction of production keys — each transition should alert or reconcile."),
    ], y=T.CONTENT_Y + 2.05, size=18, gap=8)

    # 13 — FIPS 140-3
    s = T.content_slide(prs, "FIPS 140-3 in one table", SHORT, nxt(), TOTAL,
        "FIPS 140-3 grades how well a cryptographic module protects keys, across eleven requirement areas; the overall level, one to four, equals the lowest area rating, and certificates list exceptions. Level one: approved algorithms, no physical protection required — software libraries. Level two adds tamper evidence and role-based authentication. Level three is the jump that matters: tamper detection with response — zeroization on enclosure opening — plus identity-based authentication and protected entry and output of sensitive parameters. Level four adds a complete envelope and mandatory environmental-attack protection. Validation runs through the CMVP; the certificate record, not a datasheet, states what was validated, at what level, in which configuration. Level three is the common HSM target.",
        f"{G00} §11 + {G01} §3")
    T.table(s, ["Level", "What it adds", "Typical module"], [
        ["1", "Approved algorithms; no physical protection required", "Software libraries"],
        ["2", "Tamper evidence (seals, coatings) + role-based authentication", "Sealed appliances; detection after the fact"],
        ["3", "Tamper detection + response (zeroization) · identity-based auth · protected entry/output", "HSMs guarding high-value keys"],
        ["4", "Complete envelope vs penetration · environmental-attack protection · multi-factor auth", "Modules in hostile locations"],
    ], col_widths=[0.7, 3.2, 2.2], font=15, header_font=15.5, row_h=0.82,
        alt="FIPS 140-3 levels 1 to 4, what each adds, and typical modules")
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.05)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.05, 9.5, 0.6,
            "Read the CMVP certificate as written: overall level = lowest rated area, exceptions listed. FIPS 140-2 moved to the Historical list 2026-09-22 †.",
            size=15.5, color=T.MUTED)

    # 14 — Divider Part 2
    divider(prs, nxt, 2, "Part 2 — HSMs: use, don't hold",
            "What you will learn: why hardware changes the incident outcome, how applications request operations, and who may do what.",
            "Part two moves from concepts to the device that enforces them. We start with the same break-in told twice — keys in a file versus keys in an HSM — then walk a PKCS#11 session call by call, meet the tamper story, catalogue what an HSM can do, and separate the roles that administer, manage, use and audit. We close with export, cloning, high availability and backup, the Luna family positioning, and the monitoring and interview angles a SOC analyst should carry away.",
            f"{G01} §1–§12")

    # 15 — Why an HSM
    s = T.content_slide(prs, "Why an HSM: the same break-in, two endings", SHORT, nxt(), TOTAL,
        "Any key that exists in plaintext on a general-purpose computer can be copied by whoever controls that computer: backups, snapshots, memory scraping, crash dumps, departing admins. Encrypting the key file helps only until the passphrase sits on the same server, as it must for unattended restart. Now the scenario: Meridian Pay's web server is compromised at 02:00 and held for nine minutes. With keys in a config file, the attacker copies the TLS key in seconds and it works offline, forever; eviction changed nothing. With keys in an HSM, no key material exists on the host to copy. The attacker could only request signatures while inside — a signing oracle, fully audit-logged — and revoking the host credential cuts access instantly while the key remains safe.",
        f"{G01} §1 + §2",
        purpose="Compromised server, nine minutes: possession vs authorised use")
    T.table(s, ["", "Keys in a config file", "Keys in an HSM"], [
        ["Attacker takes", "Copies the TLS private-key file in seconds", "No key material on the host to copy"],
        ["After eviction", "Copied key works offline, forever", "Only signature requests while inside — a signing oracle"],
        ["Evidence", "File-read may leave no reliable record", "Every request logged: count, times, source host"],
        ["Cut-off", "Reissue + revoke everywhere, on suspicion", "Revoke the host credential; key usually unchanged"],
    ], col_widths=[1.1, 2.3, 2.3], font=15, header_font=15.5,
        alt="Without versus with an HSM: what the attacker takes, after eviction, evidence, and cut-off")

    # 16 — Use, don't hold + PKCS#11
    s = T.content_slide(prs, "Use, don't hold: a PKCS#11 session", SHORT, nxt(), TOTAL,
        "Applications hold handles to keys and request mechanisms; key material stays inside the HSM. PKCS#11 is the lingua franca: a slot holds a token — each partition typically appears as its own token — a session is an authenticated connection, objects are keys referenced by opaque handles, and mechanisms are the operations. Read the listing for its data flow. What crosses the API: a PIN at login, two templates stating policy, handles, a 32-byte digest, and signature bytes. What never crosses: private-key material at any point. The private template is the rule sheet the HSM enforces: sign yes, decrypt no, sensitive, non-extractable. If the application later requests decryption with that handle, the HSM refuses — enforced in hardware, not by application politeness. Note the mechanism: raw CKM_ECDSA signs a digest as-is; the combined SHA256 variant would hash the digest again.",
        f"{G01} §4")
    T.code_panel(s, "PKCS#11 · generate + sign in the codesign partition (illustrative, generic standard)",
                 "C_Initialize(NULL_PTR);\nC_OpenSession(slot, CKF_RW_SESSION|CKF_SERIAL_SESSION, ...);\nC_Login(session, CKU_USER, pin, pinLen);       // Crypto User\nCK_MECHANISM signMech = { CKM_ECDSA, NULL_PTR, 0 };  // digest in\n// private template: CKA_SIGN=true  CKA_DECRYPT=false\n//                   CKA_SENSITIVE=true  CKA_EXTRACTABLE=false\nC_GenerateKeyPair(session, &keyGenMech, pubT, privT, &hPub, &hPriv);\nC_SignInit(session, &signMech, hPriv);\nC_Sign(session, digest, 32, signature, &sigLen);  // signature out\nC_Logout(session); C_CloseSession(session);",
                 T.MARGIN, T.CONTENT_Y + 0.15, 7.6, 3.6, size=13)
    T._text(s, T.MARGIN + 7.9, T.CONTENT_Y + 0.3, 4.2, 3.4,
            "Handles, not keys.\n\nThe app receives hPriv — an opaque reference meaningful only inside this token.\n\nDigest in, signature out. No call reads a sensitive private key back.\n\nStolen app credential = sign-only rights, one partition, fully logged, revocable.",
            size=16.5, color=T.TEXT, line_spacing=1.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.05, T.CONTENT_W, 0.9,
            "Above PKCS#11: JCA/JCE, Microsoft CNG/KSP and OpenSSL providers delegate to the same client library. Inventory which hosts hold HSM credentials, for which partitions, with which roles.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 17 — Tamper
    s = T.content_slide(prs, "Tamper evidence, resistance, response", SHORT, nxt(), TOTAL,
        "Three tamper concepts structure the hardware story. Tamper evidence means an attack leaves visible traces — seals, coatings, enclosures that show they were opened; it tells you afterwards that something happened. Tamper resistance means the device is hard to attack successfully: hardened enclosures, potted circuitry, sensors for drilling, probing, voltage and temperature excursions. Tamper response means the device reacts, typically by zeroization: immediately erasing plaintext keys and sensitive parameters, so the attacker who opens the box gets an empty box. Inside the boundary sit a validated random generator seeded from hardware entropy, protected key storage, self-tests, and minimal purpose-built firmware. A zeroized device must be restored from backup under ceremony, not rebooted — plan assuming the device always chooses destruction over disclosure.",
        f"{G01} §3")
    T.card_grid(s, [
        ("Evidence — it shows", "Seals, coatings and enclosures that reveal interference. Tells you afterwards that something happened. FIPS Level 2 territory."),
        ("Resistance — it's hard", "Hardened enclosures, potted circuitry, sensors for drilling, probing, voltage and temperature excursions. Raises the cost of a successful attack."),
        ("Response — it reacts", "Zeroization: plaintext keys erased on detected attack. The attacker gets an empty box. Restore from backup under ceremony — never “just reboot”."),
    ], cols=3, h=3.4)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.95, T.CONTENT_W, 0.8,
            "Level 3 packages response + identity-based authentication + protected entry/output. Verify every claim on the CMVP certificate, in the validated configuration.",
            size=17, color=T.MUTED)

    # 18 — Capability catalogue
    s = T.content_slide(prs, "What the HSM can do", SHORT, nxt(), TOTAL,
        "For every capability, the pattern is identical: the application sends data or a request, the HSM does the cryptographic work inside its boundary, and only the result comes back. Generation: send a template, receive a handle and the public key. Signing: send a digest, receive signature bytes. Wrapping: present a wrapped data key, receive it unwrapped to the authorised requester while the wrapping key never leaves. Random generation, MACs, derivation and certificate signing follow the same shape. Bulk encryption is the exception: envelope encryption keeps gigabytes under data keys and reserves the HSM for wrapping and private-key operations. Every row is policy-checked and audit-logged per key and requester — which makes this catalogue a detection surface.",
        f"{G01} §5")
    T.table(s, ["Capability", "App sends → HSM returns (key never leaves)"], [
        ["Key generation", "Template (algorithm, usage rules) → handle + public key"],
        ["Sign / verify", "Digest + handle → signature bytes · data + signature → valid / invalid"],
        ["Wrap / unwrap", "Wrapped DEK + KEK handle → DEK unwrapped to authorised requester"],
        ["Encrypt / decrypt", "Small high-value payloads only — bulk data uses envelope DEKs"],
        ["Random · MAC · derive", "Byte count → DRBG bytes · message → tag · inputs → derived-key handle"],
        ["CA operations", "Certificate-request digest → CA signature; CA key never leaves"],
    ], col_widths=[1.6, 4.2], font=15, header_font=15.5,
        alt="HSM capability catalogue: what the application sends and what the HSM returns")

    # 19 — Roles and quorum
    s = T.content_slide(prs, "Roles and quorum: 3-of-5", SHORT, nxt(), TOTAL,
        "HSMs separate administering the device, managing keys, using keys, and auditing into different roles, so no single credential can do everything. The Security Officer initialises the device and creates partitions, but must not use application keys. The Crypto Officer manages the key lifecycle inside a partition. The Crypto User — typically the application identity — uses keys and cannot change policy or export. The Auditor reads audit logs and can do nothing else. On top sits quorum: sensitive operations require any M of N officers together. Meridian Pay's root partition needs three of five PED holders — CISO, infrastructure lead, compliance officer, PKI administrator, internal audit — and activates only in ceremonies. Two would fail; quorum is arithmetic the device enforces. Root activation without a scheduled ceremony is an incident.",
        f"{G01} §6")
    T.table(s, ["Role", "Owns", "Must not be able to"], [
        ["Security Officer", "Initialisation, firmware, partitions, officers", "Use application keys"],
        ["Crypto Officer", "Key lifecycle in a partition: generate, activate, policy", "Use keys as the app does; suppress audit"],
        ["Crypto User", "Use keys: sign, decrypt, unwrap (app identity)", "Change policy, export, administer"],
        ["Auditor", "Read and export audit logs", "Anything else"],
    ], col_widths=[1.4, 2.5, 2.3], font=15, header_font=15.5, row_h=0.62,
        alt="HSM roles, what each owns, and what each must not be able to do")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.55, T.CONTENT_W, 1.2,
            "Quorum 3-of-5 (PED key + PIN per holder): misuse needs three colluding officers; two absences tolerated. Level 3 identity-based auth lets the module count distinct officers.\nSOC: privileged-role login failures alert at far lower counts than Crypto User retries.",
            size=17, color=T.TEXT, line_spacing=1.2)

    # 20 — Export, cloning, HA, backup
    s = T.content_slide(prs, "Export, cloning, HA, backup", SHORT, nxt(), TOTAL,
        "Keys leave an HSM only in wrapped form, under policy, to another HSM or backup device — and the settings that permit export are among the highest-value monitoring targets in the estate. Extractability decides: with extractable set false, wrap-out must fail outright; such a key can only be used inside. Cloning and backup are a separate vendor mechanism: partition contents replicate device-to-device inside a cloning domain under officer control, never exposed to the application. HA groups spread operations across cloned HSMs so one device can fail without stopping cryptography — client-side routing that reschedules pending single-part operations on a survivor, after a latency stall the application's timeouts must absorb. But HA replicates mistakes at line speed: deletion and corruption copy everywhere. HA is availability, not durability. Offline backup HSMs, cloning domains and restore drills provide durability.",
        f"{G01} §8 + §9")
    T.quote(s, "HA is not a backup.", T.MARGIN, T.CONTENT_Y + 0.2, T.CONTENT_W, size=24)
    T.bullets(s, [
        ("extractable = false ⇒ no wrap-out: ", "C_WrapKey must fail. Extractable keys are rare, justified, separately approved. Never-extractable records history an import cannot rewrite."),
        ("Cloning ≠ export: ", "device-to-device inside a cloning domain; no application-visible blob. A backup whose domain no surviving device belongs to is unrestorable."),
        ("HA ≠ backup: ", "HA covers device failure; deletion, corruption and site loss need offline backups restored under ceremony and proven by drills."),
        ("Export-enabling policy is preparation: ", "extractability flips, wrapping-key additions, backup downloads — alert outside ceremonies. Detection D2 in deck 09."),
    ], y=T.CONTENT_Y + 1.6, size=18, gap=8)

    # 21 — Luna family
    s = T.content_slide(prs, "The Luna family at a glance", SHORT, nxt(), TOTAL,
        "Luna HSM 7 is Thales's validated general-purpose HSM generation — network, PCIe, USB and backup form factors sharing one cryptographic core. Network models come in password-based A-series and PED multi-factor S-series across performance tiers; Meridian Pay standardises on the S790 tier with ECDSA P-256 certificates because its TLS sizing demand exceeds a 700-tier device. The validation anchor is the certificate: the Luna K7 module holds FIPS 140-3 Level 3 under CMVP certificate 4684, covering specified firmware in approved configuration. Luna 8 launched as a network appliance in August 2026 with Level 3 assessment in progress, not yet validated at verification — so Meridian Pay stays on validated Luna 7 for its root of trust. Payment HSMs, the payShield class, are a separate device class for PIN processing, never interchangeable with general-purpose HSMs.",
        f"{G01} §10 + §11")
    T.card_grid(s, [
        ("Network HSM 7", "A-series password auth · S-series PED multi-factor. Tiers 700/750/790 (≤100 partitions on 790 †). Meridian Pay: S790."),
        ("PCIe HSM 7", "In-server card; keys bound to that host. Single-host, low-latency needs; host failure is HSM failure unless paired."),
        ("Backup / USB HSM 7", "Offline partition backups, restored under quorum into the same cloning domain. CMVP #4962 (interim) †."),
        ("Luna Cloud HSM", "Cloud-consumed partitions. “HSM-backed” ranges widely — check tenancy, import/export and deletion protection †."),
        ("payShield (payment)", "Separate class: PIN translation, TR-31 key blocks, PCI PIN rules. Will not store TLS keys; Luna must not process PINs."),
        ("Luna 8 — successor", "Network appliance, launched 2026-08-04. FIPS 140-3 Level 3 assessment in progress — not validated at verification †."),
    ], cols=3, y=T.CONTENT_Y + 0.15, h=2.12)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.78)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.78, 9.6, 0.65,
            "Validation anchor: Luna K7, FIPS 140-3 Level 3, CMVP #4684 (firmware 7.8.4/7.8.5 line †). Luna 7 is the validated generation; Luna 8 trades a certificate for a roadmap — for now.",
            size=16, color=T.TEXT, line_spacing=1.15)

    # 22 — SOC + interview
    s = T.content_slide(prs, "SOC angle + interview angles", SHORT, nxt(), TOTAL,
        "Minimum viable HSM monitoring has five parts: role-aware authentication-failure alerting, export and policy-change alerting, administrative-change alerting, log-silence alerting, and a weekly auditor review reconciled against the change calendar. The HSM produces two log streams and the SOC needs both: appliance syslog answers whether the device is healthy and who touched its configuration, while the tamper-evident secure audit log records logins by role, key generation, use, policy changes and quorum activations as forensic evidence. Forwarding only one leaves evidence stranded or the SOC blind. The two interview questions here are the ones that separate vocabulary from understanding: why an encrypted key file fails, and what Level 3 actually claims.",
        f"{G01} §12 + {G00} §11")
    qa_cards(s, [
        ("Why not just encrypt the key file with a strong passphrase?",
         "The passphrase must be available to the unattended server at every restart, so it ends up on the same host — the attacker who owns the host gets both, and a copied file can be attacked offline forever. An HSM never releases the key: operations only, authenticated and logged."),
        ("What does FIPS 140-3 Level 3 mean?",
         "An accredited lab validated the module, in a specific configuration, at overall Level 3 (lowest rated area, exceptions listed): tamper response with zeroization, identity-based operator authentication, protected entry/output. Verify on the CMVP certificate, not the brochure."),
    ])

    # 23 — Key takeaways
    s = T.content_slide(prs, "Key takeaways", SHORT, nxt(), TOTAL,
        "Carry five sentences out of this deck. First, the algorithm is public and the key is the secret, so generation, storage, rotation and destruction are where systems fail. Second, envelope encryption is the shape of everything: data keys near the data, wrapping keys in the manager, roots in hardware. Third, use don't hold: an HSM turns a host compromise from permanent key theft into bounded, logged, revocable abuse of use rights. Fourth, roles, quorum and partitions enforce separation of duties in the device, and export-enabling policy changes are pre-exfiltration signals. Fifth, HA keeps you running and backup brings you back; only restore drills prove the second. Deck 09 puts the manager above this hardware.",
        f"{G00} Key takeaways + {G01} Key takeaways")
    T.bullets(s, [
        ("Keys, not algorithms, are the problem: ", "who holds the key, where was it made, who can copy it, when was it changed, how would we know?"),
        ("Envelope encryption everywhere: ", "DEK with the data, KEK in the manager, root in hardware. Rotation re-wraps; it rarely re-encrypts."),
        ("Use, don't hold: ", "host compromise yields logged, revocable use rights — not the key. Possession vs authorised use is the whole HSM idea."),
        ("Separation is enforced, not promised: ", "roles, M-of-N quorum, per-application partitions, non-extractable keys, tamper response at Level 3."),
        ("HA ≠ backup: ", "availability replicates mistakes; offline backups plus quarterly restore drills provide recoverability."),
    ], size=19, gap=11)

    # 24 — Closing
    s = T.content_slide(prs, "Closing: where to go next", SHORT, nxt(), TOTAL,
        "You now hold the foundations: the four goals and the primitives that deliver them, one AES-GCM record end to end, the chain of trust, the one TLS step an HSM performs, keys protecting keys, and a lifecycle whose every transition is auditable. On the hardware side: use don't hold, tamper response, roles with quorum, and the export, cloning, HA and backup distinctions that decide incident outcomes. Next, deck 09 puts CipherTrust Manager above this hardware: one inventory, one policy, one audit trail for hundreds of clients, ten use cases including banking end to end, and the three detections that watch it all. The guides are the source of truth — every slide names its section in the notes.",
        f"{G00} §12 + {G01} Key takeaways + presentations/DESIGN.md §4.6")
    T.card_grid(s, [
        ("Repo", "github.com/Mitigating-attack/soc-siem-fundamentals — guides/thales/00–01 are this deck's source. Licence: MIT."),
        ("Go deeper", "Next: Deck 09, CipherTrust Manager in Practice — platform, ten use cases, implementation, monitoring, Night Shift."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md. Corrections to worked examples both count."),
        ("Interview angle", "“Explain envelope encryption to a manager.” Practise with the numbers: 10,000 wrapped DEKs ≈ 400 KB vs re-encrypting 2 TB."),
    ], cols=4, h=3.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.75, T.CONTENT_W, 1.1,
            "Deck map: 00 Overview · 01 SecOps · 02 SecOps SOAR · 03 QRadar · 04 FortiSIEM · 05 Wazuh · 06 Detection Engineering · 07 Career & Interview Prep · 08 Thales Foundations · 09 CipherTrust in Practice\nGuides: 00 Cryptography Foundations · 01 HSM Fundamentals and the Luna Family",
            size=16.5, color=T.MUTED, line_spacing=1.25)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
