"""Deck 11 — Encryption: DES to Post-Quantum.

Outline: guides/encryption/README.md learning path, with the
weakness -> attack -> successor chain as the spine (slides 26-29).
Speaker notes end with the guide file + section. Incident facts are
the verified set in the guides' master chain table.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
import theme as T
from deck_11_notes import NOTES

SHORT = "11 · Encryption"
TOTAL = 34


def note(i):
    return NOTES[i - 1]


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
    T.title_slide(prs, "11", "DES to Post-Quantum",
                  "Encryption: every mechanism, the attack that broke it, and what replaced it — symmetric, asymmetric, TLS, key management, and the SOC detections for each link",
                  note(1)[0], note(1)[1],
                  metrics=[("56 h", "to brute-force DES", "EFF Deep Crack, Jul 1998"),
                           ("27 / 100", "top domains exposed", "ROBOT, Dec 2017"),
                           ("2^63", "work for a SHA-1 collision", "SHAttered, Feb 2017")])
    n = 1

    # 2 — Agenda
    s = T.content_slide(prs, "Agenda", SHORT, nxt(), TOTAL, note(2)[0], note(2)[1],
                        purpose="Seven parts, one chain")
    T.quote(s, "Every fix moved the weak point. Detection is the last link.",
            T.MARGIN, T.CONTENT_Y + 0.2, T.CONTENT_W, size=22)
    T.card_grid(s, [
        ("Part 1 · Foundations", "CIA, Kerckhoffs, the five primitives, randomness."),
        ("Part 2 · Symmetric", "AES modes ECB/CBC/GCM, ChaCha20, nonce rules."),
        ("Part 3 · Asymmetric + hash", "RSA/ECC, hybrid encryption, SHA-256, signatures, PKI."),
        ("Part 4 · TLS + keys", "TLS 1.3 handshake, lifecycle, envelope encryption, KMS/HSM."),
        ("Part 5 · Everywhere + SOC", "Rest/transit/use, post-quantum, the chain, detections."),
    ], cols=2, y=T.CONTENT_Y + 1.5, h=1.02)

    # 3 — CIA
    s = T.content_slide(prs, "Why encryption: the CIA framing", SHORT, nxt(), TOTAL, note(3)[0], note(3)[1],
                        purpose="Name the goal before choosing the primitive")
    T.table(s, ["Goal", "Question", "Encryption's contribution"], [
        ["Confidentiality", "Only authorised readers?", "Ciphertext unreadable without key"],
        ["Integrity", "Altered in transit/storage?", "AEAD tags, MACs, signatures detect change"],
        ["Authenticity", "Really from the sender?", "Signatures + certificates bind keys to identities"],
        ["Availability", "Still usable by owners?", "Nothing — lost keys = lost data"],
    ], col_widths=[1.5, 2.1, 2.6], font=15, header_font=15.5, row_h=0.62,
        alt="CIA goals with encryption contribution per goal")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.35, T.CONTENT_W, 0.8,
            "Data states decide controls: in transit (TLS/VPN), at rest (XTS/TDE/field AEAD), in use (tokenisation, enclaves). “Encrypted” without a state is marketing.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 4 — Primitive map
    s = T.content_slide(prs, "Kerckhoffs + the primitive map", SHORT, nxt(), TOTAL, note(4)[0], note(4)[1])
    T.table(s, ["Primitive", "Keys", "Gives", "Example"], [
        ["Symmetric AEAD", "Shared secret", "Confidentiality + integrity", "AES-GCM, ChaCha20-Poly1305"],
        ["Asymmetric", "Public/private pair", "Agreement, transport, identity", "X25519, RSA-OAEP"],
        ["Hash", "None", "One-way fingerprint", "SHA-256"],
        ["MAC", "Shared secret", "Integrity + authenticity (key-holders)", "HMAC-SHA-256"],
        ["Signature", "Private signs / public verifies", "Integrity + authenticity (anyone)", "Ed25519, ECDSA, ML-DSA"],
    ], col_widths=[1.4, 1.7, 1.9, 2.0], font=14.5, header_font=15,
        alt="Five primitives with keys, guarantees and examples")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.0, T.CONTENT_W, 0.7,
            "Algorithm public, key secret (Kerckhoffs, 1883). Protocols (TLS, Signal, IPsec) choreograph all five + key management.",
            size=16.5, color=T.MUTED)

    # 5 — AES block
    s = T.content_slide(prs, "AES: one block cipher, modes decide security", SHORT, nxt(), TOTAL, note(5)[0], note(5)[1])
    T.card_grid(s, [
        ("AES (FIPS 197)", "128-bit blocks; 128/192/256-bit keys. Replaced DES (2001). Hardware: GB/s."),
        ("Mode = security decision", "Pattern leakage? Tamper detection? Nonce-reuse consequence? The mode answers all three."),
        ("ChaCha20 (RFC 8439)", "Stream cipher: keystream XOR plaintext. ARX design, constant-time software."),
        ("Review cue", "“AES-256” alone says nothing. Demand mode + nonce handling + key custody."),
    ], cols=2, h=1.95)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.45, T.CONTENT_W, 0.7,
            "Block ciphers encrypt fixed blocks; modes chain them. Stream ciphers generate keystreams. AEAD adds authentication to either.",
            size=16.5, color=T.MUTED)

    # 6 — ECB
    s = T.content_slide(prs, "ECB: the penguin problem", SHORT, nxt(), TOTAL, note(6)[0], note(6)[1])
    T.flow(s, ["Block P1\nPAY|100", "Block P2\nPAY|100", "Block P3\nPAY|250"], y=T.CONTENT_Y + 0.5, active=0,
           alt="ECB plaintext blocks, first two identical")
    T.flow(s, ["9f3a…c1", "9f3a…c1  ← equal!", "77bd…02"], y=T.CONTENT_Y + 2.3, active=1,
           alt="ECB ciphertext blocks: identical plaintext gives identical ciphertext, pattern visible without key")
    T.bullets(s, [
        ("Weakness: ", "block independence preserves plaintext patterns — the ECB penguin (Tux) stays recognisable."),
        ("Attack: ", "frequency/equality analysis, no key needed. Structured data leaks directly."),
        ("Verdict: ", "never for real data, at any key length. Mode failure, not cipher failure."),
    ], y=T.CONTENT_Y + 4.0, size=17.5, gap=7)

    # 7 — CBC
    s = T.content_slide(prs, "CBC: chained, padded, unauthenticated", SHORT, nxt(), TOTAL, note(7)[0], note(7)[1])
    T.flow(s, ["P1 XOR IV", "AES → C1", "P2 XOR C1", "AES → C2"], y=T.CONTENT_Y + 0.5, active=1,
           alt="CBC chaining: each plaintext block XORed with previous ciphertext")
    T.bullets(s, [
        ("Patterns hidden, integrity absent: ", "bit flips in C(i−1) flip predictable bits in P(i)."),
        ("Padding oracle: ", "distinguishable “bad padding” decrypts byte-by-byte (~256 requests/byte) — POODLE."),
        ("Predictable IVs: ", "chosen-plaintext recovery — BEAST (TLS 1.0)."),
        ("Legacy rule: ", "encrypt-then-MAC + random IV + uniform constant-time errors + migration date."),
    ], y=T.CONTENT_Y + 2.4, size=17.5, gap=7)

    # 8 — GCM worked
    s = T.content_slide(prs, "AES-GCM worked example: one card field", SHORT, nxt(), TOTAL, note(8)[0], note(8)[1],
                        purpose="Real values — verify against guide 01 §2")
    T.code_panel(s, "AES-256-GCM · nonce cafebabefacedbaddecaf888 · AAD meridianpay.example/card-record",
                 "Plaintext : 4111-1111-1111-1111|EXP 12/28  (29 bytes)\nCiphertext: 9316d941c277e04aa7b34b4ae6c9e2f136db11b250146a3701068a7955\nTag       : 7cb16edaf35d1792b3eae8f80946380e\nStored    : nonce ‖ ciphertext ‖ tag",
                 T.MARGIN, T.CONTENT_Y + 0.3, T.CONTENT_W, 1.9, size=13.5)
    T.bullets(s, [
        ("Verify before release: ", "tag mismatch → reject whole record, no partial plaintext."),
        ("AAD binds context: ", "ciphertext cannot move to another record undetected."),
        ("Length leaks: ", "ciphertext = plaintext length. Pad/bucket if size is sensitive."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 9 — ChaCha
    s = T.content_slide(prs, "ChaCha20-Poly1305 + nonce discipline", SHORT, nxt(), TOTAL, note(9)[0], note(9)[1])
    T.table(s, ["", "AES-256-GCM", "ChaCha20-Poly1305", "XChaCha / GCM-SIV"], [
        ["Nonce", "96-bit", "96-bit", "192-bit / misuse-resistant"],
        ["Best where", "AES hardware (GB/s)", "Software, mobile, edge", "App encryption at scale"],
        ["Reuse consequence", "Two-time pad + H recovery", "Two-time pad", "Equality leak only (SIV)"],
        ["Key rotation bound", "Well before 2^32 msgs", "Same bound", "Random nonces practical"],
    ], col_widths=[1.5, 1.7, 1.7, 1.9], font=14, header_font=14.5,
        alt="AEAD comparison: nonce size, fit, reuse consequence, rotation bound")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.6, T.CONTENT_W, 0.9,
            "Nonce reuse: C1 XOR C2 = P1 XOR P2 (two-time pad) + Joux forbidden attack recovers GHASH key H. Found live on 184 HTTPS servers (2016). Library-managed nonces or counters — never timestamps/node IDs.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 10 — RSA
    s = T.content_slide(prs, "RSA: padding is the security boundary", SHORT, nxt(), TOTAL, note(10)[0], note(10)[1])
    T.table(s, ["Scheme", "Use", "Status"], [
        ["PKCS#1 v1.5 encryption", "Legacy key transport", "Broken: Bleichenbacher oracle (1998) → ROBOT (2017)"],
        ["RSA-OAEP", "Encryption / key wrap", "Current standard (SHA-256+)"],
        ["PKCS#1 v1.5 signatures", "Legacy signatures", "Acceptable; prefer PSS"],
        ["RSA-PSS", "Signatures", "Preferred (TLS 1.3)"],
    ], col_widths=[1.8, 1.7, 2.7], font=14.5, header_font=15,
        alt="RSA padding schemes with status")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.5, T.CONTENT_W, 0.9,
            "Raw RSA is deterministic + malleable. Capacity: RSA-2048/OAEP ≈190 bytes/op — RSA wraps 32-byte keys, never files. TLS 1.3 removed RSA key transport.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 11 — ECC
    s = T.content_slide(prs, "ECC: 256-bit keys, 3072-bit strength", SHORT, nxt(), TOTAL, note(11)[0], note(11)[1])
    T.flow(s, ["Alice: a·G", "Bob: b·G", "Shared ab·G → HKDF", "Session keys"], y=T.CONTENT_Y + 0.5, active=2,
           alt="ECDH: public points exchanged, shared secret derived, never transmitted")
    T.bullets(s, [
        ("X25519 ", "(RFC 7748): TLS/WireGuard/Signal agreement. Ed25519 (RFC 8032): deterministic signatures."),
        ("Equivalence: ", "128-bit security ≈ ECC-256 ≈ RSA-3072 ≈ AES-128 (SP 800-57)."),
        ("ECDSA trap: ", "per-signature secret k reuse → key recovery (PS3, 2010). Ed25519/RFC 6979 derive k deterministically."),
    ], y=T.CONTENT_Y + 2.4, size=17.5, gap=7)

    # 12 — Hybrid
    s = T.content_slide(prs, "Hybrid encryption: KEM + DEM", SHORT, nxt(), TOTAL, note(12)[0], note(12)[1],
                        purpose="Asymmetric introduces, symmetric works")
    T.flow(s, ["Fresh DEK\n(CSPRNG)", "AES-256-GCM\n40 MB file", "RSA-OAEP wrap\n32-byte DEK", "Ed25519 sign\npackage"], y=T.CONTENT_Y + 0.6, active=1,
           alt="Hybrid flow: data key encrypts file, RSA wraps key, Ed25519 signs")
    T.bullets(s, [
        ("Worked: ", "Meridian Pay settlement file to its bank — confidentiality + integrity + authenticity in one package."),
        ("Discipline: ", "fresh DEK per object; AAD binds context; private keys never leave HSM/KMS."),
        ("HPKE (RFC 9180) ", "standardises this shape for applications — use it, don't hand-roll."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 13 — Hash vs encrypt
    s = T.content_slide(prs, "Hashing is not encryption", SHORT, nxt(), TOTAL, note(13)[0], note(13)[1])
    T.table(s, ["Property", "Hash", "Encryption", "MAC", "Signature"], [
        ["Key", "None", "Shared", "Shared", "Key pair"],
        ["Reversible", "No", "Yes", "No", "No"],
        ["Confidentiality", "No", "Yes", "No", "No"],
        ["Authenticity", "No", "Key-holders", "Key-holders", "Anyone"],
    ], col_widths=[1.4, 1.0, 1.3, 1.1, 1.3], font=14.5, header_font=15,
        alt="Hash versus encryption versus MAC versus signature")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.4, T.CONTENT_W, 0.9,
            "Hash properties: preimage · second-preimage · collision (birthday ~2^(n/2)). Signatures need collision resistance — the property MD5/SHA-1 lost.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 14 — SHA/HMAC
    s = T.content_slide(prs, "SHA-256 + HMAC", SHORT, nxt(), TOTAL, note(14)[0], note(14)[1])
    T.code_panel(s, "HMAC (RFC 2104) — never H(key ‖ message)",
                 "HMAC(K,m) = H((K' ⊕ opad) ‖ H((K' ⊕ ipad) ‖ m))\nVerify: recompute → constant-time compare → reject stale timestamps",
                 T.MARGIN, T.CONTENT_Y + 0.3, T.CONTENT_W, 1.5, size=14)
    T.bullets(s, [
        ("SHA-256: ", "~2^128 collision, ~2^256 preimage. SHA-3 = independent-structure alternative."),
        ("Worked: ", "settlement webhooks HMAC over timestamp‖body; 5-min replay window; secret in KMS."),
        ("SOC cue: ", "a hash beside its file from the same untrusted source proves nothing. Trusted digest provenance first."),
    ], y=T.CONTENT_Y + 2.2, size=17.5, gap=7)

    # 15 — Password hashing
    s = T.content_slide(prs, "Password hashing: salt + slow + memory-hard", SHORT, nxt(), TOTAL, note(15)[0], note(15)[1])
    T.table(s, ["KDF", "Design", "Guidance"], [
        ["Argon2id", "Memory-hard, tunable", "Preferred: ~0.25–1 s per verify"],
        ["bcrypt", "Cost factor", "Acceptable: cost ≥12"],
        ["scrypt", "Memory-hard", "Acceptable alternative"],
        ["PBKDF2", "Iterated HMAC", "FIPS fallback: ≥600k iters (SHA-256)"],
    ], col_widths=[1.3, 1.9, 2.9], font=14.5, header_font=15,
        alt="Password KDF comparison")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.5, T.CONTENT_W, 0.9,
            "Salt (16+ random bytes/user) kills precomputation; slowness kills guessing economics. Fast salted SHA-256 = billions of guesses/sec/user. Pepper (HSM secret) adds a second barrier.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 16 — Signatures
    s = T.content_slide(prs, "Digital signatures: integrity + origin + evidence", SHORT, nxt(), TOTAL, note(16)[0], note(16)[1])
    T.flow(s, ["Hash(message)", "Sign(private)", "Publish sig + cert", "Verify(public)"], y=T.CONTENT_Y + 0.6, active=1,
           alt="Signature flow: hash, sign, publish, verify")
    T.bullets(s, [
        ("Worked: ", "app bundle signed in HSM (Ed25519); stores verify hash + signature + chain + revocation."),
        ("Limits: ", "proves key-holder origin, not human intent. Stolen keys sign too — custody + timestamps + audit = non-repudiation."),
        ("Verify before use: ", "exact bytes, algorithm allowlist, validity at signing time. Parser differentials bypass signatures."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 17 — Cert chain
    s = T.content_slide(prs, "Certificate chain of trust", SHORT, nxt(), TOTAL, note(17)[0], note(17)[1])
    T.flow(s, ["Root CA\n(offline)", "Intermediate\n(issuing)", "Leaf\nwww.meridianpay…", "Validate: chain·SAN·EKU·OCSP·CT"], y=T.CONTENT_Y + 0.6, active=3,
           alt="Chain of trust from root to leaf with validation checks")
    T.bullets(s, [
        ("Certificate ≠ key: ", "certs are public/copyable; private-key custody is the incident boundary."),
        ("Failures: ", "expiry outages, key compromise (revoke + hunt MITM window), mis-issuance (CT monitoring catches), AD CS template abuse."),
        ("Self-signed ≠ insecure ", "if fingerprint verified out-of-band; unvalidated CA certs accepted blindly are."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 18 — TLS handshake
    s = T.content_slide(prs, "TLS 1.3 handshake, step by step", SHORT, nxt(), TOTAL, note(18)[0], note(18)[1],
                        purpose="1-RTT · ephemeral · AEAD-only · RFC 8446")
    T.numbered_steps(s, [
        ("ClientHello", "TLS 1.3, AEAD suites, X25519 key_share, SNI/ALPN (plaintext)."),
        ("ServerHello", "suite + key_share → ECDHE shared secret. Encrypted from here."),
        ("HKDF schedule", "secrets bound to transcript hash → handshake keys."),
        ("CertificateVerify", "chain + signature over transcript proves key possession."),
        ("Finished", "HMAC over transcript both sides — tamper/downgrade tripwire."),
        ("Application keys", "directional AEAD; record nonces = IV XOR sequence."),
    ], y=T.CONTENT_Y + 0.3)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.6, T.CONTENT_W, 0.6,
            "Deleted: static RSA, CBC/RC4, compression, renegotiation, custom DH, fallback dances. RFC 8996 retires TLS 1.0/1.1.",
            size=16, color=T.MUTED)

    # 19 — Records/metadata
    s = T.content_slide(prs, "TLS records: content opaque, metadata rich", SHORT, nxt(), TOTAL, note(19)[0], note(19)[1])
    T.card_grid(s, [
        ("Records", "≤16 KB AEAD records; 16-byte tags; padding optional. Sizes correlate with messages."),
        ("Visible", "SNI/ALPN (pre-ECH), JA3/JA4 fingerprints, cert telemetry, flow bytes/timing."),
        ("SOC use", "Beaconing periodicity, exfiltration volume, legacy-suite census, EDR process mapping."),
        ("ECH horizon", "Encrypted Client Hello hides SNI — build detections that survive it now."),
    ], cols=2, h=1.95)

    # 20 — Lifecycle
    s = T.content_slide(prs, "Key lifecycle (SP 800-57)", SHORT, nxt(), TOTAL, note(20)[0], note(20)[1])
    T.chevrons(s, ["Generate\nCSPRNG/HSM", "Distribute\nwrapped", "Store\nKMS/HSM", "Use\naudited", "Rotate\nsched+event", "Revoke /\nDestroy"], y=T.CONTENT_Y + 0.5, active=3,
               alt="Key lifecycle stages from generation to destruction")
    T.bullets(s, [
        ("One key, one purpose: ", "TLS keys ≠ DEKs ≠ signing keys ≠ backup keys. Compromise must not cascade."),
        ("Inventory or it doesn't exist: ", "keys, owners, locations, last rotation — discovered during breaches otherwise."),
        ("Destruction: ", "zeroisation + crypto-shredding (destroy KEK → data unrecoverable). Test it."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 21 — Envelope
    s = T.content_slide(prs, "Envelope encryption: DEK + KEK + KMS/HSM", SHORT, nxt(), TOTAL, note(21)[0], note(21)[1])
    T.flow(s, ["KEK in HSM\n(never exported)", "Wrap DEK\n(per object)", "AES-256-GCM\ndata", "KMS audit\nwho·when·key"], y=T.CONTENT_Y + 0.6, active=0,
           alt="Envelope encryption: KEK wraps DEK, DEK encrypts data, KMS audits use")
    T.bullets(s, [
        ("Rotation: ", "KEK rotation re-wraps DEKs (cheap); DEK rotation re-encrypts data (scheduled)."),
        ("Why not KMS-direct: ", "size/rate limits + network dependency; envelope keeps bulk crypto local."),
        ("SOC: ", "KMS Decrypt logs are Tier-1 telemetry — page on first-seen principal-key pairs."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 22 — Data states
    s = T.content_slide(prs, "Data states: transit · rest · use", SHORT, nxt(), TOTAL, note(22)[0], note(22)[1])
    T.table(s, ["State", "Threat", "Controls", "Gap"], [
        ["In transit", "Sniffing, MITM", "TLS 1.3, VPN, SSH", "Endpoint compromise"],
        ["At rest", "Stolen media/snapshot", "XTS, TDE, field AEAD", "App decrypts for attacker"],
        ["In use", "Memory, insider, app", "Tokenisation, TEEs, field decrypt discipline", "Plaintext must exist somewhere"],
    ], col_widths=[1.1, 1.5, 2.0, 1.9], font=14.5, header_font=15,
        alt="Data states with threats, controls and gaps")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.4, T.CONTENT_W, 0.9,
            "Trace one card number: TLS → tokenise in memory → field AEAD vault → XTS+TDE volume → separately-keyed backups. Monitor decryption events.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 23 — TDE/disk
    s = T.content_slide(prs, "Disk, database, field: layer them", SHORT, nxt(), TOTAL, note(23)[0], note(23)[1])
    two_col(s, "Media layer (stolen-disk threat)", [
        "AES-XTS volumes (LUKS2/BitLocker/FileVault), TPM-sealed keys.",
        "TDE: DB files/logs encrypted; master key in HSM/KMS.",
        "Recovery-key escrow tested — lost keys = lost data.",
    ], "Value layer (DB/app threat)", [
        "Field AEAD client-side; engine sees ciphertext only.",
        "Deterministic encryption leaks equality — prefer randomised + tokens.",
        "Tokenisation: downstream systems never hold card data.",
    ])

    # 24 — Email/Signal/VPN
    s = T.content_slide(prs, "Email · Signal · VPNs", SHORT, nxt(), TOTAL, note(24)[0], note(24)[1])
    T.card_grid(s, [
        ("Email E2E", "S/MIME (X.509) / OpenPGP: hybrid encryption + signatures. Metadata still exposed."),
        ("Signal protocol", "X3DH + Double Ratchet: per-message keys, forward + post-compromise security. Encrypt backups."),
        ("IPsec/IKEv2", "Certificate PKI, AES-GCM ESP, PFS rekey. Enterprise site-to-site."),
        ("WireGuard", "X25519 + ChaCha20-Poly1305, fixed suite, ~4k lines. Per-device keys, rotate on change."),
    ], cols=2, h=1.95)

    # 25 — PQ
    s = T.content_slide(prs, "Post-quantum: ML-KEM + ML-DSA are final", SHORT, nxt(), TOTAL, note(25)[0], note(25)[1],
                        purpose="FIPS 203/204/205 · 13 Aug 2024")
    T.table(s, ["Standard", "Algorithm", "Job", "Default"], [
        ["FIPS 203", "ML-KEM", "Key establishment", "ML-KEM-768 (hybrid X25519MLKEM768)"],
        ["FIPS 204", "ML-DSA", "Signatures", "ML-DSA-65"],
        ["FIPS 205", "SLH-DSA", "Signatures (hash-based)", "Backup design"],
        ["FIPS 206", "FN-DSA", "Compact signatures", "In development — verify current"],
    ], col_widths=[1.1, 1.3, 1.7, 2.4], font=14.5, header_font=15,
        alt="Post-quantum standards status")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.5, T.CONTENT_W, 0.9,
            "Shor breaks RSA/ECC; Grover halves symmetric strength (AES-256 stands). Harvest-now-decrypt-later: hybrid key exchange now for long-lived secrets.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 26 — Why did we move on?
    s = T.content_slide(prs, "Why did we move on?", SHORT, nxt(), TOTAL, note(26)[0], note(26)[1],
                        purpose="Weakness → verified attack → successor → residual")
    T.timeline(s, [
        ("1998", "Deep Crack (DES 56h) · Bleichenbacher (RSA)"),
        ("2001", "FMS breaks WEP · AES standardised"),
        ("2008", "Debian RNG CVE-2008-0166"),
        ("2011–14", "BEAST · Flame · POODLE"),
        ("2016–17", "DROWN · SHAttered · ROBOT"),
        ("2018→", "TLS 1.3 · AEAD · ML-KEM hybrid"),
    ], y=T.CONTENT_Y + 0.9, alt="Encryption attack timeline 1998 to post-quantum")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.2, T.CONTENT_W, 0.9,
            "Every successor closed one hole and left a residual. Next three slides: symmetric chain · asymmetric/hash chain · TLS/RNG/wireless chain.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 27 — Chain A
    s = T.content_slide(prs, "Chain A: symmetric — DES → ECB → CBC → AEAD", SHORT, nxt(), TOTAL, note(27)[0], note(27)[1])
    T.flow(s, ["DES 56-bit\n56 h (1998)", "AES\n(FIPS 197)", "ECB leak →\nCBC oracle", "AEAD\nGCM/ChaCha"], y=T.CONTENT_Y + 0.6, active=3,
           alt="Symmetric chain from DES through AES ECB CBC to AEAD")
    T.bullets(s, [
        ("POODLE CVE-2014-3566 · BEAST CVE-2011-3389: ", "padding/IV oracles vs CBC MAC-then-encrypt."),
        ("AEAD residual: ", "nonce reuse → two-time pad + H recovery (184 servers, 2016)."),
        ("Successors: ", "nonce discipline · XChaCha 192-bit · AES-GCM-SIV misuse resistance."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 28 — Chain B
    s = T.content_slide(prs, "Chain B: RSA oracles + hash collisions", SHORT, nxt(), TOTAL, note(28)[0], note(28)[1])
    T.flow(s, ["PKCS#1 v1.5\nBleichenbacher", "ROBOT 2017\n27/100 domains", "OAEP + ECDHE\nTLS 1.3", "SHA-256\nsuccessor"], y=T.CONTENT_Y + 0.6, active=1,
           alt="Asymmetric chain from Bleichenbacher through ROBOT to OAEP ECDHE")
    T.bullets(s, [
        ("MD5 → Flame (2012): ", "chosen-prefix collision forged Microsoft code-signing cert."),
        ("SHA-1 → SHAttered (2017): ", "two PDFs, one digest, ~2^63 work. Browsers dropped SHA-1 certs."),
        ("Residual: ", "constant-time OAEP; hunt MD5/SHA-1 signature stragglers; preimage resistance still holds."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 29 — Chain C
    s = T.content_slide(prs, "Chain C: downgrades, RNG, wireless", SHORT, nxt(), TOTAL, note(29)[0], note(29)[1])
    T.flow(s, ["BEAST·POODLE\nDROWN", "TLS 1.3\nAEAD-only", "Debian RNG\nCVE-2008-0166", "CSPRNG+HSM\nWPA3 SAE"], y=T.CONTENT_Y + 0.6, active=1,
           alt="Protocol chain from downgrade attacks to TLS 1.3 and modern RNG")
    T.bullets(s, [
        ("DROWN CVE-2016-0800: ", "SSLv2 oracle decrypted TLS sessions sharing the RSA key."),
        ("Debian: ", "~2^15 PID seeds → enumerable keys 2006–2008. Entropy failure is silent."),
        ("WEP FMS (2001): ", "RC4 KSA leak → passive key recovery → WPA2 → WPA3 (SAE, forward secrecy)."),
    ], y=T.CONTENT_Y + 2.6, size=17.5, gap=7)

    # 30 — SOC visibility
    s = T.content_slide(prs, "SOC visibility without decryption", SHORT, nxt(), TOTAL, note(30)[0], note(30)[1],
                        purpose="Detect around encryption")
    T.table(s, ["Abuse", "Telemetry", "Signal"], [
        ["Downgrade/legacy", "TLS census (Zeek/Suricata)", "TLS<1.2 or non-AEAD from any asset"],
        ["Oracle probing", "Handshake/decrypt errors", "Failure bursts per source"],
        ["C2 over TLS", "JA4 + flows + EDR", "Rare fingerprint, beacon periodicity"],
        ["Key abuse", "KMS/HSM audit", "First-seen principal-key, decrypt spikes"],
        ["Cert abuse", "CT + CA audit", "Issuance you didn't request"],
    ], col_widths=[1.5, 2.0, 2.7], font=14.5, header_font=15,
        alt="Detection map for encryption abuse")

    # 31 — Inspection
    s = T.content_slide(prs, "TLS inspection: selective, never sole control", SHORT, nxt(), TOTAL, note(31)[0], note(31)[1])
    two_col(s, "Gains", [
        "DLP + malware payload inspection on managed fleets.",
        "URL categorisation where policy/law allow.",
        "Triage confirmation for metadata detections.",
    ], "Costs", [
        "Breaks pinning/ECH apps; privacy/legal exposure.",
        "Inspection CA = crown-jewel MITM target (HSM + dual control).",
        "Bypass categories become attacker channels.",
    ])

    # 32 — Ransomware
    s = T.content_slide(prs, "Ransomware: encryption as a weapon", SHORT, nxt(), TOTAL, note(32)[0], note(32)[1])
    T.timeline(s, [
        ("Discover", "Share enumeration"),
        ("Impair", "Shadow-copy deletion, AV tampering"),
        ("Stage", "Archive + exfiltrate"),
        ("Encrypt", "Per-file keys wrapped to attacker key"),
        ("Recover", "Immutable backups, separate KEKs"),
    ], y=T.CONTENT_Y + 0.9, alt="Ransomware stages from discovery to recovery")
    T.bullets(s, [
        ("Win pre-encryption: ", "impairment/staging detections beat entropy heuristics."),
        ("No cryptanalysis recovery: ", "attacker-wrapped keys are infeasible to brute-force. Backups or nothing."),
    ], y=T.CONTENT_Y + 3.0, size=17.5, gap=7)

    # 33 — Takeaways
    s = T.content_slide(prs, "Takeaways", SHORT, nxt(), TOTAL, note(33)[0], note(33)[1])
    T.quote(s, "Every fix leaves a residual. Detection is the last link.",
            T.MARGIN, T.CONTENT_Y + 0.25, T.CONTENT_W, size=24)
    T.bullets(s, [
        ("Modes decide: ", "ECB leaks, CBC oracles, AEAD authenticates — if nonces never repeat."),
        ("Division of labour: ", "asymmetric introduces, symmetric works, hashes fingerprint, signatures prove."),
        ("Keys > algorithms: ", "generation, custody, rotation, destruction — with KMS audit as telemetry."),
        ("Migrate with agility: ", "TLS 1.3 + PQ hybrid now; inventory decides project vs crisis."),
    ], y=T.CONTENT_Y + 1.75, size=18.5, gap=8)

    # 34 — Closing
    s = T.content_slide(prs, "Closing", SHORT, nxt(), TOTAL, note(34)[0], note(34)[1])
    T.card_grid(s, [
        ("Repo", "github.com/Mitigating-attack/soc-siem-fundamentals — guides/encryption/ (7 guides + master chain)."),
        ("Go deeper", "Rule packs: Firewall & Network · WAF · EDR & Ransomware · Active Directory (AD CS)."),
        ("Apply this week", "Run the 12-point hardening scorecard (guide 06) on one system; report numbers."),
        ("Interview angle", "“Why is ECB bad with AES-256?” — practise the mode-not-cipher answer aloud."),
    ], cols=2, h=2.0)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.5, T.CONTENT_W, 0.7,
            "Deck map: 08–09 Thales · 10 Authentication · 11 Encryption. Sister repo: soc-interview-playbook. Licence: MIT.",
            size=16, color=T.MUTED)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
