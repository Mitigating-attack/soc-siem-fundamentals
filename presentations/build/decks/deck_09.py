"""Deck 09 — CipherTrust Manager in Practice.

Outline: guides/thales/DESIGN.md §5 (Deck 09), expanded with the
REST API, banking end-to-end and upgrade-path material from guides
02-05. Speaker notes end with the source file + section. Night Shift
values are canonical.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
import theme as T

SHORT = "09 · CipherTrust in Practice"
TOTAL = 31
G02 = "guides/thales/02-ciphertrust-manager.md"
G03 = "guides/thales/03-use-cases.md"
G04 = "guides/thales/04-implementation.md"
G05 = "guides/thales/05-troubleshooting-and-interview.md"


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
    T.title_slide(prs, "09", "CipherTrust Manager in Practice",
                  "Architecture, use cases, implementation and monitoring — one control plane for every key, anchored in hardware",
                  "Welcome to CipherTrust Manager in Practice. Deck 08 built the foundations: crypto primitives, key hierarchies, and why keys belong in hardware. This deck puts the manager above that hardware. You will see how a central key manager plus an HSM root of trust protects databases, TLS, code signing, PKI, cloud workloads and backups; how Meridian Pay deploys, ceremonies, upgrades and restores the estate; and how its logs become three SOC detections and a Night Shift verdict. Every slide names its guide section in these notes.",
                  f"{G02} (intro) + {G03} (intro)", metrics=[("1", "control plane", "every key, one inventory"), ("9", "use cases", "TDE to backups"), ("3", "SIEM detections", "worked examples")])
    n = 1

    # 2 — Why CTM
    s = T.content_slide(prs, "Why CipherTrust Manager?", SHORT, nxt(), TOTAL,
        "Picture Meridian Pay before CTM. The Oracle database has a master key in a local wallet. SQL Server has another. Backup software keeps a key in its own configuration. A cloud workload uses a provider key nobody documented. Each key was created by a different person, at a different time, for a good reason — and now nobody can answer what keys exist, who used one last week, or how to rotate one without an outage. That scatter, not weak cryptography, is the problem. CTM turns it into one managed system: one inventory, one policy, one audit trail, connectors carrying keys to each system, and hardware underneath. In the compromised-server scenario, the attacker who owns one server in the config-file world holds the key itself, forever. In the CTM world they hold one revocable client registration, and the audit trail shows exactly which keys it touched.",
        f"{G02} §Why CipherTrust Manager",
        purpose="Scattered keys vs one control plane")
    T.table(s, ["Question", "Key in a config file, per application", "Central CTM anchored in an HSM"], [
        ["Where is the key?", "Copied onto every server; copies drift", "Held in CTM; systems ask under policy"],
        ["Who owns it?", "Often nobody — creator may have left", "Named owner/group on the key object"],
        ["How do we rotate?", "Edit every copy, restart, hope", "New version in CTM; systems re-wrap"],
        ["Who used it?", "Each server's local logs, if any", "One audit trail, forwarded to the SIEM"],
        ["Cut off one server?", "Change the key everywhere", "Revoke that one client registration"],
    ], col_widths=[1.2, 2.4, 2.4], font=14.5, header_font=15,
        alt="Without versus with CTM: location, ownership, rotation, audit, and cut-off")

    # 3 — Key manager vs HSM
    s = T.content_slide(prs, "Key manager vs HSM: two tiers, one system", SHORT, nxt(), TOTAL,
        "An HSM is a vault that performs cryptography without releasing keys; a key manager is the operations team around the vault — inventory, policy, lifecycle and audit for hundreds of clients. The HSM tier suits a small number of high-value keys and answers: can the key be stolen? The manager tier answers: do we know what keys exist and who used them? They are complementary, and conflating them yields either an HSM with no lifecycle discipline or a manager whose master key is only as safe as a VM snapshot. CTM sits in the middle and anchors its own master key in an HSM. Read the stack bottom-up for trust, top-down for operations: applications, connectors, CTM, HSM root of trust.",
        f"{G02} §1")
    two_col(s, "HSM tier — the vault", [
        "Core promise: keys are used, never held, outside hardware",
        "Scale: few partitions, limited keys, high-rate operations",
        "Interfaces: PKCS#11 and vendor APIs to a token",
        "Policy: partition and object attributes enforced in device",
        "Worst failure: tamper / zeroization",
    ], "Key-manager tier — the control plane", [
        "Core promise: every key has an owner, policy, lifecycle, audit trail",
        "Scale: hundreds of clients, large inventories †",
        "Interfaces: KMIP, REST, web UI, connector agents",
        "Policy: per-key, per-user, per-domain, per-connector",
        "Worst failure: policy error, lost backup key, unmonitored admin change",
    ])

    # 4 — Agenda
    s = T.content_slide(prs, "Agenda", SHORT, nxt(), TOTAL,
        "Four parts carry the deck. Platform: architecture, core objects and policies, KMIP registration, the REST API in plain words, interface certificates, connectors and licensing mechanics. Use cases: ten patterns, from database TDE through banking end to end, each with where the keys live and what the SOC watches. Implementation: the Meridian Pay reference architecture, an eight-week roadmap, ceremonies and restore drills, and the staged upgrade path for both products. Monitoring: five log sources into the SIEM, three detections, the Night Shift key-management view, and the failure modes that break estates in practice. Interview angles and the closing close the deck.",
        f"{G02} (intro) + {G03} (intro) + {G04} (intro)")
    T.quote(s, "One inventory, one policy, one audit trail — hardware underneath.",
            T.MARGIN, T.CONTENT_Y + 0.2, T.CONTENT_W, size=22)
    T.card_grid(s, [
        ("Part 1 · Platform", "Architecture, objects & policies, KMIP, REST, certificates, connectors, licensing."),
        ("Part 2 · Use cases", "UC1–UC10: TDE, TLS, signing, PKI, cloud, files, secrets, payments, backup, banking."),
        ("Part 3 · Implementation", "Reference architecture, Phases 0–4, ceremonies, DR drills, staged upgrades."),
        ("Part 4 · Monitoring", "Log sources → SIEM, detections D1–D3, Night Shift, top failure modes."),
    ], cols=2, y=T.CONTENT_Y + 1.65, h=1.55)

    # 5 — Divider Platform
    divider(prs, nxt, 1, "Part 1 — Platform",
            "What you will learn: how CTM is built, what it manages, and the three ways systems talk to it.",
            "Part one is the platform itself. We trace the architecture from applications through connectors to the HSM root of trust, then meet the core objects whose attributes decide security. KMIP registration and the REST API show the two client conversations in plain words, interface and client certificates explain how both sides prove who they are, and the connector map plus licensing mechanics complete the picture. These slides decide whether everything later can work, because use cases are only as trustworthy as the identities and policies underneath them.",
            f"{G02} §3–§12")

    # 6 — Architecture
    s = T.content_slide(prs, "Architecture: apps → connectors → CTM → HSM root", SHORT, nxt(), TOTAL,
        "CTM runs as an appliance node; nodes form a cluster so clients can reach any node. Meridian Pay runs two nodes, one per site, with a third planned because two nodes cannot form a majority if the sites lose sight of each other. Five interfaces serve it: web on 80/443 carrying the GUI, REST API and ksctl CLI together; SSH 22 for appliance administration; NAE-XML 9000 for application clients; KMIP 5696 over mutual TLS; and SNMP 161 for monitoring — verify current names and ports against your version. The master key is protected either internally or by an external HSM; Meridian Pay chooses external, Luna HSM 7, so cardholder-data keys trace back to hardware. Clients above, cluster in the middle, HSM underneath, records out to the SIEM.",
        f"{G02} §3")
    T.flow(s, ["Applications\nDB · web · backup · cloud", "Connectors / clients\nagents · KMIP · REST", "CTM cluster\n2 nodes, one per site", "HSM root of trust\nLuna HSM 7 (external)"],
           y=T.CONTENT_Y + 0.7, active=2, alt="CTM architecture flow from applications through connectors and the cluster to the HSM root of trust")
    T.bullets(s, [
        ("Five interfaces †: ", "Web 80/443 (GUI + REST + ksctl) · SSH 22 · NAE-XML 9000 · KMIP 5696 (mTLS) · SNMP 161. SSH and SNMP are admin paths — monitor them."),
        ("Root of trust: ", "internal (appliance platform) vs external HSM (hardware boundary). Know which option each domain uses — incident answers differ."),
        ("Cluster note: ", "replication copies mistakes too. Two nodes cannot form a majority in a partition; odd counts across failure domains are the design answer."),
    ], y=T.CONTENT_Y + 2.9, size=17.5, gap=7)

    # 7 — Core objects & policies
    s = T.content_slide(prs, "Core objects & policies", SHORT, nxt(), TOTAL,
        "CTM manages keys, certificates and secrets as first-class objects, each with attributes that decide what it may be used for, by whom, and whether it can ever leave. Security is decided by five attributes: usage mask, exportability, owner, state, deletability. Versions let material change under a stable name: rotation creates a new version for new encryptions while older versions decrypt existing data. The worked policy is Meridian Pay's Oracle TDE master key, meridian-tde-master: wrap and unwrap only, unexportable true, owned by the database team, rotated every twelve months by database-initiated rekey, usable only by registered Oracle hosts. Two choices matter most: the mask grants exactly the job and nothing more, and unexportable true denies removal outright. Flipping that one attribute (or the policy that enables it) is detection D2 territory — alert on the change, not only on a later export.",
        f"{G02} §5 + §7")
    T.table(s, ["Attribute", "meridian-tde-master setting", "What it enforces"], [
        ["Usage mask", "Wrap / unwrap only", "Protects DEKs; cannot encrypt app data or sign"],
        ["Exportable", "false", "Material may not leave CTM in usable form †"],
        ["Owner", "db-team group", "One accountable team; never an orphan"],
        ["Rotation", "Every 12 months", "A missed rotation is a visible exception"],
        ["Permitted clients", "Registered Oracle hosts only", "No other client may request this key"],
    ], col_widths=[1.3, 2.1, 2.6], font=15, header_font=15.5, row_h=0.62,
        alt="Policy for meridian-tde-master: usage mask, exportability, owner, rotation, permitted clients")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.8, T.CONTENT_W, 0.9,
            "Rotation = new version, background re-wrap, old version decrypt-only. Monitor attribute changes, not just key use: exportability flips are small, rare, high-signal events.",
            size=17, color=T.MUTED, line_spacing=1.15)

    # 8 — KMIP registration
    s = T.content_slide(prs, "KMIP registration, step by step", SHORT, nxt(), TOTAL,
        "KMIP is the open OASIS standard by which clients ask a key manager to create, fetch, rotate and destroy keys, over mutually authenticated TLS on port 5696. Registration comes first: since CTM 2.2.0 it is mandatory, so there is no anonymous KMIP path. Meridian Pay's backup server receives a client certificate, an administrator holding both Key Users and Client Admins registers it with only the rights the backup role needs, and the client connects with mutual TLS. Create generates the key and returns its unique identifier; Get Attributes confirms metadata without material; Activate puts the key into service. At job time, Get retrieves the material itself, because the backup software encrypts locally — the DEK lives in host memory for the job, never stored at rest. That Get-versus-Get-Attributes distinction decides detection severity: one is looking, the other is custody changing hands.",
        f"{G02} §8")
    T.numbered_steps(s, [
        ("Certificate issued", "backup service identity; private key stays on SRV-BACKUP01."),
        ("Administrator registers the client", "Key Users + Client Admins †; mandatory since 2.2.0 — no anonymous path."),
        ("Mutual TLS to port 5696", "both sides present certificates; TLS 1.2+ recommended †."),
        ("Create → Get Attributes → Activate", "unique ID returned; metadata confirmed; only then may the key encrypt."),
        ("At job time: Get", "material retrieved for local encryption; DEK in memory during the job, cleared after. A Get outside the job window is not routine."),
    ])

    # 9 — REST API
    s = T.content_slide(prs, "The REST API in plain words", SHORT, nxt(), TOTAL,
        "Think of a visitor badge that expires in five minutes. You show it at every door, and each door checks the badge, not your face — and anyone holding your badge is you until it expires, so the token is identity, not a place-holder. A REST call works the same way between programs: an HTTPS request to an endpoint, JSON in both directions, and an auth token carried on every call. CTM's flow has three steps: login trades credentials for a short-lived token — vendor documentation states five minutes, verify current — every later request carries it as a Bearer header, and CTM authorises against groups, domains and key policy while writing the audit record. The snippet creates a key with unexportable true and an integer usageMask of 12 (Encrypt plus Decrypt); the response confirms the policy applied. Treat tokens like credentials: whoever bears one is that identity until it expires.",
        f"{G02} §The REST API, explained simply")
    T._text(s, T.MARGIN, T.CONTENT_Y + 0.1, 5.6, 2.2,
            "Counter-token analogy: login → token → show it on every request.\n\nPOST creates · GET reads · PATCH updates · DELETE removes †\n\nBearer = whoever presents it is that identity. Short-lived, protected like a credential, audited per call.",
            size=17, color=T.TEXT, line_spacing=1.25)
    T.code_panel(s, "POST /api/v1/vault/keys2/ · create a key (illustrative — verify current)",
                 "{\n  \"name\": \"meridian-app-dek\",\n  \"algorithm\": \"aes\",\n  \"size\": 256,\n  \"unexportable\": true,\n  \"usageMask\": 12\n}\n→  { \"id\": \"9c2e…\", \"state\": \"active\",\n     \"unexportable\": true, \"version\": 1 }",
                 T.MARGIN + 5.9, T.CONTENT_Y + 0.15, 6.2, 3.3, size=13.5)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 3.7)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.7, 9.4, 1.0,
            "Login: POST /api/v1/auth/tokens/ → JWT (5-min API tokens †). REST automation is privileged automation — alert on API key creation outside change windows.",
            size=16.5, color=T.MUTED, line_spacing=1.15)

    # 10 — Choice table
    s = T.content_slide(prs, "PKCS#11 vs KMIP vs REST: which integration, when?", SHORT, nxt(), TOTAL,
        "These three are not competitors; Meridian Pay uses all three at different tiers against the same policy and audit backbone. PKCS#11 is a local API: the application calls a library, the token performs operations, keys stay put — the web tier asking the HSM to sign TLS handshakes. KMIP is a network protocol: the client asks a central server to manage key lifecycle and may retrieve keys under policy — the backup software on SRV-BACKUP01. REST is the HTTPS management API for developers and automation: create, list and rotate keys, manage policy, query records from code and pipelines. One correction interviews probe: PKCS#11 does not make every key non-extractable by nature. Extractability is a per-key attribute enforced by the token — the guarantee comes from the attribute, not the API's name.",
        f"{G02} §8 + §The REST API")
    T.table(s, ["", "REST API", "KMIP", "PKCS#11 → HSM"], [
        ["What it is", "HTTPS + JSON management API to CTM", "Standard wire protocol to CTM", "Local API to an HSM token"],
        ["Best for", "Developers + automation: create, rotate, audit from code", "Storage, DB, hypervisor, backup appliances", "High-rate signing/decryption, key stays in hardware"],
        ["Key material", "Managed through CTM, per policy", "Get retrieves under policy, or server-side crypto", "Used in place; extractability is a per-key attribute"],
        ["Meridian Pay", "Platform team automating a new app's keys", "SRV-BACKUP01 backup software (5696)", "Web tier signing TLS handshakes"],
    ], col_widths=[1.0, 1.7, 1.7, 1.9], font=13.5, header_font=14.5,
        alt="REST versus KMIP versus PKCS#11: what each is, best use, key material, Meridian Pay example")

    # 11 — Interface certificates
    s = T.content_slide(prs, "Interface certificates: identity before keys", SHORT, nxt(), TOTAL,
        "Two certificates, two directions. The interface certificate is CTM's own server certificate for an interface — it proves to clients they reached the real CTM. The client certificate is the application's identity card. Ordinary TLS proves one direction — the server is who it claims; mutual TLS adds the second: the client presents its certificate and proves it holds the private key by signing a handshake value, so CTM knows which registered client is calling before any key operation. Identity first, authorisation second. Certificates live through issue, install, rotate, expire, renew — and expiry is a dated risk. The worked failure: SRV-BACKUP01's KMIP certificate, issued twelve months earlier with no owner, expires and the Sunday 02:00 backup job is refused at the handshake. No keys exposed; the failure was closed, not open. Prevention is an expiry inventory with a named owner per certificate and alerts at thirty and seven days. An alert at thirty days is a ticket; discovery at 02:00 on Sunday is an incident.",
        f"{G02} §Interface certificates")
    T.chevrons(s, ["Issue", "Install + register", "Rotate", "Expire", "Renew"],
               y=T.CONTENT_Y + 0.3, active=3, alt="Certificate lifecycle: issue, install, rotate, expire, renew")
    T.bullets(s, [
        ("Sunday 02:00: ", "backup job connects, CTM finds the client certificate expired, handshake refused. SOC sees auth failures + a failed job — one story, two sides."),
        ("Triage in one question: ", "failures starting exactly at the expiry minute = operations failure. Unexpected source, or certificate not expired = hostile until proven otherwise."),
        ("Prevention: ", "one expiry inventory (KMIP, NAE-XML, web, CTM's own server certs), named owner each, alerts at 30 days and 7 days. Protect the private key — the certificate itself is public."),
    ], y=T.CONTENT_Y + 1.95, size=18, gap=8)

    # 12 — Connector map
    s = T.content_slide(prs, "Connector map: how keys reach the data", SHORT, nxt(), TOTAL,
        "Connectors are how CTM's keys reach the data; each family hooks into a different layer and logs differently. Transparent Encryption puts a host agent below the application: policy decides per process and account whether access returns cleartext, ciphertext or denial — the database account reads cleartext, a browsing operator sees ciphertext, an unknown process is denied and logged. Cloud Key Manager centralises BYOK and HYOK lifecycle across cloud KMSs. Database protection moves TDE master keys from local wallets into CTM through key agents and EKM providers. Application data protection and tokenization protect fields and card numbers. Secrets management replaces config-file credentials with versioned, audited retrieval. Data discovery finds where sensitive data actually sits. Every connector name and scope here carries a verify-current badge — check the catalogue for your version.",
        f"{G02} §9")
    T.card_grid(s, [
        ("Transparent Encryption", "File/volume agent below the app; access policy per process + identity. Denial spikes = ransomware/insider signal †."),
        ("Cloud Key Manager (CCKM)", "BYOK/HYOK + native-key lifecycle across cloud KMS and SaaS, one console †. UC5 next part."),
        ("Database protection", "Key Agents / EKM for Oracle + SQL Server TDE. Master key in CTM; stolen backup alone cannot open †."),
        ("App protection + tokens", "Field-level crypto and format-preserving tokens; real card numbers live in the vault, not app databases †."),
        ("Secrets management", "Passwords and tokens as managed objects: per-workload identity, rotation, every read logged †."),
        ("Discovery + classification", "Finds sensitive data so encryption and policy cover what actually exists, not what the diagram claims †."),
    ], cols=3, y=T.CONTENT_Y + 0.15, h=2.0)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.6, 9.4, 0.7,
            "Each connector: protects · hooks in · key held where · logs. Client records flow to CTM, then to the SIEM.",
            size=16.5, color=T.MUTED)

    # 13 — Licensing
    s = T.content_slide(prs, "Licensing mechanics (no prices)", SHORT, nxt(), TOTAL,
        "Licensing is mechanics only in this series — prices are a commercial conversation, never a guide topic. The mechanics that bite operationally: virtual CTM instances launch as Community Edition with restricted functionality; a ninety-day trial enables full features, after which a purchased licence is required for the restricted features. Virtual tiers differ by CPU allowance. The KMIP interface is active for a ninety-day trial after installation; after expiry a purchased KMIP licence must be installed — plan the purchase before day ninety, because a KMIP licence lapse is a self-inflicted outage for every KMIP client. Connector features are licensed per feature or connector, with licence state visible in the GUI. Every line here is verify-current. The operational rule: licence expiry is a dated availability risk — monitor it like certificate expiry, and check entitlement before every upgrade window.",
        f"{G02} §12")
    T.bullets(s, [
        ("Community Edition → 90-day trial: ", "new virtual instances start restricted; trial lifts restrictions, then a licence is required †."),
        ("KMIP has its own clock: ", "90-day trial after install; expiry without a KMIP licence stops every KMIP client. Plan before day 90 †."),
        ("Per-feature / per-connector: ", "cloud key management, transparent encryption and peers licensed separately; state visible in Licensing pages †."),
        ("SOC + ops rule: ", "licence expiry is a dated risk like certificate expiry — inventory it, alert on it, check it before upgrade windows. No prices in guides, ever."),
    ], size=19, gap=11)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.35)

    # 14 — Divider Use cases
    divider(prs, nxt, 2, "Part 2 — Use cases",
            "What you will learn: ten patterns, each with where the keys live and what the SOC should watch.",
            "Part two works ten use cases in one comparable shape: the problem, the pattern, where the keys live, how Thales fits, the SOC angle, and the pitfalls. Database TDE comes first because it is Meridian Pay's first connector. TLS and code signing share a slide; PKI root protection and cloud BYOK follow. Banking end to end composes everything into one estate, then the remaining patterns in one view and a decision table for choosing. Watch the recurring shape: envelope encryption plus placement, and every use attributable to an identity.",
            f"{G03} (intro)")

    # 15 — UC1 TDE
    s = T.content_slide(prs, "UC1 · Database TDE: move the master key out", SHORT, nxt(), TOTAL,
        "Transparent Data Encryption is on, but Meridian Pay's master keys sit in database-local wallets on the same hosts as the data — copy the files and the wallet and the data opens offline. The pattern: keep TDE, move the master key out. Data stays encrypted under database DEKs stored wrapped; the master key that unwraps them lives in CTM as the versioned object meridian-tde-master, anchored in the Luna root of trust. At startup the database host authenticates with its client certificate, CTM checks registration, domain and policy, and the DEKs unwrap — the master key is never written to a local wallet. Rotation is a new version plus background re-wrap, no tablespace re-encryption. The SOC watches master-key access as a startup-and-rotation event: requests from unregistered hosts, outside maintenance windows, or key-unavailable errors at restart. TDE is a control only when the master key lives separately; otherwise it is a checkbox.",
        f"{G03} UC1")
    T.flow(s, ["DB starts\nneeds its data", "Host authenticates\nclient certificate", "CTM checks\nregistration · domain · policy", "DEKs unwrap\nunder meridian-tde-master", "Database opens\nno local wallet"],
           y=T.CONTENT_Y + 0.7, active=3, alt="UC1 TDE flow from database start through CTM policy check to database open")
    T.bullets(s, [
        ("Where keys live: ", "DEKs wrapped in the DB · master/KEK in CTM · root in Luna HSM 7 (CMVP #4684). A stolen backup alone is ciphertext."),
        ("Failure mode: ", "CTM unreachable at restart — a running database is unaffected; the failure bites at the next open. Test restart against every new version."),
        ("Pitfalls: ", "leaving the old wallet “as a fallback” — the fallback is the vulnerability. Never back up DB and key-manager backup together."),
    ], y=T.CONTENT_Y + 2.9, size=17.5, gap=7)

    # 16 — UC2 + UC3
    s = T.content_slide(prs, "UC2 TLS keys + UC3 code signing", SHORT, nxt(), TOTAL,
        "Two patterns, one shape. For TLS, the load balancer holds only a handle; to prove it owns the certificate it asks the HSM to sign the handshake transcript, and only the signature returns. The SOC watches the HSM as a signing oracle: operations per minute against baseline, new key objects outside change windows, and certificate expiry, which takes the site down more reliably than any attacker. For code signing, mobile platforms set the rules: with Play App Signing, Google holds the app signing key and Meridian Pay protects its upload key; on iOS, signing identities live under Apple's model. The HSM protects the keys Meridian Pay itself controls, behind an approval gate, so every signature maps to a pipeline run and a release. A valid signature with no matching run is a supply-chain incident until proven otherwise.",
        f"{G03} UC2 + UC3")
    two_col(s, "UC2 · TLS private-key protection", [
        "Key generated in a dedicated HSM partition, non-extractable; balancer holds a handle",
        "HSM signs CertificateVerify; session keys stay ephemeral in memory",
        "SOC: signing-rate spikes, key creation outside windows, cert expiry",
        "Pitfall: importing a software-generated key “for convenience” — generate in the HSM",
    ], "UC3 · Code signing (mobile)", [
        "Android: Play App Signing holds the app key; protect the upload key. iOS: Apple signing identities †",
        "Signing service is the only requester; approval gate before the HSM signs the hash",
        "SOC: every signature maps to a pipeline run + release; unexplained = incident",
        "Pitfall: HSM faithfully signs whatever a compromised pipeline submits — pipeline integrity is part of the pattern",
    ])

    # 17 — UC4 PKI root ceremony
    s = T.content_slide(prs, "UC4 · PKI root protection: the ceremony", SHORT, nxt(), TOTAL,
        "Two tiers, two postures. The root CA key lives in an HSM that stays offline except during ceremonies, activated under M-of-N quorum with witnesses and an evidence pack. Issuing CA keys live in online network HSMs in HA configuration, signing daily under policy. A ceremony is scripted: purpose and change record, quorum present with individual credentials, device serials read aloud, audit log exported and hashed before and after, steps initialled one at a time, the one signing operation performed, the HSM powered down and returned to the safe, evidence signed off and archived. The SOC invariant is absolute: any root-partition activity outside a scheduled ceremony is critical — there is no legitimate quick root operation. For issuing CAs, watch issuance volume and patterns; a burst of certificates for unusual names is an identity-minting attack.",
        f"{G03} UC4 + {G04} §4")
    T.flow(s, ["Script + change record", "Quorum activates\n3-of-5, witnessed", "Root signs\nissuing CA / CRL", "Power down\nback to the safe", "Evidence pack\nsigned + archived"],
           y=T.CONTENT_Y + 0.7, active=1, alt="UC4 root ceremony flow from script through quorum activation to evidence pack")
    T.bullets(s, [
        ("Issuing tier stays online: ", "HA-paired network HSMs sign daily. Compromise is recoverable by revocation and re-issue from the root — if the playbook is rehearsed."),
        ("SOC invariant: ", "root authentication, activation or signing with no ceremony around it = critical alert, potential trust-anchor compromise."),
        ("Pitfalls: ", "root left online “because ceremonies are inconvenient”; quorum holders all on one team or site; no rehearsed issuing-CA compromise playbook."),
    ], y=T.CONTENT_Y + 2.9, size=17.5, gap=7)

    # 18 — UC5 BYOK vs HYOK
    s = T.content_slide(prs, "UC5 · BYOK vs HYOK", SHORT, nxt(), TOTAL,
        "Meridian Pay's auditors ask who controls the cloud keys. BYOK — Bring Your Own Key: generate material under your control in CTM or the HSM and import it into the cloud KMS, which then uses it inside its own boundary. You control generation, rotation and destruction; the cloud holds a usable copy. HYOK — Hold Your Own Key: the cloud calls out to your infrastructure for unwrap operations, so material never resides with the provider, while data encryption still runs locally in the cloud under unwrapped, often cached, data keys. The misconception to kill: BYOK does not mean the cloud cannot see your key — it buys provenance and governance, not provider blindness. Watch both sides of the boundary: cloud import, disable and schedule-deletion events, plus CTM-side rotation failures and HYOK unwrap volume. Note: SOC-AZ-002 covers access/policy writes, not key disable/delete — cover separately.",
        f"{G03} UC5")
    two_col(s, "BYOK — bring your own key", [
        "Material generated in CTM/HSM, imported copy in cloud KMS",
        "Kill switch: disable/destroy in the cloud KMS",
        "Availability: cloud KMS only",
        "Driver: governance, audit, key provenance",
        "Buys provenance — not provider blindness",
    ], "HYOK / external — hold your own key", [
        "Material never resides in cloud; unwraps call out to you †",
        "Kill switch: disable on your side; cloud cannot unwrap",
        "Availability: your infrastructure must answer unwraps + cache misses",
        "Driver: sovereignty, exit, provider-distrust requirements",
        "Needs HA — your key tier is now production infrastructure",
    ])

    # 19 — UC10 Banking
    s = T.content_slide(prs, "UC10 · Banking end to end", SHORT, nxt(), TOTAL,
        "A bank protects everything at once, under audit, without downtime — and a key-management mistake is not a failed backup but a failed payment or a regulatory finding. One backbone, specialised tiers: CTM manages keys for internet banking, core banking and the payment service; a Luna HSM anchors CTM and serves high-rate signing; a separate payment HSM handles PIN cryptography — banking does not blur that boundary. Five flows compose the estate. Database TDE unwraps through CTM at open. PIN blocks translate inside the payment HSM, cleartext only there, keys bound by TR-31 usage. Card numbers become format-preserving tokens; detokenization is one number, one transaction, one audit record. TLS keys sign handshakes from the HSM. High-value transfers are hash-then-sign: the application sends the transaction hash, the HSM returns a signature, downstream systems verify before posting. Regulators audit evidence, so the trail is a compliance artefact too.",
        f"{G03} UC10")
    T.flow(s, ["Internet banking\nTLS · tokens", "Core banking\nTDE via CTM", "Payment service\nPIN · signing", "CTM cluster\npolicy · audit", "Luna HSM + payment HSM\nroots, kept separate"],
           y=T.CONTENT_Y + 0.6, active=3, alt="UC10 banking flow from application tiers through CTM to Luna and payment HSMs")
    T.bullets(s, [
        ("Five flows: ", "(a) TDE unwrap at DB open · (b) PIN translation in payment HSM (TR-31) · (c) tokenize/detokenize per transaction · (d) TLS signing from HSM · (e) hash-then-sign transfers, verified before posting."),
        ("Hierarchy: ", "root in Luna (non-extractable) → KEKs in CTM per domain → DEKs wrapped with the data. PIN keys never leave the payment HSM."),
        ("SOC = money telemetry: ", "detokenize anomalies, signatures without matching transactions, master-key access outside restart windows. Which flow, which identity, does the money match the keys?"),
    ], y=T.CONTENT_Y + 2.75, size=17, gap=6)

    # 20 — UC6-UC9 one view
    s = T.content_slide(prs, "UC6–UC9 in one view", SHORT, nxt(), TOTAL,
        "Four patterns complete the map. UC6, file and volume encryption with access policy: an agent encrypts below the application and policy decides per process and identity who sees cleartext — denial spikes are a ransomware signal, because legitimate applications rarely trip policy. UC7, secrets management: applications authenticate and retrieve versioned secrets at runtime, every read logged; alert on bulk reads by one identity or production secrets read by non-production identities. UC8, payments: a payment HSM speaking a host-command interface, TR-31 key blocks binding keys to permitted use, ceremonies under dual control — any key-management operation outside a ceremony window alerts. UC9, backup encryption: backup software fetches keys over KMIP at job time; keys are never stored at rest on SRV-BACKUP01, but the per-job DEK is in host memory while the job runs — the timing condition Night Shift turns on.",
        f"{G03} UC6 + UC7 + UC8 + UC9")
    T.table(s, ["Pattern", "Core idea", "SOC signal"], [
        ["UC6 File/volume (CTE)", "Agent encrypts below the app; policy per process + identity", "Policy-denied spikes = ransomware probing"],
        ["UC7 Secrets", "Central store; runtime retrieval, versioned, rotated", "Bulk reads by one identity; prod secrets from non-prod"],
        ["UC8 Payments", "Payment HSM + TR-31 blocks + dual-control ceremonies", "Key ops outside ceremony windows; PIN volume anomalies"],
        ["UC9 Backup encryption", "KMIP keys at job time; never at rest on the backup host", "Get outside job windows; schedule is part of the detection"],
    ], col_widths=[1.5, 2.6, 2.5], font=14.5, header_font=15,
        alt="UC6 to UC9: pattern, core idea, and SOC signal")

    # 21 — Choosing a pattern
    s = T.content_slide(prs, "Choosing a pattern", SHORT, nxt(), TOTAL,
        "Start from the problem, not the product. Data at rest in a database points to UC1 with an external master key. Proving a server's identity points to an HSM-resident TLS key. Proving software origin points to quorum-gated code signing. Minting trusted identities points to PKI tiers. Cloud data points to BYOK, or HYOK if material must not reside with the provider. Shared files point to transparent encryption with access policy; sprawled credentials to secrets management; PINs to a payment HSM with TR-31 and ceremonies; backups to KMIP-served keys; a whole banking estate composes all of them. The decision rule underneath: identify the data or identity at risk, put its key in the most protected tier that still lets the workload run, and make every key use attributable.",
        f"{G03} §Choosing the pattern")
    T.table(s, ["If the problem is…", "Start with", "Key lives in"], [
        ["Data at rest in a database", "UC1 TDE, external master key", "CTM/HSM master · wrapped DEKs in DB"],
        ["Proving server / software identity", "UC2 TLS key · UC3 code signing", "HSM partition, quorum-gated"],
        ["Minting trusted identities", "UC4 PKI tiers", "Offline root HSM + online issuing HSMs"],
        ["Data in a public cloud", "UC5 BYOK — or HYOK if material must stay out", "CTM/HSM (HYOK) · cloud KMS copy (BYOK)"],
        ["Files · credentials · PINs · backups", "UC6 policy · UC7 secrets · UC8 payment HSM · UC9 KMIP", "CTM · secrets store · payment HSM · CTM"],
        ["A whole banking estate", "UC10 banking integration (composes UC1–UC9)", "Root in HSM · KEKs in CTM · DEKs with data"],
    ], col_widths=[1.8, 2.2, 2.4], font=14, header_font=14.5,
        alt="Decision table: problem, starting pattern, and where the key lives")

    # 22 — Divider Implementation
    divider(prs, nxt, 3, "Part 3 — Implementation",
            "What you will learn: how the estate is built in dependency order, kept alive, and upgraded without breaking key access.",
            "Part three turns patterns into a running estate. We walk the Meridian Pay reference architecture across two sites, the five deployment phases with failure-tested exit criteria, ceremonies and quarterly restore drills, and the staged upgrade path for both products — CTM one cluster node at a time, Luna standby-first. The theme: the expensive mistakes are made on paper, before any hardware is racked, and upgrades break production through identity drift — lost rights, expired certificates, clock skew — not through cryptography.",
            f"{G04} §1–§7")

    # 23 — Reference architecture
    s = T.content_slide(prs, "Reference architecture: two sites, clear tiers", SHORT, nxt(), TOTAL,
        "Two sites, a clustered control plane, the key manager's root of trust anchored in an online HSM HA group, a separate offline root HSM for the PKI root CA key that is not in the HA group, and one offline backup device. Each site holds one CTM node and one online HSM; nodes cluster-replicate and the HSMs hold cloned partitions: ctm-root, tls-web, pki-issuing, codesign and pay-sign (payment-file signing — a general-purpose job; PIN processing stays on the payment HSM), each under different Crypto Officers. The pki-root partition lives only on the offline device, powered off in a safe, never cloned online — its requirement is custody, not availability. Two names deliberately do not appear as partitions: there is no db-tde partition (TDE master keys live in CTM under ctm-root and are served through EKM paths), and backup keys are served over KMIP.",
        f"{G04} §2")
    T.flow(s, ["Site A\nCTM node A · HSM A", "Cluster replication\n+ HA cloned partitions", "Site B\nCTM node B · HSM B", "Offline\npki-root HSM · Backup HSM"],
           y=T.CONTENT_Y + 0.6, active=1, alt="Reference architecture: two sites with clustered CTM and HA HSMs, plus offline root and backup devices")
    T.bullets(s, [
        ("Partitions separate duties: ", "ctm-root · tls-web · pki-issuing · codesign · pay-sign online and cloned; pki-root offline only. PIN processing stays on the payment HSM."),
        ("Sizing, worked: ", "2,000 handshakes/s → design demand 2,600 ops/s = 13% of one S790 (≈20,000 ops/s) but 130% of an S700 claim — the pair is sized by availability, N+1."),
        ("Cluster honesty: ", "two nodes cannot form a majority in a partition. Target three nodes; until then the quorum setting is a recorded open risk †."),
    ], y=T.CONTENT_Y + 2.75, size=17, gap=6)

    # 24 — Roadmap
    s = T.content_slide(prs, "Roadmap: Phases 0–4 over ~8 weeks", SHORT, nxt(), TOTAL,
        "Five phases, each with an exit criterion you can test, so deployed never means installed and hoped. Phase zero decides on paper: form factor, root of trust, FIPS target pinned to a certificate and firmware, named officers with deputies, naming and cryptoperiod policy. Phase one builds the HSM foundation: online pair, offline root, partitions, cloning, first ceremonies — exit when a failover test passes and pki-root is verified absent from the HA pair. Phase two clusters CTM anchored in the HSM — exit when a node shutdown is survived and a test key from node A works via B. Phase three onboards the first connector in shadow — exit when the database restarts against the external master key and rotation needs no application change. Phase four is monitoring, the first restore drill, and a Night Shift tabletop.",
        f"{G04} §3 + §3A")
    T.chevrons(s, ["0 · Decisions\nWk 1", "1 · HSM foundation\nWk 2–3", "2 · CTM cluster\nWk 3–5", "3 · First connector\nWk 5–7", "4 · Monitor + DR\nWk 7–8"],
               y=T.CONTENT_Y + 0.3, active=2, alt="Deployment phases 0 to 4 over eight weeks")
    T.bullets(s, [
        ("Build order matters: ", "HSM first, partitions and HA, then CTM anchored in it, then connect, cluster, onboard in shadow. Adding an HSM later means re-anchoring under live keys."),
        ("Every exit criterion breaks something on purpose: ", "kill an HSM path, shut a node down, restore a backup. Failover is retry within a timeout budget, not invisible handover."),
        ("Monitoring is a phase: ", "forwarding starts in Phase 2; detections D1–D3 firing on tests is a Phase 4 acceptance criterion."),
    ], y=T.CONTENT_Y + 1.95, size=18, gap=8)

    # 25 — Ceremonies, backup, DR
    s = T.content_slide(prs, "Ceremonies, backup, DR drill", SHORT, nxt(), TOTAL,
        "A key ceremony is a scripted, witnessed procedure that creates or activates high-value keys, producing evidence an auditor can re-perform: purpose and change record, quorum present with individual credentials, serials read aloud, audit log exported and hashed, steps initialled, the key proven harmlessly, backup material sealed with seal numbers recorded, evidence signed off — and the SOC confirms the events arrived, because a ceremony the SOC cannot see is a monitoring gap. Backup exists at both tiers: partitions cloned to the offline backup HSM, CTM backups protected by a backup key escrowed under dual control, separately from the backup files. Lose the backup key, lose the backup. Restore is a quarterly drill, timed: The illustrative drill run takes forty-seven minutes against a four-hour objective. If quorum holders are unavailable the drill fails even though the backup is intact; that is the drill working. Restore drill or it didn't happen.",
        f"{G04} §4 + §5")
    T.numbered_steps(s, [
        ("Ceremony", "script, quorum, witnesses, hashed audit exports, sealed backups, signed evidence pack. Ceremony calendar = D2's false-positive control."),
        ("Backup both tiers", "HSM partitions cloned offline; CTM backups encrypted under a backup key in dual-control escrow, stored separately from the files."),
        ("Quarterly restore drill", "restore to isolated kit, prove the right key (sign + verify), unwrap a test DEK, decrypt a sample backup — timed, filed as evidence."),
        ("DR = rebuild the site", "hardware initialised under ceremony, partitions restored, cluster re-formed, clients re-registered. The drill tells you if the recovery objective is honest."),
    ])

    # 26 — Upgrade path
    s = T.content_slide(prs, "Upgrade path: staged, verified, rollback-ready", SHORT, nxt(), TOTAL,
        "Upgrade discipline is generic — release notes, compatibility, backup, one node at a time — but key management adds two twists: authorisation drift, and firmware that may not let you go back. Before any window: release notes, compatibility matrix, fresh backup, licence check, before-state export, rollback criteria. CTM upgrades staged: node B while A carries production, verify replication with a canary key both ways, smoke-test workloads — a TDE test-open, a KMIP connect, a directory login — then node A. Luna upgrades standby-first: check the target firmware against the CMVP certificate, upgrade HSM-B while A carries load, confirm re-synchronisation and test signs, quorum holders present, then HSM-A. Plan firmware forward-only. Platform tests prove the platform runs; only workload smoke tests prove each account can still use each key.",
        f"{G04} §7")
    T.numbered_steps(s, [
        ("Before", "release notes · compatibility matrix · fresh backup + backup key · licence check · before-state export · rollback criteria named."),
        ("CTM staged", "node B → replication canary A↔B → workload smoke tests (TDE open, KMIP, login) → node A. Rollback = restore + reconcile, decided early."),
        ("Luna standby-first", "firmware vs CMVP cert · HSM-B while A carries load · sync check + test signs · quorum present · then HSM-A. Downgrade may not exist — plan forward-only †."),
        ("Verify in-window", "logins, key ops on both members, audit forwarding + D1–D3 tests, permission diff vs before-state, cert scan (nothing inside 30 days), clocks in tolerance."),
    ])

    # 27 — Divider Monitoring
    divider(prs, nxt, 4, "Part 4 — Monitoring",
            "What you will learn: how five log sources become three detections, one Night Shift verdict, and a failure-mode map.",
            "Part four wires the estate into the SOC. A key-management estate you cannot see is a vault with no alarm. We collect five log sources over syslog with TCP and TLS, map their fields into one contract the detections depend on, and watch for silence before anything else. Then the three worked detections — knocking, carrying keys out, rearranging the locks — the Night Shift epilogue with its timing condition, and the failure modes that break estates in practice, most of them identity drift rather than cryptography.",
            f"{G04} §8 + §9")

    # 28 — Log sources
    s = T.content_slide(prs, "Log sources → SIEM", SHORT, nxt(), TOTAL,
        "Collect all five sources, because incidents need correlation: the key manager says a key was used, the connector log says by which database, the cloud log says whether the cloud copy was touched. CTM audit, server and client records are the primary source for export and admin detections. HSM appliance syslog covers device health and authentication; the secure audit log is tamper-evident and auditor-controlled. Connector logs are the first sign of application impact. Cloud KMS logs complete the BYOK picture. Parsing comes before normalization: start from one real event, map timestamp, actor, source, key, operation, result and domain, and treat every field name as a placeholder until verified samples exist. The sample line reads as a sentence: at 03:00:14, this actor tried to log in from 203.0.113.20 and failed. Deploy silence monitoring first — an HSM that stops logging is a blind spot, not a quiet day.",
        f"{G04} §8(a)–(d)")
    T.code_panel(s, "Illustrative audit record — sanitized shape, verify against your version",
                 "{\"time\":\"2026-12-09T03:00:14Z\",\"actor\":\"<crypto_user_id>\",\n \"action\":\"login\",\"result\":\"failure\",\n \"reason\":\"invalid credential\",\"src_ip\":\"203.0.113.20\",\n \"domain\":\"prod\"}\n→ <timestamp> <actor> <operation> <result> <source_ip> <domain_partition>",
                 T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, 1.95, size=13.5)
    T.bullets(s, [
        ("Five sources: ", "CTM records · HSM appliance syslog · HSM secure audit log · connector/client logs · cloud KMS logs. Forward from every node; local stores are not replicated."),
        ("Transport + mapping: ", "syslog TCP+TLS, persistent queues (alert at 50%). No <result> on failures = no D1; no <key_id> on exports = no D2. Re-validate after every upgrade."),
        ("Silence first: ", "alert when a source stops arriving (SOC-FW-012 pattern). First question: did logging stop, or did someone stop it? Logging-config changes are a D3 trigger."),
    ], y=T.CONTENT_Y + 2.4, size=17.5, gap=7)

    # 29 — Three detections
    s = T.content_slide(prs, "Three detections", SHORT, nxt(), TOTAL,
        "D1 detects repeated authentication failures at per-role thresholds that are part of the detection as specified: three or more for privileged roles, five or more for Crypto User and application identities, within ten minutes from one source — or any lockout event. Bursts mean guessing, a stale-password application hammering toward lockout, or insider probing; pair it with a failures-then-success variant. D2 detects export, wrap-out, extractability changes, cloning-policy changes, backup downloads — and KMIP Get by a backup client outside its job window. Policy changes that allow export are the earlier, better signal: preparation, not completion. D3 detects administrative and policy change outside change control: new admins, role changes, domain edits, authentication-source changes, logging disabled, key destroy. With admin rights an attacker need not steal keys — they can grant themselves key use or destroy keys for irrecoverable loss.",
        f"{G04} §8(e)",
        purpose="D1 knocking · D2 carrying keys out · D3 rearranging the locks")
    T.card_grid(s, [
        ("D1 · Auth failures", "≥3 privileged / ≥5 app identities in 10 min, or any lockout. T1110; +T1078 if success follows. FP: rotation retries, HA reconnect storms. Check: registered host?"),
        ("D2 · Export / wrap-out", "Export, extractability flip, cloning policy, backup download, off-schedule KMIP Get. T1078 + exfiltration once material leaves. Suppress only with ticket/ceremony ref."),
        ("D3 · Admin / policy change", "Users, roles, domains, auth sources, logging off, key destroy — outside change control. T1098 · T1485 · T1685. Key destroy must match the retention schedule."),
    ], cols=3, h=3.5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.95, T.CONTENT_W, 0.8,
            "Worked examples in-guide (ATT&CK v20 pins) — not a new rule pack; headline stays 137 + 44. Dialect versions follow verified samples.",
            size=16.5, color=T.MUTED)

    # 30 — Night Shift + failure modes
    s = T.content_slide(prs, "Night Shift: the key-management view", SHORT, nxt(), TOTAL,
        "The canonical Night Shift facts: the attacker at 203.0.113.9 makes fourteen failed logons against SRV-BACKUP01 between 02:10 and 02:13, succeeds at 02:13, triggers U1 at 02:14, accesses LSASS at 02:16, deletes shadow copies at 02:17, and generates U3 egress at 02:19 toward a domain resolving to 203.0.113.66. The incident commander asks the key team: are the backup encryption keys on that host? The defensible answer is precise, not absolute: no backup keys are stored at rest on the host — but a per-job DEK is present in host memory while a backup job runs, and LSASS access at 02:16 is exactly the memory access that makes the question urgent. Compare 02:10–02:19 with the job schedule: overlap means that DEK is exposed. Then revoke the host's client registration, run D2 over the window distinguishing Get from Get Attributes, and restore from off-host backups with keys intact.",
        f"{G04} §9 + {G05} Part A")
    T.timeline(s, [
        ("02:10", "Brute force begins: 203.0.113.9 → svc-backup"),
        ("02:13", "14 failures, then success on SRV-BACKUP01"),
        ("02:14", "U1: brute force → success"),
        ("02:16", "LSASS access — memory question opens"),
        ("02:17", "U2: shadow copies deleted"),
        ("02:19", "U3: egress to 203.0.113.66"),
    ], y=T.CONTENT_Y + 0.85, alt="Night Shift canonical timeline, key-management view")
    T._text(s, T.MARGIN, T.CONTENT_Y + 2.5, T.CONTENT_W, 1.1,
            "Key-team procedure: ① compare 02:10–02:19 with the backup job schedule (overlap ⇒ DEK exposed: rotate + re-encrypt)  ② revoke the host registration  ③ D2 over the window (Get = material; Get Attributes = metadata)  ④ restore off-host, keys intact.",
            size=16.5, color=T.TEXT, line_spacing=1.18)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.75, T.CONTENT_W, 1.1,
            "Top failure modes: F1 unreachable HSM/CTM · F3 permission denied after upgrade · F4 DB won't open (master key unreachable) · F9 interface certs expire · F10 audit log goes silent · F12 clock drift breaks mTLS. Most are identity drift, not cryptography.",
            size=16.5, color=T.MUTED, line_spacing=1.18)

    # 31 — Interview + Closing
    s = T.content_slide(prs, "Interview angles + Closing", SHORT, nxt(), TOTAL,
        "Two questions close the deck because they test the whole arc. The banking walkthrough wants tiers, not products: root in the HSM, wrapping keys in CTM, data keys with the data; databases unwrap through CTM at open; PINs never leave the payment HSM; card numbers become tokens; TLS keys sign from the HSM; transactions are hash-then-sign with downstream verification; every operation lands in one audit trail that dual-control evidence and the SOC both consume. Name the failure mode per flow and you have answered like an operator. The ransomware question wants the five key-team questions: keys at rest or only in memory during jobs, was a job running in the window, can access be revoked now, any export evidence, when was the last restore drill? The guides are the source of truth — thirty-two interview questions with model answers live in guide 05. Pick a good first issue and contribute.",
        f"{G03} UC10 + {G04} §9 + {G05} Part B")
    for i, (q, a) in enumerate([
        ("Walk me through key management for a banking app.",
         "Root in HSM → KEKs in CTM → DEKs with data. TDE unwraps via CTM; PINs stay in the payment HSM; cards become tokens; TLS signs from HSM; transfers hash-then-sign, verified before posting. One audit trail for SOC + PCI evidence."),
        ("Ransomware hits your backup server. What do you ask the key team?",
         "Keys at rest on the host, or DEK in memory only during jobs? Was a job running in the window (⇒ DEK exposed)? Can the registration be revoked now? Any export/off-schedule Get? Last successful restore drill?"),
    ]):
        yy = T.CONTENT_Y + 0.2 + i * 2.15
        T._box(s, T.MARGIN, yy, T.CONTENT_W, 1.95, radius=0.06)
        T._text(s, T.MARGIN + 0.3, yy + 0.16, T.CONTENT_W - 0.6, 0.5,
                f"Q{i + 1}.  {q}", size=17.5, color=T.ACCENT, bold=True)
        T._text(s, T.MARGIN + 0.3, yy + 0.72, T.CONTENT_W - 0.6, 1.15,
                a, size=15.5, color=T.TEXT, line_spacing=1.15)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.7,
            "Deck map: 08 Thales Foundations → 09 CipherTrust in Practice · Guides 02–05 hold the full text, 32-question interview bank, and D1–D3 field maps.",
            size=15.5, color=T.MUTED)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
