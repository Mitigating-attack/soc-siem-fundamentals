# Presentations — Design Spec (v1.2.0)

> **Design: Claude · Build: Muse · Owner: Rizwan** · Written 2026-12-09
> Scope: a slide-deck series that teaches the repo's content, led by the **SIEM Platforms** section (`guides/siem-platforms/`).
> Build target: python-pptx, 16:9, speaker notes on every slide, PDF export per deck, shipped in `presentations/` and as a **v1.2.0** release asset.
>
> **The one rule that overrides everything below:** slides say only what the guides say. Every number, date, field name and code line comes from a file in this repo, and each slide's speaker notes name that file and section. If a slide needs a fact the guides don't have, cut the slide. Don't invent the fact.

---

## 0. Source map (what each deck is built from)

| Source file | Feeds decks |
|---|---|
| `guides/siem-platforms/README.md` (Rosetta stone, comparison matrix, how to choose) | 00, 06, 07 |
| `guides/siem-platforms/00-common-concepts.md` (ingestion, one event four ways, lifecycle, ATT&CK method, metrics) | 00, 06 |
| `guides/siem-platforms/google-secops.md` | 01 |
| `guides/siem-platforms/google-secops-soar.md` | 02 |
| `guides/siem-platforms/ibm-qradar.md` | 03 |
| `guides/siem-platforms/fortisiem.md` | 04 |
| `guides/siem-platforms/wazuh.md` + `tests/wazuh/*.log` | 05 |
| `rules/*.md`, `RULES_INDEX.md`, `sigma/README.md`, `sigma/windows/win_brute_force_logon_succeeded.yml` | 06 |
| `README.md`, `guides/start-here.md`, sister repo `soc-interview-playbook/chapters/02,03,05,07` | 07 |

Headline numbers for every deck. Use these exact phrasings and no others:

| Fact | Exact wording | Source |
|---|---|---|
| Detections | **137 explained detections** across **10 packs** | RULES_INDEX.md line 4 |
| Platform implementations | **44 platform implementations** in **4 dialect packs** (YARA-L 14 · QRadar 10 · FortiSIEM 10 · Wazuh 10), *counted separately: translations, not new detections* | RULES_INDEX.md, section README |
| Sigma | **20 Sigma files** (Windows 1–15 + 5 Entra ID), `sigma check` **0 errors, 0 issues** | sigma/README.md |
| Template | **15 shared headings** per platform guide; **3 shared detections** (U1–U3); **1 shared incident** ("Night Shift") | section README |
| Last verified | **2026-12** | every guide header |

⚠ Never write "151 rules" or "181 detections". The CHANGELOG has an older "137 → 151" line from before the counting change. The current headline is "137 + 44, counted separately".

---

## 1. Deck series

Eight decks. Each one stands alone, and together they make a course. The platform decks (01, 03, 04, 05) share one skeleton (§2.0), so learners can compare two decks slide by slide, just as the guides are meant to be read.

| # | File stem | Title | Audience | Target slides | One-line promise |
|---|---|---|---|---|---|
| 00 | `00-siem-platforms-overview` | **Four SIEMs, One Job**: SIEM Platforms Overview & Comparison | Everyone; start here. Students, career-switchers, hiring managers | 20 | In 30 minutes you'll understand how SecOps, QRadar, FortiSIEM and Wazuh differ, and why the differences matter less than the shared job. |
| 01 | `01-google-secops` | **Google SecOps**: UDM, YARA-L and Hunting Backwards | Analysts and detection engineers new to SecOps | 28 | You'll read UDM, write the three core detections in YARA-L, and know what to check before trusting any of it. |
| 02 | `02-google-secops-soar` | **Google SecOps SOAR**: Where Detections Become Work | SOC leads, tier-2/3 analysts, SOAR engineers | 24 | You'll design cases, playbooks and approval gates that cut a 45–90 minute phishing case to about 22 minutes without automating a disaster. |
| 03 | `03-ibm-qradar` | **IBM QRadar (on-prem)**: Offenses, Building Blocks and AQL | QRadar operators, migrating teams, interviewees | 28 | You'll understand the post-2024 product reality, then master the three ideas that make QRadar work: offense indexing, building blocks and the network hierarchy. |
| 04 | `04-fortisiem` | **FortiSIEM**: A SIEM That Knows What Things Are | Fortinet estates, MSSP engineers | 27 | You'll see how CMDB context turns "10 failures anywhere" into "10 failures against a tier-1 identity server", and what that dependency costs. |
| 05 | `05-wazuh` | **Wazuh**: The Free SIEM You Can Test at Home | Students, home-labbers, SMBs, host-compliance teams | 28 | You'll build, test (`wazuh-logtest`) and tune real detections on a free stack, and be honest about what it can't do. |
| 06 | `06-detection-engineering` | **The Detection Is the Idea**: One Rule, Five Dialects | Detection engineers, contributors, interviewees | 23 | You'll translate one detection across Sigma, YARA-L, QRadar, FortiSIEM and Wazuh, and see exactly where each dialect bends. |
| 07 | `07-soc-career-interview-prep` | **From Repo to Offer**: SOC Career & Interview Prep | Job-seekers (L1/L2), career-switchers | 20 | You'll turn this repo and a home lab into interview stories that hold up when a SOC lead pushes back. |

Total: about 198 slides. At ~1 minute per slide, decks run 20–30 minutes, which suits a YouTube episode or one lecture block each.

---

## 2. Per-deck outlines

**Format:** each slide gets a title, 3–5 bullets, a visual (built from §3 components) and a notes gist. Speaker notes are 60–150 words of conversational explanation, and their last line is always `Source: <file> §<section>`.

### 2.0 Platform-deck skeleton (used by 01, 03, 04, 05)

This mirrors the guides' 15-heading template, so "slide 12 of deck 03" and "slide 12 of deck 05" cover the same topic. Slide numbers are fixed. Each deck section below gives the platform-specific content only.

| # | Slide | Component (§3) |
|---|---|---|
| 1 | Title | `title` |
| 2 | Promise + agenda (6 parts: Platform · Data · Detection · Operations · Night Shift · Adopt) | `agenda` |
| 3 | At a glance: 3 metric cards (Deployment / Data model / Detection language) | `metric-cards` |
| 4 | Where it shines / where it hurts | `two-col` (accent left, slate right) |
| 5 | Divider: **Part 1 — Platform** | `divider` |
| 6 | Architecture | `flow-diagram` |
| 7 | Licensing & cost model (mechanics, never prices) | `bullets` + `caution-badge` |
| 8 | Integration mechanisms | `table` |
| 9 | Divider: **Part 2 — Data** | `divider` |
| 10 | Parsing & normalization: the 4625 event in this platform | `code` (left) + `callout` (right) |
| 11 | The platform's normalization "big idea" (UDM nouns / QID + hierarchy / CMDB / decoders) | `table` or `flow-diagram` |
| 12 | Divider: **Part 3 — Detection** | `divider` |
| 13 | Detection language anatomy | `code` or `structured-card` |
| 14 | U1: brute force → success (code / spec) | `code` |
| 15 | U1: sample in → expected out, FPs, tuning knobs | `io-card` |
| 16 | U2: shadow-copy deletion | `code` |
| 17 | U3: TI indicator match | `code` |
| 18 | Divider: **Part 4 — Operations** | `divider` |
| 19 | Correlation & the alert container (case / offense / incident / alert doc) | `flow-diagram` |
| 20 | Threat intel + UEBA (honest limits) | `two-col` |
| 21 | Hunting (2–3 starter hunts as code) | `code` |
| 22 | SOAR / automation | `flow-diagram` |
| 23 | Divider: **Part 5 — Night Shift** | `divider` |
| 24 | Night Shift timeline (this guide's times and values) | `timeline` |
| 25 | Night Shift: pivots, containment, closure + lessons | `bullets` + `metric-cards` |
| 26 | Roadmap: Phases 0–4 over 8 weeks + Pitfalls top 4 | `phase-chevrons` + `table` |
| 27 | Things that change (accuracy register) + Migration one-liners | `caution-table` |
| 28 | Interview angles (3 Q → answer gists) + Closing | `qa-cards` → `closing` |

> If a deck runs long, split slide 28 into "Interview angles" and "Closing" (that's why deck 04 is 27 and others 28: FortiSIEM folds 11 into 10). Don't merge U1–U3 slides to save space. They're the spine of the series.

---

### Deck 00: Four SIEMs, One Job (20 slides)

| # | Title | Bullets (3–5) | Visual | Notes gist |
|---|---|---|---|---|
| 1 | Four SIEMs, One Job | Subtitle: SIEM Platforms: Google SecOps · IBM QRadar · FortiSIEM · Wazuh · Last verified 2026-12 | `title` | Who this series is for; the "describe, don't rank" stance. |
| 2 | One template, four platforms | Same 15 headings in every guide · Same 3 detections (U1 brute-force→success, U2 shadow-copy deletion, U3 TI match) · One shared incident: "Night Shift" · "The detection is the idea; the query is just spelling." | `quote` + 3 small cards | Why comparability is the design goal. |
| 3 | The repo by the numbers | 137 detections (10 packs) · 44 platform implementations (14/10/10/10) · 20 Sigma files, 0 errors · 4 platforms | `metric-cards` ×4 | Explain why implementations are counted separately: translations, not new ideas. |
| 4 | What every SIEM does | collect → parse → normalize → enrich → correlate → alert → investigate | `flow-diagram` (7 boxes) | The vendor-neutral pipeline from guide 02; platforms differ in where they bend it. |
| 5 | Four ways data arrives | Agent · Syslog/collector · API pull · Cloud-native feed, with strength/weakness per pattern | `table` (4×3) | Platforms favour patterns per source; they don't invent new ones. |
| 6 | Size the buffer, monitor the silence | Formula: peak EPS × avg event size × outage × 1.5 · Example: 5,000 EPS × 800 B × 4 h ≈ 58 GB → provision ~90 GB · Prefer TCP+TLS; UDP is lossy by design · Alert on silent critical sources | `metric-cards` (formula + example) | A dead feed is a blind spot. Source: common-concepts §A + SecOps §3.1. |
| 7 | One event, four shapes | Failed logon 4625, `svc-backup`, 203.0.113.9: kind / account / source IP / host per platform | `table` (6 rows × 5 cols) | Centrepiece. Normalization is a mapping discipline, not a product feature. |
| 8 | Parsers and escape hatches | CBN → parser extension · DSM → DSM Editor · XML parser → custom XML · Decoder → `local_decoder.xml` · test tool per platform | `table` (4×4) | "Parsing before normalization", "preserve the raw event", "map semantics, not names". |
| 9 | Rosetta stone (1/2) | Rows: data model, parser, data source object, correlation rule, alert container | `table` (5×5) | The single most useful table for switching tools or interviewing. |
| 10 | Rosetta stone (2/2) | Rows: watchlist, query language, behaviour analytics †, SOAR | `table` (4×5) + `caution-badge` on † | † marks cells that drift. |
| 11 | Comparison matrix (1/2) | Deployment · data model · detection language · search · TI † · UEBA † | `table` + † badges | Read cells as facts or tendencies, not scores. **Deployment row: see Accuracy §6 (QRadar SaaS).** |
| 12 | Comparison matrix (2/2) | SOAR · multi-tenancy † · cost model † · best fit · learning curve · lab-friendliness † | `table` + † badges | Cost-model cells describe *how* each platform meters, never prices. |
| 13 | How to choose: six questions | Deployment constraints · licence budget vs people budget · estate gravity · MSSP/multi-tenant · host telemetry depth · team skills | `card-grid` (2×3) | No winner; the matrix narrows itself. |
| 14 | One lifecycle, four toolboxes | idea → data check → write → test → shadow → tune → promote → review · "A rule that has never fired on a known positive is a hope, not a control." | `phase-chevrons` (8) + `quote` | Shadow mode in each tool: alerting off / dispatch-only / test mode / level 0. |
| 15 | Same rule, four dialects (teaser) | U1 core lines in YARA-L, QRadar spec, FortiSIEM subpatterns, Wazuh XML | `quad-code` (≤8 lines each, excerpted with "…") | Spelling differs; intent doesn't. Points to deck 06. |
| 16 | Proving ATT&CK coverage honestly | Pin the ATT&CK version · map from packs (`tools/attack_layer.py`) · count only tested coverage · diff documented vs deployed · "Rule-exists ≠ covered" | `numbered-steps` (4) | Do not quote an ATT&CK version number on the slide (see §6). |
| 17 | Ten metrics, defined once | MTTD · MTTA · MTTC · alerts/analyst-shift · rule precision (<30% → rework) · escalation rate · automation rate · source-health SLA (≥99%) · parser quality · ATT&CK coverage (tested only) | `table` (10 rows, 3 cols) | "Never change a definition silently." |
| 18 | Night Shift: one incident, four tools | Story beats only: 02:10 brute force on `svc-backup` → success from a foreign IP → LSASS access → `vssadmin delete shadows` → outbound to TI-listed IP | `timeline` (5 beats, **no per-tool times or IPs**) | Each platform deck replays this with its own telemetry. See §6 on why times differ. |
| 19 | Where the incident lives | SecOps **case** · QRadar **offense** (indexed, magnitude) · FortiSIEM **incident** (+CMDB context) · Wazuh **alert docs → TheHive case** via webhook | `card-grid` (4) | The container shapes the analyst's night. |
| 20 | Closing | Deck map 00–07 · repo link · reading order · how to contribute · interview angle | `closing` | Standard closing (§4.6). |

---

### Deck 01: Google SecOps (28, skeleton §2.0)

| # | Platform-specific content | Notes gist / source |
|---|---|---|
| 3 | Cloud SaaS only; forwarders on-prem · UDM, strict and entity-centric (principal/target) · YARA-L 2.0, multi-event | §At a glance |
| 4 | Shines: long searchable retention → routine retrohunt · one model, one rule per behaviour · GTI (Mandiant + VT) retro-matching · SIEM+SOAR share entities. Hurts: data leaves your network · YARA-L/UDM proprietary · thinner parsers for obscure on-prem gear · "SecOps has X" needs "…in our tier?" | Intro |
| 6 | Sources → Forwarders (Bindplane) / Feeds → Ingestion (raw) → CBN parsers → YARA-L + curated + ATI → Cases (SOAR); side branches to UDM search/retrohunt and Entity risk | §1 mermaid. "Chronicle" name still lives in APIs/`roles/chronicle.*`. |
| 7 | Packages (historically Standard / Enterprise / Enterprise Plus) **(verify current)** · cost drivers: ingestion volume, egress, retention (~12 months default historically, verify current), entitlement surprises · traps: debug syslog, org-wide data-plane logs, duplicate copies, sampling counted sources | §2. **No prices.** |
| 8 | 4 paths table: Forwarder/collector · Feeds · Ingestion API · Native GCP, with best-for / who runs / failure mode | §3 table |
| 10 | 4625 in UDM: `metadata.event_type = "USER_LOGIN"`, `target.user.userid`, `principal.ip`, `security_result.action = "BLOCK"`, `metadata.product_event_type = "4625"` (string!) | common-concepts §B + §4.3 |
| 11 | **Noun roles table**: principal / target / src / intermediary / observer / about. Callout: "In PROCESS_LAUNCH the new process is `target.process`; the parent is `principal.process`. Our own pack had this bug (Rule 6)." | §4.2. The most-broken concept; give it room. |
| 13 | Anatomy block: `rule {meta / events / match / outcome / condition / options}` + 5 rule shapes (single, multi, aggregation, entity-joined, composite †) | §5.1–5.2 |
| 14 | U1 YARA-L code: **verbatim from §5.6** (split if >18 lines: meta elided with `meta: … // see guide §5.6`) | Line-by-line from guide text. |
| 15 | In: 12× 4625 `svc-backup` from 203.0.113.9 in 4 min, then 4624 · Out: one detection, `$failed_count = 12`, risk 80 · FPs: stale saved creds; expired service-account passwords · Knobs: 10→20, 10m→30m, `%soc_jump_hosts` · Spray variant note | §5.6 |
| 16 | U2 YARA-L, **verbatim §5.7** (events block is 10 lines; keep regex lines intact) | Callout: `["']?` catches quoted invocations; caret insertion caveat. |
| 17 | U3 YARA-L, **verbatim §5.8** (event ↔ entity-graph join on `$domain`) | Note: SecOps U3 is a **domain** IOC join (T1071.004); prefer ATI where licensed. |
| 19 | Detection → alert → case grouping; dispositions TP / benign-TP / FP feed precision | §6 |
| 20 | TI: GTI = Mandiant + VirusTotal; ATI retroactive matching; IOC lifecycle 5 stages. UEBA: "YARA-L supplies *what*, UEBA supplies *weird for them?*"; 2–4 weeks clean data before paging (verify current) | §7–8 |
| 21 | 3 starter hunts (rare parent-child, first-seen destinations, dormant accounts) + retrohunt trigger table (5 rows) | §9 |
| 22 | One paragraph → pointer to deck 02 | §11 |
| 24 | 02:14 U1 case (14 failed, 203.0.113.9) → 02:16 LSASS `PROCESS_OPEN` by unsigned binary (risk 95) → 02:17 U2 → 02:19 U3 (domain resolved before isolation completed) | §12. **Use only these values.** |
| 25 | Containment: approval-gated isolation, `svc-backup` disabled, block IP + domain (with expiry), rebuild · metric cards: **MTTD 4 min**, **MTTC 9 min** · Lesson: new contributor rule (service-account logon from non-service VLAN) | §12 |
| 26 | Phase 0 (wk 0) decisions; Phase 1 (wk 1–2) identity + EDR; Phase 2 (wk 3–4) parsers/use-case waves; Phase 3 (wk 5–6) hardening, ≥95% field completeness; Phase 4 (wk 7–8) purple-team + go-live. Pitfalls: parser debt, label sprawl, curated-rule flood, alerts-only connectors | §13–14 |
| 27 | "Things that change" table (12 rows; show 6 most important: naming, TI branding, packages, retention, forwarder, YARA-L ~48h window) · Migration: translate by intent; dual-run top 20 detections 2–4 weeks | §15 + register |
| 28 | Q: "What is Google SecOps in one sentence?" · Q: "Detection stopped firing after a firewall upgrade?" · Q: "How do you test a YARA-L rule?" | Interview-angle callouts |

### Deck 02: Google SecOps SOAR (24, own outline)

| # | Title | Bullets | Visual | Notes / source |
|---|---|---|---|---|
| 1 | Google SecOps SOAR: Where Detections Become Work | subtitle + last verified 2026-12 | `title` | |
| 2 | Why SOAR exists | Analysts drown in lookups · containment waits for someone to wake up · the same phish investigated forty times | `bullets` + `quote` | Intro |
| 3 | Detection → alert → case | detection (+ outcome vars) → alert → grouping → case → playbook / analyst → close with reason → metrics + tuning | `flow-diagram` | §1. Many detections never alert (contributors). |
| 4 | Grouping is detection logic | Groups by shared entities, rule, time window (verify current controls) · over-grouping (NAT IPs) vs under-grouping (fragmented incidents) · analysts merge | `two-col` | §1–2 |
| 5 | The case lifecycle | Ingest · Group & merge · Triage · Investigate · Respond & close | `phase-chevrons` (5) | §2 |
| 6 | Four investigation surfaces | Entity explorer · Timeline · Insights · Wall ("if it isn't on the wall, it didn't happen") (verify current names) | `card-grid` (4) + `caution-badge` | §2 |
| 7 | Closure is data | TP · benign TP · FP · duplicate + root cause → metrics + tuning · Environments partition tenants (decide early) | `bullets` | §2 |
| 8 | Playbook building blocks | Triggers · actions · conditions/flow · blocks · views/widgets · placeholders · simulator | `card-grid` (7 → 4+3) | §3 |
| 9 | "A playbook is production code that can isolate hosts and disable accounts." | review · test · change control · larger blast radius than a rule | `quote` | §3 |
| 10 | Integrations starter catalog | TI (VT/GTI, Mandiant) · EDR (CrowdStrike, SentinelOne, MDE) · Identity (Okta, Entra) · Email (Gmail, M365) · Ticketing · Comms | `table` (6 category rows, condensed) | §4. Action names paraphrased (verify current). |
| 11 | Connectors vs actions vs jobs | arrive continuously → connector · on demand → action · housekeeping → job · Remote agents must fail loudly · credentials expire silently | `card-grid` (3) + footer bullets | §4 |
| 12 | The governing principle | **Automate enrichment fully, containment conditionally, never irreversible deletion without approval.** Every gate has a timeout with a safe default | `quote` + 3-tier ladder (read-only / reversible / irreversible) | §5 |
| 13 | SLAs and timers | e.g. critical: ack 15 min, contain 1 h · medium: ack 4 h · pause states explicit · escalate at 75% → page at breach | `metric-cards` + `bullets` | §6. Label "example", not a recommendation for their SOC. |
| 14 | Pattern A: Phishing triage | flow from §7.1 mermaid (simplified to ≤12 nodes) | `flow-diagram` | Gate before purge: purging legitimate mail estate-wide is the classic own-goal. |
| 15 | Pattern B: Malware containment | §7.2 flow; fork = confidence × host class | `flow-diagram` | Wrong workstation isolation = one afternoon; wrong server isolation = a business service. |
| 16 | Pattern C: Identity compromise | §7.3 flow; user check-in multi-choice step | `flow-diagram` | Check-in resolves most impossible-travel noise. |
| 17 | Five habits that survive production | Enrichment-first · idempotent · failure branches · dedup before notify · auto-close with audit trail | `numbered-steps` | §7.4 |
| 18 | Phishing walkthrough: the verdict | Scoring table (7 signals, +50 … −30) · thresholds ≥60 malicious / 25–59 suspicious / <25 benign | `table` ×2 | §8. "Tune the weights to your environment." |
| 19 | Phishing walkthrough: the timeline | 0:02 case → 0:05 score 85 → 0:07 34 recipients → 0:09 2 clicked → **0:14 analyst approves** → 0:17 purge → 0:20 identity → 0:22 closed · manual: 45–90 min | `timeline` with the manual gate highlighted in accent | §8. "Times are illustrative for a tuned deployment." Say this aloud. |
| 20 | Every rule needs a response (1/2) | Rules 1–7 → playbook + posture | `table` | §9 |
| 21 | Every rule needs a response (2/2) | Rules 8–14; contributors (2-spray-only, 14) get enrichment, not containment | `table` | §9 |
| 22 | Measure SOAR like a system | MTTR by playbook · automation rate · analyst time saved (with method) · approval latency · failure rate · auto-close accuracy (QA 5–10%) | `card-grid` (6) | §10 |
| 23 | Pitfalls + Gemini | Over-automation · brittle integrations · grouping errors · no failure branches · no version control · notification spam · unowned playbooks · Gemini: drafts to verify **(verify current)** | `two-col` + `caution-badge` | §11–12 |
| 24 | Interview angles + Closing | detection vs alert vs case · test a playbook safely · automate vs gate · automate phishing response | `qa-cards` → `closing` | |

### Deck 03: IBM QRadar (28, skeleton §2.0)

> **Special slide 2b, inserted before the agenda: "Product status: read this first."** This is the most accuracy-sensitive slide in the series. See §6. Keep the deck at 28 by merging skeleton slides 26+27 if needed.

| # | Platform-specific content | Notes / source |
|---|---|---|
| 2b | Timeline component: **4 Sep 2024** Palo Alto Networks completes acquisition of QRadar SaaS assets (IBM dates it 5 Sep 2024) → SaaS end-of-life dates **14 Apr 2026** (first group) and **31 Aug 2026** (second group) → migration path offered: Cortex XSIAM → **IBM retains on-prem QRadar SIEM + QRadar SOAR**. Footer badge: "verify current roadmap/support". | §1 Product status. **Text verbatim from guide; no added commentary.** |
| 3 | On-prem software/appliances (all-in-one or distributed) · normalized fields + QID map → categories · CRE rules + building blocks → offenses; AQL for search | At a glance |
| 4 | Shines: offense model, building blocks, AQL over events *and* flows, deep DSMs/apps. Hurts: many component types, wizard rules resist detection-as-code, EPS/FPM punishes noise, product line in transition | §Where it shines |
| 6 | Sources → Event Collector (DSM parse, coalesce) → Event Processor (Ariel, CRE) → Console; Flow Processor; Data Node; App Host; → QRadar SOAR | §1 mermaid. Targets 7.5.x; 7.6.0 GA reported in 2026 (verify current). |
| 7 | EPS is a rate, not a volume · burst/overflow (verify current) · coalescing · filter at source · FPM separate · add-ons separate | §2. **No prices; licensing model is (verify current).** |
| 8 | Log sources = DSM + protocol; table rows: Windows/WinCollect, Linux, firewalls/flows, cloud, SaaS/IdP (Universal Cloud REST API), EDR, DB/JDBC, custom (Universal DSM) | §3 |
| 10 | 4625 → `username`, `sourceip`, failed-logon QID, auth-failure category; AQL `QIDNAME(qid)`, `CATEGORYNAME(category)`, `LOGSOURCENAME(logsourceid)` · unknown/"SIM Generic" rate = parsing-health metric | §4 |
| 11 | Two big ideas side by side: **Custom properties** (optimized = ingest-time, rule-usable; non-optimized = search-time, retroactive) and **Network hierarchy** (local/remote, L2R/R2L; "a stale hierarchy calls your VPN pool an external attacker") | §4 |
| 13 | CRE = tests + responses; test families (field/category, threshold, sequence, reference-data, stateful); **Building blocks = vocabulary, rules = sentences**; "dispatch event only" = shadow mode | §5 |
| 14 | U1 as `structured-card`: BB `BB:Auth: N Failed Logons (10 in 10m)` + rule `Auth: Brute Force Then Success` (sequence, guard, offense **indexed on source IP**) + AQL hunt (verbatim) | §5 U1. Validation footer: "Syntax-reviewed, not console-tested". |
| 15 | In: 12× 4625 `svc-backup` from 203.0.113.44 in 6 min, then 4624 · Out: one offense on 203.0.113.44 · FPs + tuning (10→15, 10m→30m, privileged variant at 5) | §5 U1 |
| 16 | U2: custom property `ProcessCommandLine` (verbatim text block) + BB regex + rule indexed on **destination IP** (host at risk) | §5 U2 |
| 17 | U3: reference set `TI: Malicious IPs` with TTL + rule (indexed on **source IP**) + AQL `REFERENCESETCONTAINS` (verbatim) | §5 U3 |
| 19 | **Offense indexing is the design decision**: "If this fires 50 times in an hour, what single thing should one offense be about?" · Magnitude = relevance + severity + credibility (0–10; an ordering, not a probability) · 7-step tuning order ("disable the rule" isn't on it) | §6 |
| 20 | TI: 3 paths (reference sets / TI app STIX-TAXII / X-Force: divested, EOL 31 Aug 2026 (verify current)) + reference data types (set/map/map-of-sets/table) · UEBA: Advisor with Watson divested, EOL 31 Aug 2026, "do not build new workflows on it"; UBA app (verify current) | §7–8 |
| 21 | AQL anatomy + H2 (spraying), H5 (beaconing), H6 (large outbound) verbatim | §9 |
| 22 | QRadar SOAR = separate on-prem product (Resilient heritage); SaaS SOAR editions reached EOL 14 Apr 2026; flow: rule → offense → magnitude escalation → case → playbook → approval → closure reason | §11. "Confusing the two is the most common QRadar planning error since 2024." |
| 24 | 02:10–02:16 U1 offense on 203.0.113.44, magnitude 8 → 02:19 LSASS offense chains in (host `SRV-FILE01`) → 02:23 U2 critical → 02:31 U3 flow to 198.51.100.23:443 | §12 values only |
| 25 | Pivot AQL (verbatim) · Containment 1: disable/reset `svc-backup` · Containment 2: isolate, `Blocklist: Perimeter` TTL 30d · H6: **2.3 MB** out (staging, not bulk exfil) · "Four offenses, one chained incident" | §12 |
| 26 | Phases 0–4 + pitfalls: 400 offenses for one spray (indexing), brute-force rule never fires (coalescing), AQL timeouts, "external attacker" = your VPN | §13–14 |
| 27 | Accuracy register (5 bullets verbatim) + migration one-liners (from SecOps / FortiSIEM / Wazuh / divested SaaS) | §15 + register |
| 28 | Q: offense vs alert · Q: building block vs rule · Q: inherit 2,000 open offenses | Interview callouts |

### Deck 04: FortiSIEM (27, skeleton §2.0; slide 11 folded into 10)

| # | Platform-specific content | Notes / source |
|---|---|---|
| 3 | On-prem/cloud VMs, appliances, or FortiSIEM Cloud (verify current) · event attributes + `eventType`, CMDB-enriched · GUI subpattern rules → incidents | At a glance. Verified vs 7.6.x docs (7.6.1 at verification). |
| 4 | Shines: SIEM + availability/performance monitor in one; CMDB; native MSSP multi-tenancy; Fabric. Hurts: stale CMDB degrades detection; GUI rules harder to version; parser XML thinly documented; device licence grows with discovery | Intro |
| 6 | Sources → Collector (discovery, parsing, buffering) → Workers ↔ Supervisor (GUI, CMDB, rules, incidents) · storage table: ClickHouse (recommended) / EventDB local / EventDB NFS / Elasticsearch | §1. Enterprise vs Service Provider is a Phase 0 decision. |
| 7 | Not storage-based · metered: devices, aggregate EPS (rolling 3-min window), agents + UEBA add-ons, IOC subscription · newer models: GB/day, FortiSIEM Cloud units, MSSP pay-as-you-go (all verify current) · **Discovery trap: discover broadly, manage deliberately** | §2 |
| 8 | Integration table (Windows agent/WMI, Linux, network/flows, cloud, SaaS/IdP, EDR, email, DB/apps) + monitoring templates note | §3 |
| 10 | The 4625 attribute block (verbatim text code) + `ph*` table (`phRecvTime`: analytics use this; `phCustId`; `phEventCategory` 0–6) + CMDB rules: credentials privileged, schedules = freshness dial, **CMDB quality *is* detection quality** | §4. NTP is a detection-correctness issue. |
| 12 | (shifted) Custom parser XML (verbatim snippet) + "parser changes are detection changes" | §4 |
| 13 | Subpattern = filter + aggregation + group-by + window (min 120 s, verify current) · operators table: AND / FOLLOWED_BY / NOT / NOT_FOLLOWED_BY · rule types | §5 |
| 14 | U1 subpattern spec (A burst ≥10 by user+srcIpAddr, 10m; B success; A FOLLOWED_BY B) + illustrative XML (badge: "illustrative export shape, verify current") | §5 U1 |
| 15 | In: ten 4625 `svc-backup` from 203.0.113.44, FS-01, 02:10–02:13, then 4624 at 02:14 · Out: High incident · "The group-by *is* the rule" | §5 U1 |
| 16 | U2 spec: regex (verbatim), group by host+user, 5m, Critical · allowlist by signed parent + service account + host role | §5 U2 |
| 17 | U3 spec: `destIpAddr IN watch list TI-Malware-IPs`, High (Critical on CMDB-critical hosts) | §5 U3 |
| 19 | Incident fields; grouping/dedup (one incident with 400 events); severity escalates with CMDB criticality; **auto-clear endangers security incidents** | §6 |
| 20 | TI: FortiGuard IOC (verify current), CSV/STIX-TAXII → watch lists, "expiry and confidence are the whole game" (30–90 days IP/domain) · UEBA: ZoneFox lineage, agent-based, separately licensed (verify current), contributor not pager | §7–8 |
| 21 | 3 Analytics hunts (who else did the attacker touch / ransomware precursors this week / rare external destinations) | §9 |
| 22 | Built-in remediation scripts + FortiSOAR (separate) · enrichment always / containment guardrailed / approval-gated | §11 |
| 24 | 02:14 U1 (High, FS-01, CMDB: file server, criticality High, "File & Print") → 02:17 LSASS (Critical) → 02:19 U2 → 02:21 U3 to 198.51.100.77 | §12 values only |
| 25 | Containment via FortiEDR/Fabric + FortiGate block + AD disable · closure: new CMDB-aware U1 variant ("backup-service account from non-backup host = Critical on first occurrence") | §12 |
| 26 | Phases 0–4 + pitfalls (wrong severity = CMDB; EPS exhausted; rule never fires; auto-clear unseen) · tuning law: suspect CMDB → parser → group-by → threshold | §13–14 |
| 27 | Things that change (list) + migration (from SecOps / QRadar "closest model" / Wazuh) · "What never translates: thresholds" | §15 |
| 28→27 | Q: Supervisor vs Worker vs Collector · Q: why CMDB matters · Q: onboard an MSSP tenant · Closing | Interview callouts |

### Deck 05: Wazuh (28, skeleton §2.0)

| # | Platform-specific content | Notes / source |
|---|---|---|
| 3 | Self-hosted (Docker/K8s/VM) or Wazuh Cloud · decoded fields, no enforced schema · XML rules with `if_sid` / `frequency` / CDB lists | At a glance. Targets **4.x (4.14 line at verification)**; no 5.x features. |
| 4 | Shines: host telemetry (FIM/SCA/vuln), testability (logtest, Docker), no licence metering in core (verify current). Hurts: counting engine, not a query language (no distinct-count, joins or absence); no native case object; scale is yours | At a glance |
| 6 | Agents → `wazuh-remoted` 1514 / `wazuh-authd` 1515 → `wazuh-analysisd` → Filebeat → Indexer → Dashboard; active response; integratord → Shuffle/TheHive | §1 mermaid |
| 7 | GPLv2 core (verify current) · costs: infrastructure, **people** (dominant on small teams), optional Cloud/support · traps: `logall_json` without ISM, "free means no owner" | §2 |
| 8 | Integration table (agent eventchannel, Linux files/auditd, syslog 514, cloud wodles, SaaS wodles, EDR coexist, email indirect, integratord out) | §3 |
| 10 | Three phases: pre-decode → decode → rule match · billing-api raw line + parent/child decoder (verbatim) | §4 |
| 11 | "Normalization is a convention you maintain": static fields (`srcip`, `user`) vs dynamic `win.*` · the logtest loop · level-0 matches can't feed `if_matched_sid` | §4 |
| 13 | Levels table (0, 3, 5, 7–9, 10, 12, 14, 15) · chaining (`if_sid`/`if_group`) · correlation (`frequency` + `timeframe` + `same_field`) · custom IDs 100000–120000 | §5 |
| 14 | U1 XML rules 100101–100103 (verbatim; split across 14a/14b if >18 lines: 14a = 100101+100102, 14b = 100103) | §5 U1. Callout: Windows needs `same_field`; `same_srcip` only works on static fields. |
| 15 | In: fixture `tests/wazuh/u1-windows-brute-force.log` · Out: failures 1–9 → 100101 (L5); 10th → 100102 (L10); success → 100103 (L14) · SSH variant one-liner | §5 U1. Validation: XML well-formedness validated in-repo + logtest fixtures. |
| 16 | U2 rule 100201 (verbatim) on `if_sid 61603` (Sysmon EID 1) | §5 U2 |
| 17 | U3: decoder + CDB list + rules 100301/100302 (verbatim; split over 17a/17b) | §5 U3. Lists load at analysisd start: restart + must-match logtest proof. |
| 19 | Alert = indexer document; no case object · route by level: 12+ pages, 10–11 same-day, 7–9 context, ≤5 telemetry · FIM modes (scheduled 12h / realtime / whodata) + SCA | §6 |
| 20 | TI: CDB lists + VT integration (mind quota) + MISP exports; feed pipeline ingest/expire/deploy/measure · UEBA: **none native in 4.x**, "never present a `<mitre>` tag count as analytics coverage" | §7–8 |
| 21 | DQL hunts H1–H3 (verbatim) | §9 |
| 22 | Active response (`<command>` + `<active-response>`) · safety rules (bind to rule IDs 100103/100201/100302, allowlist, timeouts, srcip gap, account disable = business decision) · Shuffle + TheHive + Cortex | §11 |
| 24 | 02:10 failures → 02:13 100103 (L14, 203.0.113.9, WIN-SRV01) → 02:16 pivots (4672) → 02:17 100211 LSASS (L12) → 02:19 100201 (L14) + FIM burst → 02:21 100302 (10.0.5.23 → 203.0.113.66) | §12 values only |
| 25 | Shuffle containment: 2 approved (block both IPs; disable `svc-backup` human-approved), 1 deferred (isolation +15 min for evidence) · Lesson: privileged variant at frequency 5 would have paged at 02:11 | §12 |
| 26 | Phases 0–4 table + pitfalls (flood → level-0 child; never fires → logtest phase by phase; wrong counts → `same_field`; TI unchanged → restart) | §13–14 |
| 27 | Accuracy notes (4.x / 4.14 line, `same_srcip` vs `same_source_ip`, CDB reload, SIDs drift) + migration from SecOps/QRadar/FortiSIEM | §5, §15 |
| 28 | Q: decoder vs rule · Q: correlation in Wazuh · Q: no case object — how do you investigate? · Closing | Interview callouts |

### Deck 06: The Detection Is the Idea (23)

| # | Title | Bullets | Visual | Notes / source |
|---|---|---|---|---|
| 1 | The Detection Is the Idea: One Rule, Five Dialects | | `title` | |
| 2 | Translate by intent, not syntax | For each rule write: behaviour · entities · window · threshold · exclusions, then express in the dialect | `numbered-steps` (5) | SecOps §15; packs are already in neutral form. |
| 3 | How content flows in this repo | `rules/*.md` (137 explained) → `sigma/` (20, `sigma check` clean) → dialect packs (44) → `tests/wazuh/` fixtures → `RULES_INDEX.md` stable IDs (`SOC-WIN-007`) | `flow-diagram` | README, RULES_INDEX |
| 4 | Five dialects at a glance | Sigma (YAML, vendor-neutral + correlation types) · YARA-L 2.0 · QRadar CRE + AQL · FortiSIEM subpatterns · Wazuh XML; style / correlation primitive / test tool | `table` (5×4) | Guides §5 each; sigma/README |
| 5 | Divider: U1, brute force → success (T1110.001) | | `divider` | |
| 6 | U1, the neutral spec | ≥10 failed logons, same account + source, then a success, within 10 min · Windows 4625 → 4624 · FPs: stale creds, rotated service passwords, NAT egress | `structured-card` | rules/windows.md Rule 1 |
| 7 | U1 in Sigma | Excerpt: `brute_force_failures` (`event_count`, group-by `TargetUserName`, `IpAddress`, 10m, gte 10) + final `temporal_ordered` doc | `code` (YAML) | Verbatim from `win_brute_force_logon_succeeded.yml`; base rules elided with `# … base rules failed_logon / successful_logon` |
| 8 | U1 in YARA-L | events + match + condition core | `code` | SecOps §5.6 |
| 9 | U1 in QRadar | BB + sequence rule card · AQL hunt | `structured-card` + `code` | QRadar §5 |
| 10 | U1 in FortiSIEM | A FOLLOWED_BY B spec + illustrative XML | `structured-card` + `code` | FortiSIEM §5 |
| 11 | U1 in Wazuh | 100102 + 100103 | `code` | Wazuh §5 |
| 12 | Where the correlation key lives | SecOps `$user` placeholder · QRadar "same source IP and username" test · FortiSIEM group-by `user,srcIpAddr` · Wazuh `same_field win.eventdata.*` · Sigma `group-by` · **Note: Wazuh counts 10 in 300 s, then a 600 s lookback for the success** | `table` (5 rows: dialect / key / window / gotcha) | Gotchas: join-inflated counts (`count_distinct`), coalescing, `eventType` strings, `same_srcip` on Windows |
| 13 | Divider: U2, shadow-copy deletion (T1490) | | `divider` | |
| 14 | Where the command line lives | SecOps `target.process.command_line` (noun-role trap) · QRadar custom property `ProcessCommandLine` (optimized) · FortiSIEM command-line attribute (4688 needs auditing) · Wazuh `win.eventdata.commandLine` via 61603 | `table` | Each guide's U2 |
| 15 | Which variants each pack catches | Pattern × dialect matrix (see note) | `matrix` (✓ / — cells) | **Build the matrix exactly as in §6 note "U2 coverage matrix"**. Differences are real; present them as a contribution opportunity, not as a ranking. |
| 16 | Allowlist by identity, not by string | SecOps `%soc_backup_agent_paths` (parent path) · QRadar `BB:FalsePositive` guard · FortiSIEM signed parent + service acct + host role · Wazuh level-0 child | `card-grid` (4) | |
| 17 | Divider: U3, TI indicator match (T1071 family) | | `divider` | |
| 18 | Four ways to hold an indicator | SecOps entity-graph join (**domain**) · QRadar reference set + TTL · FortiSIEM watch list (FortiGuard IOC / STIX) · Wazuh CDB `address_match_key` · Row: expiry mechanism | `table` | "TI matches are leads with expiry dates, not verdicts." |
| 19 | The testing ladder | syntax/`sigma check` → samples/logtest fixtures → historical (retrohunt / AQL / Analytics) → benign trigger → shadow → promote | `phase-chevrons` (6) | common-concepts §C |
| 20 | What "validated" means here, honestly | Sigma: `sigma check` 0/0 · YARA-L: syntax-reviewed vs YARA-L 2.0 semantics · QRadar + FortiSIEM: syntax-reviewed, **not console-tested** · Wazuh: XML well-formedness validated + logtest fixtures | `table` + `caution-badge` | Must appear. Never upgrade these labels on a slide. |
| 21 | Converting Sigma: pipelines matter | `sigma convert -t splunk -p splunk_windows …` (verbatim) · 3 checks: log source onboarded? auditing enabled? field names match? | `code` + `bullets` | sigma/README |
| 22 | Your first contribution | U2 and U3 have no Sigma version yet · planned: Linux, Email, EDR packs, remaining Entra ID · one rule per file, `sigma check` must pass | `bullets` | sigma/README §Contributing |
| 23 | Closing | | `closing` | |

### Deck 07: From Repo to Offer (20)

| # | Title | Bullets | Visual | Notes / source |
|---|---|---|---|---|
| 1 | From Repo to Offer: SOC Career & Interview Prep | | `title` | |
| 2 | Honest scope | Builds demonstrable skill; does not promise a job · "in my home lab" is a strong sentence | `quote` | README learning path; playbook ch07 |
| 3 | Tiers and what each is tested on | L1 triage · L2 incident · L3 hunt/engineer · "I'd escalate to Tier 2 with a timeline" is a *correct* L1 answer | `table` (3×3) | ch02 |
| 4 | The four rounds | HR 20–30 min · Technical 45–60 · Practical 45–90 (decides most L1 hires) · Panel 30–45 | `phase-chevrons` (4) | ch02 |
| 5 | Rewarded vs penalised | Pick 5 each (exact log source + field; verdict with confidence; scope beyond one host · vs jumping to "block the IP"; FP on one clean reputation lookup; disabling a noisy rule) | `two-col` | ch02 |
| 6 | The 2026 shift | Keyword-stuffed CVs are a red flag · AI/SOAR does first-pass enrichment · you're tested on reading raw telemetry and verifying automated summaries | `callout` | ch02 |
| 7 | Triage in 15 minutes | 0–2 validate · 2–5 scope · 5–10 correlate/enrich · 10–13 decide · 13–15 act & record | `timeline` | ch03 |
| 8 | Four verdicts | TP-malicious · TP-benign · FP · Inconclusive ("inconclusive, escalated" good; "inconclusive, closed" not) · write what would change your mind | `card-grid` (4) | ch03 |
| 9 | The Rosetta stone is an interview weapon | Translate any question into four platforms · depth on two tools beats a list of twelve | `table` (compact 5-row Rosetta) | section README + ch02 |
| 10 | Interview angles: concepts | Agent vs syslog for Windows servers? · Roll out a new detection safely? | `qa-cards` | common-concepts |
| 11 | Interview angles: SecOps + SOAR | Detection stopped after firewall upgrade? · Which SOAR actions to automate vs gate? | `qa-cards` | |
| 12 | Interview angles: QRadar | Offense vs alert? · Tune a noisy offense without disabling? | `qa-cards` | |
| 13 | Interview angles: FortiSIEM | Why CMDB matters? · TI rule fires on a CDN? | `qa-cards` | |
| 14 | Interview angles: Wazuh | Decoder vs rule? · Risks of active response? | `qa-cards` | |
| 15 | Night Shift as your interview answer | "Walk me through triaging a brute-force-success alert": confirm anomalous success → pivot user→host→process → scope IP across estate/history → contain proportionately → close with root cause + tuning ticket | `numbered-steps` (5) | SecOps §12 interview angle |
| 16 | Practise five live scenarios | Compromised account · phishing → BEC · impossible travel & the MFA trap · ransomware precursor · public storage bucket | `card-grid` (5) | ch05 |
| 17 | 30-day plan | Wk1 foundations + lab · Wk2 logs + queries · Wk3 attack, detect, investigate · Wk4 cloud, scenarios, polish · one true story per week | `phase-chevrons` (4) | ch07 |
| 18 | Your lab, for free | Wazuh quickstart 4 vCPU / 8 GB / 50 GB, up to 25 agents · Sysmon · Atomic Red Team (own lab VMs only, snapshot first) · our `tests/wazuh/` fixtures | `metric-cards` + `caution-badge` | ch07 + deck 05. Mark hardware numbers (verify current). |
| 19 | Portfolio and CV | 3 good write-ups beat 30 empty repos · your 5 queries with FPs · never publish real incident/employer data · don't claim what you didn't do | `two-col` | ch07 |
| 20 | Closing | Learning path 5 phases · both repo links · contribute | `closing` | |

---

## 3. Design system

### 3.1 Canvas & grid
- **16:9, 13.333 × 7.5 in** (`prs.slide_width = Inches(13.333)`, `slide_height = Inches(7.5)`).
- Margins 0.6 in left/right, 0.45 in top. Title band y 0.45–1.25 in. Content area y 1.45–6.75 in (5.3 in high, 12.1 in wide). Footer band y 6.95–7.3 in.
- 12-column grid (col ≈ 0.93 in, gutter 0.2 in). Two-column layouts split 6/6 or 7/5 (code 7, callout 5).

### 3.2 Palette (dark navy/slate + one accent)

| Token | Hex | Use | Approx. contrast on `bg` |
|---|---|---|---|
| `bg` | `#0B1220` | Slide background | — |
| `surface` | `#16213A` | Cards, table body rows | — |
| `surface-alt` | `#1E2C4A` | Table header, zebra rows | — |
| `border` | `#2A3A5C` | Hairlines, arrows, dividers | — |
| `text` | `#E6EDF7` | Titles, body | ~15.6:1 |
| `muted` | `#A9B6CC` | Secondary text, footer, captions | ~9:1 |
| `accent` | `#2DD4BF` (teal) | **The one accent**: key numbers, active step, highlights, title rule line | ~10:1 |
| `caution` | `#FBBF24` (amber) | **Functional only**: "verify current" / † badges and accuracy callouts. Never decorative. | ~11:1 |
| `code-bg` | `#0A0F1A` | Code block fill (border `border`) | — |
| `code-kw` | `#7DD3FC` | Code keywords / section labels (`events:`, `<rule>`, `SELECT`) | ~11:1 |
| `code-str` | `#FCA5A5` | Strings / regex | ~9.8:1 |
| `code-com` | `#8B9BB4` | Comments | ~6.6:1 |

Contrast values are hand estimates. **Muse: add a WCAG contrast assertion to the build** (relative-luminance formula; fail the build below **4.5:1** for any text/background pair actually used, including text on `surface`). Never put `muted` text on `surface-alt` below 14 pt.

### 3.3 Typography

| Role | Font | Size | Weight / colour |
|---|---|---|---|
| Slide title | Calibri | 32 pt (min 28) | Bold, `text` |
| Section divider title | Calibri | 44 pt | Bold, `text`; part label 18 pt `accent` |
| Body bullets | Calibri | 20 pt (min 18) | `text`; max 5 bullets, max ~12 words each |
| Table text | Calibri | 14–16 pt (**min 14**) | header bold on `surface-alt` |
| Metric-card number | Calibri | 40–54 pt | Bold, `accent` |
| Code | Consolas | 14 pt (**min 13**, only for verbatim blocks that can't split) | `text` + token colours |
| Footer | Calibri | 11 pt | `muted` |

- **Fonts for PDF export:** LibreOffice headless substitutes Calibri → **Carlito** (metric-compatible). Install `fonts-crosextra-carlito` before export. Consolas has no metric clone; if `fc-match Consolas` doesn't return Consolas on the export machine, switch the code font to **Liberation Mono** for the whole series (not per deck) and re-check line wrap. Fail the build if a code line wraps.
- Arial is the fallback for everything if Calibri/Carlito is unavailable.

### 3.4 Slide patterns

- **Title slide:** full `bg`; 0.12 in `accent` vertical bar at left (x 0.6 in, y 2.2–5.0 in); deck number "DECK 03" 16 pt `accent` caps; title 44 pt bold; subtitle 22 pt `muted`; bottom-left "SOC & SIEM Fundamentals · github.com/Mitigating-attack/soc-siem-fundamentals"; bottom-right "Last verified 2026-12". No footer number.
- **Section divider:** `bg`; giant part number ("02", 120 pt, `surface-alt` colour, right-aligned as a watermark); part label "PART 2" 18 pt `accent`; title 44 pt; one-line "what you'll learn" 20 pt `muted`. Footer shown.
- **Content slide:** title top-left; 2 in × 0.05 in `accent` rule under the title; content area; footer.
- **Code slide:** title + one-line purpose (18 pt `muted`); code panel (`code-bg`, 1 pt `border`, 0.2 in padding) with a 0.3 in tab strip showing the language/file label (e.g. `YARA-L 2.0 · rules/google-secops.md`); ≤18 lines at 14 pt; optional right callout (5 cols) with ≤3 annotations that point to line numbers ("L9: `$user` joins both events"). Token colouring: simple regex per dialect (keywords / strings+regex / comments). **Code text is copied from the guide at build time (§5.3), never retyped.** Elide only whole blocks, with an explicit `… (see guide §x)` line.
- **Table:** header row `surface-alt` bold; body rows alternate `surface` / `bg`; 1 pt `border` hairlines horizontal only; left-align text, right-align numbers; first column bold; ≤7 rows × ≤5 cols per slide. Split bigger tables into "(1/2)", "(2/2)". † cells get a small `caution` † glyph after the text.
- **Metric card:** `surface` rounded rectangle (corner 0.08 in); big number `accent`; label 14 pt `muted` beneath; optional source line 11 pt.
- **Flow diagram:** rounded rectangles (`surface`, 1 pt `border`), 16 pt labels, connectors 1.5 pt `border` with arrowheads (python-pptx connector + `a:tailEnd` XML); the "current" or key node gets an `accent` outline. ≤12 nodes, left→right or top→bottom, never crossing lines.
- **Timeline:** horizontal line with circular markers; time label above (16 pt bold `accent`), event below (14 pt). Max 8 markers.
- **Phase chevrons:** `chevron` autoshapes in `surface`; active phase `accent` fill with `bg` text.
- **Caution badge:** small rounded rect, 1 pt `caution` outline, text "verify current" 11 pt `caution`, placed top-right of the claim it qualifies. **caution-table** = the "Things that change" table with a `caution` left bar.
- **QA cards:** Q in 18 pt bold, answer gist ≤30 words in 16 pt; two per slide.
- **Closing slide:** see §4.6.
- **Footer (all slides except title):** left "github.com/Mitigating-attack/soc-siem-fundamentals" · centre deck short name ("03 · IBM QRadar") · right "n / N". 11 pt `muted`.

### 3.5 Accessibility
- Contrast ≥4.5:1 enforced by the build (≥7:1 for body is the design intent and the palette meets it).
- Minimum sizes: 18 pt body, 14 pt tables, 13 pt code, 11 pt footer/captions only.
- Colour is never the only signal: † glyph + "verify current" word, ✓/— in matrices (not green/red).
- Every picture-like shape group (diagrams, timelines) gets **alt text** via `cNvPr` `descr` (python-pptx: `shape._element.nvSpPr.cNvPr.set('descr', '...')`; for group shapes use `nvGrpSpPr`). Diagram alt text describes the flow in one sentence.
- Reading order: add shapes in logical reading order (title → content left→right → footer), because the screen-reader order follows the z-order.
- Every slide has a real title placeholder, even dividers, for navigation and PDF bookmarks.
- No animations or transitions (PDF parity, no motion issues).

---

## 4. Content rules

1. **Numbers come from guides only.** Every number, date, version, field name and threshold is traceable to a repo file. Notes end with `Source: <path> §<section>`. No outside statistics, market share, prices or "X% of SOCs…".
2. **Each deck uses its own guide's values.** Night Shift times, IPs, hostnames and counts differ between the four guides (see §6). Don't harmonise them on slides and don't mix them across decks.
3. **Code examples = U1–U3 per dialect**, copied verbatim from the guide sections listed in §2 (SecOps §5.6–5.8, QRadar §5, FortiSIEM §5, Wazuh §5, Sigma file for U1). Show each block's validation status on the slide (footer chip).
4. **Night Shift walkthrough slides** in every platform deck (skeleton 24–25) and story-beats-only in deck 00. Use the guide's own times, plus the closing lesson.
5. **Verify-current flags:** wherever the guide text says *(verify current)* or †, the slide shows a `caution-badge`. Don't drop the flag to save space, and don't add flags the guide doesn't have (beyond §6).
6. **Closing slide (every deck)**, four blocks:
   - **Repo:** `github.com/Mitigating-attack/soc-siem-fundamentals` + the guide path this deck came from
   - **Go deeper:** the rule pack for this deck + next deck in the series
   - **Contribute:** "Pick a `good first issue`; the 10-minute path is in CONTRIBUTING.md" (+ deck-specific idea, e.g. deck 06: "U2/U3 need Sigma versions")
   - **Interview angle:** one question from the deck to practise aloud
   - Plus sister repo: `github.com/Mitigating-attack/soc-interview-playbook`. Licence line: MIT.
7. **Tone:** describe, don't rank. No "best SIEM" language. Use the guides' "where it shines / where it hurts" framing.
8. **Defensive only:** the content is detection and response. No attack how-to beyond what the guides show (command lines appear as detection targets).
9. **Personal data:** no personal names or emails on slides or in file metadata. Set pptx core properties: `author = "SOC & SIEM Fundamentals"`, `title = <deck title>`, `subject = "SIEM Platforms"`.

---

## 5. Build order, file naming, release

### 5.1 Build order (each batch reviewed before the next)

| Batch | Decks | Why this order |
|---|---|---|
| A (pilot) | **00** | Exercises every component (tables, matrix, flow, timeline, metric cards, closing). Lock the theme here. |
| B | **01**, then **03** | Establishes the platform skeleton; 03 has the hardest accuracy slide (2b). |
| C | **04**, **05** | Skeleton reuse; 05 has the most code and is the split-slide stress test. |
| D | **02**, **06** | Own outlines; 06 depends on all four platform decks being right. |
| E | **07** | Pulls interview angles from all decks. |

Gate between batches: Claude reviews the PDF of each deck against its guide (spot-checks every number and code block). Muse fixes, then the next batch starts.

### 5.2 Files

```
presentations/
├── DESIGN.md                      ← this file
├── README.md                      ← deck index (table: #, title, audience, slides, PPTX, PDF), how to rebuild, licence
├── 00-siem-platforms-overview.pptx / .pdf
├── 01-google-secops.pptx / .pdf
├── 02-google-secops-soar.pptx / .pdf
├── 03-ibm-qradar.pptx / .pdf
├── 04-fortisiem.pptx / .pdf
├── 05-wazuh.pptx / .pdf
├── 06-detection-engineering.pptx / .pdf
├── 07-soc-career-interview-prep.pptx / .pdf
└── build/
    ├── theme.py                   ← tokens (§3), components, footer, contrast check
    ├── extract.py                 ← pulls fenced code + tables from guides by heading
    ├── decks/deck_00.py … deck_07.py   ← slide content as data + notes
    ├── build_all.py               ← builds pptx, runs checks, exports PDF
    └── requirements.txt           ← python-pptx (pinned)
```

### 5.3 Build mechanics (accuracy by construction)
- `extract.py` reads code blocks straight from the guides (match on heading text such as `### 5.6 Worked example U1`, then take the first fenced block). If a heading isn't found, the build fails. The slides then can't drift from the guides.
- **Checks in `build_all.py`:** (1) contrast assertion; (2) every slide has notes ending in `Source:`; (3) no code line wraps (chars-per-line budget at 14 pt Consolas ≈ 95 on the 12.1 in panel, ≈ 52 on a 7-col panel); (4) font sizes ≥ minimums; (5) slide count within ±2 of target; (6) the strings "151" and "181" never appear.
- PDF: `soffice --headless --convert-to pdf --outdir presentations presentations/NN-*.pptx`. Open the PDF and eyeball fonts. A notes-pages PDF is optional, not required.
- Commit both `.pptx` and `.pdf` (GitHub previews PDFs inline). Expect roughly 1–3 MB per deck. Above 10 MB, find out why (embedded fonts or images) before committing.

### 5.4 Repo + release
- Add a **"Presentations"** row/section to the root `README.md` (after "The guides"), linking `presentations/README.md`.
- Add `CHANGELOG.md` entry under Unreleased: "Presentations: 8 decks (PPTX + PDF) covering the SIEM Platforms section, detection engineering, and interview prep."
- **Release v1.2.0** (tags v1.0.0 and v1.1.0 exist): attach `soc-siem-presentations-v1.2.0.zip` (all PPTX + PDF + presentations/README.md). The release notes summarise the Unreleased section (SIEM Platforms section complete, 44 platform implementations, presentations).
- ⚠ Tagging and publishing a release is outward-facing: **get Rizwan's explicit go-ahead on the final PDFs before tagging.** Commit decks on a branch → PR → merge → tag.

---

## 6. Accuracy: slides that need care

| # | Where | Risk | Rule for the slide |
|---|---|---|---|
| 1 | **03-2b, 00-11, 03-20, 03-22** QRadar product status | Mixing up divested SaaS with retained on-prem; wrong dates | Use exactly: Palo Alto Networks completed acquisition of QRadar SaaS assets **4 Sep 2024** (IBM: 5 Sep 2024); SaaS EOL **14 Apr 2026** / **31 Aug 2026**; Cortex XSIAM as migration path; **IBM retains on-prem QRadar SIEM + QRadar SOAR**. X-Force TI and Advisor with Watson: divested, EOL 31 Aug 2026. Both EOL dates are now in the past (today is 2026-12-09), so use past tense ("reached end of life") only where the guide does (its summary says the SaaS line "ended in 2026"), and keep the "verify current" badge. |
| 2 | **Licensing slides** (01-7, 03-7, 04-7, 05-7, 00-12) | Price claims, tier contents | Mechanics only. Never a price. SecOps tiers "historically"; QRadar EPS/FPM "historically", moving toward other metrics (verify current); FortiSIEM all models (verify current); Wazuh "no licence metering in the open-source core (verify current)". |
| 3 | **Night Shift values differ by guide** | Mixing numbers across decks | SecOps: 203.0.113.9, 14 failures, 02:14/02:16/02:17/02:19, MTTD 4 / MTTC 9 min. QRadar: 203.0.113.44, `SRV-FILE01`, 02:19 LSASS / 02:23 U2 / 02:31 U3 → 198.51.100.23, 2.3 MB. FortiSIEM: 203.0.113.44, FS-01, ten failures, 02:14/02:17/02:19/02:21 → 198.51.100.77. Wazuh: 203.0.113.9, WIN-SRV01, 02:13/02:17/02:19/02:21, 10.0.5.23 → 203.0.113.66. Deck 00 shows story beats only. (A later guide PR could harmonise these. Not this task.) |
| 4 | **U3 isn't one thing** | Calling SecOps U3 an "IP match" | SecOps U3 = **domain** IOC entity-graph join (T1071.004); QRadar/FortiSIEM = IP (T1071); Wazuh = IP CDB (T1071.001). Label generically as "TI indicator match". |
| 5 | **U2 coverage matrix (06-15)** | Misstating which strings each pack catches | Build from the guide regexes exactly: **vssadmin delete shadows**: SecOps ✓ QRadar ✓ FortiSIEM ✓ Wazuh ✓ · **vssadmin resize shadowstorage**: ✓ — ✓ — · **wmic … shadowcopy delete**: ✓ ✓ ✓ ✓ (Wazuh requires `wmic shadowcopy delete` adjacent) · **Win32_ShadowCopy delete**: ✓ ✓ — ✓ · **wbadmin delete catalog/backup**: ✓ — ✓ — (Wazuh: suggested sibling) · **bcdedit recoveryenabled no**: ✓ ✓ ✓ — (Wazuh: suggested sibling) · **Delete-ShadowCopy**: — — — ✓. Notes: "differences = contribution opportunities". |
| 6 | **ATT&CK version** | Section README pins "v16/v17-era numbering"; `sigma/README.md` says Sigma tags carry **v20** renumbering (e.g. T1070.001 → T1685.005) | Don't state an ATT&CK version on any slide. Show technique IDs as each guide gives them, with a deck-00-16 note: "IDs move between ATT&CK releases; pin your version." Flag to Rizwan as a repo-consistency item. |
| 7 | **Validation status** (06-20, each code slide's footer chip) | Overclaiming testing | QRadar/FortiSIEM = "syntax-reviewed, not console-tested"; FortiSIEM XML = "illustrative export shape"; YARA-L = "syntax-reviewed"; Wazuh = "XML well-formedness validated + logtest fixtures"; Sigma = "`sigma check` 0 errors, 0 issues". |
| 8 | **Counts** | 137 vs 151 vs 107 | Decks use 137 + 44. The interview-playbook README still says "107 explained detection rules". Deck 07 uses 137, and it's flagged to Rizwan for a one-line fix in that repo. |
| 9 | **Gemini / AI features (01-27, 02-23)** | Feature claims | One hedged line + caution badge; no feature list beyond the guide's "case summarisation, natural-language search, playbook/rule drafting among announced directions". |
| 10 | **Deck 07 lab numbers** | Hardware/limits drift | Wazuh quickstart 4 vCPU / 8 GB / 50 GB ≤25 agents; Splunk Free 500 MB/day: show with a caution badge (the playbook itself flags versions as unverified). |
| 11 | **Example SLAs (02-13) and phishing timings (02-19)** | Read as benchmarks | On-slide label: "example" / "illustrative, tuned deployment" (the guide's words). |

---

## 7. Relay to Rizwan (3 lines)

1. Design is done: 8 decks (~198 slides). An overview, one deck per platform plus SOAR, a "one rule, five dialects" detection-engineering deck, and an interview-prep deck. All dark-theme 16:9 with speaker notes and PDFs, and every number and code block pulled straight from the guides.
2. Muse builds in batches (00 pilot → SecOps/QRadar → FortiSIEM/Wazuh → SOAR/Detection Eng → Interview), and I check each PDF against its guide before the next batch. The finished set ships in `presentations/` and as a v1.2.0 release zip once you approve the final PDFs.
3. Three things in the repo itself need a decision from you: the Night Shift IPs and times differ between the four guides (slides keep each guide's own values for now); the ATT&CK version pin disagrees (section README says v16/v17-era, the Sigma README says v20); and the interview-playbook README still says "107 rules" instead of 137.
