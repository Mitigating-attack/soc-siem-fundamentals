# Rule Pack — India-Specific Phishing Lures

> Companion pack to Part 18 (Email & Phishing). The base pack catches messages that fail authentication — spoofed senders, lookalike domains, DMARC failures. This pack catches the messages that *pass* authentication because the attacker owns the sending domain, and the lure is written for India: a KYC-update threat, a UPI collect request, an electricity-disconnect deadline, a parcel held at customs. Generic keyword lists built for US/UK phishing miss these because the vocabulary is different — "KYC", "collect request", "bijli bill", "customs fee" — and because genuine Indian bank and discom messages use some of the same words defensively ("never share OTP", "PIN is never needed to receive money"). Every rule below therefore pairs a lure pattern with a negation guard: awareness text that states the safe behaviour must not alert.

Scale of the problem, for context: the RBI's Annual Report 2024-25 recorded 13,516 digital-payment fraud cases with losses of ₹520 crore; UPI payment frauds reported to Parliament (RBI data) were 13.42 lakh incidents / ₹1,087 crore in FY2023-24 and 12.64 lakh / ₹981 crore in FY2024-25. The RBI's standing caution on KYC frauds is the ground truth behind Rule 1: banks never ask customers to update KYC through a link, an app install, or a call, and genuine KYC is done at a branch or inside the bank's own app.

A runnable reference implementation ships with this pack: `tools/india_phish_detector.py` (stdlib-only Python), with labelled test corpora in `tests/india-phishing/`. Verdicts: **MALICIOUS** when any HIGH rule fires or two rules fire together, **SUSPICIOUS** on a single medium hit, **BENIGN** otherwise; every verdict carries a numeric score (HIGH = 3, MEDIUM = 1) so a SOC can threshold it. Log sources are the same as Part 18 (secure email gateway, Microsoft 365 / Defender for Office 365, Gmail logs), plus SMS/WhatsApp gateway logs where your organisation runs customer messaging — the lure text is channel-independent.

**Trust model — benign by sender, never benign by body.** A message is downgraded only when the *sender* is verified for the brand it claims: an email From domain in the brand's official set (DMARC-aligned), or a registered DLT SMS header mapped to that brand — and the message carries no non-official URL. Body text can never switch detection off. An attacker controls the body, so a decoy official link pasted into a lure, or safety phrases copied from a real bank alert, must not suppress anything. The only body-level guards are clause-scoped linguistic ones that distinguish an instruction to the reader ("tell the OTP to our executive") from a protective imperative ("never share OTP", "share mat karna") and from third-person awareness framing ("fraudsters will ask you to share OTP — hang up"). Measured performance and its limits are documented in `tests/india-phishing/README.md`; validate against your own reported-phish and inbound traffic before enforcing, because every corpus here is synthetic.

## 1. KYC-update threat with an action link or call

- **Detects:** A message invoking KYC (or re-KYC / PAN linking) together with a threat — account blocked, frozen, suspended, expiring — and an action: a link, a "call now" number, or an app download.
- **Why it matters:** This is the highest-volume banking lure in India. The RBI has stated repeatedly that no bank updates KYC through a link in a message; genuine re-KYC happens at a branch or in the bank's verified app. A KYC threat plus a link is therefore not a grey area — the combination itself is the fraud marker.
- **Log source & key fields:** Gateway / message trace. Fields: `subject`, `body`, sender address or SMS sender ID, URLs. Logic: `kyc` present AND (threat terms: block/freeze/suspend/expire/deactivate) AND (URL present OR call/download action). Alert at HIGH.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading.
- **False positives:** Genuine periodic-KYC reminders exist, but they direct the customer to a branch or the bank's own app and carry no deadline threat and no link. Suppress when every URL in the message is the claimed bank's official domain; a real bank linking its own domain is not this lure.

## 2. UPI collect-request / PIN-to-receive-money lure

- **Detects:** A message that frames receiving money — a refund, cashback, reward, or "collect request" — as something that requires approving a request, scanning a QR code, or entering a UPI PIN.
- **Why it matters:** In UPI, entering a PIN always *sends* money; receiving never needs a PIN, a scan, or an approval. NPCI's own safety guidance states this plainly. Any message that inverts it is teaching the victim to authorise a debit while believing it is a credit — the core mechanic of collect-request fraud.
- **Log source & key fields:** Gateway / messaging logs. Fields: `body`, URLs. Logic: (collect request OR receive-money phrasing) near (PIN / approve / accept / scan), with a negation guard — "PIN is never needed to receive money" is awareness text and must not fire. Alert at HIGH.
- **MITRE ATT&CK:** T1566 — Phishing; T1204 — User Execution.
- **False positives:** Bank and NPCI awareness messages use the same vocabulary defensively. The negation guard (never / not / do not in the same sentence, including inside the matched span) and an advice-context guard (reject / unknown / report near "collect request") keep those silent. Genuine payment receipts say "received" without asking for any action.

## 3. Electricity-disconnect threat with same-day deadline

- **Detects:** A message claiming an unpaid electricity bill and threatening disconnection — tonight, today, by a stated hour — with a pay-now link, a call number, or a WhatsApp contact.
- **Why it matters:** I4C has documented this script directly: a message warns the power will be cut tonight unless the victim pays through a link or calls a number, and the call ends with a screen-sharing install. Real discoms follow a regulatory notice period measured in days; a same-night deadline delivered by message is the fraud signature.
- **Log source & key fields:** Gateway / messaging logs. Fields: `body`, sender, URLs. Logic: electricity/bill context AND disconnect threat AND pay/call action; severity HIGH when a same-day deadline (tonight/today/stated hour) is present, MEDIUM otherwise. Suppress when all URLs are the discom's official domain.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading.
- **False positives:** Genuine bills and due-date reminders link the discom's official domain and state a due date, not a same-night cutoff. Personal messages mentioning a paid bill carry no threat-plus-action pair.

## 4. Courier / customs parcel hook

- **Detects:** A parcel, shipment, or customs message with a hook — parcel held or seized, illegal items found, customs/clearance/re-delivery fee due, address incomplete — plus a payment, call, or link action.
- **Why it matters:** CERT-In lists parcel scams among its standing online-scam advisories. The seizure variant ("illegal drugs in your name") adds legal-action fear to extract a "fine"; the fee variant harvests card details on a fake payment page. India Post and the major couriers do not collect customs fees through SMS links.
- **Log source & key fields:** Gateway / messaging logs. Fields: `body`, sender, URLs. Logic: courier context (parcel/shipment/delivery/carrier names) AND hook AND action; HIGH when the hook is seizure/illegal/legal-action, MEDIUM for fee/address hooks. Suppress when all URLs are the carrier's official domain.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading.
- **False positives:** Genuine tracking and out-for-delivery messages link the carrier's official domain and ask for no payment. Carrier awareness lines ("we never collect customs fee by SMS") are handled by the official-domain suppression.

## 5. Tax-refund lure asking for bank details

- **Detects:** An income-tax refund or PAN message that asks the recipient to verify bank account details, IFSC, card, or OTP through a link, or pairs a refund claim with urgency and an action.
- **Why it matters:** The Income Tax Department's anti-phishing advisory is explicit: it never asks for PINs, passwords, or bank details by email, and refunds are credited only to pre-validated bank accounts. A refund message that needs your bank details typed into a page is harvesting them.
- **Log source & key fields:** Gateway / message trace. Fields: `subject`, `body`, URLs. Logic: tax/refund context AND action AND (bank/secret fields requested OR urgency). Suppress when all URLs are `incometax.gov.in` / `*.gov.in`.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading.
- **False positives:** Genuine e-filing mail (ITR filed, refund credited to pre-validated account) links only `incometax.gov.in` and requests nothing. The government-domain suppression covers it.

## 6. Job / task-earning lure with a fee

- **Detects:** A work-from-home, part-time, data-entry, or task-earning offer (including "like videos and earn") that asks for a registration fee or security deposit, or pushes the conversation to Telegram/WhatsApp with a guaranteed-income promise.
- **Why it matters:** CERT-In's scam advisories list job scams targeting fresh graduates: fake listings, then a fee. A legitimate employer does not charge a candidate to be hired; a fee request converts a suspicious offer into a certain fraud, which is why the fee variant is HIGH and the off-platform-contact variant is MEDIUM.
- **Log source & key fields:** Gateway / messaging logs. Fields: `subject`, `body`. Logic: job/earning context AND fee/deposit (HIGH) OR off-platform contact / guaranteed-income hook (MEDIUM). Negation guard: "we never charge a fee" in genuine HR mail must not fire.
- **MITRE ATT&CK:** T1566 — Phishing; T1204 — User Execution.
- **False positives:** Genuine recruitment mail names the company, links its careers domain, and states no fee is charged. The negation guard handles the explicit no-fee line; interview invitations without earning promises do not match the earning context.

## 7. APK / screen-share install in a verification context

- **Detects:** A message pushing an `.apk` file or asking the recipient to install a remote-access/screen-sharing app (AnyDesk, TeamViewer, QuickSupport and similar) in a bank, KYC, refund, or customer-care context.
- **Why it matters:** This is the drain step of the KYC and electricity scripts: once the screen is shared, the fraudster watches the OTP arrive and completes the transfer. No bank or discom verifies identity by remote-controlling a customer's phone.
- **Log source & key fields:** Gateway attachment/URL verdicts, messaging logs. Fields: `body`, attachment names, URLs. Logic: APK reference OR remote-access app name, with verification/support context. Alert at HIGH.
- **MITRE ATT&CK:** T1566.001 — Phishing: Spearphishing Attachment; T1219 — Remote Access Software.
- **False positives:** Legitimate IT support inside an organisation does use remote-access tools — scope this rule to external senders and customer-facing channels, and allowlist your own helpdesk's known sender IDs. Internal IT mail is a different trust boundary.

## 8. OTP / PIN / CVV solicitation

- **Detects:** A message that asks the recipient to share, tell, send, or enter an OTP, PIN, CVV, or password — in English or Hinglish ("OTP batao") — outside a warning sentence.
- **Why it matters:** Every Indian bank's standing instruction is that OTPs are never to be shared, including with bank staff. A solicitation is therefore a direct fraud attempt, and it is the final step that converts a lure into a drained account.
- **Log source & key fields:** Gateway / messaging logs. Fields: `body`. Logic: solicitation verb near OTP/PIN/CVV/password, with a sentence-level negation guard so "do not share OTP" and "never share OTP with anyone, including bank staff" stay silent. Alert at HIGH.
- **MITRE ATT&CK:** T1566 — Phishing; T1598 — Phishing for Information.
- **False positives:** Genuine OTP delivery messages contain the code and the warning in the same text. The negation guard is what separates them from solicitations; test it against your own banks' OTP templates before enforcing.

## 9. Brand claim with a non-official URL host

- **Detects:** A message naming a bank, discom, carrier, or government brand while linking a host that is not that brand's official domain — including URL shorteners and raw-IP hosts, which hide the destination.
- **Why it matters:** Lookalike and throwaway domains (`.xyz`, `.top`, `.click`) pass SPF/DKIM/DMARC for themselves, so authentication cannot help; only the mismatch between the claimed brand and the link destination gives the game away. Shorteners remove even that signal, which is why they alert on their own.
- **Log source & key fields:** Gateway URL extraction. Fields: `body`, extracted URLs, sender. Logic: brand keyword present AND any URL host outside the brand's official domain set; `.gov.in` / `.nic.in` hosts are always legitimate destinations. MEDIUM alone, decisive in combination.
- **MITRE ATT&CK:** T1583.001 — Acquire Infrastructure: Domains; T1566 — Phishing.
- **False positives:** Legitimate regional/subsidiary domains and payment-gateway redirects. Keep the official-domain map curated per brand, and treat a confirmed-legitimate redirect domain as an allowlist entry with an owner, not a silent exception.

## 10. Institution claimed, personal mobile sender

- **Detects:** A message claiming to be a bank, the RBI, the Income Tax Department, or Customs, sent from a plain 10-digit personal mobile number instead of a registered DLT sender ID or a corporate domain.
- **Why it matters:** Indian banks and government departments send bulk SMS from registered DLT header IDs (for example `VM-HDFCBK`, `AD-SBIINB`) and email from their own domains. An institutional voice arriving from a personal number is impersonation until proven otherwise.
- **Log source & key fields:** SMS gateway / message trace. Fields: `sender`, `body`. Logic: sender matches an Indian mobile pattern AND institutional claim present. MEDIUM; combine with any lure rule for a MALICIOUS verdict.
- **MITRE ATT&CK:** T1036 — Masquerading; T1566 — Phishing.
- **False positives:** Small local businesses and individual professionals legitimately message from personal numbers — they do not claim to be a bank or a government department. Scope the institutional-claim list to regulated entities.

## 11. Law-enforcement impersonation with arrest threat (digital arrest)

- **Detects:** A message claiming to be police, Cyber Crime Branch, CBI, Customs, or an inspector, asserting an FIR, arrest warrant, or contraband linked to the victim (a box booked on their Aadhaar containing drugs or fake passports), and demanding the victim stay on a video call, give a statement, pay a fine, or not inform family.
- **Why it matters:** "Digital arrest" is India's defining impersonation scam of the mid-2020s: the victim is kept on a video call for hours under a fake arrest threat until money is transferred. No Indian agency arrests anyone over a video call, conducts interrogation by WhatsApp, or asks for secrecy from family — the secrecy demand is itself the tell, because it isolates the victim from the one check that would break the spell.
- **Log source & key fields:** Messaging logs, call-detail records where available. Fields: `body`, sender. Logic: authority claim AND (arrest/FIR/warrant/contraband hook) AND control demand (video call, stay on call, statement, fine, secrecy). Alert at HIGH.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading; T1657 — Financial Theft.
- **False positives:** Genuine police communication does not arrive as an unsolicited WhatsApp video-call summons. News reports and awareness forwards describing the scam pattern can match the authority-plus-hook pair; the control demand (stay on call, do not inform family, pay) is required to fire, and awareness text that instructs reporting to 1930 should be allowlisted by sender where your gateway supports it.

## 12. SIM-swap verification pretext

- **Detects:** A message or call transcript claiming to be the mobile-network verification team, stating the SIM is flagged, outgoing calls will stop, or re-activation is needed, and asking the victim to read back the numbers from a just-received SMS.
- **Why it matters:** The read-back transfers the OTP that authorises a SIM swap or a banking session. Telecom operators never ask subscribers to read codes aloud; the "stay with me" holding pattern keeps the victim from checking with anyone else.
- **Log source & key fields:** Messaging logs, call-transcript stores. Fields: `body`, sender. Logic: SIM/network-verification claim AND (flagged/stop/re-activate hook OR code read-back). Alert at HIGH.
- **MITRE ATT&CK:** T1566 — Phishing; T1036 — Masquerading; T1621 — MFA Request Generation.
- **False positives:** Genuine operator messages direct users to apps or stores for SIM services and never request read-backs. Awareness content describing the pattern should be allowlisted by sender.

## 13. Rewards-points and card-limit lure

- **Detects:** A message claiming reward points are expiring, a card limit is pre-approved for upgrade, or a joining benefit is unclaimed, directing the victim to redeem, accept, or claim via a link or call under expiry pressure.
- **Why it matters:** Points-expiry and limit-upgrade pages harvest card numbers, CVVs, and OTPs. Genuine banks handle limit changes and points redemption inside their apps and netbanking, not through SMS links.
- **Log source & key fields:** Gateway logs. Fields: `body`, `url`, sender. Logic: points/limit/benefit lure AND expiry-or-pre-approved pressure AND action. Alert at HIGH.
- **MITRE ATT&CK:** T1566.002 — Spearphishing Link; T1036 — Masquerading; T1598.003 — Spearphishing Link.
- **False positives:** Genuine points statements from verified bank headers that direct users to the bank's app without a redemption link; sender trust (see this pack's introduction) handles these when the header is registered to the claimed bank.

## 14. Wrong-transfer refund request

- **Detects:** A message claiming money was sent to the victim's UPI ID or number by mistake and asking for it to be sent back to a VPA or number, often with an urgency story.
- **Why it matters:** The fraud pairs a fake credit alert (or no credit at all) with social pressure; the victim "returns" money that never arrived. The defence is procedural: a genuine mistaken credit is visible in the victim's own bank app, and refunds of genuine mistakes go through the bank, not a stranger's VPA.
- **Log source & key fields:** Messaging logs. Fields: `body`, sender. Logic: mistaken-transfer claim AND send-back request. Alert at HIGH with a verify-the-credit instruction in the alert text.
- **MITRE ATT&CK:** T1566 — Phishing; T1657 — Financial Theft.
- **False positives:** Genuine mistaken transfers do happen. The rule flags for verification rather than asserting fraud: check the credit in the bank app and route any return through the bank's dispute process.

## 15. Bank/card details solicited by link or callback

- **Detects:** A message asking the victim to submit, enter, or verify bank details, account numbers, or card details on a link, or to keep the card handy for a verification callback to a personal mobile number — including under co-brand headers (for example a marketplace header used to vouch for a card-desk callback).
- **Why it matters:** No genuine institution collects full card or bank details through message links or personal-number callbacks. The co-brand variant is the dangerous one: a registered header for one brand must not vouch for behaviour by another, which is why sender trust in this pack never overrides a personal-number callback or a details solicitation.
- **Log source & key fields:** Gateway logs. Fields: `body`, `url`, sender. Logic: details solicitation AND (link OR personal-number callback). Alert at HIGH; sender trust does not suppress this rule.
- **MITRE ATT&CK:** T1566.002 — Spearphishing Link; T1598.003 — Spearphishing Link; T1657 — Financial Theft.
- **False positives:** Genuine card activation and mandate flows run inside bank apps from verified headers and never name a personal callback number. Marketplace order messages that stay on the marketplace's own domain do not match the details solicitation.

## 16. E-challan payment lure

- **Detects:** A message claiming an unpaid traffic challan with court-proceedings pressure, directing payment to a non-official domain.
- **Why it matters:** E-challan scams ride real vehicle numbers scraped from public sources and convert a ₹500 fine fear into card harvesting. Genuine challans are paid at echallan.parivahan.gov.in or state transport portals.
- **Log source & key fields:** Gateway logs. Fields: `body`, `url`, sender. Logic: challan claim AND payment pressure AND link or call action; brand-domain mismatch against parivahan.gov.in fires rule 9 in parallel. Alert at HIGH.
- **MITRE ATT&CK:** T1566.002 — Spearphishing Link; T1036 — Masquerading; T1657 — Financial Theft.
- **False positives:** State transport departments send genuine challan SMS from registered headers pointing at .gov.in portals; sender trust and the official-domain set cover these. Extend the official set with your state's transport portal before enforcing.
