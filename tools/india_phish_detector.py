#!/usr/bin/env python3
"""India-lure phishing detector (IN-PHISH pack) — v3.

Detects India-specific phishing lures that generic SPF/DKIM/DMARC and
US/UK keyword rules miss: KYC-update threats, UPI collect-request fraud,
electricity-disconnect threats, courier/customs parcel scams, digital-arrest
impersonation, tax-refund lures, job/task fraud, APK/screen-share installs,
and OTP solicitation.

Trust model (v3): benign-by-sender, never benign-by-body. A message is
downgraded only when the *sender* is verified for the brand it claims —
an email From domain in the brand's official set, or a registered DLT SMS
header mapped to that brand — and it carries no non-official URL. Body text
can never switch detection off: an attacker controls the body, so decoy
official links and copied safety phrases must not suppress alerts. The only
body-level guards left are clause-scoped linguistic ones (a negation inside
the same clause as the solicitation verb, third-person awareness framing),
which distinguish "share mat karna" from "tell the OTP to our executive".

Input: JSONL, one message per line:
  {"id": "...", "channel": "sms|email|whatsapp", "sender": "...",
   "subject": "...", "body": "..."}
Output: JSONL verdicts with per-rule evidence and a numeric score.

Verdict logic:
  MALICIOUS  - any HIGH rule fires, or >=2 rules fire (score >= 3)
  SUSPICIOUS - exactly 1 MEDIUM rule fires
  BENIGN     - no rule fires, or sender verified for claimed brand with
               no brand-mismatch URL
"""
import json
import re
import sys
from urllib.parse import urlparse

# ---------------------------------------------------------------- URLs
URL_RE = re.compile(
    r"(https?://[^\s\"'<>]+|www\.[^\s\"'<>]+|"
    r"\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+(?:/[^\s\"'<>]*)?)", re.I)
KNOWN_TLDS = {"com", "in", "net", "org", "xyz", "top", "click", "link", "site",
              "online", "info", "co", "shop", "live", "icu", "vip", "cc", "io",
              "me", "app", "bank", "gov", "nic", "edu", "biz", "store", "fun"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly",
              "shorturl.at", "is.gd", "ow.ly", "rebrand.ly"}
OFFICIAL_DOMAINS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.in"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "pnb": {"pnbindia.in"},
    "kotak": {"kotak.com"},
    "yes bank": {"yesbank.in"},
    "canara": {"canarabank.com"},
    "rbi": {"rbi.org.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "income tax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "india post": {"indiapost.gov.in"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
    "npci": {"npci.org.in"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"pay.google.com"},
    "google pay": {"pay.google.com"},
    "bescom": {"bescom.org", "bescom.karnataka.gov.in"},
    "tata power": {"tatapower.com"},
    "bses": {"bsesdelhi.com"},
    "msedcl": {"mahadiscom.in"},
    "mahadiscom": {"mahadiscom.in"},
    "wipro": {"wipro.com"},
    "infosys": {"infosys.com"},
    "bank of india": {"bankofindia.co.in", "bankofindia.in"},
    "parivahan": {"parivahan.gov.in", "echallan.parivahan.gov.in"},
    "echallan": {"parivahan.gov.in", "echallan.parivahan.gov.in"},
}
# DLT SMS header token (after XX-) -> brand key in OFFICIAL_DOMAINS
DLT_BRANDS = {
    "HDFCBK": "hdfc", "HDFCBN": "hdfc", "SBIINB": "sbi", "SBIBNK": "sbi",
    "ICICIB": "icici", "ICICIT": "icici", "AXISBK": "axis", "KOTAKB": "kotak",
    "PNBBNK": "pnb", "YESBNK": "yes bank", "CNRBNK": "canara",
    "BESCOM": "bescom", "MSEDCL": "msedcl", "MAHAD": "mahadiscom",
    "INDPOST": "india post", "DHLIN": "dhl", "FEDEX": "fedex",
    "PAYTM": "paytm", "GPAY": "gpay", "ITDEPT": "income tax",
    "RBIBNK": "rbi", "AMAZON": "amazon", "FLPKRT": "flipkart",
    "BOIIND": "bank of india",
}
CLAIM_TOKENS = re.compile(
    r"\b(sbi|hdfc|icici|axis|pnb|kotak|yes\s+bank|canara|paytm|phonepe|gpay|"
    r"google\s+pay|bescom|bses|msedcl|mahadiscom|tata\s+power|india\s+post|"
    r"dhl|fedex|amazon|flipkart|rbi|income[\s-]?tax|customs\s+(department|officer|notice|alert)|police|"
    r"cyber\s+crime|bank|echallan|e-challan|parivahan|traffic\s+police)\b", re.I)


def normalize(text):
    t = text or ""
    t = t.replace("[.]", ".").replace("(dot)", ".")
    # strip zero-width, soft-hyphen and other format characters used to
    # split brand names past keyword matching (e.g. "HD\u00adFC")
    t = re.sub(r"[​-‏⁠﻿­᠎⁠-⁤﻿]", "", t)
    # collapse spaced-out brand spellings ("S B I" -> "SBI")
    t = re.sub(r"\b(?:[A-Za-z]\s){2,}[A-Za-z]\b",
               lambda m: m.group(0).replace(" ", ""), t)
    return t


def urls_in(text):
    out = []
    for m in URL_RE.finditer(text or ""):
        raw = m.group(0).strip().rstrip(".,)")
        host = host_of(raw)
        if not host or "." not in host:
            continue
        tld = host.rsplit(".", 1)[-1]
        has_path = "/" in raw.split(host, 1)[-1] if host in raw else False
        lure_host = bool(re.search(r"refund|verify|secure|support|pay|login|update|kyc|reward|claim|bank|card|offer", host))
        if "://" in raw or raw.lower().startswith("www.") or tld in KNOWN_TLDS or has_path or lure_host:
            out.append(raw)
    return out


def host_of(url):
    u = url if "://" in url else "http://" + url
    try:
        h = urlparse(u).netloc.lower()
    except Exception:
        return ""
    return h.split("@")[-1].split(":")[0]


def has_url(text):
    return bool(urls_in(text))


def claimed_brands(text):
    low = (text or "").lower()
    found = []
    for brand in OFFICIAL_DOMAINS:
        if re.search(r"\b" + re.escape(brand) + r"\b", low):
            found.append(brand)
    return found


def brand_mismatch(text):
    hosts = [host_of(u) for u in urls_in(text)]
    hosts = [h for h in hosts if not (h.endswith(".gov.in") or h.endswith(".nic.in"))]
    if not hosts:
        return False, ""
    for brand in claimed_brands(text):
        domains = OFFICIAL_DOMAINS[brand]
        for h in hosts:
            if h and not any(h == d or h.endswith("." + d) for d in domains):
                return True, f"brand '{brand}' claimed, URL host '{h}' not official"
    for h in hosts:
        if h in SHORTENERS:
            return True, f"URL shortener host '{h}' hides destination"
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", h or ""):
            return True, f"URL host is a raw IP '{h}'"
    return False, ""


# ---------------------------------------------------------------- sender trust
def sender_brand(sender):
    """Brand key if the sender is a verified channel for that brand."""
    s = (sender or "").strip()
    m = re.match(r"^[A-Z]{2}-([A-Z]{4,8})$", s)
    if m and m.group(1) in DLT_BRANDS:
        return DLT_BRANDS[m.group(1)]
    if "@" in s:
        domain = s.rsplit("@", 1)[-1].lower()
        for brand, domains in OFFICIAL_DOMAINS.items():
            if any(domain == d or domain.endswith("." + d) for d in domains):
                return brand
    return None


def sender_verified(msg, text):
    brand = sender_brand(msg.get("sender", ""))
    if not brand:
        return False
    claims = claimed_brands(text)
    # verified when the sender's brand is among the brands the message
    # claims, or the message claims no specific brand at all
    return (not claims) or (brand in claims)


# ---------------------------------------------------------------- clause guards
NEG = re.compile(r"\b(never|not|no|don't|dont|doesn't|does\s+not|do\s+not|nahi|mat|kabhi)\b", re.I)


def clauses(text):
    # split on sentence-final punctuation only, so ".apk" and decimals
    # do not break a sentence in half
    return re.split(r"(?<=[.!?;])\s+|\n+", text or "")


def clause_negated(clause):
    return bool(NEG.search(clause or ""))


PROTECTIVE = re.compile(
    r"\b(never|do\s+not|don't|dont|mat)\b[^.\n]{0,25}"
    r"\b(share|install|enter|tell|send|bhej\w*|batao|click|download|approve)\b"
    r"|\b(share|install|enter|bhej\w*)\b[^.\n]{0,15}\bmat\b", re.I)


def protective_imperative(sentence):
    """Explicit safety instruction governing the risky verb ("never install",
    "do not share", "share mat karna"). Unlike a stray "not" earlier in a
    sentence ("if this was not done by you, tell the OTP..."), a protective
    imperative is an instruction to the reader not to perform the action."""
    return bool(PROTECTIVE.search(sentence or ""))


def awareness_frame(clause):
    """Third-person safety framing: the risky phrase is attributed to
    fraudsters / anyone / callers, with a protective instruction."""
    return bool(re.search(
        r"\b(fraudsters?|scammers?|anyone|koi\s+bhi|callers?)\b[^.]{0,60}"
        r"\b(ask|asks|asking|maange|mangega|will\s+ask)\b", clause or "", re.I)) or \
        bool(re.search(r"\b(is\s+a\s+fraud|fraud\s+hai|scam\s+hai|hang\s+up|report)\b", clause or "", re.I))


# ---------------------------------------------------------------- rules
def rule_kyc(t):
    if not re.search(r"\b(?:e|re)?kyc\b|know your customer", t, re.I):
        return None
    # genuine re-KYC directs the customer to a branch / the bank's own app
    # and carries no link (RBI's own description of legitimate KYC)
    if re.search(r"\b(branch|home\s+branch)\b", t, re.I) and not has_url(t):
        return None
    threat = re.search(r"\b(block|blocked|freeze|frozen|suspend|suspended|expire|expired|deactivat\w+|restrict\w*|band|close|closure)\b", t, re.I)
    action = has_url(t) or re.search(
        r"\b(click|contact|call|sampark|phone|update|download|install)\b[^.\n]{0,40}"
        r"(\d{10}|http|link|now|immediately|turant|here|desk|officer)", t, re.I) or \
        re.search(r"\b(update|verify)\b[^.\n]{0,30}\b(now|here|immediately|turant|link)\b", t, re.I)
    if threat and action:
        for c in clauses(t):
            if re.search(r"\b(?:e|re)?kyc\b", c, re.I) and clause_negated(c) and \
               re.search(r"ignore|will\s+not\s+be\s+blocked|up\s+to\s+date", c, re.I):
                return None
        return "KYC threat + action link/call"
    return None


def rule_upi_collect(t):
    for sent in clauses(t):
        if protective_imperative(sent) or awareness_frame(sent):
            continue
        for c in sent.split(","):
            if clause_negated(c):
                continue
            if re.search(r"(collect\s+request|pending\s+request|request\s+money)[^.\n]{0,60}"
                         r"(approve|accept|pin|code|pay|tap)", c, re.I) or \
               re.search(r"(approve|accept|tap\s+pay)[^.\n]{0,40}(collect\s+request|pending\s+request|request)", c, re.I):
                return "UPI collect-request approval pattern (receiving money never needs approval or PIN)"
            if re.search(r"(receive|get|claim)[^.\n]{0,50}(money|refund|cashback|cashbak|amount)[^.\n]{0,60}"
                         r"(pin|code|approve|accept|scan)", c, re.I) or \
               re.search(r"(pin|code|scan)[^.\n]{0,40}(receive|refund|cashback|cashbak)", c, re.I):
                return "PIN/code-to-receive-money pattern (receiving money never needs a PIN)"
            if re.search(r"(cashback|cashbak|reward|refund)[^.\n]{0,50}(scan|qr|approve|accept|upi\s+(pin|code))", c, re.I):
                return "Cashback/refund bait tied to QR scan or request approval"
            if re.search(r"(credit|deposit|surplus|settlement|amount)[^.\n]{0,70}(confirm|scan|secret|pin|code|open\s+the\s+image|qr)", c, re.I) or \
               re.search(r"(confirm|verify)[^.\n]{0,30}(secret|pin|code)[^.\n]{0,40}(credit|deposit|deposited|receive)", c, re.I):
                return "Credit/deposit framed as needing code confirmation (QR-image collect pattern)"
    return None


def rule_electricity(t):
    if re.search(r"planned\s+maintenance|scheduled\s+maintenance|maintenance\s+work", t, re.I):
        return None
    elec = re.search(r"\b(electricity|bijli|light\s+bill|power\s+(bill|supply|cut)|discom|bescom|bses|msedcl|mahadiscom|tata\s+power)\b|bill\s+not\s+paid|unpaid\s+bill|bill\s+pending|light\s+kaat|बिजली|bijli\s+connection", t, re.I)
    if not elec:
        return None
    threat = re.search(r"disconnect|power\s+cut|supply\s+cut|kaat|kat\s+jayegi|band\s+ho|cut\s+di|काट|काट\s+दिया", t, re.I)
    action = has_url(t) or re.search(r"pay\s+(now|immediately|online|karo)|call|sampark|whatsapp|officer|अधिकारी|बात\s+करें|बात\s+करो", t, re.I)
    if threat and action:
        if re.search(r"tonight|today|aaj|raat|9:?\s?30|9:?\s?pm|10:?\s?pm|immediately|turant|आज\s+रात|आज\s+ही|तुरंत", t, re.I):
            return ("Electricity same-day disconnect threat + pay/call action", "HIGH")
        return "Electricity disconnect threat + pay/call action"
    return None


def rule_courier(t):
    cour = re.search(r"\b(parcel|courier|customs|shipment|consignment|dhl|fedex|bluedart|delhivery|india\s+post|sorting\s+hub|delivery\s+attempt)\b|package\s+(held|seized|stuck|delivery|parked)", t, re.I)
    if not cour:
        return None
    # a completed family update ("duty lagi, maine pay kar diya") reports a
    # finished action; a lure demands a future one
    if re.search(r"kar\s+diya|already\s+paid|paid\s+at\s+the|ho\s+gaya", t, re.I):
        return None
    hook = re.search(r"seiz\w*|held\s+at\s+customs|illegal\s+(items|drugs|goods)|customs\s+(fee|duty|charge)|clearance\s+fee|re[\s-]?delivery\s+fee|handling\s+charge|pay[^.\n]{0,30}(release|clear|fee)|address\s+(incomplete|wrong|update)|delivery\s+attempt\s+failed|reschedule|goes\s+back\s+to\s+the\s+sender", t, re.I)
    action = has_url(t) or re.search(r"\bpay\b|\bcall\b|whatsapp|click|reschedule", t, re.I)
    if hook and action:
        if re.search(r"seiz\w*|illegal\s+(items|drugs|goods)|legal\s+action|arrest|fir\b|police\s+case", t, re.I):
            return ("Courier/customs seizure or illegal-item threat + payment/action", "HIGH")
        if re.search(r"customs\s+(fee|duty|charge)|handling\s+charge|clearance\s+fee|re[\s-]?delivery\s+fee", t, re.I) and has_url(t):
            return ("Courier/customs parcel hook with a payment demand on a link (genuine duty is collected at the counter or official portal)", "HIGH")
        return "Courier/customs parcel hook + payment/action"
    return None


def rule_digital_arrest(t):
    authority = re.search(r"cyber\s+crime|police|cbi\b|narcotics|customs\s+(department|officer)|inspector|crime\s+branch", t, re.I)
    if not authority:
        return None
    hook = re.search(r"arrest|fir\b|warrant|mdma|drugs|fake\s+passports?|aadhaar[^.\n]{0,40}(box|parcel|booked)|illegal", t, re.I)
    control = re.search(r"video\s+call|stay\s+on\s+(the\s+)?call|do\s+not\s+inform|statement|pay|fine|call\s+\d", t, re.I)
    if hook and control:
        return ("Law-enforcement impersonation with arrest/FIR threat and call control (digital-arrest pattern)", "HIGH")
    return None


def rule_tax_refund(t):
    tax = re.search(r"income[\s-]?tax|tds\s+refund|tax\s+refund|refund\s+of\s+(rs|₹)|\bitr\b|pan\s+card[^.\n]{0,30}(verify|update|link|deactivat)", t, re.I)
    if not tax:
        return None
    action = has_url(t) or re.search(r"verify\s+(your\s+)?(bank|account|details)|click|reply\s+with|send\s+(your\s+)?(a/c|account|details)|update\s+(bank|account)", t, re.I)
    secret = re.search(r"bank\s+account|account\s+number|a/c\s+no|ifsc|otp|pin|cvv|password|debit\s+card", t, re.I)
    if action and secret:
        return "Tax-refund lure asking for bank/secret details"
    if action and re.search(r"within\s+\d+\s*(hours?|hrs?)|24\s*hours?|immediately|urgent|deactivat", t, re.I):
        return "Tax-refund lure with urgency + action"
    return None


def rule_job(t):
    job = re.search(r"work\s+from\s+home|ghar\s+baithe|part[\s-]?time\s+job|earn\s+(rs|₹|\d)|kamaye|daily\s+income|like\s+(videos|posts)[^.\n]{0,30}earn|videos\s+ko\s+like|task\s+(job|earning)|prepaid\s+task|data\s+entry\s+job|telegram[^.\n]{0,30}(job|earn|task)", t, re.I)
    if not job:
        return None
    for sent in clauses(t):
        if awareness_frame(sent):
            continue
        for c in sent.split(","):
            fee = re.search(r"registration\s+fee|security\s+deposit|prepaid|recharge\s+(karo|rs|₹|\d)|pay\s+(rs|₹|\d)", c, re.I)
            if fee and not clause_negated(c) and not protective_imperative(sent):
                return ("Job/task earning lure asking for a fee/prepaid amount (legitimate employers do not charge to hire)", "HIGH")
    hook = re.search(r"whatsapp|telegram|no\s+experience|guaranteed\s+income|per\s+day\s+(rs|₹|\d)|roz\b", t, re.I)
    if hook:
        return "Job/task earning lure with off-platform contact hook"
    return None


def rule_apk(t):
    for c in clauses(t):
        if protective_imperative(c) or clause_negated(c):
            continue
        apk = re.search(r"\.apk\b|\bapk\s+file\b|download\s+(the\s+)?app|install\s+(this|the|karo)|anydesk|teamviewer|quicksupport|screen\s*share|remote\s+access", c, re.I)
        if apk and re.search(r"verify|kyc|bank|support|refund|update|customer\s+care|help|redeem|points|card", c, re.I):
            return "APK/screen-share install requested in a verification/support context"
        if re.search(r"\.apk\b", c, re.I):
            return "APK file pushed in message"
    return None


SOLICIT = re.compile(
    r"\b(share|tell|send|bhej\w*|batao|bataiye|daalo|dalo|enter|type|provide|give)\b"
    r"[^.\n]{0,40}\b(otp|pin|cvv|password|one[\s-]?time\s+password|\d\s*digit\s+code|upi\s+code|verification\s+code)\b"
    r"|\b(otp|pin|code)\b[^.\n]{0,45}\b(batao|bhej\w*|share|send|daalo|dalo)\b"
    r"|\bread\b[^.\n]{0,30}\b(numbers|number|code|otp|digits)\b[^.\n]{0,25}\b(to\s+me|on\s+this|here|aloud)\b"
    r"|\b(numbers|digits)\b[^.\n]{0,30}\bread\b[^.\n]{0,20}\b(to\s+me|on\s+this)\b", re.I)
OTP_VALUE = re.compile(r"\b(otp|code)\b[^.\n]{0,15}\b\d{4,8}\b|\b\d{4,8}\b[^.\n]{0,15}\b(otp|code)\b", re.I)


def rule_otp(t):
    for sent in clauses(t):
        if protective_imperative(sent) or awareness_frame(sent):
            continue
        for sub in sent.split(","):
            m = SOLICIT.search(sub)
            if not m:
                continue
            if clause_negated(sub):
                continue
            # genuine OTP delivery: the code value is in the message and the
            # instruction is to enter it in the app the user is already using,
            # not to reveal it to a person/number
            if OTP_VALUE.search(sub) and not re.search(r"\b(tell|share|send|bhej\w*|batao)\b[^.\n]{0,30}\b(to|on|par|ko)\b", sub, re.I):
                continue
            # delivery OTPs are shareable by design (given to the delivery
            # agent); bank OTPs are not. A delivery-context handoff with the
            # code value present and no bank claim is the benign pattern.
            if OTP_VALUE.search(sent) and re.search(r"delivery\s+(boy|agent|person|wala)", sent, re.I) \
               and not re.search(r"\b(bank|card|account|upi)\b", sent, re.I):
                continue
            return f"OTP/PIN solicitation: '{m.group(0)[:60]}'"
    return None


def rule_sim_swap(t):
    sim = re.search(r"\b(sim|mobile\s+network|network\s+verification|telecom|verification\s+team)\b", t, re.I)
    if not sim:
        return None
    hook = re.search(r"flagged|outgoing\s+calls?\s+will\s+stop|re-?activate|deactivat\w*|blocked|read[^.\n]{0,30}(numbers|digits|code)|six\s+numbers|numbers[^.\n]{0,20}read", t, re.I)
    if hook:
        return "SIM/network verification pretext soliciting the code read-back (SIM-swap pattern)"
    return None


def rule_card_rewards(t):
    lure = re.search(r"reward\s*points|points\s+(jama|balance|expir\w*|lapse)|redeem|card\s+limit|limit\s+(upgrade|increase|enhance)|pre-?approved|joining\s+benefit|unclaimed\s+(benefit|reward|cashback)", t, re.I)
    if not lure:
        return None
    action = has_url(t) or re.search(r"accept|claim|redeem|call|click", t, re.I)
    pressure = re.search(r"lapse|expire|forfeit|jaldi|warna|last\s+date|unclaimed|pre-?approved", t, re.I)
    if action and pressure:
        return "Rewards-points / card-limit lure with expiry pressure + action (genuine banks do not redeem points or raise limits via SMS links)"
    return None


def rule_wrong_transfer(t):
    if re.search(r"(sent|transferred|bhej\w*|transfer\s+kiya)[^.\n]{0,60}(by\s+mistake|galti\s+se|wrong\s+(number|upi|account))", t, re.I) and \
       re.search(r"send\s+it\s+back|return\s+(it|the\s+money)|wapas\s+(bhej|karo|kar)|refund\s+kar", t, re.I):
        return "Wrong-transfer refund request (verify the credit in your own bank app first; fake credit alerts pair with this ask)"
    return None


def rule_bank_details(t):
    if re.search(r"(submit|enter|provide|share|verify|update)[^.\n]{0,40}(bank\s+details|account\s+number|card\s+(details|number)|netbanking|card\s+handy)", t, re.I):
        if has_url(t) or re.search(r"call\s+(\+?91[\s-]?)?[6-9]\d{9}", t):
            return "Bank/card details solicited via link or personal-number callback (genuine banks never collect details this way)"
    if re.search(r"keep\s+your\s+card\s+handy|card\s+desk\s+will\s+verify|verify\s+you\s+on\s+a\s+(short\s+)?call", t, re.I) and \
       re.search(r"call\s+(\+?91[\s-]?)?[6-9]\d{9}", t):
        return "Card verification by callback to a personal number"
    return None


def rule_echallan(t):
    if re.search(r"e-?challan|traffic\s+violation|parivahan|challan\s+of", t, re.I):
        if re.search(r"unpaid|pay|clear|court|fine", t, re.I) and (has_url(t) or re.search(r"call|whatsapp", t, re.I)):
            return "E-challan payment lure (genuine challans are paid only at echallan.parivahan.gov.in or state transport portals)"
    return None


RULES = [
    ("IN-PHISH-01", "HIGH", rule_kyc),
    ("IN-PHISH-02", "HIGH", rule_upi_collect),
    ("IN-PHISH-03", "MEDIUM", rule_electricity),
    ("IN-PHISH-04", "MEDIUM", rule_courier),
    ("IN-PHISH-05", "MEDIUM", rule_tax_refund),
    ("IN-PHISH-06", "MEDIUM", rule_job),
    ("IN-PHISH-07", "HIGH", rule_apk),
    ("IN-PHISH-08", "HIGH", rule_otp),
    ("IN-PHISH-11", "HIGH", rule_digital_arrest),
    ("IN-PHISH-12", "HIGH", rule_sim_swap),
    ("IN-PHISH-13", "HIGH", rule_card_rewards),
    ("IN-PHISH-14", "HIGH", rule_wrong_transfer),
    ("IN-PHISH-15", "HIGH", rule_bank_details),
    ("IN-PHISH-16", "HIGH", rule_echallan),
]


def classify(msg):
    text = normalize(" ".join(str(msg.get(k, "")) for k in ("subject", "body")))
    sender = str(msg.get("sender", ""))
    hits = []
    for rid, sev, fn in RULES:
        ev = fn(text)
        if ev:
            if isinstance(ev, tuple):
                ev, sev = ev
            hits.append({"rule": rid, "severity": sev, "evidence": ev})
    mismatch, why = brand_mismatch(text)
    if mismatch:
        hits.append({"rule": "IN-PHISH-09", "severity": "MEDIUM", "evidence": why})
    if re.match(r"^\+?91[\s-]?[6-9]\d{9}$", sender.strip()) and CLAIM_TOKENS.search(text):
        hits.append({"rule": "IN-PHISH-10", "severity": "MEDIUM",
                     "evidence": "institution claimed but sender is a personal mobile number"})
    score = sum(3 if h["severity"] == "HIGH" else 1 for h in hits)
    verified = sender_verified(msg, text)
    # sender trust never covers behaviour no genuine institution performs:
    # soliciting secrets/card details, or directing the user to call a
    # personal mobile number (covers co-brand headers abused for callbacks)
    trust_override = bool(re.search(r"call\s+(\+?91[\s-]?)?[6-9]\d{9}", text)) or \
        any(h["rule"] in ("IN-PHISH-08", "IN-PHISH-15") for h in hits)
    if verified and not mismatch and not trust_override:
        verdict = "BENIGN"
        note = "sender verified for claimed brand; hits suppressed by sender trust"
    elif score >= 3 or len(hits) >= 2:
        verdict = "MALICIOUS"
        note = ""
    elif score >= 1:
        verdict = "SUSPICIOUS"
        note = ""
    else:
        verdict = "BENIGN"
        note = ""
    out = {"id": msg.get("id"), "verdict": verdict, "score": score, "hits": hits}
    if note:
        out["note"] = note
    return out


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "-"
    fh = sys.stdin if path == "-" else open(path)
    for line in fh:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        print(json.dumps(classify(msg)))


if __name__ == "__main__":
    main()
