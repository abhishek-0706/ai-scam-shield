"""Runs every deterministic detector over a message and returns evidence.

A signal is never just a label: it carries the exact spans of the original text
that produced it, so the interface can underline the words rather than ask the
user to take the verdict on trust.
"""

import re

from . import normalize as N
from . import urls as U
from .patterns import COMBOS, ID_DOC, OTP, PATTERNS, SECRET, SEVERITY_WEIGHT

# A phishing form does not ask in sentences. It lists fields. Counting how many
# distinct categories of secret are being collected at once catches the page
# that a verb-based detector walks straight past.
SECRET_FIELDS = {
    "password": r"\b(password|passcode|net\s*banking\s*(id|password)|login\s*credential)\b",
    "pin": r"\b(upi\s*pin|atm\s*pin|card\s*pin|m[\s-]?pin|mpin|pin\s*\(|pin\s*\*|pin\s*number)\b",
    "cvv": r"\b(cvv|cvc)\b",
    "card": r"\b(card\s*number|card\s*no|debit\s*card\s*number|credit\s*card\s*number|expiry)\b",
    "otp": r"\b(otp|one\s*time\s*password|verification\s*code)\b",
    "aadhaar": r"\b(aadhaar|aadhar|आधार)\b",
    "pan": r"\bpan\b",
    "account": r"\b(account\s*number|a/c\s*(no|number)|ifsc)\b",
}
# Banks print a standing disclaimer — "we will never ask for your password, OTP,
# PIN or CVV" — which names every secret in one line. Read naively that sentence
# looks exactly like the request it warns against, so text inside it is excluded
# from the request detectors rather than counted by them.
DISCLAIMER = re.compile(
    r"\b(we|bank|our\s*(staff|executives?|officials?)|\w+\s*bank)\b[^.\n]{0,40}"
    r"\bnever\s*(ask|request|call\s*you\s*for|seek)\b[^.\n]{0,160}", re.I)

DELIVERY_CONTEXT = re.compile(
    r"\b(courier|delivery|deliver|parcel|package|shipment|awb|rider|executive|doorstep|"
    r"out\s*for\s*delivery)\b", re.I)

MAX_EVIDENCE_PER_SIGNAL = 3
# The negation that makes a request innocent sits immediately in front of it
# ("do not share this OTP"). A wide window would let an unrelated negation
# elsewhere in the message excuse a genuine request, so the look-back is short
# and the look-ahead shorter.
VETO_BEFORE = 20
VETO_AFTER = 8


REQUEST_DETECTORS = {"ask_otp", "ask_credentials", "ask_id_documents"}


def _matches(pattern, haystack, original, safe_zones=()):
    """Matches of one pattern, minus the ones its veto suppresses.

    The veto is tested against a window that starts before the match, because
    the negation that makes a message innocent ("do not share...") sits in front
    of the words that otherwise look like a request.
    """
    spans = []
    for m in pattern["rx"].finditer(haystack):
        # A disclaimer is a barrier, not just a box: a match that merely reaches into
        # one is still reading the disclaimer's words, so overlap is enough to drop it.
        if safe_zones and any(m.start() < z1 and m.end() > z0 for z0, z1 in safe_zones):
            continue
        if pattern["veto"]:
            window = haystack[max(0, m.start() - VETO_BEFORE):m.end() + VETO_AFTER]
            if pattern["veto"].search(window):
                continue
        spans.append(_span(original, m.start(), m.end()))
        if len(spans) >= MAX_EVIDENCE_PER_SIGNAL:
            break
    return spans


def _signal(sid, label, severity, why, evidence, types=()):
    return {
        "id": sid,
        "label": label,
        "severity": severity,
        "weight": SEVERITY_WEIGHT.get(severity, 0),
        "why": why,
        "evidence": evidence,
        "types": list(types),
        "source": "rules",
    }


def _span(text, start, end, pad=0):
    start = max(0, start - pad)
    end = min(len(text), end + pad)
    return {"start": start, "end": end, "text": text[start:end]}


def detect(text):
    """Return (signals, urls) for one message."""
    signals = []
    fired = set()

    # 1. Lexical and structural patterns, matched on the original text so the
    #    offsets stay true, and again on the folded copy to catch obfuscation.
    folded = N.fold_confusables(N.strip_zero_width(text))
    same_length = len(folded) == len(text)

    zones = tuple((m.start(), m.end()) for m in DISCLAIMER.finditer(text))

    for p in PATTERNS:
        safe_zones = zones if p["id"] in REQUEST_DETECTORS else ()
        spans = _matches(p, text, text, safe_zones)
        if not spans and same_length:
            spans = _matches(p, folded, text, safe_zones)
        if spans:
            signals.append(_signal(p["id"], p["label"], p["severity"], p["why"], spans, p["types"]))
            fired.add(p["id"])

    # 2. Link forensics.
    seen_urls = []
    for start, end, raw in U.extract_urls(text):
        parsed = U.parse(raw)
        if not parsed:
            continue
        findings = U.analyse_url(parsed)
        seen_urls.append({
            "raw": raw,
            "host": parsed["host"],
            "domain": parsed["reg"],
            "start": start,
            "end": end,
            "findings": [f[0] for f in findings],
        })
        for code, severity, detail in findings:
            label = {
                "url_ip_host": "Link points at a raw IP address",
                "url_userinfo": "Link uses an @ trick to disguise the destination",
                "url_punycode": "Link uses a punycode lookalike domain",
                "url_shortener": "Destination hidden behind a link shortener",
                "url_risky_tld": "Domain uses a high-abuse extension",
                "url_brand_impersonation": "Domain impersonates a known brand",
                "url_brand_lookalike": "Domain resembles a known brand",
                "url_typosquat": "Domain is a near-miss of a real one",
                "url_subdomain_depth": "Real domain buried under subdomains",
                "url_hyphen_stuffing": "Keyword-stuffed hyphenated domain",
                "url_no_tls": "Account action requested over plain http",
                "url_executable": "Link downloads an installable file",
                "url_double_extension": "File disguised with a double extension",
                "url_gov_domain": "Link is on an official government domain",
                "url_known_domain": "Link is on the brand's real domain",
            }.get(code, code)
            signals.append(_signal(code, label, severity, detail,
                                   [_span(text, start, end)], ("phishing",)))
            fired.add(code)

    # 3. Obfuscation of the text itself.
    zw = N.zero_width_hits(text)
    if zw:
        signals.append(_signal(
            "obf_zero_width", "Hidden invisible characters", "high",
            "The text contains zero-width characters, which are invisible to you but break "
            "the keyword filters your email provider or bank uses. There is no honest reason "
            "to put them in a message.",
            [_span(text, s, e, pad=6) for s, e in zw[:MAX_EVIDENCE_PER_SIGNAL]]))
        fired.add("obf_zero_width")

    mixed = N.mixed_script_runs(text)
    if mixed:
        signals.append(_signal(
            "obf_mixed_script", "Words mixing two alphabets", "high",
            "At least one word mixes Latin letters with another alphabet. Characters that look "
            "identical to you are different characters to a computer, which is how a fake "
            "domain or brand name passes a glance.",
            [_span(text, s, e) for s, e, _w, _sc in mixed[:MAX_EVIDENCE_PER_SIGNAL]]))
        fired.add("obf_mixed_script")

    if N.shouting_ratio(text) > 0.6:
        signals.append(_signal(
            "style_shouting", "Mostly capital letters", "low",
            "Sustained capitals are an urgency device. On its own it means little, but it "
            "rarely appears in genuine account notices.",
            [_span(text, 0, min(80, len(text)))]))
        fired.add("style_shouting")

    # 4. A cluster of secrets being collected at once, however it is phrased.
    hits = []
    for name, rx in SECRET_FIELDS.items():
        for m in re.finditer(rx, text, re.I):
            if any(m.start() >= z0 and m.end() <= z1 for z0, z1 in zones):
                continue
            hits.append((name, m))
            break
    # A real login page legitimately wants a user id, a password and sometimes an
    # OTP. What it never wants is a PIN, a CVV, a full card number or an Aadhaar
    # number, so the cluster only counts when at least one of those is in it.
    never_legitimate = {"pin", "cvv", "card", "aadhaar"}
    if len(hits) >= 3 and any(name in never_legitimate for name, _m in hits):
        signals.append(_signal(
            "secret_field_cluster", "Collects several different secrets at once", "critical",
            "This asks for " + str(len(hits)) + " different secrets together (" +
            ", ".join(h[0] for h in hits) + "). No genuine process ever needs more than one "
            "of these, and no genuine process needs a PIN or CVV at all. A form that wants "
            "the whole set is built to drain the account in a single visit.",
            [_span(text, m.start(), m.end()) for _n, m in hits[:MAX_EVIDENCE_PER_SIGNAL]],
            ("phishing", "kyc")))
        fired.add("secret_field_cluster")

    # 5. Mitigation: a delivery OTP is a real thing.
    #
    # Couriers genuinely ask for a one-time code at the door, so the same words
    # appear in the most ordinary message a person gets and in the scam that
    # imitates it. What separates them is what else is in the message: a link, a
    # payment, a threat. With none of those present the request is downgraded
    # rather than suppressed, because the user still deserves to see it.
    payment_or_link = {s["id"] for s in signals} & {
        "upi_id", "upi_collect", "pin_to_receive", "advance_fee", "crypto_wallet",
        "threat_legal", "threat_block", "remote_access", "ask_credentials",
    }
    link_found = any(s["id"].startswith("url_") and s["severity"] != "safe" for s in signals)
    if ("ask_otp" in fired and not payment_or_link and not link_found
            and DELIVERY_CONTEXT.search(text)):
        for s in signals:
            if s["id"] == "ask_otp":
                s["severity"] = "high"
                s["weight"] = SEVERITY_WEIGHT["high"]
                s["demoted"] = True
                s["why"] = ("A delivery code is one of the few one-time codes a stranger may "
                            "legitimately need, and nothing else in this message asks for "
                            "money, a password or a link. Hand it over at the door only, to "
                            "someone holding your parcel, and never over a phone call.")

    # 6. Combinations worth more than their parts.
    for combo in COMBOS:
        left, right = combo["needs"]
        if fired & left and fired & right:
            hit = sorted((fired & left) | (fired & right))
            evid = []
            for s in signals:
                if s["id"] in hit and s["evidence"]:
                    evid.append(s["evidence"][0])
                if len(evid) >= 2:
                    break
            signals.append(_signal(combo["id"], combo["label"], combo["severity"],
                                   combo["why"], evid))

    return signals, seen_urls


def infer_scam_type(signals):
    """Name the scam family from the signals that fired.

    Weighted by severity, and divided by how many families a signal belongs to.
    A signal that points at exactly one family is diagnostic; one that appears in
    five is background. Without that correction the common signals — urgency, a
    link, a generic greeting — outvote the one finding that actually identifies
    the scam, and the user gets generic advice when specific advice exists.
    """
    tally = {}
    for s in signals:
        if s["severity"] == "safe":
            continue
        types = s.get("types", [])
        if not types:
            continue
        w = SEVERITY_WEIGHT.get(s["severity"], 0) / len(types)
        for t in types:
            tally[t] = tally.get(t, 0) + w
    if not tally:
        return "none", {}
    best = max(tally.items(), key=lambda kv: kv[1])
    return best[0], tally
