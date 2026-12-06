"""URL and domain forensics.

Everything here is deterministic and offline. No lookups, no reputation feeds,
no network calls: the same input always produces the same findings, which is
what makes the explanation defensible and the serverless cold start cheap.
"""

import re
from urllib.parse import urlsplit

from .normalize import deleet, fold_confusables

URL_RE = re.compile(
    r"""(?xi)
    \b(
        (?:https?://|www\.)[^\s<>"'\]\)}]+
        |
        (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}
        (?:/[^\s<>"'\]\)}]*)?
    )
    """
)

# Shorteners hide the destination, which is the entire point of using one in a
# message that asks you to log in.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "t.ly", "rebrand.ly", "bl.ink", "lnkd.in",
    "tiny.cc", "v.gd", "shrtco.de", "qrco.de", "surl.li", "clck.ru", "u.to",
    "short.gy", "linktr.ee", "tr.ee", "wa.link", "chilp.it", "soo.gd",
}

# TLDs that are cheap, bulk-registered and wildly over-represented in abuse
# feeds. A risky TLD alone is weak evidence; combined with a brand name it is not.
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work", "rest", "cfd", "icu", "buzz",
    "cam", "sbs", "quest", "monster", "live", "fit", "loan", "country", "gq",
    "cf", "ml", "tk", "ga", "bar", "lol", "uno", "wiki", "online", "site",
    "website", "space", "store", "shop", "today", "support", "help", "cyou",
}

FILE_BAIT = re.compile(r"(?i)\.(apk|exe|scr|bat|cmd|msi|jar|vbs|js|iso|img|dmg)(?:\?|$|\b)")
DOUBLE_EXT = re.compile(r"(?i)\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\.(apk|exe|scr|zip|rar|js)\b")

# Brand token -> the domains that brand actually uses. Anything else carrying
# the token in its hostname is impersonating it.
BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "yono.sbi"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfcsec.com"},
    "icici": {"icicibank.com", "icicidirect.com", "icicilombard.com"},
    "axis": {"axisbank.com", "axisbank.co.in"},
    "kotak": {"kotak.com"},
    "pnb": {"pnbindia.in", "pnbibanking.in"},
    "paytm": {"paytm.com", "paytmbank.com", "paytmmall.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"pay.google.com", "google.com"},
    "googlepay": {"pay.google.com", "google.com"},
    "bhim": {"bhimupi.org.in", "npci.org.in"},
    "npci": {"npci.org.in"},
    "upi": {"npci.org.in", "bhimupi.org.in"},
    "amazon": {"amazon.in", "amazon.com", "amazon.co.uk", "primevideo.com"},
    "flipkart": {"flipkart.com"},
    "myntra": {"myntra.com"},
    "meesho": {"meesho.com"},
    "swiggy": {"swiggy.com"},
    "zomato": {"zomato.com"},
    "irctc": {"irctc.co.in", "irctctourism.com"},
    "uidai": {"uidai.gov.in", "myaadhaar.uidai.gov.in"},
    "aadhaar": {"uidai.gov.in", "myaadhaar.uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "epfo": {"epfindia.gov.in", "unifiedportal-mem.epfindia.gov.in"},
    "cowin": {"cowin.gov.in"},
    "digilocker": {"digilocker.gov.in"},
    "trai": {"trai.gov.in"},
    "cbi": {"cbi.gov.in"},
    "rbi": {"rbi.org.in"},
    "indiapost": {"indiapost.gov.in"},
    "dhl": {"dhl.com", "dhl.co.in"},
    "fedex": {"fedex.com"},
    "bluedart": {"bluedart.com"},
    "delhivery": {"delhivery.com"},
    "netflix": {"netflix.com"},
    "jio": {"jio.com", "jiofiber.com"},
    "airtel": {"airtel.in", "airtelbank.com"},
    "vodafone": {"myvi.in", "vodafone.in"},
    "bses": {"bsesdelhi.com"},
    "tatapower": {"tatapower.com", "tatapower-ddl.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "gmail.com", "google.co.in", "accounts.google.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "linkedin": {"linkedin.com", "lnkd.in"},
    "paypal": {"paypal.com"},
    "binance": {"binance.com"},
    "wazirx": {"wazirx.com"},
    "zerodha": {"zerodha.com", "kite.zerodha.com"},
    "groww": {"groww.in"},
    "upstox": {"upstox.com"},
}

LOGIN_WORDS = re.compile(
    r"(?i)(login|signin|sign-in|secure|verify|verification|update|kyc|netbanking|"
    r"account|wallet|payment|billdesk|refund|unlock|reactivate|auth|otp|password)"
)

GOV_SUFFIXES = (".gov.in", ".nic.in", ".gov", ".ac.in", ".edu")


def levenshtein(a, b, cap=3):
    """Bounded edit distance. Returns cap+1 once it is clear the distance exceeds
    the cap, which keeps the typosquat check cheap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        best = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            cur.append(v)
            best = min(best, v)
        if best > cap:
            return cap + 1
        prev = cur
    return prev[-1]


def registrable(host):
    """Best-effort registrable domain without a public-suffix dependency.

    Two-label suffixes common in India and the UK are handled explicitly; this
    is deliberately simple and is only used for comparisons, never for trust.
    """
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two = {"co.in", "net.in", "org.in", "gov.in", "nic.in", "ac.in", "res.in",
           "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.za",
           "com.sg", "co.nz", "org.in", "firm.in", "gen.in", "ind.in"}
    if ".".join(parts[-2:]) in two:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_urls(text):
    """Yield (start, end, raw) for every URL-ish run in the original text."""
    out = []
    for m in URL_RE.finditer(text):
        raw = m.group(1).rstrip(".,;:!?)")
        if not raw:
            continue
        end = m.start(1) + len(raw)
        # A bare word with a dot that is not a plausible host, e.g. "Rs.500"
        head = raw.split("/")[0]
        if "://" not in raw and not re.search(r"\.[a-z]{2,24}$", head, re.I):
            continue
        out.append((m.start(1), end, raw))
    return out


def parse(raw):
    """Split a raw URL run into its parts, tolerating a missing scheme."""
    candidate = raw if "://" in raw else "http://" + raw
    try:
        s = urlsplit(candidate)
    except ValueError:
        return None
    host = (s.hostname or "").lower()
    if not host:
        return None
    return {
        "raw": raw,
        "scheme": s.scheme if "://" in raw else "",
        "host": host,
        "userinfo": s.username or "",
        "port": s.port,
        "path": s.path or "",
        "query": s.query or "",
        "reg": registrable(host),
    }


def _brand_hits(host):
    """Brand tokens in the hostname, after folding lookalikes and leetspeak.

    Returns {brand: exact} where `exact` means the token stood alone as its own
    dot- or hyphen-separated label (`sbi-kyc.top`) rather than merely appearing
    inside a longer word (`amazonaws.com`). The distinction matters: the first
    is impersonation, the second is often ordinary infrastructure.
    """
    folded = deleet(fold_confusables(host))
    labels = re.split(r"[.\-_]", folded)
    hits = {}
    glued = folded.replace(".", "").replace("-", "").replace("_", "")
    for brand in BRANDS:
        if brand in labels:
            hits[brand] = True
        elif len(brand) >= 5 and brand in glued:
            hits.setdefault(brand, False)
    return hits


def analyse_url(u):
    """Return a list of (code, severity, detail) findings for one parsed URL."""
    f = []
    host, reg, path = u["host"], u["reg"], u["path"]
    full = host + path + ("?" + u["query"] if u["query"] else "")

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        f.append(("url_ip_host", "high",
                  "The link points at a bare IP address instead of a domain name. "
                  "No bank, government department or retailer sends you a raw IP."))

    if u["userinfo"]:
        f.append(("url_userinfo", "high",
                  "The part before the @ sign (" + u["userinfo"] + ") is decoration, not "
                  "the destination. The browser goes to " + host + "."))

    if host.startswith("xn--") or ".xn--" in host:
        f.append(("url_punycode", "high",
                  "The hostname is punycode-encoded, which is how a domain written in "
                  "another alphabet disguises itself as a familiar brand."))

    if reg in SHORTENERS:
        f.append(("url_shortener", "medium",
                  "A link shortener (" + reg + ") hides where you actually land. "
                  "Legitimate account or payment notices link to their own domain."))

    tld = reg.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        f.append(("url_risky_tld", "medium",
                  "The domain ends in ." + tld + ", a cheap bulk-registered extension that "
                  "is heavily over-represented in phishing."))

    official_domains = {o for s in BRANDS.values() for o in s}
    is_official = reg in official_domains

    brands = _brand_hits(host)
    impersonates = False
    for brand in sorted(brands):
        official = BRANDS[brand]
        if reg in official:
            continue
        impersonates = True
        if brands[brand]:
            f.append(("url_brand_impersonation", "critical",
                      "The hostname carries the name '" + brand + "' as its own label, but "
                      "the real domain is " + sorted(official)[0] + ", not " + reg + ". The "
                      "brand name sits in the part of the address the sender chose."))
        else:
            f.append(("url_brand_lookalike", "medium",
                      "The hostname contains the string '" + brand + "' without being "
                      + sorted(official)[0] + ". It may be shared hosting rather than the "
                      "brand itself."))

    # Typosquat: one or two edits away from an official domain.
    if not is_official and len(reg) > 6:
        for o in sorted(official_domains):
            d = levenshtein(reg, o, cap=2)
            if 0 < d <= 2:
                f.append(("url_typosquat", "critical",
                          "The domain " + reg + " is " + str(d) + " character" +
                          ("" if d == 1 else "s") + " away from the real " + o + "."))
                break

    labels = host.split(".")
    if len(labels) >= 5:
        f.append(("url_subdomain_depth", "medium",
                  "The address is buried under " + str(len(labels) - 2) + " subdomains, "
                  "which pushes the real domain off the end of a phone screen."))

    core = reg.rsplit(".", 1)[0]
    if core.count("-") >= 2:
        f.append(("url_hyphen_stuffing", "medium",
                  "The domain stacks hyphenated keywords (" + reg + "), a pattern used to "
                  "make an unrelated domain read like an official service."))

    if LOGIN_WORDS.search(full) and u["scheme"] == "http":
        f.append(("url_no_tls", "high",
                  "The link asks for an account action over plain http, with no encryption."))

    if DOUBLE_EXT.search(full):
        f.append(("url_double_extension", "critical",
                  "The file uses a double extension so it looks like a document but runs "
                  "as an installer."))
    elif FILE_BAIT.search(full):
        ext = FILE_BAIT.search(full).group(1).lower()
        f.append(("url_executable", "critical",
                  "The link downloads a ." + ext + " file. Installing it hands the sender "
                  "control of the device."))

    if not impersonates:
        if any(host.endswith(s) for s in GOV_SUFFIXES):
            f.append(("url_gov_domain", "safe",
                      "The link sits on a " + reg + " address, a restricted namespace that "
                      "cannot be registered by the public."))
        elif is_official:
            f.append(("url_known_domain", "safe",
                      "The link points at " + reg + ", the domain this brand really uses."))

    return f
