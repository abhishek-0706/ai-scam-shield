"""Tests for the behaviour that is easy to get wrong.

These are not coverage for its own sake. Each one pins a decision that took
measurement to arrive at, so that a later change to the lexicon cannot quietly
undo it: the negation handling, the disclaimer barrier, the delivery-OTP
mitigation, and the rule that the deterministic layer answers with no network.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from shield import scoring, urls                                  # noqa: E402
from shield.engine import analyse_sync                            # noqa: E402
from shield.signals import detect                                 # noqa: E402


def ids(text):
    found, _urls = detect(text)
    return {s["id"] for s in found}


def score(text, channel="sms"):
    return analyse_sync(text, channel, use_llm=False)


# --- the deterministic layer must work alone ------------------------------

def test_runs_with_no_key_and_no_network():
    r = score("Your KYC is incomplete. Account blocked in 24 hours. "
              "Confirm your net banking password at http://sbi-kyc-verify.top")
    assert r["ok"] is True
    assert r["verdict"] == "dangerous"
    assert r["engine"]["model_used"] is False
    assert r["signals"], "a verdict must always carry its evidence"


def test_empty_input_is_rejected_cleanly():
    r = score("   ")
    assert r["ok"] is False
    assert r["error"] == "empty_input"


def test_every_signal_carries_offsets_into_the_original_text():
    text = "Share the OTP 4821 with me right now to confirm your refund."
    r = score(text)
    for s in r["signals"]:
        for ev in s["evidence"]:
            assert 0 <= ev["start"] < ev["end"] <= len(text)
            assert text[ev["start"]:ev["end"]] == ev["text"]


# --- negation: the difference between a warning and a request -------------

def test_genuine_otp_alert_is_not_flagged():
    r = score("728413 is your OTP for a transaction of Rs.1,250 at AMAZON on your "
              "HDFC Bank Debit Card ending XX4417. Do not share this OTP with anyone.")
    assert r["verdict"] == "likely_safe"
    assert "ask_otp" not in {s["id"] for s in r["signals"]}


def test_actual_otp_request_is_flagged():
    assert "ask_otp" in ids("Sir please share the OTP you just received so I can "
                            "verify your account.")


def test_bank_disclaimer_does_not_count_as_a_request():
    """A bank's standing notice names every secret at once and must not fire."""
    fired = ids("You are on the secure sign in page. Customer ID. Password. "
                "Security tips: we will never ask for your password, OTP, PIN or "
                "CVV over phone, email or SMS.")
    assert "ask_credentials" not in fired
    assert "ask_otp" not in fired
    assert "secret_field_cluster" not in fired


def test_no_registration_fee_is_not_an_advance_fee():
    assert "advance_fee" not in ids("Free health camp on Sunday, walk in, "
                                    "no registration fee, bring prescriptions.")


# --- the phishing form that does not ask in sentences ---------------------

def test_secret_field_cluster_fires_on_a_harvesting_form():
    fired = ids("SECURE RE-KYC FORM. Full name as per PAN. Aadhaar number. "
                "Debit card number. Expiry MM/YY. CVV. UPI PIN for instant "
                "verification. Session expires in 04:58.")
    assert "secret_field_cluster" in fired


def test_a_real_login_page_is_not_a_cluster():
    """User id, password and an OTP are what a genuine login legitimately wants."""
    assert "secret_field_cluster" not in ids(
        "Sign in. Customer ID. Password. Enter the OTP sent to your registered mobile.")


# --- the delivery OTP, which is genuinely ambiguous -----------------------

def test_delivery_otp_with_no_link_or_payment_is_demoted():
    r = score("Your shipment AWB 778120934411 is out for delivery today. Share the "
              "delivery OTP 5521 with the executive at the doorstep only.")
    assert r["risk_score"] < 30, "a genuine courier message must not be alarming"


def test_delivery_otp_with_a_payment_demand_is_not_demoted():
    r = score("Your parcel is held at customs. Pay the clearance fee of Rs 350 to "
              "courier@ybl and share the OTP sent to your phone to release it.")
    assert r["verdict"] == "dangerous"


# --- URL forensics ---------------------------------------------------------

@pytest.mark.parametrize("host,expected", [
    ("sbi-kyc-verify.top", "url_brand_impersonation"),
    ("http://192.168.10.44/login", "url_ip_host"),
    ("http://paypal.com@evil-host.xyz/signin", "url_userinfo"),
    ("https://bit.ly/3kycUP", "url_shortener"),
])
def test_url_findings(host, expected):
    parsed = urls.parse(host)
    assert parsed is not None
    assert expected in {code for code, _sev, _detail in urls.analyse_url(parsed)}


def test_official_domain_is_recognised_as_safe():
    parsed = urls.parse("https://www.icicibank.com/personal-banking")
    codes = {code for code, _sev, _detail in urls.analyse_url(parsed)}
    assert "url_known_domain" in codes
    assert "url_brand_impersonation" not in codes


def test_government_namespace_is_recognised():
    parsed = urls.parse("https://cybercrime.gov.in/Webform/Index.aspx")
    codes = {code for code, _sev, _detail in urls.analyse_url(parsed)}
    assert "url_gov_domain" in codes


# --- scoring ---------------------------------------------------------------

def test_many_weak_signals_never_outrank_one_critical():
    weak = [{"id": "w%d" % i, "severity": "medium", "weight": 12, "evidence": []}
            for i in range(10)]
    one_critical = [{"id": "c", "severity": "critical", "weight": 36, "evidence": []}]
    weak_score, _ = scoring.rules_score(weak)
    crit_score, _ = scoring.rules_score(one_critical)
    assert crit_score >= weak_score


def test_the_model_cannot_argue_away_a_structural_finding():
    rule_score, detail = scoring.rules_score(
        [{"id": "combo_credential_plus_link", "severity": "critical", "weight": 36,
          "evidence": []}])
    fused = scoring.fuse(rule_score, detail, {"risk": 0, "scam_type": "none"})
    assert fused["score"] >= detail["floor_applied"]


def test_the_model_may_raise_a_score_the_lexicon_missed():
    rule_score, detail = scoring.rules_score([])
    fused = scoring.fuse(rule_score, detail, {"risk": 90, "scam_type": "romance"})
    assert fused["score"] >= 30, "a scam the rules never saw must still surface"


# --- guidance --------------------------------------------------------------

def test_coercion_scams_are_not_offered_a_reply():
    """For digital arrest and sextortion the correct answer is silence."""
    r = score("This is CBI. You are under digital arrest. Do not tell your family. "
              "Transfer Rs 2,00,000 to the verification account now.",
              channel="call_transcript")
    assert r["scam_type"] == "digital_arrest"
    assert r["suggested_reply"] is None


def test_dangerous_verdicts_carry_reporting_channels():
    r = score("You have won Rs 25,00,000 in the KBC lucky draw. Pay the processing "
              "fee of Rs 8,500 to claim@ybl to release your prize.")
    assert r["verdict"] == "dangerous"
    names = " ".join(c["name"] for c in r["guidance"]["report_to"])
    assert "1930" in names or "Cyber Crime" in names
    assert r["guidance"]["do"] and r["guidance"]["never"]
