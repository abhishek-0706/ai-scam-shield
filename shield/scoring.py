"""Turning evidence into a number, and the number into a decision.

The arithmetic is deliberately simple and written down, because a risk score a
user cannot interrogate is just a vibe with a decimal point. Two properties
matter:

1. Diminishing returns. Ten medium signals should not outrank one critical one.
   Weights are applied in descending order, each discounted by 0.72^rank, so the
   strongest piece of evidence dominates and the rest add texture.

2. The rules set a floor. The language model can raise a score when it spots a
   scam the lexicon has never seen, and can soften a score the rules inflated,
   but it cannot talk the system out of a critical structural finding such as a
   credential request pointed at a typosquatted domain.
"""

DECAY = 0.72
BANDS = [
    (70, "dangerous", "Treat this as a scam"),
    (30, "suspicious", "Do not act on this yet"),
    (0, "likely_safe", "No scam pattern found"),
]

HARD_FLOORS = {
    "combo_credential_plus_link": 88,
    "combo_authority_plus_payment": 90,
    "combo_prize_plus_fee": 85,
    "combo_isolation_plus_threat": 88,
    "combo_remote_access_plus_pretext": 88,
    "ask_otp": 80,
    "upi_collect": 80,
    "url_typosquat": 78,
    "url_brand_impersonation": 75,
    "remote_access": 75,
    "url_double_extension": 80,
    "secret_field_cluster": 85,
}


def rules_score(signals):
    """Blend the deterministic signals into 0..100 and report the arithmetic."""
    risky = [s for s in signals if s["severity"] != "safe"]
    safe = [s for s in signals if s["severity"] == "safe"]

    risky.sort(key=lambda s: -s["weight"])
    lead = risky[0]["weight"] if risky else 0
    total = 0.0
    tail = 0.0
    contributions = []
    for rank, s in enumerate(risky):
        contrib = s["weight"] * (DECAY ** rank)
        if rank:
            # Decay alone still lets a long tail of weak signals out-total one
            # strong signal: ten mediums reach 41 while a lone critical sits at
            # 36. Cap what the tail may add at the leading weight, so quantity
            # of weak evidence can at most double the strongest single piece
            # and never overtake a more severe finding.
            contrib = min(contrib, max(0.0, lead - tail))
            tail += contrib
        total += contrib
        contributions.append({"id": s["id"], "weight": s["weight"],
                              "applied": round(contrib, 2)})

    credit = 0.0
    has_critical = any(s["severity"] == "critical" for s in risky)
    if not has_critical:
        for rank, s in enumerate(safe):
            credit += abs(s["weight"]) * (DECAY ** rank)
    total -= credit

    score = max(0.0, min(100.0, total))

    floor = 0
    for s in risky:
        if s.get("demoted"):
            continue
        floor = max(floor, HARD_FLOORS.get(s["id"], 0))
    if floor:
        score = max(score, floor)

    return round(score), {
        "contributions": contributions,
        "safe_credit": round(credit, 2),
        "floor_applied": floor or None,
        "signal_count": len(risky),
    }


def band(score):
    for threshold, key, headline in BANDS:
        if score >= threshold:
            return key, headline
    return "likely_safe", "No scam pattern found"


def fuse(rule_score, rule_detail, llm):
    """Combine the rule score with the model's independent read.

    `llm` is None when the model was unavailable, which is the normal offline
    path and must still produce a usable answer.
    """
    if not llm or llm.get("risk") is None:
        key, headline = band(rule_score)
        return {
            "score": rule_score,
            "band": key,
            "headline": headline,
            "llm_used": False,
            "llm_delta": 0,
            "confidence": confidence(rule_score, rule_detail, None),
        }

    llm_risk = max(0, min(100, int(llm["risk"])))
    blended = round(rule_score * 0.65 + llm_risk * 0.35)

    floor = rule_detail.get("floor_applied") or 0
    blended = max(blended, floor)

    # A model that sees a scam the lexicon missed is allowed to raise the score
    # well above a near-empty rule result, but not to the top band on its own.
    if rule_score < 30 and llm_risk >= 70:
        blended = max(blended, 62)

    key, headline = band(blended)
    return {
        "score": blended,
        "band": key,
        "headline": headline,
        "llm_used": True,
        "llm_risk": llm_risk,
        "llm_delta": blended - rule_score,
        "confidence": confidence(blended, rule_detail, llm_risk),
    }


def confidence(score, rule_detail, llm_risk):
    """How sure the system is, which is not the same as how risky the message is.

    Confidence rises with the amount of corroborating evidence and with
    agreement between the two layers, and falls in the middle of the range where
    the honest answer is 'this needs a human look'.
    """
    n = rule_detail.get("signal_count", 0)
    base = 0.45 + min(0.30, 0.06 * n)
    if rule_detail.get("floor_applied"):
        base += 0.12
    # Distance from the decision boundaries.
    edge = min(abs(score - 30), abs(score - 70))
    base += min(0.12, edge / 400.0)
    if llm_risk is not None:
        agreement = 1 - abs(score - llm_risk) / 100.0
        base = base * 0.8 + agreement * 0.2
    return round(max(0.3, min(0.97, base)), 2)
