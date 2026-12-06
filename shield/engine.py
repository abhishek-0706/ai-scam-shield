"""Orchestration: message in, explained verdict out."""

import asyncio
import time

from . import explain, llm, scoring, signals as S
from .patterns import SCAM_TYPE_LABELS

VERSION = "1.0.0"
MAX_INPUT = 20000


def _public_signal(s):
    return {
        "id": s["id"],
        "label": s["label"],
        "severity": s["severity"],
        "why": s["why"],
        "evidence": s["evidence"],
        "source": s.get("source", "rules"),
    }


async def analyse(text, channel="unknown", use_llm=True):
    started = time.perf_counter()
    text = (text or "")[:MAX_INPUT]

    if not text.strip():
        return {
            "ok": False,
            "error": "empty_input",
            "message": "Paste the message, email or link you want checked.",
        }

    found, urls = S.detect(text)
    rule_score, rule_detail = scoring.rules_score(found)
    rule_type, type_tally = S.infer_scam_type(found)

    model_view = await llm.review(text, channel, found) if use_llm else None
    usable = model_view if (model_view and model_view.get("risk") is not None) else None

    verdict = scoring.fuse(rule_score, rule_detail, usable)

    # The model may name the family when the lexicon could not, but the rules win
    # whenever they actually matched something.
    scam_type = rule_type
    if scam_type == "none" and usable and usable.get("scam_type"):
        scam_type = usable["scam_type"]

    public = [_public_signal(s) for s in found]
    if usable:
        for extra in usable.get("extra_signals", []):
            public.append({
                "id": "llm_extra",
                "label": extra["label"],
                "severity": "medium",
                "why": extra["why"],
                "evidence": [],
                "source": "model",
            })

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "safe": 4}
    public.sort(key=lambda s: order.get(s["severity"], 5))

    advice = explain.guidance(scam_type, verdict["band"])

    headline = ""
    if usable and usable.get("headline"):
        headline = usable["headline"]
    if not headline:
        headline = _fallback_headline(verdict["band"], scam_type, public)

    summary = ""
    if usable and usable.get("explanation"):
        summary = usable["explanation"]
    if not summary:
        summary = _fallback_summary(verdict["band"], public)

    elapsed = round((time.perf_counter() - started) * 1000)

    return {
        "ok": True,
        "verdict": verdict["band"],
        "verdict_label": verdict["headline"],
        "risk_score": verdict["score"],
        "confidence": verdict["confidence"],
        "scam_type": scam_type,
        "scam_type_label": SCAM_TYPE_LABELS.get(scam_type, "Unclassified"),
        "headline": headline,
        "summary": summary,
        "signals": public,
        "links": urls,
        "guidance": advice,
        "suggested_reply": explain.safe_reply(scam_type, verdict["band"]),
        "engine": {
            "version": VERSION,
            "rules_score": rule_score,
            "rules_detail": rule_detail,
            "type_tally": type_tally,
            "model_used": bool(usable),
            "model": (model_view or {}).get("model"),
            "model_risk": verdict.get("llm_risk"),
            "model_delta": verdict.get("llm_delta", 0),
            "model_error": (model_view or {}).get("error"),
            "latency_ms": elapsed,
        },
    }


def _fallback_headline(band, scam_type, public):
    label = SCAM_TYPE_LABELS.get(scam_type, "")
    top = next((s["label"].lower() for s in public if s["severity"] == "critical"), None)
    if band == "dangerous":
        if top:
            return "This looks like a scam: " + top + "."
        return "This matches " + (label.lower() if label else "a known scam pattern") + "."
    if band == "suspicious":
        return "Parts of this message do not hold up. Verify before you act."
    return "No scam pattern matched this message."


def _fallback_summary(band, public):
    risky = [s for s in public if s["severity"] in ("critical", "high")]
    if not risky:
        if band == "likely_safe":
            return ("Nothing in this message asks for a secret, pushes a payment, or points "
                    "at a domain that does not belong to the brand it names. That is not a "
                    "guarantee, so if it asks you to log in, open the app yourself instead.")
        return ("The weaker signals here add up to something worth checking, without any one "
                "of them being conclusive.")
    bits = [s["label"].lower() for s in risky[:3]]
    joined = bits[0] if len(bits) == 1 else ", ".join(bits[:-1]) + " and " + bits[-1]
    return ("The message combines " + joined + ". Taken together these are the working parts "
            "of a scam rather than coincidences, which is why the score is where it is.")


def analyse_sync(text, channel="unknown", use_llm=True):
    """Blocking wrapper, used by the evaluation harness and the CLI."""
    return asyncio.run(analyse(text, channel, use_llm))
