"""Measure the detector against the labelled set.

Run from the project root:

    python -m eval.run_eval              # deterministic layer only, no network
    python -m eval.run_eval --llm        # with the model layer, needs a key
    python -m eval.run_eval --write      # also write eval/RESULTS.md

A detector without a false-positive number is a press release. The safe half of
the dataset is deliberately made of messages that look alarming and are not, so
the precision figure here is the one that matters: a tool people stop trusting
is a tool that stops protecting them.
"""

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from shield.engine import analyse_sync                       # noqa: E402

DATA = ROOT / "eval" / "dataset.jsonl"
THRESHOLD = 30          # at or above this a message is surfaced to the user as risky


def load():
    rows = []
    with open(DATA, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def run(rows, use_llm, retries=4):
    """Analyse every row, retrying when the provider rate-limits.

    The live application deliberately does NOT retry: a user waiting on a scam
    warning is better served by an instant deterministic answer than by a
    backoff loop. A measurement is the opposite case — a run where the model
    silently answered for only half the dataset is not a measurement of the
    model, so here a 429 is waited out rather than absorbed.
    """
    out = []
    for row in rows:
        t0 = time.perf_counter()
        res = analyse_sync(row["text"], row.get("channel", "unknown"), use_llm=use_llm)
        if use_llm:
            delay = 5
            attempt = 0
            while (attempt < retries
                   and not res["engine"]["model_used"]
                   and "429" in str(res["engine"].get("model_error") or "")):
                print("  rate limited on " + row["id"] + ", waiting " + str(delay) + "s",
                      file=sys.stderr)
                time.sleep(delay)
                t0 = time.perf_counter()
                res = analyse_sync(row["text"], row.get("channel", "unknown"), use_llm=True)
                delay = min(delay * 2, 60)
                attempt += 1
        ms = (time.perf_counter() - t0) * 1000
        out.append({
            "id": row["id"],
            "truth": row["label"],
            "truth_type": row["scam_type"],
            "score": res["risk_score"],
            "verdict": res["verdict"],
            "pred_type": res["scam_type"],
            "signals": len(res["signals"]),
            "ms": ms,
            "model_used": res["engine"]["model_used"],
            "notes": row.get("notes", ""),
        })
    return out


def confusion(results, threshold):
    tp = fp = tn = fn = 0
    for r in results:
        flagged = r["score"] >= threshold
        scam = r["truth"] == "scam"
        if flagged and scam:
            tp += 1
        elif flagged and not scam:
            fp += 1
        elif not flagged and scam:
            fn += 1
        else:
            tn += 1
    return tp, fp, tn, fn


def prf(tp, fp, fn):
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


def report(results, use_llm):
    tp, fp, tn, fn = confusion(results, THRESHOLD)
    precision, recall, f1 = prf(tp, fp, fn)
    total = len(results)
    accuracy = (tp + tn) / total if total else 0.0

    lat = sorted(r["ms"] for r in results)
    p50 = statistics.median(lat)
    p95 = lat[int(0.95 * (len(lat) - 1))]

    scams = [r for r in results if r["truth"] == "scam"]
    typed = [r for r in scams if r["score"] >= THRESHOLD]
    type_hits = sum(1 for r in typed if r["pred_type"] == r["truth_type"])
    type_acc = type_hits / len(typed) if typed else 0.0

    lines = []
    add = lines.append
    add("# Evaluation results")
    add("")
    add("Layer under test: **" + ("rules + language model" if use_llm else
                                  "deterministic rules only, no network") + "**")
    add("")
    add("Dataset: " + str(total) + " labelled messages (" +
        str(sum(1 for r in results if r['truth'] == 'scam')) + " scam, " +
        str(sum(1 for r in results if r['truth'] == 'safe')) + " safe). "
        "The safe half is made of hard negatives: genuine OTP alerts, real delivery "
        "notices, actual sale offers and legitimate government messages, chosen because "
        "they resemble the scams they sit next to.")
    add("")
    add("A message counts as flagged at a risk score of " + str(THRESHOLD) + " or above, "
        "which is where the interface stops saying 'nothing found'.")
    add("")
    add("## Headline numbers")
    add("")
    add("| Metric | Value |")
    add("| --- | --- |")
    add("| Accuracy | " + f"{accuracy:.1%}" + " |")
    add("| Precision | " + f"{precision:.1%}" + " |")
    add("| Recall | " + f"{recall:.1%}" + " |")
    add("| F1 | " + f"{f1:.3f}" + " |")
    add("| Scam family named correctly | " + f"{type_acc:.1%}" +
        " of " + str(len(typed)) + " flagged scams |")
    add("| Latency p50 | " + f"{p50:.1f} ms" + " |")
    add("| Latency p95 | " + f"{p95:.1f} ms" + " |")
    if use_llm:
        answered = sum(1 for r in results if r["model_used"])
        add("| Messages the model actually answered for | " + str(answered) + " of " +
            str(total) + " |")
    add("")
    add("## Confusion matrix")
    add("")
    add("| | flagged | not flagged |")
    add("| --- | --- | --- |")
    add("| **actually scam** | " + str(tp) + " | " + str(fn) + " |")
    add("| **actually safe** | " + str(fp) + " | " + str(tn) + " |")
    add("")

    add("## Threshold sweep")
    add("")
    add("| threshold | precision | recall | F1 | false positives |")
    add("| --- | --- | --- | --- | --- |")
    for t in (20, 30, 35, 40, 50, 60, 70):
        a, b, _c, d = confusion(results, t)
        p, r, f = prf(a, b, d)
        add("| " + str(t) + " | " + f"{p:.1%}" + " | " + f"{r:.1%}" + " | " +
            f"{f:.3f}" + " | " + str(b) + " |")
    add("")

    misses = [r for r in results if r["truth"] == "scam" and r["score"] < THRESHOLD]
    falses = [r for r in results if r["truth"] == "safe" and r["score"] >= THRESHOLD]

    add("## Every false negative")
    add("")
    if not misses:
        add("None.")
    else:
        add("| id | type | score | why it is hard |")
        add("| --- | --- | --- | --- |")
        for r in sorted(misses, key=lambda x: x["score"]):
            add("| " + r["id"] + " | " + r["truth_type"] + " | " + str(r["score"]) +
                " | " + r["notes"].replace("|", "/") + " |")
    add("")
    add("## Every false positive")
    add("")
    if not falses:
        add("None.")
    else:
        add("| id | score | what it really is |")
        add("| --- | --- | --- |")
        for r in sorted(falses, key=lambda x: -x["score"]):
            add("| " + r["id"] + " | " + str(r["score"]) + " | " +
                r["notes"].replace("|", "/") + " |")
    add("")
    add("Generated by `python -m eval.run_eval`.")
    return "\n".join(lines), {
        "accuracy": accuracy, "precision": precision, "recall": recall, "f1": f1,
        "fp": fp, "fn": fn, "p50": p50, "p95": p95, "type_acc": type_acc,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", action="store_true", help="include the model layer")
    ap.add_argument("--write", action="store_true", help="write eval/RESULTS.md")
    args = ap.parse_args()

    rows = load()
    results = run(rows, use_llm=args.llm)
    text, summary = report(results, args.llm)
    print(text)

    if args.write:
        target = ROOT / "eval" / ("RESULTS.md" if not args.llm else "RESULTS_with_model.md")
        target.write_text(text + "\n", encoding="utf-8")
        print("\nwritten: " + str(target))


if __name__ == "__main__":
    main()
