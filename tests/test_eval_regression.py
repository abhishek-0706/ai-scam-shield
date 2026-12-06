"""A regression gate on the published numbers.

The README quotes measured accuracy, precision and recall for the deterministic
layer. Those claims are only worth making if a change that breaks them fails
loudly, so this runs the whole labelled dataset offline and holds the floors a
little below the published figures: close enough that a real regression trips
it, loose enough that it is not a trick test that only passes on one machine.

Latency is deliberately not asserted. It varies with the runner and a timing
threshold in CI is a flaky test, not a measurement.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from eval.run_eval import THRESHOLD, confusion, load, prf, run     # noqa: E402

PUBLISHED = {"accuracy": 0.930, "precision": 0.970, "recall": 0.914}
TOLERANCE = 0.02


@pytest.fixture(scope="module")
def measured():
    rows = load()
    results = run(rows, use_llm=False)
    tp, fp, tn, fn = confusion(results, THRESHOLD)
    precision, recall, f1 = prf(tp, fp, fn)
    return {
        "rows": rows,
        "results": results,
        "accuracy": (tp + tn) / len(results),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fp": fp,
        "fn": fn,
    }


def test_dataset_is_intact():
    rows = load()
    assert len(rows) == 115
    assert sum(1 for r in rows if r["label"] == "scam") == 70
    assert sum(1 for r in rows if r["label"] == "safe") == 45
    assert len({r["id"] for r in rows}) == len(rows), "duplicate ids"


@pytest.mark.parametrize("metric", ["accuracy", "precision", "recall"])
def test_published_numbers_still_hold(measured, metric):
    floor = PUBLISHED[metric] - TOLERANCE
    assert measured[metric] >= floor, (
        "%s fell to %.3f, below the published %.3f; either fix the regression "
        "or re-measure and update every document that quotes it"
        % (metric, measured[metric], PUBLISHED[metric]))


def test_precision_is_protected_over_recall(measured):
    """A tool that cries wolf on genuine messages gets dismissed and then
    protects nobody, so false positives are the costlier error here."""
    assert measured["fp"] <= 4


def test_the_whole_dataset_runs_without_a_model(measured):
    assert not any(r["model_used"] for r in measured["results"])


def test_every_flagged_message_can_show_its_evidence(measured):
    """A score with no evidence behind it is the failure mode this project
    exists to avoid."""
    for r in measured["results"]:
        if r["score"] >= THRESHOLD:
            assert r["signals"] > 0, r["id"] + " was flagged with no signals"
