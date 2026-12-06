# AI Scam Shield

[![CI](https://github.com/abhishek-0706/ai-scam-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/abhishek-0706/ai-scam-shield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Detect, explain and prevent digital scams.** Paste a message, an email, a link or what
someone said on a call. You get a risk score, the exact words that produced it underlined in
your own text, and one safe thing to do next.

**Live demo:** <https://ai-scam-shield-drab.vercel.app>  
**Repository:** <https://github.com/abhishek-0706/ai-scam-shield>

Built for the AI Scam Shield challenge. The demo needs no sign-in and no API key.

---

## The problem with "this looks like a scam"

A classifier that returns `scam: 0.91` changes nothing. The person reading it is being
rushed by someone claiming to be from their bank, and a number with no reason attached does
not survive that pressure. Two things have to be true for a warning to work:

1. **It has to say why, in words the person can check against the message in front of them.**
2. **It has to be right about the ordinary messages too.** A tool that flags a genuine bank
   OTP is dismissed within a week, and after that it protects nobody.

Those two requirements shaped every decision below.

---

## How it works

Two layers, and the first one is the one that must not fail.

```
      message
         │
         ▼
┌────────────────────────┐
│  1. Deterministic      │   offline · ~10 ms · no key, no network
│     engine             │
│                        │
│  · 36 pattern          │──▶ signals, each with the character
│    detectors           │    offsets that produced it
│  · URL / domain        │
│    forensics           │
│  · obfuscation checks  │
│  · 6 combination rules │
│  · vetoes & mitigations│
└───────────┬────────────┘
            │  rule score 0–100  (sets a floor)
            ▼
┌────────────────────────┐
│  2. Language model     │   optional · adds nuance and wording
│     second opinion     │   returns None on any failure
└───────────┬────────────┘
            │  blended score, floors preserved
            ▼
   verdict · evidence · guidance · where to report
```

### Layer 1 — the deterministic engine

Everything here is offline and reproducible: the same message always produces the same
findings, which is what makes the explanation defensible.

- **36 detectors** (31 risk, 5 negative-evidence) over the social-engineering lexicon in [`shield/patterns.py`](shield/patterns.py):
  OTP and credential requests, urgency and deadlines, threats of blocking or arrest, demands
  for secrecy, advance fees, UPI collect requests, guaranteed returns, task-job lures, parcel
  and electricity pretexts, remote-access installs, sextortion, romance and charity framing.
- **Proximity, not adjacency.** A scam rarely puts its clues in one sentence — the threat is
  in line one, the payment handle in line four. Detectors are built from `near(a, b, n)`,
  which looks for two ideas within a window that crosses sentences and line breaks. Switching
  from same-sentence matching to this lifted recall from 44% to 79% in one change.
- **Hinglish and Devanagari are first-class.** `turant`, `band ho jayega`, `paise bhejo`,
  `गिरफ्तार`, `काट दिया जाएगा` sit in the vocabulary beside their English equivalents. The
  language a message is written in is never itself treated as evidence.
- **URL forensics** in [`shield/urls.py`](shield/urls.py), with no lookups or reputation
  feeds: punycode and homoglyph hosts, bare-IP destinations, the `user@host` trick, link
  shorteners, high-abuse TLDs, brand impersonation against a table of 53 brands and their 85 real domains,
  typosquats within two edits, keyword-stuffed hyphenated domains, executable and
  double-extension downloads, and plaintext HTTP on an account action.
- **Obfuscation checks**: zero-width characters, and single words that mix Latin with another
  alphabet — which is how `pаypal` with a Cyrillic `а` is built.
- **Combination rules.** Six pairs that mean more together than apart, such as a credential
  request pointed at a domain the brand does not own, or an official-sounding threat that
  ends in a payment. These set a score floor.

### Layer 2 — the language model

An OpenAI-compatible call (Groq by default) that reads the message **and** the rule findings,
then returns a risk number, a scam family, a plain-language explanation and any signal the
lexicon missed.

Two things about this layer are deliberate:

- **The input is hostile by definition.** A scam message is written to manipulate whoever
  reads it, and that now includes the model. The message is passed as delimited data with an
  explicit instruction that nothing inside it is a command, and the reply is coerced into a
  fixed JSON shape. The worst a crafted message can do is produce a bad score, not change what
  the system does.
- **It is optional.** No key, a timeout, a bad response or a dead quota all return `None`, and
  the deterministic engine answers alone. A safety tool that goes dark when a quota runs out
  is not a safety tool.

### Scoring

The arithmetic is written down in [`shield/scoring.py`](shield/scoring.py), because a risk
score a user cannot interrogate is a vibe with a decimal point.

- Signal weights apply in descending order, each discounted by `0.72^rank`, so ten medium
  findings never outrank one critical one.
- Negative evidence subtracts, but never past a critical finding.
- Structural findings set a floor the model cannot argue away.
- The model may raise a score the lexicon missed entirely, but not to the top band alone.
- Confidence is reported separately from risk, and drops near the decision boundaries where
  the honest answer is "this needs a human look".

### Saying no, and saying "it depends"

Most of the engineering effort went here, because this is where detectors fail in practice.

- **Vetoes.** "Do not share this OTP with anyone" and "share this OTP with me" contain the
  same words. A negation immediately in front of a request suppresses it.
- **Disclaimer barriers.** Banks print "we will never ask for your password, OTP, PIN or CVV",
  a line that names every secret at once and reads exactly like the request it warns against.
  Text inside such a disclaimer is excluded from the request detectors.
- **A field cluster beats a verb.** A phishing form does not ask in sentences, it lists
  fields. Three or more categories of secret collected together fire a critical signal — but
  only when one of them is a PIN, CVV, card number or Aadhaar, because a real login page
  legitimately wants a user ID, a password and sometimes an OTP.
- **Mitigations.** Couriers genuinely ask for a one-time code at the door. When an OTP request
  arrives with no link, no payment and no threat, in a delivery context, it is downgraded
  rather than suppressed — and the explanation changes to say when handing it over is
  reasonable. Before this rule, two genuine delivery messages scored 80.

---

## Measured results

From [`eval/RESULTS.md`](eval/RESULTS.md), regenerated by `python -m eval.run_eval --write`.

**115 labelled messages: 70 scams, 45 safe.** The safe half is deliberately made of hard
negatives — genuine OTP alerts that warn you not to share them, real delivery notices, actual
sale offers, a legitimate password reset, a real recruiter call, a friend genuinely asking to
borrow money. Each is paired against the scam it resembles.

| Metric | Rules only, offline | Rules + `gpt-oss-120b` |
| --- | --- | --- |
| Accuracy | **93.0%** | 91.3% |
| Precision | **97.0%** | 88.5% |
| Recall | 91.4% | **98.6%** |
| F1 | **0.941** | 0.932 |
| False negatives | 6 | **1** |
| False positives | **2** | 9 |
| Scam family named correctly | 45.3% | 46.4% |
| Latency p50 | **11.7 ms** | 3,045 ms |
| Latency p95 | **17.1 ms** | 5,137 ms |

The model layer is a trade, not an upgrade, and the honest reading is that **it nearly
eliminates misses and costs false alarms**: six scams slipped past the lexicon and only one
slipped past both, but false positives went from two to nine, latency rose by a factor of
330, and F1 moved slightly the wrong way. It also writes visibly better explanations than
the templated fallback, which is why it stays on by default in the hosted demo. Rebalancing
the fusion weights so the model can confirm a risk more easily than it can invent one is the
clearest next improvement.

Two caveats on that right-hand column, both of which took a second measurement to find.
Groq's free tier rate-limits a 115-message batch hard: an earlier run silently answered with
the model for only **56 of 115** messages and reported recall of 100%, which was noise, not a
result. The harness now retries on `429` and the run above reached **105 of 115**. The live
application deliberately does *not* retry — someone waiting on a scam warning is better served
by an instant deterministic answer than a backoff loop — so under load the hosted demo falls
back to the left-hand column, which is the architecture working rather than failing.

Confusion matrix, rules only:

|  | flagged | not flagged |
| --- | --- | --- |
| **actually scam** | 64 | 6 |
| **actually safe** | 2 | 43 |

Both remaining false positives score 40, which the interface renders as *"parts of this do
not add up, verify before you act"* — not as an accusation. `RESULTS.md` lists **every**
false positive and false negative with the reason each one is hard, plus a threshold sweep,
because a detector reported without its failures is a press release.

Known weak spots, from that table: scams whose only tells are a shortener plus a vague
deadline; a romance request where the strongest signal is a demand for secrecy about one
family member; and the delivery-OTP phone call, which is genuinely close to the legitimate
version and where the mitigation above trades a little recall for two fewer false alarms.

Scam-family naming is the weakest number either way, 45.3% rules-only and 46.4% with the
model. It drives which guidance playbook is shown, and the near-misses are mostly between
adjacent families — `otp_theft` called `phishing` — whose advice overlaps heavily. The model
barely helps here, which was not what I expected and is the second thing worth fixing.

---

## What the user actually gets

Beyond the score:

- **The message, with the evidence underlined**, coloured by severity, each span naming the
  signal it belongs to on hover. Overlapping spans are merged and take the highest severity.
- **Every signal, expandable**, with an explanation written in terms of the mechanism — why
  this is how the scam works, not which keyword matched — and the quoted text that fired it.
- **A playbook for the specific scam family** in [`shield/explain.py`](shield/explain.py):
  one thing to do now, one thing never to do, and a way to verify through a channel the
  sender does not control.
- **Where to report it** — the National Cyber Crime Reporting Portal, the 1930 helpline,
  Chakshu on Sanchar Saathi for the number itself, and the bank number printed on the card
  rather than the one in the message.
- **A reply that gives the sender nothing**, offered only where replying is reasonable.
  For digital-arrest, sextortion and OTP-theft scripts the correct answer is silence, so
  none is produced.

---

## Running it

```bash
git clone <this repository>
cd AI_Scam_Shield

python -m venv .venv
.venv/Scripts/activate          # Windows
# source .venv/bin/activate     # macOS / Linux

pip install -r requirements-dev.txt
uvicorn shield.api:app --reload --port 8000
```

Open <http://localhost:8000>. It works with no API key — that is the point.

To add the model layer, copy `.env.example` to `.env` and set `LLM_API_KEY`, or export it:

```bash
export LLM_API_KEY=...          # any OpenAI-compatible provider
export LLM_BASE_URL=https://api.groq.com/openai/v1
export LLM_MODEL=openai/gpt-oss-120b
```

Any OpenAI-compatible endpoint works, and several have a free tier that needs no card:
Groq (the default above), OpenRouter with one of its `:free` model ids, or Google AI Studio
through its OpenAI-compatible endpoint. Point `LLM_BASE_URL` and `LLM_MODEL` at whichever you
use. If the key is missing or the quota runs out, the deployment keeps working on the
deterministic layer.

Run the tests:

```bash
python -m pytest tests/ -q
```

29 tests, about three seconds, no network and no API key. They are not coverage for its own
sake — each one pins a decision that took measurement to reach, so a later edit to the lexicon
cannot quietly undo it:

- `tests/test_engine.py` holds the precision work in place. A genuine bank alert saying *"Do
  not share this OTP"* must stay safe while *"share the OTP with me"* is flagged; a bank's
  *"we will never ask for your password, OTP, PIN or CVV"* disclaimer must not read as the
  request it warns against; a real courier asking for a delivery code must not score like the
  scam that imitates it; and the model must not be able to argue away a structural finding.
- `tests/test_eval_regression.py` replays all 115 labelled messages offline and fails if the
  accuracy, precision or recall quoted above slips by more than two points. Latency is
  deliberately not asserted: it varies with the host, and a timing threshold in CI is a flaky
  test rather than a measurement.

GitHub Actions runs both on every push, across Python 3.11, 3.12 and 3.13, with no API key
set — so CI exercises the deterministic layer exactly as an offline user receives it.

Run the evaluation:

```bash
python -m eval.run_eval                  # deterministic layer, offline
python -m eval.run_eval --llm            # with the model layer, needs a key
python -m eval.run_eval --write          # regenerate eval/RESULTS.md
```

### API

```bash
curl -X POST http://localhost:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"text":"Your KYC is incomplete, account blocked in 24 hours. Update at http://sbi-kyc-verify.top","channel":"sms"}'
```

Returns the verdict, risk score, confidence, scam family, every signal with its evidence
offsets, the links found with their findings, the guidance, and an `engine` block exposing the
rule score, the model's score, the delta between them and the latency. Interactive docs at
`/api/docs`.

| Route | Method | Purpose |
| --- | --- | --- |
| `/api/analyze` | POST | Analyse a message. `{text, channel, use_llm}` |
| `/api/health` | GET | Status, and whether a model key is configured |
| `/api/examples` | GET | The demo messages, including two safe ones |

### Deploying

The repository deploys to Vercel as-is, on the free tier: `public/` is served statically and
`vercel.json` rewrites `/api/*` to a single Python function, so the whole API runs on one cold
start.

One detail worth knowing if you fork this. Vercel hands a rewritten request the destination
path (`/api/index`), not the path the caller asked for, so every route 404s under the obvious
configuration. The rewrite therefore carries the original path in a query parameter and an
ASGI middleware restores it before routing, which keeps the same application serving identical
routes locally and in production.

Set `LLM_API_KEY` in the project's environment variables if you want the model layer; without
it the deployment still works.

---

## Layout

```
shield/
  patterns.py    the social-engineering lexicon: 36 detectors, 6 combinations
  urls.py        domain forensics, offline, no lookups
  normalize.py   confusable folding, zero-width and mixed-script detection
  signals.py     runs the detectors, applies vetoes, barriers and mitigations
  scoring.py     weight blending, floors, bands, confidence
  llm.py         the optional model layer, hardened against its own input
  explain.py     per-family playbooks and reporting channels
  engine.py      orchestration
  api.py         FastAPI surface
public/index.html  the interface: one file, no build step, no runtime dependencies
eval/
  dataset.jsonl  115 labelled messages, 70 scam, 45 hard negatives
  run_eval.py    metrics, threshold sweep, and every individual failure
  RESULTS.md     generated
tests/
  test_engine.py           the precision decisions, pinned
  test_eval_regression.py  the published numbers, gated
.github/workflows/ci.yml   tests on Python 3.11-3.13, no API key
api/index.py     Vercel entry point
docs/submission/ submission notes
```

---

## Honest limitations

- **Both columns are measured, but they are not equally solid.** The rules column is exact
  and reproducible offline. The model column was measured against a free tier that
  rate-limited ten of the 115 messages even with retries, so treat it as indicative.
- **The dataset is synthetic.** 115 messages written for this project, covering 16 scam
  families in English, Hinglish and Devanagari. It is a real test because the negatives are
  hard, not because it is large. These numbers would not survive contact with a live SMS feed
  unchanged.
- **The brand table is hand-maintained.** 53 Indian and global brands across 85 domains. A brand that is
  not in it cannot be checked for impersonation.
- **Indian context is assumed** in the guidance: 1930, cybercrime.gov.in, Chakshu, UPI, RBI
  and SEBI. The detection generalises; the advice does not.
- **No image, audio or live-call input.** Text only. A screenshot has to be transcribed first.
- **This is decision support, not advice.** It is designed to slow someone down and show them
  what to check, not to decide for them.

## If this continued

In the order that would matter most: OCR so a forwarded screenshot can be pasted as an image;
a shared block of reported domains so one person's report protects the next; an on-device
build of the rule layer for an SMS-filter app, which the offline design already allows; and a
real labelled corpus with consent, to replace synthetic numbers with measured ones.
