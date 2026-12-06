"""Text normalisation and obfuscation detection.

Offsets reported anywhere in the engine are offsets into the ORIGINAL text the
user pasted, so the UI can highlight exactly what it was that fired. Nothing
here rewrites the text in place; the folded copy is only used for matching.
"""

import re
import unicodedata

ZERO_WIDTH = "​‌‍⁠﻿­"

# Characters from other scripts that render almost identically to ASCII. Scam
# domains and brand names use these to slip past exact-match blocklists.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "у": "y", "і": "i", "ј": "j", "һ": "h",
    "ο": "o", "α": "a", "ε": "e", "ρ": "p", "υ": "u",
    "ı": "i", "ɡ": "g", "ӏ": "l", "ẞ": "s",
    "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-",
    "⁄": "/", "∕": "/",
    "．": ".", "。": ".", "٠": ".", "۰": ".",
}

LEET = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}

_WS = re.compile(r"[ \t\r\f\v]+")


def strip_zero_width(text):
    return "".join(ch for ch in text if ch not in ZERO_WIDTH)


def fold_confusables(text):
    """Map lookalike characters to their ASCII twin. Length is preserved for the
    single-character substitutions, so offsets stay usable for most matches."""
    out = []
    for ch in text:
        if ch in CONFUSABLES:
            out.append(CONFUSABLES[ch])
        else:
            out.append(ch)
    return "".join(out)


def deleet(token):
    return "".join(LEET.get(ch, ch) for ch in token.lower())


def normalise(text):
    """A lowercase, confusable-folded, whitespace-collapsed copy for matching."""
    t = unicodedata.normalize("NFKC", text)
    t = fold_confusables(t)
    t = _WS.sub(" ", t)
    return t.lower()


def script_of(ch):
    """Coarse script bucket for a character, used for mixed-script detection."""
    if ch.isascii():
        return "latin" if ch.isalpha() else None
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    for script in ("CYRILLIC", "GREEK", "ARABIC", "HEBREW", "DEVANAGARI",
                   "BENGALI", "TAMIL", "TELUGU", "HAN", "HIRAGANA", "KATAKANA"):
        if name.startswith(script):
            return script.lower()
    if "LATIN" in name:
        return "latin"
    return None


def mixed_script_runs(text):
    """Find word-level mixtures of Latin and another alphabet.

    Devanagari sitting in its own words is ordinary Hinglish and is ignored; a
    single word that mixes scripts is the thing worth flagging, because that is
    how `pаypal` (Cyrillic a) is built.
    """
    hits = []
    for m in re.finditer(r"\S+", text):
        word = m.group(0)
        if len(word) < 4:
            continue
        scripts = {s for s in (script_of(c) for c in word) if s}
        if "latin" in scripts and len(scripts) > 1:
            other = sorted(scripts - {"latin"})
            hits.append((m.start(), m.end(), word, other[0]))
    return hits


def zero_width_hits(text):
    return [(m.start(), m.end()) for m in re.finditer("[" + ZERO_WIDTH + "]+", text)]


def shouting_ratio(text):
    letters = [c for c in text if c.isalpha() and c.isascii()]
    if len(letters) < 25:
        return 0.0
    return sum(1 for c in letters if c.isupper()) / len(letters)


def digit_runs(text):
    """Long digit sequences: account numbers, card numbers, phone numbers."""
    return [(m.start(), m.end(), m.group(0)) for m in re.finditer(r"\d[\d\s-]{8,}\d", text)]
