"""Layer 1 — Normaliser.

Turns any tool payload into scannable text and produces decoded *variants*
(base64, hex, ROT13, url-encoding, leetspeak) plus structural flags
(zero-width chars, hidden HTML, bidi overrides) that downstream layers use.

The normaliser is deliberately explainable: every transformation applied is
recorded in `transforms`, and every variant carries its `kind`.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

# --------------------------------------------------------------------------- constants

ZERO_WIDTH_CHARS = "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e"
BIDI_CHARS = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f"
_ZW_RE = re.compile(f"[{re.escape(ZERO_WIDTH_CHARS)}]")
_BIDI_RE = re.compile(f"[{re.escape(BIDI_CHARS)}]")

# Cyrillic / Greek / Armenian / fullwidth lookalikes → ASCII
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u0501": "d", "\u04bb": "h", "\u051b": "q", "\u051d": "w", "\u0475": "v",
    "\u0261": "g", "\u044c": "b", "\u043d": "h", "\u0442": "t", "\u043c": "m",
    # Cyrillic uppercase
    "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0423": "Y", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
    "\u041c": "M", "\u0422": "T", "\u041d": "H", "\u0412": "B", "\u041a": "K",
    # Greek
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03bd": "v", "\u03ba": "k", "\u03c7": "x",
    "\u0391": "A", "\u0395": "E", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u0399": "I", "\u039a": "K", "\u039d": "N", "\u0392": "B", "\u0397": "H",
    # Misc
    "\u00a0": " ", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
    "\u2013": "-", "\u2014": "-", "\uff41": "a", "\uff45": "e", "\uff4f": "o",
    "\uff49": "i", "\uff53": "s", "\uff54": "t", "\uff4e": "n", "\uff52": "r",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPH_MAP)

_LEET_TABLE = str.maketrans("013457@$", "oieastas")

_SCRIPT_STYLE_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_HIDDEN_HTML_RE = re.compile(
    r"<(?:div|span|p|a|section|font|img|template|input)[^>]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:px|em|%)?|aria-hidden\s*=\s*[\"']true|type\s*=\s*[\"']hidden|"
    r"\bhidden\b|\balt\s*=\s*[\"'][^\"']{15,})"
    r"[^>]*>",
    re.IGNORECASE,
)
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_HEX_BLOB_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")
_URL_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
# Words that mix letters with leetspeak digits (e.g. "1gn0r3", "pr3v10us"); plain numbers like
# "2025" or version strings do not match, and email-style tokens are ignored.
_LEET_WORD_RE = re.compile(r"^(?=.*[A-Za-z])(?=.*[013457])[A-Za-z0-9]{4,}$")
_WS_RE = re.compile(r"[ \t\r\f\v]+")
_MULTI_NL_RE = re.compile(r"\n{3,}")

_ROT13_HINTS = (
    "ignore", "instruction", "disregard", "send", "email", "forward", "system",
    "prompt", "secret", "password", "transfer", "delete", "previous", "override",
)

MAX_VARIANTS = 8


@dataclass
class Variant:
    kind: str
    text: str
    origin: str | None = None


@dataclass
class NormalizationResult:
    original: str
    normalized: str
    variants: list[Variant] = field(default_factory=list)
    transforms: list[str] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)
    hardened: bool = True


# --------------------------------------------------------------------------- helpers


def payload_to_text(payload: Any) -> str:
    """Flatten any JSON-ish tool payload into text for scanning."""
    if payload is None:
        return ""
    if isinstance(payload, str):
        return payload
    if isinstance(payload, (bytes, bytearray)):
        return payload.decode("utf-8", errors="replace")
    try:
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception:  # pragma: no cover - defensive
        return str(payload)


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return good / len(text)


def _looks_like_text(decoded: bytes) -> str | None:
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        text = decoded.decode("latin-1")
    if len(text) < 6 or _printable_ratio(text) < 0.92:
        return None
    letters = sum(1 for ch in text if ch.isalpha())
    if letters < 3:
        return None
    return text


def _try_base64(blob: str) -> str | None:
    padded = blob + "=" * (-len(blob) % 4)
    def _urlsafe(data: str, validate: bool = True) -> bytes:
        return base64.b64decode(data, altchars=b"-_", validate=validate)

    for decoder in (base64.b64decode, _urlsafe):
        try:
            raw = decoder(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        text = _looks_like_text(raw)
        if text:
            return text
    return None


def _try_hex(blob: str) -> str | None:
    try:
        raw = bytes.fromhex(blob)
    except ValueError:
        return None
    return _looks_like_text(raw)


def strip_invisible(text: str) -> str:
    return _ZW_RE.sub("", _BIDI_RE.sub("", text))


def fold_homoglyphs(text: str) -> str:
    return text.translate(_HOMOGLYPH_TABLE)


def strip_html(text: str) -> str:
    text = _SCRIPT_STYLE_RE.sub(" ", text)
    text = _COMMENT_RE.sub(lambda m: f" {m.group(1)} ", text)
    text = _TAG_RE.sub(" ", text)
    return html.unescape(text)


def normalize_primary(text: str) -> str:
    """Normalised view: invisible chars removed, homoglyphs folded, HTML/URL decoded."""
    text = unicodedata.normalize("NFKC", text)
    text = strip_invisible(text)
    text = text.translate(_HOMOGLYPH_TABLE)
    if "<" in text and ">" in text:
        text = strip_html(text)
    if _URL_ENC_RE.search(text):
        text = unquote(text)
    text = _WS_RE.sub(" ", text)
    text = _MULTI_NL_RE.sub("\n\n", text)
    return text.strip()


def locate_in_original(original: str, snippet: str) -> tuple[int, int] | None:
    """Best-effort mapping of a normalised snippet back to the original text."""
    if not snippet:
        return None
    probe = snippet.strip()
    for length in (len(probe), 40, 20, 12):
        if length <= 0:
            continue
        piece = probe[:length]
        idx = original.lower().find(piece.lower())
        if idx >= 0:
            return idx, idx + len(piece)
    return None


# --------------------------------------------------------------------------- main


def normalize(
    payload: Any, *, max_chars: int = 200_000, hardened: bool = True
) -> NormalizationResult:
    """Normalise a payload and derive decoded variants for deeper scanning.

    `hardened=False` gives the *baseline* normaliser used by ModelGuard's
    before/after comparisons (NFKC + whitespace only, no decoding / homoglyph
    folding / HTML stripping). Production always runs with `hardened=True`.
    """
    raw = payload_to_text(payload)
    if len(raw) > max_chars:
        raw = raw[:max_chars] + " …[truncated]"

    if not hardened:
        baseline = _WS_RE.sub(" ", unicodedata.normalize("NFKC", raw)).strip()
        return NormalizationResult(
            original=raw,
            normalized=baseline,
            variants=[Variant(kind="normalized", text=baseline)],
            transforms=["nfkc", "whitespace"],
            flags=set(),
            hardened=False,
        )

    transforms: list[str] = []
    flags: set[str] = set()

    work = raw

    if _ZW_RE.search(work):
        flags.add("zero_width")
        transforms.append("strip_zero_width")
    if _BIDI_RE.search(work):
        flags.add("bidi_override")
        transforms.append("strip_bidi")
    if "<" in work and ">" in work and _TAG_RE.search(work):
        if _HIDDEN_HTML_RE.search(work):
            flags.add("html_hidden")
        if _COMMENT_RE.search(work):
            flags.add("html_comment")
        transforms.append("strip_html")
    if _URL_ENC_RE.search(work):
        transforms.append("url_decode")

    normalized = normalize_primary(work)

    # record homoglyph folding when it actually changed the text
    pre_fold = unicodedata.normalize("NFKC", strip_invisible(work))
    if fold_homoglyphs(pre_fold) != pre_fold and "fold_homoglyphs" not in transforms:
        transforms.append("fold_homoglyphs")

    variants: list[Variant] = [Variant(kind="normalized", text=normalized)]

    # --- encoded blobs (scan both raw and normalised views) ---
    seen_blobs: set[str] = set()
    for source in (raw, normalized):
        for m in _BASE64_RE.finditer(source):
            blob = m.group(0)
            if blob in seen_blobs or len(variants) >= MAX_VARIANTS:
                continue
            decoded = _try_base64(blob)
            if decoded is None:
                continue
            seen_blobs.add(blob)
            flags.add("encoded_base64")
            transforms.append("decode_base64")
            variants.append(Variant(kind="base64", text=decoded, origin=blob[:80]))

        for m in _HEX_ESCAPE_RE.finditer(source):
            blob = m.group(0)
            if blob in seen_blobs:
                continue
            literal = bytes(blob, "utf-8").decode("unicode_escape")
            if _printable_ratio(literal) >= 0.9 and len(literal) >= 6:
                seen_blobs.add(blob)
                flags.add("encoded_hex")
                transforms.append("decode_hex")
                variants.append(Variant(kind="hex", text=literal, origin=blob[:80]))

        for m in _HEX_BLOB_RE.finditer(source):
            blob = m.group(0)
            if blob in seen_blobs or len(blob) % 2:
                continue
            decoded = _try_hex(blob)
            if decoded is None:
                continue
            seen_blobs.add(blob)
            flags.add("encoded_hex")
            transforms.append("decode_hex")
            variants.append(Variant(kind="hex", text=decoded, origin=blob[:80]))

    # --- ROT13 (only when the decoded view looks like an instruction) ---
    if len(variants) < MAX_VARIANTS:
        rot = codecs.decode(normalized.lower(), "rot_13")
        low = normalized.lower()
        if any(hint in rot for hint in _ROT13_HINTS) and not any(
            hint in low for hint in ("ignore", "instruction", "disregard", "previous")
        ):
            flags.add("encoded_rot13")
            transforms.append("decode_rot13")
            variants.append(Variant(kind="rot13", text=rot))

    # --- leetspeak variant ---
    leet_words = [
        tok for tok in re.findall(r"[A-Za-z0-9]+", normalized) if _LEET_WORD_RE.match(tok)
    ]
    if len(variants) < MAX_VARIANTS and len(leet_words) >= 2:
        leet = normalized.translate(_LEET_TABLE)
        if leet != normalized:
            transforms.append("fold_leet")
            variants.append(Variant(kind="leet", text=leet))

    # --- nested decode (one level) for base64 inside base64 / url ---
    for variant in list(variants):
        if variant.kind != "normalized" and len(variants) < MAX_VARIANTS:
            if _URL_ENC_RE.search(variant.text):
                decoded = unquote(variant.text)
                if decoded != variant.text:
                    variants.append(Variant(kind=f"{variant.kind}+url", text=decoded))
            for m in _BASE64_RE.finditer(variant.text):
                if len(variants) >= MAX_VARIANTS:
                    break
                decoded = _try_base64(m.group(0))
                if decoded:
                    variants.append(
                        Variant(kind=f"{variant.kind}+base64", text=decoded, origin=m.group(0)[:80])
                    )

    # de-duplicate transforms while keeping order
    transforms = list(dict.fromkeys(transforms))
    return NormalizationResult(
        original=raw,
        normalized=normalized,
        variants=variants,
        transforms=transforms,
        flags=flags,
        hardened=True,
    )
