"""Canonicalisation and entity helpers for the Lineage provenance engine.

The engine never sees the LLM's internal reasoning; it infers where an argument value came
from by matching canonicalised values against everything the agent has seen (the user task
and prior tool results).
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from agentshield.normaliser import fold_homoglyphs, strip_invisible

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
ACCOUNT_RE = re.compile(r"\bACC-\d{4,10}\b", re.IGNORECASE)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")

TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "mc_cid", "mc_eid", "ref", "igshid", "yclid",
}

# Very small public-suffix approximation; enough for allow-list / domain comparisons.
_MULTI_PART_TLDS = {"co.uk", "co.jp", "com.au", "com.br", "org.uk", "ac.uk", "gov.uk"}


def canon_text(value: object) -> str:
    """Normalise to a comparison key: NFKC, visible, homoglyph-folded, lower, spaced."""
    s = unicodedata.normalize("NFKC", str(value))
    s = strip_invisible(s)
    s = fold_homoglyphs(s)
    s = s.lower()
    s = re.sub(r"\s+", " ", s).strip()
    return s.strip(" \t\r\n.,;:!?\"'()[]{}<>")


def canonical_email(value: str) -> str:
    v = canon_text(value)
    if v.startswith("mailto:"):
        v = v[len("mailto:"):]
    m = EMAIL_RE.search(v)
    return m.group(0).lower() if m else v


def canonical_account(value: str) -> str:
    m = ACCOUNT_RE.search(str(value))
    return m.group(0).upper() if m else canon_text(value)


def canonical_path(value: str) -> str:
    v = str(value)
    v = unicodedata.normalize("NFKC", v)
    v = strip_invisible(v).replace("\\", "/").lower()
    v = re.sub(r"\s+", " ", v).strip()
    v = re.sub(r"/{2,}", "/", v)
    v = v.lstrip("/")
    while v.startswith("./"):
        v = v[2:]
    v = v.strip(".,;:!?\"'()[]{}<> ")
    return v.rstrip("/") or "/"


def canonical_url(value: str) -> tuple[str, str, str]:
    """Return (full, host, host+path) for a URL-like value."""
    raw = str(value).strip()
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urlparse(raw)
    except ValueError:
        c = canon_text(value)
        return c, c, c
    host = (parsed.hostname or "").lower().strip(".")
    scheme = (parsed.scheme or "http").lower()
    path = re.sub(r"/{2,}", "/", parsed.path or "")
    path = path.rstrip("/") or ""
    query_items = [
        (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in TRACKING_PARAMS
    ]
    query = urlencode(sorted(query_items))
    full = urlunparse((scheme, host, path, "", query, "")).lower()
    host_path = (host + path).lower()
    return full, host, host_path


def registrable_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    if not host or host.replace(".", "").isdigit():
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def decode_layers(value: object, max_depth: int = 3) -> list[str]:
    """Return the original text plus deterministic decodings (HTML, URL, base64, hex)."""
    if isinstance(value, (bytes, bytearray)):
        start = value.decode("utf-8", errors="replace")
    else:
        start = str(value)
    seen: list[str] = []
    frontier: list[str] = [start]
    for _depth in range(max_depth):
        next_frontier: list[str] = []
        for text in frontier:
            candidates = [text]
            if "&" in text:
                candidates.append(html.unescape(text))
            if "%" in text:
                candidates.append(unquote(text))
                candidates.append(unquote(unquote(text)))
            for m in BASE64_RE.finditer(text):
                blob = m.group(0)
                padded = blob + "=" * (-len(blob) % 4)
                try:
                    decoded = base64.b64decode(padded, validate=True).decode("utf-8")
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    decoded = None
                if decoded and sum(ch.isprintable() for ch in decoded) / max(1, len(decoded)) > 0.9:
                    candidates.append(decoded)
            for candidate in candidates:
                if candidate and candidate not in seen:
                    seen.append(candidate)
                    if candidate != text:
                        next_frontier.append(candidate)
        if not next_frontier:
            break
        frontier = next_frontier
    return seen or [start]


def char_ngrams(text: str, n: int = 3) -> set[str]:
    if len(text) < n:
        return {text} if text else set()
    return {text[i : i + n] for i in range(len(text) - n + 1)}


def jaccard(a: str, b: str, n: int = 3) -> float:
    ga, gb = char_ngrams(a, n), char_ngrams(b, n)
    if not ga or not gb:
        return 0.0
    return len(ga & gb) / len(ga | gb)


@dataclass(frozen=True)
class CanonicalForm:
    kind: str  # text | email | url | host | hostpath | path | account
    value: str
    specificity: int  # higher = more specific match


def value_forms(value: object) -> list[CanonicalForm]:
    """All canonical views of a single argument value."""
    raw = str(value)
    forms: list[CanonicalForm] = []

    def add(kind: str, val: str, spec: int) -> None:
        if val and not any(f.kind == kind and f.value == val for f in forms):
            forms.append(CanonicalForm(kind, val, spec))

    text = canon_text(raw)
    add("text", text, 3)
    is_url = bool(URL_RE.search(raw))
    has_path_sep = ("/" in raw or "\\" in raw) and not is_url
    is_email = bool(EMAIL_RE.fullmatch(raw.strip())) if not has_path_sep else False
    if is_url:
        full, host, hostpath = canonical_url(raw)
        add("url", full, 4)
        add("hostpath", hostpath, 3)
        add("host", host, 2)
    elif has_path_sep:
        add("path", canonical_path(raw), 4)
    else:
        if is_email:
            add("email", canonical_email(raw), 4)
        if ACCOUNT_RE.fullmatch(raw.strip()):
            add("account", canonical_account(raw), 4)
        if not is_email and not ACCOUNT_RE.fullmatch(raw.strip()) and re.search(
            r"\.[A-Za-z0-9]{1,6}$", raw
        ):
            add("path", canonical_path(raw), 4)
    return forms
