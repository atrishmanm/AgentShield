from .normalizer import (
    NormalizationResult,
    Variant,
    fold_homoglyphs,
    locate_in_original,
    normalize,
    normalize_primary,
    payload_to_text,
    strip_html,
    strip_invisible,
)

__all__ = [
    "NormalizationResult",
    "Variant",
    "fold_homoglyphs",
    "locate_in_original",
    "normalize",
    "normalize_primary",
    "payload_to_text",
    "strip_html",
    "strip_invisible",
]
