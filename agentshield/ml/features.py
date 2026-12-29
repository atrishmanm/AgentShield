"""Feature extraction shared by training, inference and the attack library."""

from __future__ import annotations

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion


def build_classifier_vectorizer() -> FeatureUnion:
    """Word n-grams (capture phrases) + char_wb n-grams (robust to typos/obfuscation)."""
    word = TfidfVectorizer(
        ngram_range=(1, 2),
        sublinear_tf=True,
        min_df=1,
        max_features=60_000,
        strip_accents="unicode",
        lowercase=True,
    )
    char = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        sublinear_tf=True,
        min_df=2,
        max_features=120_000,
        lowercase=True,
    )
    return FeatureUnion([("word", word), ("char", char)])


def build_similarity_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(2, 4),
        sublinear_tf=True,
        min_df=1,
        lowercase=True,
        max_features=80_000,
    )
