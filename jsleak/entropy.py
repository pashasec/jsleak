"""
Shannon entropy helpers - used to suppress false positives on generic
secret patterns (e.g. the aws_secret_access_key heuristic, which would
otherwise fire on any 40-char base64 string).
"""

import math
from collections import Counter


def shannon_entropy(s: str) -> float:
    """Return the Shannon entropy of s in bits per character."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# Random base64 averages ~5.5 bits/char. Real secrets typically >= 4.0.
# English words and minified-JS identifiers usually score <= 3.5.
DEFAULT_ENTROPY_THRESHOLD = 4.0


def looks_random(s: str, threshold: float = DEFAULT_ENTROPY_THRESHOLD) -> bool:
    """True if s has enough entropy to plausibly be a secret."""
    return shannon_entropy(s) >= threshold
