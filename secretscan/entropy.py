import math
from collections import Counter


def shannon(s: str) -> float:
    """Shannon entropy in bits per character. Random tokens score high, words score low."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())
