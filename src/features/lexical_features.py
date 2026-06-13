"""
Per-node lexical feature extraction for Stage 3.

The current Stage 3 export schema keeps only the stable subset of lexical
columns below, but this module also exposes a few extra helpers from the
design notes so the lexical layer is ready for future expansion.
"""

from __future__ import annotations

import math
import re
import unicodedata


LEXICAL_FEATURE_COLUMNS = [
    "feat_suspicious",
    "feat_length",
    "feat_entropy",
    "feat_faketld",
    "feat_brand_pos",
    "feat_pop_keywords",
    "feat_similar",
    "feat_minus",
    "length",
    "entropy",
    "num_subdomains",
    "subdomain_len",
    "has_www",
    "valid_tlds",
    "has_single_subdomain",
    "has_tld_subdomain",
    "digit_ex_subdomains_ratio",
    "underscore_ratio",
    "has_ip",
    "has_digits",
    "vowel_ratio",
    "digit_ratio",
    "alphabet_cardinality",
    "repeated_char_ratio",
    "consec_consonants_ratio",
    "consec_digit_ratio",
    "1-gram-mean",
    "1-gram-std",
    "1-gram-median",
    "1-gram-max",
    "1-gram-min",
    "1-gram-lower-q",
    "1-gram-upper-q",
    "2-gram-mean",
    "2-gram-std",
    "2-gram-median",
    "2-gram-max",
    "2-gram-min",
    "2-gram-lower-q",
    "2-gram-upper-q",
    "3-gram-mean",
    "3-gram-std",
    "3-gram-median",
    "3-gram-max",
    "3-gram-min",
    "3-gram-lower-q",
    "3-gram-upper-q",
]

POPULAR_BRANDS = [
    "google",
    "facebook",
    "paypal",
    "amazon",
    "apple",
    "microsoft",
    "netflix",
    "instagram",
    "twitter",
    "linkedin",
]

SUSPICIOUS_WORDS = [
    "login",
    "secure",
    "bank",
    "verify",
    "account",
    "update",
    "confirm",
    "signin",
    "wallet",
    "password",
    "support",
    "billing",
    "invoice",
    "recover",
    "alert",
    "suspended",
    "unusual",
    "validation",
]

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".club",
    ".online",
    ".site",
    ".info",
    ".biz",
    ".pw",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
}


def zero_lexical_features() -> dict[str, float]:
    return {column: 0.0 for column in LEXICAL_FEATURE_COLUMNS}


def normalize_domain(domain: str) -> str:
    return (domain or "").strip().lower().rstrip(".")


def is_domain_type(node_type: str) -> bool:
    return str(node_type).strip().lower() in {"fqdn", "apex"}


def extract_apex(domain: str) -> str:
    normalized = normalize_domain(domain)
    if not normalized:
        return normalized

    try:
        import publicsuffix2

        apex = publicsuffix2.get_sld(normalized)
        return normalize_domain(apex) if apex else normalized
    except Exception:
        parts = normalized.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else normalized


def get_domain_part(domain: str) -> str:
    """
    Return the registrable-label part of a domain, without suffix.

    Examples:
      - `www.example.com` -> `example`
      - `example.co.uk`   -> `example`
    """
    apex = extract_apex(domain)
    if not apex:
        return ""
    parts = apex.split(".")
    return parts[0] if parts else apex


def _split_labels(domain: str) -> list[str]:
    normalized = normalize_domain(domain)
    return normalized.split(".") if normalized else []


def _get_tld(domain: str) -> str:
    labels = _split_labels(domain)
    return labels[-1] if labels else ""


def _get_apex_labels(domain: str) -> list[str]:
    apex = extract_apex(domain)
    return _split_labels(apex)


def _get_subdomain_labels(domain: str) -> list[str]:
    fqdn_labels = _split_labels(domain)
    apex_labels = _get_apex_labels(domain)
    if not fqdn_labels or not apex_labels:
        return []
    if len(fqdn_labels) <= len(apex_labels):
        return []
    return fqdn_labels[: -len(apex_labels)]


def _is_valid_tld(domain: str) -> bool:
    tld = _get_tld(domain)
    if not tld:
        return False
    try:
        import publicsuffix2

        resolved = publicsuffix2.get_tld(normalize_domain(domain))
        return bool(resolved) and resolved == tld
    except Exception:
        return tld.isalpha() and len(tld) >= 2


def _is_ipv4(value: str) -> bool:
    if not value:
        return False
    match = re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value)
    if not match:
        return False
    parts = value.split(".")
    return all(0 <= int(part) <= 255 for part in parts)


def _ngram_stats(value: str, n: int) -> dict[str, float]:
    grams = get_ngrams(value, n)
    if not grams:
        return {
            "mean": 0.0,
            "std": 0.0,
            "median": 0.0,
            "max": 0.0,
            "min": 0.0,
            "lower_q": 0.0,
            "upper_q": 0.0,
        }

    freq: dict[str, int] = {}
    for gram in grams:
        freq[gram] = freq.get(gram, 0) + 1

    counts = sorted(freq.values())
    total = len(counts)
    mean = sum(counts) / total
    variance = sum((count - mean) ** 2 for count in counts) / total
    std = math.sqrt(variance)

    def _percentile(values: list[int], percentile: float) -> float:
        if not values:
            return 0.0
        index = (len(values) - 1) * percentile
        lower = int(math.floor(index))
        upper = int(math.ceil(index))
        if lower == upper:
            return float(values[lower])
        fraction = index - lower
        return values[lower] * (1 - fraction) + values[upper] * fraction

    return {
        "mean": round(mean, 4),
        "std": round(std, 4),
        "median": round(_percentile(counts, 0.5), 4),
        "max": float(counts[-1]),
        "min": float(counts[0]),
        "lower_q": round(_percentile(counts, 0.25), 4),
        "upper_q": round(_percentile(counts, 0.75), 4),
    }


def _domain_part_or_empty(node: str, node_type: str) -> str:
    return get_domain_part(node) if is_domain_type(node_type) else ""


def levenshtein(a: str, b: str) -> int:
    """Standard DP Levenshtein distance."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(
                min(
                    prev[j] + 1,
                    curr[j - 1] + 1,
                    prev[j - 1] + (ca != cb),
                )
            )
        prev = curr
    return prev[-1]


def homoglyph_normalize(value: str) -> str:
    """
    Replace common visual substitutions before comparison.

    This is intentionally a rough normalization for phishing-like lookalikes,
    not a strict IDN normalization routine.
    """
    table = str.maketrans("0123456789", "oizeasgtbq")
    normalized = unicodedata.normalize("NFKD", value)
    normalized = "".join(
        char for char in normalized if unicodedata.category(char) != "Mn"
    )
    return normalized.translate(table)


def shannon_entropy(value: str) -> float:
    """Bit entropy of a string's character distribution."""
    if not value:
        return 0.0

    freq: dict[str, int] = {}
    for char in value:
        freq[char] = freq.get(char, 0) + 1

    size = len(value)
    return -sum((count / size) * math.log2(count / size) for count in freq.values())


def get_ngrams(value: str, n: int) -> list[str]:
    if n <= 0:
        return []
    return [value[i : i + n] for i in range(len(value) - n + 1)]


def ngram_entropy(value: str, n: int) -> float:
    """Shannon entropy over the frequency distribution of n-grams."""
    grams = get_ngrams(value, n)
    if not grams:
        return 0.0

    freq: dict[str, int] = {}
    for gram in grams:
        freq[gram] = freq.get(gram, 0) + 1

    total = len(grams)
    return -sum((count / total) * math.log2(count / total) for count in freq.values())


def ngram_unique_ratio(value: str, n: int) -> float:
    """Fraction of unique n-grams. Higher tends to look more random."""
    grams = get_ngrams(value, n)
    if not grams:
        return 0.0
    return len(set(grams)) / len(grams)


def feat_similar(node: str, node_type: str) -> float:
    """
    Similarity score against common brand names, in [0, 1].

    Strategy:
      1. Homoglyph-normalize both sides.
      2. Strip common phishing padding words.
      3. Score by normalized Levenshtein.
      4. Return the best close-match score.
    """
    if not is_domain_type(node_type):
        return 0.0

    name = homoglyph_normalize(get_domain_part(node).lower())
    padding = re.compile(
        r"(secure|login|signin|account|verify|update|support|"
        r"banking|online|my|web|mail)[-.]?"
    )
    stripped = padding.sub("", name)

    best = 0.0
    for brand in POPULAR_BRANDS:
        brand_normalized = homoglyph_normalize(brand)

        if brand_normalized in name or brand_normalized in stripped:
            return 1.0

        for candidate in {name, stripped}:
            max_len = max(len(candidate), len(brand_normalized))
            if max_len == 0:
                continue
            score = 1.0 - levenshtein(candidate, brand_normalized) / max_len
            if score >= 0.7:
                best = max(best, score)

    return round(best, 4)


def feat_suspicious(node: str, node_type: str) -> float:
    """
    Domain suspicion score using lexical heuristics.

    Components:
      - suspicious keyword hit      -> 0.50
      - suspicious TLD             -> 0.20
      - deep subdomain nesting     -> 0.15
      - high SLD entropy           -> 0.15
    """
    if not is_domain_type(node_type):
        return 0.0

    fqdn = normalize_domain(node)
    labels = fqdn.split(".") if fqdn else []
    score = 0.0

    if any(word in label for label in labels for word in SUSPICIOUS_WORDS):
        score += 0.50

    tld = "." + labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        score += 0.20

    if len(labels) > 3:
        score += 0.15

    sld = labels[-2] if len(labels) >= 2 else ""
    if shannon_entropy(sld) > 3.8:
        score += 0.15

    return round(min(score, 1.0), 4)


def feat_faketld(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    tld = _get_tld(node)
    if not tld:
        return 0.0
    if f".{tld}" in SUSPICIOUS_TLDS:
        return 1.0
    return 0.0 if _is_valid_tld(node) else 1.0


def feat_brand_pos(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    name = homoglyph_normalize(get_domain_part(node).lower())
    if not name:
        return 0.0
    best_pos: float | None = None
    for brand in POPULAR_BRANDS:
        brand_normalized = homoglyph_normalize(brand)
        idx = name.find(brand_normalized)
        if idx >= 0:
            pos = idx / len(name)
            best_pos = pos if best_pos is None else min(best_pos, pos)
    return round(best_pos if best_pos is not None else 0.0, 4)


def feat_pop_keywords(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    labels = _split_labels(node)
    if not labels:
        return 0.0
    hits = sum(word in label for label in labels for word in SUSPICIOUS_WORDS)
    return round(min(hits / max(len(labels), 1), 1.0), 4)


def num_subdomains(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    return float(len(_get_subdomain_labels(node)))


def subdomain_len(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    subdomains = _get_subdomain_labels(node)
    return float(sum(len(label) for label in subdomains))


def has_www(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    return 1.0 if "www" in _get_subdomain_labels(node) else 0.0


def valid_tlds(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    return 1.0 if _is_valid_tld(node) else 0.0


def has_single_subdomain(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    return 1.0 if len(_get_subdomain_labels(node)) == 1 else 0.0


def has_tld_subdomain(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    tld = _get_tld(node)
    if not tld:
        return 0.0
    return 1.0 if tld in _get_subdomain_labels(node) else 0.0


def digit_ex_subdomains_ratio(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    return feat_digit_ratio(node, node_type)


def underscore_ratio(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    value = normalize_domain(node)
    if not value:
        return 0.0
    return round(value.count("_") / len(value), 4)


def has_ip(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    return 1.0 if _is_ipv4(normalize_domain(node)) else 0.0


def has_digits(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    value = normalize_domain(node)
    return 1.0 if any(char.isdigit() for char in value) else 0.0


def vowel_ratio(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    value = get_domain_part(node)
    if not value:
        return 0.0
    vowels = sum(char in "aeiou" for char in value.lower())
    return round(vowels / len(value), 4)


def alphabet_cardinality(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    value = get_domain_part(node)
    letters = {char for char in value.lower() if char.isalpha()}
    return float(len(letters))


def repeated_char_ratio(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    value = get_domain_part(node)
    if len(value) < 2:
        return 0.0
    repeats = sum(1 for i in range(1, len(value)) if value[i] == value[i - 1])
    return round(repeats / len(value), 4)


def consec_consonants_ratio(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    value = get_domain_part(node).lower()
    if len(value) < 2:
        return 0.0
    consonant = lambda c: c.isalpha() and c not in "aeiou"
    pairs = sum(1 for i in range(1, len(value)) if consonant(value[i]) and consonant(value[i - 1]))
    return round(pairs / len(value), 4)


def consec_digit_ratio(node: str, node_type: str) -> float:
    if not is_domain_type(node_type):
        return 0.0
    value = get_domain_part(node)
    if len(value) < 2:
        return 0.0
    pairs = sum(1 for i in range(1, len(value)) if value[i].isdigit() and value[i - 1].isdigit())
    return round(pairs / len(value), 4)


def gram1_stats(node: str, node_type: str) -> dict[str, float]:
    value = _domain_part_or_empty(node, node_type)
    return _ngram_stats(value, 1)


def gram2_stats(node: str, node_type: str) -> dict[str, float]:
    value = _domain_part_or_empty(node, node_type)
    return _ngram_stats(value, 2)


def gram3_stats(node: str, node_type: str) -> dict[str, float]:
    value = _domain_part_or_empty(node, node_type)
    return _ngram_stats(value, 3)


def gram_entropy(node: str, node_type: str, n: int) -> float:
    """Shannon entropy over the domain-part n-gram distribution."""
    value = _domain_part_or_empty(node, node_type)
    return round(ngram_entropy(value, n), 4)


def gram_unique_ratio(node: str, node_type: str, n: int) -> float:
    """Unique n-gram ratio over the domain part."""
    value = _domain_part_or_empty(node, node_type)
    return round(ngram_unique_ratio(value, n), 4)


def gram1_entropy(node: str, node_type: str) -> float:
    return gram_entropy(node, node_type, 1)


def gram1_unique(node: str, node_type: str) -> float:
    return gram_unique_ratio(node, node_type, 1)


def gram2_entropy(node: str, node_type: str) -> float:
    return gram_entropy(node, node_type, 2)


def gram2_unique(node: str, node_type: str) -> float:
    return gram_unique_ratio(node, node_type, 2)


def gram3_entropy(node: str, node_type: str) -> float:
    return gram_entropy(node, node_type, 3)


def gram3_unique(node: str, node_type: str) -> float:
    return gram_unique_ratio(node, node_type, 3)


def feat_length(node: str, node_type: str) -> float:
    """Raw character length of the registrable label."""
    if not is_domain_type(node_type):
        return 0.0
    return float(len(get_domain_part(node)))


def feat_digit_ratio(node: str, node_type: str) -> float:
    """Fraction of digits in the registrable label."""
    if not is_domain_type(node_type):
        return 0.0

    value = get_domain_part(node)
    if not value:
        return 0.0
    return round(sum(char.isdigit() for char in value) / len(value), 4)


def feat_hyphen_count(node: str, node_type: str) -> float:
    """Number of hyphens in the registrable label."""
    if not is_domain_type(node_type):
        return 0.0
    return float(get_domain_part(node).count("-"))


def feat_entropy(node: str, node_type: str) -> float:
    """Character-level Shannon entropy of the registrable label."""
    if not is_domain_type(node_type):
        return 0.0
    return round(shannon_entropy(get_domain_part(node)), 4)


def feat_minus(node: str, node_type: str) -> float:
    return feat_hyphen_count(node, node_type)


def length(node: str, node_type: str) -> float:
    return feat_length(node, node_type)


def entropy(node: str, node_type: str) -> float:
    return feat_entropy(node, node_type)


def digit_ratio(node: str, node_type: str) -> float:
    return feat_digit_ratio(node, node_type)


def calculate_node_lexical_features(node: str, node_type: str) -> dict[str, float]:
    if not is_domain_type(node_type):
        return zero_lexical_features()

    gram1 = gram1_stats(node, node_type)
    gram2 = gram2_stats(node, node_type)
    gram3 = gram3_stats(node, node_type)

    return {
        "feat_suspicious": feat_suspicious(node, node_type),
        "feat_length": feat_length(node, node_type),
        "feat_entropy": feat_entropy(node, node_type),
        "feat_faketld": feat_faketld(node, node_type),
        "feat_brand_pos": feat_brand_pos(node, node_type),
        "feat_pop_keywords": feat_pop_keywords(node, node_type),
        "feat_similar": feat_similar(node, node_type),
        "feat_minus": feat_minus(node, node_type),
        "length": length(node, node_type),
        "entropy": entropy(node, node_type),
        "num_subdomains": num_subdomains(node, node_type),
        "subdomain_len": subdomain_len(node, node_type),
        "has_www": has_www(node, node_type),
        "valid_tlds": valid_tlds(node, node_type),
        "has_single_subdomain": has_single_subdomain(node, node_type),
        "has_tld_subdomain": has_tld_subdomain(node, node_type),
        "digit_ex_subdomains_ratio": digit_ex_subdomains_ratio(node, node_type),
        "underscore_ratio": underscore_ratio(node, node_type),
        "has_ip": has_ip(node, node_type),
        "has_digits": has_digits(node, node_type),
        "vowel_ratio": vowel_ratio(node, node_type),
        "digit_ratio": digit_ratio(node, node_type),
        "alphabet_cardinality": alphabet_cardinality(node, node_type),
        "repeated_char_ratio": repeated_char_ratio(node, node_type),
        "consec_consonants_ratio": consec_consonants_ratio(node, node_type),
        "consec_digit_ratio": consec_digit_ratio(node, node_type),
        "1-gram-mean": gram1["mean"],
        "1-gram-std": gram1["std"],
        "1-gram-median": gram1["median"],
        "1-gram-max": gram1["max"],
        "1-gram-min": gram1["min"],
        "1-gram-lower-q": gram1["lower_q"],
        "1-gram-upper-q": gram1["upper_q"],
        "2-gram-mean": gram2["mean"],
        "2-gram-std": gram2["std"],
        "2-gram-median": gram2["median"],
        "2-gram-max": gram2["max"],
        "2-gram-min": gram2["min"],
        "2-gram-lower-q": gram2["lower_q"],
        "2-gram-upper-q": gram2["upper_q"],
        "3-gram-mean": gram3["mean"],
        "3-gram-std": gram3["std"],
        "3-gram-median": gram3["median"],
        "3-gram-max": gram3["max"],
        "3-gram-min": gram3["min"],
        "3-gram-lower-q": gram3["lower_q"],
        "3-gram-upper-q": gram3["upper_q"],
    }


__all__ = [
    "LEXICAL_FEATURE_COLUMNS",
    "calculate_node_lexical_features",
    "alphabet_cardinality",
    "consec_consonants_ratio",
    "consec_digit_ratio",
    "digit_ratio",
    "digit_ex_subdomains_ratio",
    "entropy",
    "extract_apex",
    "feat_brand_pos",
    "feat_digit_ratio",
    "feat_entropy",
    "feat_faketld",
    "feat_hyphen_count",
    "feat_length",
    "feat_minus",
    "feat_pop_keywords",
    "feat_similar",
    "feat_suspicious",
    "get_domain_part",
    "get_ngrams",
    "gram1_entropy",
    "gram1_unique",
    "gram1_stats",
    "gram2_entropy",
    "gram2_unique",
    "gram2_stats",
    "gram3_entropy",
    "gram3_unique",
    "gram3_stats",
    "gram_entropy",
    "gram_unique_ratio",
    "has_digits",
    "has_ip",
    "has_single_subdomain",
    "has_tld_subdomain",
    "has_www",
    "homoglyph_normalize",
    "is_domain_type",
    "length",
    "levenshtein",
    "num_subdomains",
    "ngram_entropy",
    "ngram_unique_ratio",
    "normalize_domain",
    "repeated_char_ratio",
    "shannon_entropy",
    "subdomain_len",
    "underscore_ratio",
    "valid_tlds",
    "vowel_ratio",
    "zero_lexical_features",
]
