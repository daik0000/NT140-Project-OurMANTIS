from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import tldextract
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from .optional_utils import ensure_dir, extract_domain, load_json, save_json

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

SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "signin",
    "bank",
    "wallet",
    "password",
    "invoice",
    "payment",
    "confirm",
    "auth",
    "bonus",
    "gift",
}

BRAND_KEYWORDS = {
    "paypal",
    "apple",
    "amazon",
    "microsoft",
    "google",
    "facebook",
    "instagram",
    "telegram",
    "whatsapp",
    "netflix",
    "bank",
    "binance",
}


def find_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    probs = [count / len(text) for count in counts.values()]
    return float(-sum(p * math.log2(p) for p in probs if p > 0))


def ratio(count: int | float, total: int | float) -> float:
    return float(count / total) if total else 0.0


def count_consecutive_matches(text: str, pattern: str) -> int:
    longest = 0
    current = 0
    for ch in text:
        if re.match(pattern, ch):
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    return longest


def ngram_stats(text: str, n: int) -> dict[str, float]:
    if len(text) < n or n <= 0:
        return {
            f"{n}-gram-mean": 0.0,
            f"{n}-gram-std": 0.0,
            f"{n}-gram-median": 0.0,
            f"{n}-gram-max": 0.0,
            f"{n}-gram-min": 0.0,
            f"{n}-gram-lower-q": 0.0,
            f"{n}-gram-upper-q": 0.0,
        }
    grams = [text[i : i + n] for i in range(len(text) - n + 1)]
    counts = np.array(list(Counter(grams).values()), dtype=np.float32)
    return {
        f"{n}-gram-mean": float(np.mean(counts)),
        f"{n}-gram-std": float(np.std(counts)),
        f"{n}-gram-median": float(np.median(counts)),
        f"{n}-gram-max": float(np.max(counts)),
        f"{n}-gram-min": float(np.min(counts)),
        f"{n}-gram-lower-q": float(np.quantile(counts, 0.25)),
        f"{n}-gram-upper-q": float(np.quantile(counts, 0.75)),
    }


def extract_lexical_features(url_or_domain: str) -> dict[str, float]:
    domain = (extract_domain(url_or_domain) or url_or_domain or "").strip().lower()
    extracted = tldextract.extract(domain)
    host_no_tld = ".".join(part for part in [extracted.subdomain, extracted.domain] if part)
    host_chars = re.sub(r"[^a-z0-9_-]", "", host_no_tld)
    full_chars = re.sub(r"[^a-z0-9_-]", "", domain)

    subdomains = [part for part in extracted.subdomain.split(".") if part] if extracted.subdomain else []
    valid_tlds = 1.0 if extracted.suffix else 0.0
    fake_tld = 0.0 if valid_tlds else 1.0

    digit_count = sum(ch.isdigit() for ch in full_chars)
    vowel_count = sum(ch in "aeiou" for ch in full_chars)
    underscore_count = full_chars.count("_")
    hyphen_count = full_chars.count("-")
    alpha_chars = [ch for ch in full_chars if ch.isalpha()]
    alpha_cardinality = len(set(alpha_chars))
    repeated_chars = sum(1 for i in range(1, len(full_chars)) if full_chars[i] == full_chars[i - 1])

    tokens = re.split(r"[^a-z0-9]+", domain)
    tokens = [token for token in tokens if token]

    suspicious_hits = sum(1 for token in tokens if token in SUSPICIOUS_KEYWORDS)
    brand_positions = [idx for idx, token in enumerate(tokens) if token in BRAND_KEYWORDS]
    brand_pos_value = ratio(1.0, brand_positions[0] + 1) if brand_positions else 0.0
    similar_brand = 1.0 if any(any(brand in token or token in brand for brand in BRAND_KEYWORDS) for token in tokens) else 0.0
    has_tld_subdomain = 1.0 if any(len(part) <= 3 for part in subdomains) else 0.0

    features: dict[str, float] = {
        "feat_suspicious": float(suspicious_hits),
        "feat_length": float(len(domain)),
        "feat_entropy": shannon_entropy(full_chars),
        "feat_faketld": fake_tld,
        "feat_brand_pos": float(brand_pos_value),
        "feat_pop_keywords": float(suspicious_hits),
        "feat_similar": float(similar_brand),
        "feat_minus": ratio(hyphen_count, max(len(full_chars), 1)),
        "length": float(len(domain)),
        "entropy": shannon_entropy(full_chars),
        "num_subdomains": float(len(subdomains)),
        "subdomain_len": float(sum(len(part) for part in subdomains)),
        "has_www": 1.0 if domain.startswith("www.") or "www" in subdomains else 0.0,
        "valid_tlds": valid_tlds,
        "has_single_subdomain": 1.0 if len(subdomains) == 1 else 0.0,
        "has_tld_subdomain": has_tld_subdomain,
        "digit_ex_subdomains_ratio": ratio(
            sum(ch.isdigit() for ch in "".join(subdomains)),
            max(len("".join(subdomains)), 1),
        ),
        "underscore_ratio": ratio(underscore_count, max(len(full_chars), 1)),
        "has_ip": 1.0 if is_ip(domain) else 0.0,
        "has_digits": 1.0 if digit_count > 0 else 0.0,
        "vowel_ratio": ratio(vowel_count, max(len(alpha_chars), 1)),
        "digit_ratio": ratio(digit_count, max(len(full_chars), 1)),
        "alphabet_cardinality": float(alpha_cardinality),
        "repeated_char_ratio": ratio(repeated_chars, max(len(full_chars), 1)),
        "consec_consonants_ratio": ratio(count_consecutive_matches(full_chars, r"[bcdfghjklmnpqrstvwxyz]"), max(len(full_chars), 1)),
        "consec_digit_ratio": ratio(count_consecutive_matches(full_chars, r"[0-9]"), max(len(full_chars), 1)),
    }
    for n in [1, 2, 3]:
        features.update(ngram_stats(full_chars, n))
    return {col: float(features.get(col, 0.0)) for col in LEXICAL_FEATURE_COLUMNS}


def build_feature_frame(values: list[str]) -> pd.DataFrame:
    rows = []
    for value in values:
        row = {"url": value, "domain": (extract_domain(value) or value or "").strip().lower()}
        row.update(extract_lexical_features(value))
        rows.append(row)
    return pd.DataFrame(rows)


def load_domain_training_data(config: dict[str, Any], root: Path | None = None) -> tuple[pd.DataFrame, dict[str, Any]]:
    root = root or find_project_root()
    df_nodes = pd.read_csv(root / config["NODE_PATH"])
    df_domains = df_nodes[(df_nodes["feat_domain"] == 1) & (df_nodes["label"].isin([0, 1]))].copy().reset_index(drop=True)
    df_domains["domain"] = df_domains["node"].astype(str).str.lower()

    df_features = build_feature_frame(df_domains["domain"].tolist())
    df_train = df_domains[["domain", "label", "label_source"]].merge(df_features, on="domain", how="left")
    meta = load_json(root / config["MANTIS_MODEL_DIR"] / "mantis_metadata.json")
    return df_train, meta


def get_domain_split_indices(meta: dict[str, Any], n_rows: int) -> dict[str, list[int]]:
    split_indices = meta.get("split_indices", {})
    cleaned = {}
    for split_name in ["train", "val", "test"]:
        cleaned[split_name] = [idx for idx in split_indices.get(split_name, []) if 0 <= idx < n_rows]
    return cleaned


def train_lexical_random_forest(
    df_train: pd.DataFrame,
    split_indices: dict[str, list[int]],
    n_estimators: int = 400,
    random_state: int = 42,
    max_depth: int | None = None,
    min_samples_leaf: int = 1,
) -> dict[str, Any]:
    train_idx = split_indices["train"]
    val_idx = split_indices["val"]
    test_idx = split_indices["test"]
    eval_idx = val_idx + test_idx

    X_train = df_train.loc[train_idx, LEXICAL_FEATURE_COLUMNS].fillna(0.0).to_numpy(dtype=np.float32)
    y_train = df_train.loc[train_idx, "label"].to_numpy(dtype=np.int64)
    X_eval = df_train.loc[eval_idx, LEXICAL_FEATURE_COLUMNS].fillna(0.0).to_numpy(dtype=np.float32)
    y_eval = df_train.loc[eval_idx, "label"].to_numpy(dtype=np.int64)

    model = RandomForestClassifier(
        n_estimators=n_estimators,
        random_state=random_state,
        n_jobs=-1,
        class_weight="balanced",
        max_depth=max_depth,
        min_samples_leaf=min_samples_leaf,
    )
    model.fit(X_train, y_train)
    eval_probs = model.predict_proba(X_eval)[:, 1]
    eval_pred = (eval_probs >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_eval, eval_pred, labels=[0, 1]).ravel()
    metrics = {
        "coverage": 1.0,
        "accuracy": float(accuracy_score(y_eval, eval_pred)),
        "precision": float(precision_score(y_eval, eval_pred, zero_division=0)),
        "recall": float(recall_score(y_eval, eval_pred, zero_division=0)),
        "f1": float(f1_score(y_eval, eval_pred, zero_division=0)),
        "fpr": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "tpr": float(tp / (tp + fn)) if (tp + fn) else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "num_train": int(len(train_idx)),
        "num_eval": int(len(eval_idx)),
    }
    return {
        "model": model,
        "metrics": metrics,
        "eval_probs": eval_probs,
        "eval_pred": eval_pred,
        "eval_index": eval_idx,
    }


def predict_lexical_random_forest(
    values: list[str],
    model: RandomForestClassifier,
    threshold: float = 0.5,
) -> pd.DataFrame:
    df_features = build_feature_frame(values)
    X = df_features[LEXICAL_FEATURE_COLUMNS].fillna(0.0).to_numpy(dtype=np.float32)
    probs = model.predict_proba(X)[:, 1]
    decisions = np.where(probs >= threshold, "MALICIOUS", "BENIGN")
    df_out = df_features[["url", "domain"]].copy()
    df_out["decision"] = decisions
    df_out["mode"] = "LEXICAL_RF"
    df_out["final_decision"] = decisions
    df_out["rf_prob_malicious"] = probs.astype(float)
    df_out["rf_prob_benign"] = (1.0 - probs).astype(float)
    df_out["feature_source"] = "lexical_only"
    return df_out


def save_lexical_rf_artifacts(
    output_dir: Path,
    model: RandomForestClassifier,
    metrics: dict[str, Any],
    predictions: pd.DataFrame,
) -> dict[str, Path]:
    import joblib

    output_dir = ensure_dir(output_dir)
    model_path = output_dir / "lexical_rf_model.joblib"
    metrics_path = output_dir / "lexical_rf_metrics.json"
    pred_path = output_dir / "lexical_rf_batch_predictions.csv"
    joblib.dump(model, model_path)
    save_json(metrics, metrics_path)
    predictions.to_csv(pred_path, index=False, encoding="utf-8")
    return {"model": model_path, "metrics": metrics_path, "predictions": pred_path}
