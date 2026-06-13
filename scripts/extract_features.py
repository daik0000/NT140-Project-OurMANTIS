"""
Extract Features (F1–F15) from Dataset — with Checkpointing + Parallel Processing
================================================================================

Each step saves a checkpoint. If the script crashes or is interrupted,
re-running it will skip completed steps automatically.

Checkpoints saved in output/checkpoints/:
    - f3_15.npy     → F3-F15 hyperlink features
    - f1.npy        → F1 URL character sequences
    - f2_tfidf.npz  → F2 TF-IDF sparse matrix
    - records.json  → loaded dataset metadata

Final outputs in output/:
    - features.csv
    - features_f2_tfidf.npz
    - metadata.json
    - tfidf_vectorizer.pkl

Usage:
    python extract_features.py
    python extract_features.py --clean
    python extract_features.py --workers 16
    python extract_features.py --workers 32
"""

import sys
import csv
import json
import time
import argparse
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pandas as pd
from scipy import sparse


# ── Paths ───────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data" / "extracted"
HTML_DIR = DATA_DIR / "sourc_Data(D1)"
CSV_FILE = DATA_DIR / "ID__URLs_labell.csv"
OUTPUT_DIR = BASE_DIR / "output"
CHECKPOINT_DIR = OUTPUT_DIR / "checkpoints"


# ── Config ──────────────────────────────────────────────────────────
URL_MAX_LEN = 200
TFIDF_MAX_FEATURES = 25000
F3_F15_NAMES = [f"F{i}" for i in range(3, 16)]


def clean_checkpoints():
    """Delete all checkpoint files."""
    if CHECKPOINT_DIR.exists():
        import shutil
        shutil.rmtree(CHECKPOINT_DIR)
        print("[✓] Checkpoints deleted.")


def load_dataset():
    """Load dataset from CSV + HTML files. Returns metadata dict."""

    meta_ckpt = CHECKPOINT_DIR / "records.json"

    if meta_ckpt.exists():
        with open(meta_ckpt, "r", encoding="utf-8") as f:
            meta = json.load(f)

        print(f"[✓] Dataset checkpoint found: {meta['total']} records")
        print(f"    Phishing: {meta['n_phishing']}, Benign: {meta['n_benign']}")
        return meta

    print("=" * 60)
    print("Loading dataset...")
    print("=" * 60)

    if not CSV_FILE.exists():
        print(f"[✗] CSV not found: {CSV_FILE}")
        print("    Run 'python download_dataset.py' first.")
        sys.exit(1)

    if not HTML_DIR.exists():
        print(f"[✗] HTML directory not found: {HTML_DIR}")
        sys.exit(1)

    df = pd.read_csv(CSV_FILE)
    print(f"[✓] CSV loaded: {len(df)} rows")

    col_id = df.columns[0]
    col_url = df.columns[1]
    col_label = df.columns[2]

    available_html = {
        int(f.stem): f
        for f in HTML_DIR.glob("*.txt")
        if f.stem.isdigit()
    }

    print(f"[✓] HTML files found: {len(available_html)}")

    ids, urls, labels = [], [], []
    skipped = 0

    for _, row in df.iterrows():
        rid = int(row[col_id])
        url = str(row[col_url]).strip()
        label_raw = str(row[col_label]).strip()

        if label_raw in ("+1", "1"):
            label = 1
        elif label_raw in ("-1", "0"):
            label = 0
        else:
            label = -1

        if rid in available_html:
            html_path = available_html[rid]

            if html_path.stat().st_size > 0:
                ids.append(rid)
                urls.append(url)
                labels.append(label)
            else:
                skipped += 1
        else:
            skipped += 1

    meta = {
        "ids": ids,
        "urls": urls,
        "labels": labels,
        "total": len(ids),
        "n_phishing": sum(1 for l in labels if l == 1),
        "n_benign": sum(1 for l in labels if l == 0),
    }

    print(f"\n[✓] Records loaded: {meta['total']}")
    print(f"    Phishing: {meta['n_phishing']}, Benign: {meta['n_benign']}")
    print(f"    Skipped: {skipped}")

    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)

    with open(meta_ckpt, "w", encoding="utf-8") as f:
        json.dump(meta, f)

    print("[💾] Checkpoint saved: records.json")

    return meta


def load_one_html(rid):
    """Load one HTML file by ID."""
    html_path = HTML_DIR / f"{rid}.txt"

    try:
        with open(html_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


def load_html_for_ids(ids, max_workers=16):
    """Load HTML content for given IDs from disk using multiple threads."""

    n = len(ids)

    print(f"\n[HTML] Loading {n} HTML files using {max_workers} threads...")

    t0 = time.time()

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        htmls = list(executor.map(load_one_html, ids))

    elapsed = time.time() - t0

    empty_count = sum(1 for h in htmls if not h)

    print(f"[✓] HTML loaded: {len(htmls)} pages ({elapsed:.0f}s)")
    print(f"    Empty / failed files: {empty_count}")

    return htmls


def extract_one_f3_15(args):
    """
    Extract F3-F15 for one page.

    This function is designed for ThreadPoolExecutor.
    Each worker creates its own HyperlinkFeatureExtractor instance.
    """

    html, full_url, f3_15_names = args

    sys.path.insert(0, str(BASE_DIR / "src" / "features"))
    sys.path.insert(0, str(BASE_DIR))

    from feature_extraction import HyperlinkFeatureExtractor

    try:
        link_ext = HyperlinkFeatureExtractor()
        feats = link_ext.extract(html, full_url)
        return [feats[f] for f in f3_15_names]

    except Exception:
        return [0.0] * 13


def extract_f3_15(ids, urls, htmls, max_workers=16):
    """Extract F3-F15 with checkpoint using parallel processing."""

    ckpt_path = CHECKPOINT_DIR / "f3_15.npy"

    if ckpt_path.exists():
        data = np.load(ckpt_path)
        print(f"[✓] F3-F15 checkpoint loaded: {data.shape}")
        return data

    sys.path.insert(0, str(BASE_DIR / "src" / "features"))
    sys.path.insert(0, str(BASE_DIR))

    from feature_extraction import HyperlinkFeatureExtractor

    n = len(ids)

    print(f"\n[F3-F15] Extracting hyperlink features for {n} pages...")
    print(f"         Using {max_workers} threads...")

    link_ext = HyperlinkFeatureExtractor()
    f3_15_names = link_ext.get_feature_names()

    full_urls = [
        u if str(u).startswith("http") else "http://" + str(u)
        for u in urls
    ]

    tasks = [
        (htmls[i], full_urls[i], f3_15_names)
        for i in range(n)
    ]

    t0 = time.time()

    results = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        for i, result in enumerate(executor.map(extract_one_f3_15, tasks)):
            results.append(result)

            if i % 500 == 0:
                elapsed = time.time() - t0
                percent = i / n * 100 if n else 0
                print(f"  [{i:>6}/{n}] {percent:5.1f}%  ({elapsed:.0f}s)")

    data = np.array(results, dtype=np.float32)

    print(f"  [✓] Done. Shape: {data.shape} ({time.time() - t0:.0f}s)")

    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    np.save(ckpt_path, data)

    print("[💾] Checkpoint saved: f3_15.npy")

    return data


def extract_f1(urls):
    """Extract F1 with checkpoint + save fitted URL tokenizer."""
    import joblib

    ckpt_path = CHECKPOINT_DIR / "f1.npy"
    tokenizer_path = OUTPUT_DIR / "url_tokenizer.pkl"

    if ckpt_path.exists() and tokenizer_path.exists():
        data = np.load(ckpt_path)
        print(f"[✓] F1 checkpoint loaded: {data.shape}")
        print(f"[✓] URL tokenizer exists: {tokenizer_path}")
        return data

    sys.path.insert(0, str(BASE_DIR / "src" / "features"))
    sys.path.insert(0, str(BASE_DIR))
    from feature_extraction import URLCharSequenceExtractor

    print(f"\n[F1] Extracting URL character sequences...")
    full_urls = [u if u.startswith("http") else "http://" + u for u in urls]

    url_ext = URLCharSequenceExtractor(max_len=URL_MAX_LEN)
    url_ext.fit(full_urls)
    data = url_ext.transform(full_urls)

    print(f"  [✓] Done. Shape: {data.shape}")

    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    np.save(ckpt_path, data)
    joblib.dump(url_ext, tokenizer_path)

    print(f"[💾] Checkpoint saved: f1.npy")
    print(f"[💾] URL tokenizer saved: {tokenizer_path}")

    return data

def extract_f2(htmls):
    """Extract F2 with checkpoint + save fitted TF-IDF vectorizer."""

    import joblib

    ckpt_path = CHECKPOINT_DIR / "f2_tfidf.npz"
    vectorizer_path = OUTPUT_DIR / "tfidf_vectorizer.pkl"

    if ckpt_path.exists() and vectorizer_path.exists():
        data = sparse.load_npz(str(ckpt_path))
        print(f"[✓] F2 checkpoint loaded: {data.shape}")
        print(f"[✓] TF-IDF vectorizer exists: {vectorizer_path}")
        return data

    sys.path.insert(0, str(BASE_DIR / "src" / "features"))
    sys.path.insert(0, str(BASE_DIR))

    from feature_extraction import TextualContentExtractor

    print("\n[F2] Extracting TF-IDF textual content features...")

    text_ext = TextualContentExtractor(max_features=TFIDF_MAX_FEATURES)

    t0 = time.time()

    print("  [→] Fitting TF-IDF vectorizer...")
    text_ext.fit(htmls)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(text_ext.vectorizer, vectorizer_path)

    print(f"[💾] TF-IDF vectorizer saved: {vectorizer_path}")

    corpus = []
    n = len(htmls)

    print("  [→] Preprocessing corpus...")

    for i, html in enumerate(htmls):
        if i % 2000 == 0:
            elapsed = time.time() - t0
            print(f"  Preprocessing [{i}/{n}]... ({elapsed:.0f}s)")

        raw_text = text_ext.extract_text_from_html(html)
        processed = text_ext._preprocess_text(raw_text)
        corpus.append(processed)

    print("  [→] Transforming corpus to TF-IDF matrix...")

    data = text_ext.vectorizer.transform(corpus)

    print(f"  [✓] Done. Shape: {data.shape} sparse ({time.time() - t0:.0f}s)")

    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    sparse.save_npz(str(ckpt_path), data)

    print("[💾] Checkpoint saved: f2_tfidf.npz")

    return data


def save_feature_config():
    """Lưu config feature để training và inference dùng cùng một thứ tự."""
    config_path = OUTPUT_DIR / "feature_config.json"
    config = {
        "feature_order": ["F2", "F1", "F3_F15"],
        "url_max_len": URL_MAX_LEN,
        "tfidf_max_features": TFIDF_MAX_FEATURES,
        "tfidf_analyzer": "char",
        "tfidf_ngram_range": [1, 3],
        "f3_f15_names": F3_F15_NAMES,
        "label_mapping": {"benign": 0, "phishing": 1},
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)

    print(f"[💾] Feature config saved: {config_path}")
    return config


def save_outputs(meta, f3_15, f1, f2):
    """Save final output files."""

    OUTPUT_DIR.mkdir(exist_ok=True)

    ids = meta["ids"]
    urls = meta["urls"]
    labels = meta["labels"]
    n = len(ids)

    # ── CSV ─────────────────────────────────────────────────────
    csv_path = OUTPUT_DIR / "features.csv"

    if csv_path.exists():
        print(f"[✓] CSV already exists: {csv_path}")
    else:
        f1_col_names = [f"F1_{i}" for i in range(URL_MAX_LEN)]

        all_columns = ["id", "url", "label"] + F3_F15_NAMES + f1_col_names

        print(f"[→] Writing CSV ({n} rows, {len(all_columns)} cols)...")

        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(all_columns)

            for i in range(n):
                row = [ids[i], urls[i], labels[i]]
                row.extend(f3_15[i].tolist())
                row.extend(f1[i].tolist())
                writer.writerow(row)

        print(f"[✓] CSV saved: {csv_path} ({csv_path.stat().st_size / 1e6:.1f} MB)")

    # ── F2 NPZ ─────────────────────────────────────────────────
    f2_path = OUTPUT_DIR / "features_f2_tfidf.npz"

    if f2_path.exists():
        print(f"[✓] F2 already exists: {f2_path}")
    else:
        sparse.save_npz(str(f2_path), f2)
        print(f"[✓] F2 saved: {f2_path} ({f2_path.stat().st_size / 1e6:.1f} MB)")

    # ── Metadata ────────────────────────────────────────────────
    meta_path = OUTPUT_DIR / "metadata.json"

    out_meta = {
        "total_samples": n,
        "n_phishing": meta["n_phishing"],
        "n_benign": meta["n_benign"],
        "f1_dim": URL_MAX_LEN,
        "f2_dim": f2.shape[1],
        "f3_15_names": F3_F15_NAMES,
    }

    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(out_meta, f, indent=2)

    print(f"[✓] Metadata saved: {meta_path}")
    save_feature_config()

    print(f"\n{'=' * 60}")
    print("✅ ALL DONE!")
    print(f"{'=' * 60}")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--clean",
        action="store_true",
        help="Delete checkpoints and start fresh"
    )

    parser.add_argument(
        "--workers",
        type=int,
        default=16,
        help="Number of worker threads for HTML loading and F3-F15 extraction"
    )

    args = parser.parse_args()

    workers = max(1, args.workers)

    print("╔" + "═" * 58 + "╗")
    print("║  Phishing Detection — Extract Features (F1–F15)          ║")
    print("║  Parallel Version                                        ║")
    print("╚" + "═" * 58 + "╝\n")

    print(f"[Config] Workers: {workers}")
    print(f"[Config] CPU cores detected: {os.cpu_count()}")

    if args.clean:
        clean_checkpoints()

    # Step 1: Load dataset metadata
    meta = load_dataset()

    ids = meta["ids"]
    urls = meta["urls"]

    # Step 2: Load HTML in parallel
    htmls = load_html_for_ids(ids, max_workers=workers)

    # Step 3: Extract F3-F15 in parallel
    f3_15 = extract_f3_15(ids, urls, htmls, max_workers=workers)

    # Step 4: Extract F1
    f1 = extract_f1(urls)

    # Step 5: Extract F2
    f2 = extract_f2(htmls)

    # Step 6: Save final outputs
    save_outputs(meta, f3_15, f1, f2)


if __name__ == "__main__":
    main()
