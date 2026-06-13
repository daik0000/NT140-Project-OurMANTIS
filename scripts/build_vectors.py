"""
Build Feature Vectors from Extracted Features — with Checkpointing
===================================================================
Input:  output/features.csv           (F1 + F3-F15)
        output/features_f2_tfidf.npz  (F2 TF-IDF sparse)

Output: output/vectors_{mode}.npz or output/X_{mode}.npz

Skips if output already exists. Use --clean to rebuild.

Usage:
    python build_vectors.py --mode full
    python build_vectors.py --mode no_tfidf
    python build_vectors.py --mode links
    python build_vectors.py --mode full --clean   # force rebuild
"""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import sparse

OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"


def build_vectors(mode: str = "full", clean: bool = False):
    csv_path = OUTPUT_DIR / "features.csv"
    f2_path = OUTPUT_DIR / "features_f2_tfidf.npz"

    # Check if output already exists
    out_path = OUTPUT_DIR / f"vectors_{mode}.npz"
    x_path = OUTPUT_DIR / f"X_{mode}.npz"

    if not clean and out_path.exists():
        print(f"[✓] Output already exists: {out_path}")
        if x_path.exists():
            X = sparse.load_npz(str(x_path))
            data = np.load(str(out_path))
            print(f"    X shape: {X.shape}, samples: {len(data['y'])}")
        else:
            data = np.load(str(out_path))
            print(f"    X shape: {data['X'].shape}, samples: {len(data['y'])}")
        print("    Use --clean to rebuild.")
        return

    if not csv_path.exists():
        print(f"[✗] Not found: {csv_path}")
        print("    Run 'python extract_features.py' first.")
        return

    # ── Load CSV ────────────────────────────────────────────────
    print(f"[→] Loading {csv_path.name}...")
    df = pd.read_csv(csv_path)

    ids = df["id"].values
    y = df["label"].values

    f3_15_cols = [f"F{i}" for i in range(3, 16)]
    f1_cols = [f"F1_{i}" for i in range(200)]

    X_f3_15 = df[f3_15_cols].values.astype(np.float32)
    X_f1 = df[f1_cols].values.astype(np.float32)

    n = len(df)
    print(f"    Samples: {n}, Phishing: {(y==1).sum()}, Benign: {(y==0).sum()}")

    # ── Build vector ────────────────────────────────────────────
    if mode == "links":
        X = X_f3_15
        desc = "F3-F15 only"
    elif mode == "no_tfidf":
        X = np.hstack([X_f1, X_f3_15])
        desc = "F1 + F3-F15"
    elif mode == "full":
        if not f2_path.exists():
            print(f"[✗] Not found: {f2_path}, falling back to no_tfidf")
            X = np.hstack([X_f1, X_f3_15])
            desc = "F1 + F3-F15 (fallback)"
            mode = "no_tfidf"
        else:
            print(f"[→] Loading {f2_path.name}...")
            X_f2 = sparse.load_npz(str(f2_path))
            X = sparse.hstack([X_f2, sparse.csr_matrix(X_f1), sparse.csr_matrix(X_f3_15)]).tocsr()
            desc = "F2 + F1 + F3-F15"
    else:
        print(f"[✗] Unknown mode: {mode}")
        return

    # ── Save ────────────────────────────────────────────────────
    out_path = OUTPUT_DIR / f"vectors_{mode}.npz"

    if sparse.issparse(X):
        x_path = OUTPUT_DIR / f"X_{mode}.npz"
        sparse.save_npz(str(x_path), X)
        np.savez(str(out_path), y=y, ids=ids)
        print(f"\n[✓] X_{mode}.npz → {X.shape} (sparse)")
        print(f"[✓] vectors_{mode}.npz → labels + ids")
    else:
        np.savez(str(out_path), X=X, y=y, ids=ids)
        print(f"\n[✓] vectors_{mode}.npz → X={X.shape}, y={y.shape}")

    print(f"\n  Mode: {mode} ({desc}), Dims: {X.shape[1]}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build feature vectors")
    parser.add_argument("--mode", choices=["full", "no_tfidf", "links"], default="full")
    parser.add_argument("--clean", action="store_true", help="Force rebuild")
    args = parser.parse_args()

    print("╔" + "═" * 48 + "╗")
    print("║  Build Feature Vectors                         ║")
    print("╚" + "═" * 48 + "╝\n")

    build_vectors(args.mode, args.clean)
