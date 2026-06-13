import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from .config import (
    DEFAULT_CSV_PATH,
    DEFAULT_HTML_DIR,
    DEFAULT_MODELS_DIR,
    build_feature_matrix_from_html,
    ensure_utf8_stdio,
    load_inference_artifacts,
    load_training_vectors,
    verify_model_feature_dim,
)


def sparse_abs_sum(matrix) -> float:
    return float(np.abs(matrix.data).sum()) if matrix.nnz else 0.0


def sparse_max_abs(matrix) -> float:
    return float(np.max(np.abs(matrix.data))) if matrix.nnz else 0.0


def warn_if_stale_vector_artifacts(x_path: Path, vectors_path: Path) -> None:
    """
    Cảnh báo khi X_full/vectors_full cũ hơn features.csv hoặc features_f2_tfidf.npz.
    Đây là nguyên nhân rất hay gặp khiến validate mismatch dù logic extractor đã đúng.
    """
    output_dir = x_path.parent
    features_csv = output_dir / "features.csv"
    f2_npz = output_dir / "features_f2_tfidf.npz"

    if not features_csv.exists() or not f2_npz.exists():
        return

    x_mtime = x_path.stat().st_mtime
    vectors_mtime = vectors_path.stat().st_mtime
    csv_mtime = features_csv.stat().st_mtime
    f2_mtime = f2_npz.stat().st_mtime

    if x_mtime < csv_mtime or x_mtime < f2_mtime or vectors_mtime < csv_mtime or vectors_mtime < f2_mtime:
        raise RuntimeError(
            "Phát hiện artifact bị lệch phiên bản:\n"
            f"- {x_path.name} hoặc {vectors_path.name} cũ hơn features.csv / features_f2_tfidf.npz\n"
            "Bạn nhiều khả năng đã chạy lại extract_features.py nhưng chưa rebuild vector.\n"
            "Hãy chạy lại:\n"
            "python build_vectors.py --mode full --clean\n"
            "sau đó train lại model và chạy validate_pipeline.py lần nữa."
        )


def main():
    ensure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Kiểm tra consistency giữa training vector và inference vector")
    parser.add_argument("--x-path", required=True, help="Đường dẫn output/X_full.npz")
    parser.add_argument("--vectors-path", required=True, help="Đường dẫn output/vectors_full.npz")
    parser.add_argument("--csv-path", default=str(DEFAULT_CSV_PATH), help="CSV chứa id/url/label")
    parser.add_argument("--html-dir", default=str(DEFAULT_HTML_DIR), help="Thư mục HTML gốc của dataset")
    parser.add_argument("--models-dir", default=str(DEFAULT_MODELS_DIR), help="Thư mục model/artifacts")
    parser.add_argument("--num-samples", type=int, default=20, help="Số sample dùng để validate")
    parser.add_argument("--tolerance", type=float, default=1e-5, help="Tolerance cho diff tổng")
    args = parser.parse_args()

    warn_if_stale_vector_artifacts(Path(args.x_path), Path(args.vectors_path))
    X, y, ids = load_training_vectors(Path(args.x_path), Path(args.vectors_path))
    artifacts = load_inference_artifacts(Path(args.models_dir))
    model = artifacts["model"]
    verify_model_feature_dim(model, X[:1])

    df_csv = pd.read_csv(args.csv_path)
    id_col = df_csv.columns[0]
    url_col = df_csv.columns[1]
    label_col = df_csv.columns[2]
    id_to_url = dict(zip(df_csv[id_col].astype(int), df_csv[url_col].astype(str)))
    id_to_label = dict(zip(df_csv[id_col].astype(int), df_csv[label_col].astype(str)))

    half = max(1, args.num_samples // 2)
    benign_indices = [i for i, label in enumerate(y) if int(label) == 0][:half]
    phishing_indices = [i for i, label in enumerate(y) if int(label) == 1][:half]
    selected_indices = (benign_indices + phishing_indices)[: args.num_samples]

    feature_config = artifacts["feature_config"]
    tfidf_dim = len(artifacts["vectorizer"].vocabulary_)
    f1_dim = feature_config["url_max_len"]
    f3_dim = len(feature_config["f3_f15_names"])

    max_abs_sum = 0.0
    any_failed = False

    print("=" * 80)
    print("VALIDATE TRAINING/INFERENCE CONSISTENCY")
    print("=" * 80)

    for idx in selected_indices:
        sample_id = int(ids[idx])
        url = id_to_url[sample_id]
        html_path = Path(args.html_dir) / f"{sample_id}.txt"
        if not html_path.exists():
            print(f"[WARN] Thiếu HTML cho id={sample_id}: {html_path}")
            any_failed = True
            continue

        with open(html_path, "r", encoding="utf-8", errors="ignore") as f:
            html = f.read()

        X_rebuilt, _ = build_feature_matrix_from_html(url, html, artifacts, allow_url_only=False)
        X_original = X[idx]

        diff = X_rebuilt - X_original
        abs_sum = sparse_abs_sum(diff)
        max_diff = sparse_max_abs(diff)
        max_abs_sum = max(max_abs_sum, abs_sum)

        f2_diff = sparse_abs_sum(X_rebuilt[:, :tfidf_dim] - X_original[:, :tfidf_dim])
        f1_diff = sparse_abs_sum(
            X_rebuilt[:, tfidf_dim : tfidf_dim + f1_dim]
            - X_original[:, tfidf_dim : tfidf_dim + f1_dim]
        )
        f3_diff = sparse_abs_sum(
            X_rebuilt[:, tfidf_dim + f1_dim : tfidf_dim + f1_dim + f3_dim]
            - X_original[:, tfidf_dim + f1_dim : tfidf_dim + f1_dim + f3_dim]
        )

        p_orig = model.predict_proba(X_original)[0]
        p_rebuilt = model.predict_proba(X_rebuilt)[0]

        print(
            f"\n[ID={sample_id}] label={id_to_label.get(sample_id)} url={url[:100]}\n"
            f"original nnz={X_original.nnz} rebuilt nnz={X_rebuilt.nnz}\n"
            f"abs diff sum={abs_sum:.8f} max diff={max_diff:.8f}\n"
            f"F2 diff={f2_diff:.8f} | F1 diff={f1_diff:.8f} | F3-F15 diff={f3_diff:.8f}\n"
            f"predict original: benign={p_orig[0]:.6f} phishing={p_orig[1]:.6f}\n"
            f"predict rebuilt : benign={p_rebuilt[0]:.6f} phishing={p_rebuilt[1]:.6f}"
        )

        if abs_sum > args.tolerance:
            any_failed = True
            print("[ERROR] Training vector and inference vector do not match.")

    if any_failed:
        raise RuntimeError(
            f"Pipeline consistency check failed. max_abs_sum={max_abs_sum:.8f}, tolerance={args.tolerance}"
        )

    print(f"\n[PASS] Pipeline consistency check passed. max_abs_sum={max_abs_sum:.8f}")


if __name__ == "__main__":
    main()
