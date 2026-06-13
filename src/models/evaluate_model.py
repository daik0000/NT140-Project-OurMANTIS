import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.model_selection import train_test_split

from .config import (
    DEFAULT_CSV_PATH,
    DEFAULT_MODELS_DIR,
    DEFAULT_OUTPUT_DIR,
    ensure_utf8_stdio,
    label_distribution,
    load_training_vectors,
)
from .train_model import compute_metrics


def main():
    ensure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Evaluate trained phishing detector")
    parser.add_argument("--x-path", required=True, help="Đường dẫn output/X_full.npz")
    parser.add_argument("--vectors-path", required=True, help="Đường dẫn output/vectors_full.npz")
    parser.add_argument("--models-dir", default=str(DEFAULT_MODELS_DIR), help="Thư mục chứa model")
    parser.add_argument("--threshold", type=float, default=0.5, help="Threshold dùng để convert probability")
    parser.add_argument(
        "--csv-path",
        default=str(DEFAULT_CSV_PATH),
        help="CSV gốc để map id -> url khi in sample predictions",
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="Thư mục lưu evaluation_report",
    )
    args = parser.parse_args()

    x_path = Path(args.x_path)
    vectors_path = Path(args.vectors_path)
    models_dir = Path(args.models_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    model_path = models_dir / "xgb_phishing.pkl"
    if not model_path.exists():
        raise FileNotFoundError(f"Thiếu {model_path}. Hãy chạy train_model.py trước.")

    X, y, ids = load_training_vectors(x_path, vectors_path)
    model = joblib.load(model_path)

    _, X_test, _, y_test, _, ids_test = train_test_split(
        X, y, ids, test_size=0.2, random_state=42, stratify=y
    )

    y_prob = model.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= args.threshold).astype(int)
    metrics = compute_metrics(y_test, y_pred, y_prob)

    print("=" * 72)
    print("EVALUATE PHISHING DETECTOR")
    print("=" * 72)
    print(f"[INFO] test distribution: {label_distribution(y_test)}")
    print(metrics["classification_report"])
    print(f"[INFO] confusion matrix: {metrics['confusion_matrix']}")
    print(
        "[INFO] Accuracy={accuracy:.6f} Precision={precision:.6f} Recall={recall:.6f} "
        "F1={f1_score:.6f} FPR={fpr:.6f} TPR={tpr:.6f} AUC={auc:.6f}".format(**metrics)
    )

    id_to_url = {}
    csv_path = Path(args.csv_path)
    if csv_path.exists():
        df = pd.read_csv(csv_path)
        id_to_url = dict(zip(df.iloc[:, 0].astype(int), df.iloc[:, 1].astype(str)))

    rows = []
    for sample_id, y_true, pred, prob in zip(ids_test, y_test, y_pred, y_prob):
        rows.append(
            {
                "id": int(sample_id),
                "url": id_to_url.get(int(sample_id), ""),
                "y_true": int(y_true),
                "y_pred": int(pred),
                "prob_benign": float(1.0 - prob),
                "prob_phishing": float(prob),
                "correct": bool(int(y_true) == int(pred)),
            }
        )

    df_pred = pd.DataFrame(rows)
    correct_benign = df_pred[(df_pred["y_true"] == 0) & (df_pred["correct"])].head(10)
    correct_phishing = df_pred[(df_pred["y_true"] == 1) & (df_pred["correct"])].head(10)
    wrong_preds = df_pred[~df_pred["correct"]].head(10)

    print("\n[INFO] 10 correct benign")
    print(correct_benign.to_string(index=False))
    print("\n[INFO] 10 correct phishing")
    print(correct_phishing.to_string(index=False))
    print("\n[INFO] 10 wrong predictions")
    print(wrong_preds.to_string(index=False))

    csv_report_path = output_dir / "evaluation_report.csv"
    json_report_path = output_dir / "evaluation_report.json"
    df_pred.to_csv(csv_report_path, index=False, encoding="utf-8")
    with open(json_report_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "threshold": args.threshold,
                "metrics": metrics,
                "report_rows": len(rows),
                "model_path": str(model_path),
            },
            f,
            indent=2,
            ensure_ascii=False,
        )

    print(f"\n[SAVE] CSV report : {csv_report_path}")
    print(f"[SAVE] JSON report: {json_report_path}")


if __name__ == "__main__":
    main()
