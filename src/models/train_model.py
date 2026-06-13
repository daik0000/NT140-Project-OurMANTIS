import argparse
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from .config import (
    DEFAULT_MODELS_DIR,
    copy_required_artifacts,
    ensure_utf8_stdio,
    ids_are_sorted,
    inspect_matrix,
    label_distribution,
    load_feature_config,
    load_training_vectors,
    maybe_sort_by_ids,
)


def compute_metrics(y_true, y_pred, y_prob):
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        "auc": float(roc_auc_score(y_true, y_prob)),
        "fpr": float(fpr),
        "tpr": float(tpr),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "classification_report": classification_report(
            y_true, y_pred, target_names=["benign", "phishing"], zero_division=0
        ),
    }
    return metrics


def build_xgb_classifier(use_gpu: bool):
    from xgboost import XGBClassifier

    params = {
        "n_estimators": 300,
        "max_depth": 6,
        "learning_rate": 0.1,
        "subsample": 0.9,
        "colsample_bytree": 0.9,
        "random_state": 42,
        "eval_metric": "logloss",
        "n_jobs": -1,
    }
    if use_gpu:
        params["device"] = "cuda"
    try:
        model = XGBClassifier(**params)
        return model, params
    except TypeError as exc:
        if use_gpu:
            params.pop("device", None)
            model = XGBClassifier(**params)
            return model, {**params, "device": f"fallback_cpu_due_to: {exc}"}
        raise


def main():
    ensure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Train XGBoost cho phishing detector")
    parser.add_argument("--x-path", required=True, help="Đường dẫn output/X_full.npz")
    parser.add_argument("--vectors-path", required=True, help="Đường dẫn output/vectors_full.npz")
    parser.add_argument("--models-dir", default=str(DEFAULT_MODELS_DIR), help="Thư mục lưu model/artifact")
    parser.add_argument("--test-size", type=float, default=0.2, help="Tỷ lệ test split, mặc định 0.2")
    parser.add_argument("--threshold", type=float, default=0.5, help="Threshold mặc định để report")
    parser.add_argument("--use-gpu", action="store_true", help="Ưu tiên dùng GPU nếu XGBoost hỗ trợ")
    parser.add_argument("--sort-by-id", action="store_true", help="Sort X, y, ids đồng thời theo id trước khi split")
    args = parser.parse_args()

    x_path = Path(args.x_path)
    vectors_path = Path(args.vectors_path)
    models_dir = Path(args.models_dir)
    models_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 72)
    print("TRAIN PHISHING DETECTOR")
    print("=" * 72)
    print(f"[INFO] x_path        : {x_path}")
    print(f"[INFO] vectors_path  : {vectors_path}")
    print(f"[INFO] models_dir    : {models_dir}")

    X, y, ids = load_training_vectors(x_path, vectors_path)
    ids_sorted_before = ids_are_sorted(ids)

    print(f"[INFO] X shape       : {X.shape}")
    print(f"[INFO] y shape       : {y.shape}")
    print(f"[INFO] ids shape     : {ids.shape}")
    print(f"[INFO] y distribution: {label_distribution(y)}")
    print(f"[INFO] ids first 10  : {ids[:10].tolist()}")
    print(f"[INFO] ids sorted?   : {ids_sorted_before}")
    print(f"[INFO] unique ids    : {len(np.unique(ids))}")

    if not (X.shape[0] == len(y) == len(ids)):
        raise ValueError(
            f"Mismatch số sample: X={X.shape[0]}, len(y)={len(y)}, len(ids)={len(ids)}"
        )

    matrix_info = inspect_matrix(X)
    print(f"[INFO] matrix info   : {matrix_info}")
    if not matrix_info["all_finite"]:
        raise ValueError("X chứa NaN hoặc Inf. Hãy kiểm tra lại pipeline feature extraction.")
    if len(np.unique(ids)) != len(ids):
        raise ValueError("ids bị trùng. Không thể đảm bảo alignment an toàn.")

    X, y, ids, sorted_flag = maybe_sort_by_ids(X, y, ids, args.sort_by_id)
    if sorted_flag:
        print("[INFO] Đã sort X, y, ids cùng lúc theo id vì bật --sort-by-id")

    X_train, X_test, y_train, y_test, ids_train, ids_test = train_test_split(
        X,
        y,
        ids,
        test_size=args.test_size,
        random_state=42,
        stratify=y,
    )
    print(f"[INFO] train size    : {X_train.shape[0]}")
    print(f"[INFO] test size     : {X_test.shape[0]}")

    model, model_params = build_xgb_classifier(args.use_gpu)
    print(f"[INFO] model params  : {json.dumps(model_params, ensure_ascii=False)}")
    print("[INFO] Bắt đầu train XGBoost...")
    try:
        model.fit(X_train, y_train)
    except Exception as exc:
        if args.use_gpu:
            print(f"[WARN] Train bằng GPU thất bại: {exc}")
            print("[WARN] Fallback sang CPU để tiếp tục train.")
            model, model_params = build_xgb_classifier(False)
            model.fit(X_train, y_train)
        else:
            raise

    y_prob = model.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= args.threshold).astype(int)
    metrics = compute_metrics(y_test, y_pred, y_prob)

    print("\n[RESULT] Classification report")
    print(metrics["classification_report"])
    print("[RESULT] Confusion matrix")
    print(metrics["confusion_matrix"])
    print(
        "[RESULT] Accuracy={accuracy:.6f} Precision={precision:.6f} Recall={recall:.6f} "
        "F1={f1_score:.6f} FPR={fpr:.6f} TPR={tpr:.6f} AUC={auc:.6f}".format(**metrics)
    )

    model_path = models_dir / "xgb_phishing.pkl"
    joblib.dump(model, model_path)
    copied = copy_required_artifacts(models_dir)
    feature_config = load_feature_config(models_dir)

    report = {
        "x_path": str(x_path),
        "vectors_path": str(vectors_path),
        "models_dir": str(models_dir),
        "model_path": str(model_path),
        "copied_artifacts": copied,
        "feature_config": feature_config,
        "threshold": args.threshold,
        "sort_by_id": bool(args.sort_by_id),
        "sorted_applied": bool(sorted_flag),
        "matrix_info": matrix_info,
        "x_shape": list(X.shape),
        "y_distribution": label_distribution(y),
        "ids_sorted_before": ids_sorted_before,
        "ids_first_10": ids[:10].tolist(),
        "train_size": int(X_train.shape[0]),
        "test_size": int(X_test.shape[0]),
        "train_ids_first_10": ids_train[:10].tolist(),
        "test_ids_first_10": ids_test[:10].tolist(),
        "model_params": model_params,
        "metrics": metrics,
    }

    report_path = models_dir / "training_report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"[SAVE] Model          : {model_path}")
    print(f"[SAVE] Training report: {report_path}")
    for name, dst in copied.items():
        print(f"[SAVE] {name:16}: {dst}")


if __name__ == "__main__":
    main()
