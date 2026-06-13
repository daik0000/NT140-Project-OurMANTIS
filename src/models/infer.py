import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import requests

from .config import (
    DEFAULT_MODELS_DIR,
    DEFAULT_OUTPUT_DIR,
    DEFAULT_THRESHOLD,
    DEFAULT_USER_AGENT,
    build_feature_matrix_from_html,
    ensure_utf8_stdio,
    load_inference_artifacts,
    normalize_candidate_url,
    normalize_url_for_features,
    verify_model_feature_dim,
)


def fetch_html(url: str, timeout: int = 10, user_agent: str = DEFAULT_USER_AGENT) -> Dict[str, Any]:
    headers = {"User-Agent": user_agent}
    last_error = None

    for candidate in normalize_candidate_url(url):
        try:
            response = requests.get(
                candidate,
                timeout=timeout,
                headers=headers,
                allow_redirects=True,
            )
            response.raise_for_status()
            return {
                "requested_url": url,
                "final_url": response.url,
                "status_code": response.status_code,
                "html": response.text,
                "error": None,
            }
        except Exception as exc:
            last_error = exc

    return {
        "requested_url": url,
        "final_url": None,
        "status_code": None,
        "html": "",
        "error": str(last_error) if last_error else "Unknown fetch error",
    }


def predict_url(
    url: str,
    artifacts: Dict[str, Any],
    threshold: float = DEFAULT_THRESHOLD,
    timeout: int = 10,
    allow_url_only: bool = False,
) -> Dict[str, Any]:
    fetch_result = fetch_html(url, timeout=timeout)
    html = fetch_result["html"]
    final_url = fetch_result["final_url"] or url
    feature_url = normalize_url_for_features(url)
    error = fetch_result["error"]

    if error and not allow_url_only:
        return {
            "url": url,
            "final_url": final_url,
            "html_fetched": False,
            "prediction": None,
            "prob_benign": None,
            "prob_phishing": None,
            "threshold": threshold,
            "feature_shape": None,
            "f1_shape": None,
            "f2_shape": None,
            "f3_f15": None,
            "fetch_status_code": fetch_result["status_code"],
            "error": error,
        }

    X, breakdown = build_feature_matrix_from_html(
        feature_url,
        html,
        artifacts,
        allow_url_only=allow_url_only,
    )
    model = artifacts["model"]
    verify_model_feature_dim(model, X)

    probs = model.predict_proba(X)[0]
    prob_benign = float(probs[0])
    prob_phishing = float(probs[1])
    prediction = "PHISHING" if prob_phishing >= threshold else "BENIGN"

    warning = None
    if breakdown["used_url_only"]:
        warning = (
            "Không fetch được HTML, F2 và F3-F15 đã bị zero hóa vì allow_url_only=True. "
            "Độ tin cậy của kết quả thấp hơn bình thường."
        )

    return {
        "url": url,
        "final_url": final_url,
        "feature_url": breakdown["normalized_url"],
        "html_fetched": bool(html),
        "prediction": prediction,
        "prob_benign": prob_benign,
        "prob_phishing": prob_phishing,
        "threshold": threshold,
        "feature_shape": breakdown["feature_shape"],
        "f1_shape": breakdown["f1_shape"],
        "f2_shape": breakdown["f2_shape"],
        "f3_f15": breakdown["f3_f15"],
        "fetch_status_code": fetch_result["status_code"],
        "error": error,
        "warning": warning,
    }


def read_urls_from_csv(path: Path) -> List[str]:
    df = pd.read_csv(path)
    if df.empty:
        return []
    if "url" in df.columns:
        return df["url"].dropna().astype(str).tolist()
    return df.iloc[:, 0].dropna().astype(str).tolist()


def main():
    ensure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Inference cho phishing detector")
    parser.add_argument("--url", help="Một URL đơn để dự đoán")
    parser.add_argument("--input", help="CSV chứa danh sách URL")
    parser.add_argument("--output", help="CSV output cho batch inference")
    parser.add_argument("--models-dir", default=str(DEFAULT_MODELS_DIR), help="Thư mục chứa model/artifact")
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD, help="Threshold phân loại")
    parser.add_argument("--timeout", type=int, default=10, help="Timeout requests.get")
    parser.add_argument(
        "--allow-url-only",
        action="store_true",
        help="Cho phép fallback chỉ dùng URL nếu fetch HTML thất bại",
    )
    args = parser.parse_args()

    if not args.url and not args.input:
        raise ValueError("Cần truyền --url hoặc --input.")
    if args.url and args.input:
        raise ValueError("Chỉ dùng một trong hai: --url hoặc --input.")

    artifacts = load_inference_artifacts(Path(args.models_dir))

    if args.url:
        result = predict_url(
            args.url,
            artifacts,
            threshold=args.threshold,
            timeout=args.timeout,
            allow_url_only=args.allow_url_only,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    urls = read_urls_from_csv(Path(args.input))
    results = [
        predict_url(
            url,
            artifacts,
            threshold=args.threshold,
            timeout=args.timeout,
            allow_url_only=args.allow_url_only,
        )
        for url in urls
    ]

    output_path = Path(args.output) if args.output else (DEFAULT_OUTPUT_DIR / "predictions_sample.csv")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()) if results else ["url"])
        writer.writeheader()
        writer.writerows(results)

    print(f"[SAVE] Batch predictions: {output_path}")
    print(f"[INFO] Total URLs       : {len(results)}")


if __name__ == "__main__":
    main()
