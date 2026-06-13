import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

from .config import (
    DEFAULT_MODELS_DIR,
    DEFAULT_THRESHOLD,
    ensure_utf8_stdio,
    load_inference_artifacts,
)
from .infer import predict_url


class PhishingDetectorAdapter:
    def __init__(self, artifacts, threshold: float = DEFAULT_THRESHOLD, timeout: int = 10):
        self.artifacts = artifacts
        self.threshold = threshold
        self.timeout = timeout

    def predict(self, url: str) -> Dict[str, Any]:
        return predict_url(
            url,
            self.artifacts,
            threshold=self.threshold,
            timeout=self.timeout,
            allow_url_only=True,
        )


class MantisPhishingIntegration:
    def __init__(self, phishing_detector, mantis_threshold=0.8, phishing_threshold=0.5):
        self.phishing_detector = phishing_detector
        self.mantis_threshold = mantis_threshold
        self.phishing_threshold = phishing_threshold

    def decide(self, url, mantis_result=None):
        mantis_result = mantis_result or {}
        domain = mantis_result.get("domain") or url
        mantis_prediction = mantis_result.get("mantis_prediction", "UNKNOWN")
        mantis_prob = float(mantis_result.get("mantis_prob_malicious", 0.0) or 0.0)

        if mantis_prediction == "MALICIOUS" and mantis_prob >= self.mantis_threshold:
            phishing_result = None
            final_decision = "MALICIOUS_DOMAIN"
            reason = "MANTIS đã đánh dấu domain malicious với confidence cao."
        else:
            phishing_result = self.phishing_detector.predict(url)
            if (
                phishing_result["prediction"] == "PHISHING"
                and phishing_result["prob_phishing"] >= self.phishing_threshold
            ):
                final_decision = "PHISHING_URL"
                reason = "MANTIS chưa chắc chắn, nhưng phishing detector thấy đặc trưng phishing rõ."
            else:
                final_decision = "BENIGN_OR_LOW_RISK"
                reason = "Không có tín hiệu mạnh từ MANTIS hoặc phishing detector."

        return {
            "url": url,
            "domain": domain,
            "mantis": mantis_result,
            "phishing": phishing_result,
            "final_decision": final_decision,
            "reason": reason,
        }


def run_demo(models_dir: Path):
    artifacts = load_inference_artifacts(models_dir)
    detector = PhishingDetectorAdapter(artifacts)
    integration = MantisPhishingIntegration(detector)

    demo_inputs: List[Dict[str, Any]] = [
        {
            "url": "https://example.com",
            "mantis": {
                "domain": "example.com",
                "mantis_prediction": "BENIGN",
                "mantis_prob_malicious": 0.10,
            },
        },
        {
            "url": "paypal-login-security-check.example",
            "mantis": {
                "domain": "paypal-login-security-check.example",
                "mantis_prediction": "UNKNOWN",
                "mantis_prob_malicious": 0.45,
            },
        },
        {
            "url": "http://suspicious-hosted-login.example/path",
            "mantis": {
                "domain": "suspicious-hosted-login.example",
                "mantis_prediction": "MALICIOUS",
                "mantis_prob_malicious": 0.95,
            },
        },
    ]

    print("=" * 72)
    print("DEMO MANTIS + PHISHING DETECTOR")
    print("=" * 72)
    for item in demo_inputs:
        result = integration.decide(item["url"], item["mantis"])
        print(json.dumps(result, indent=2, ensure_ascii=False))


def main():
    ensure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Tích hợp phishing detector vào logic cascade của MANTIS")
    parser.add_argument("--models-dir", default=str(DEFAULT_MODELS_DIR), help="Thư mục model/artifact")
    parser.add_argument("--demo", action="store_true", help="Chạy demo tích hợp")
    args = parser.parse_args()

    if not args.demo:
        raise ValueError("Hiện tại file này cung cấp demo qua --demo.")

    run_demo(Path(args.models_dir))


if __name__ == "__main__":
    main()
