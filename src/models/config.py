import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from scipy import sparse
from scipy.sparse import csr_matrix, hstack


PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent.parent
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "output"
DEFAULT_DATA_DIR = PROJECT_ROOT / "data" / "extracted"
DEFAULT_CSV_PATH = DEFAULT_DATA_DIR / "ID__URLs_labell.csv"
DEFAULT_HTML_DIR = DEFAULT_DATA_DIR / "sourc_Data(D1)"

URL_MAX_LEN = 200
TFIDF_MAX_FEATURES = 25000
TFIDF_ANALYZER = "char"
TFIDF_NGRAM_RANGE = (1, 3)
F3_F15_NAMES = [f"F{i}" for i in range(3, 16)]
FEATURE_ORDER = ["F2", "F1", "F3_F15"]
LABEL_MAPPING = {"benign": 0, "phishing": 1}
DEFAULT_THRESHOLD = 0.5
DEFAULT_USER_AGENT = (
    "MANTIS-Phishing-Detector/1.0 "
    "(compatible; research-project; +https://example.local)"
)


def ensure_feature_extraction_import() -> None:
    feature_dir = PROJECT_ROOT / "src" / "features"
    for path in (feature_dir, PROJECT_ROOT):
        path_str = str(path)
        if path_str not in sys.path:
            sys.path.insert(0, path_str)


def ensure_utf8_stdio() -> None:
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def get_feature_config() -> Dict[str, Any]:
    return {
        "feature_order": FEATURE_ORDER,
        "url_max_len": URL_MAX_LEN,
        "tfidf_max_features": TFIDF_MAX_FEATURES,
        "tfidf_analyzer": TFIDF_ANALYZER,
        "tfidf_ngram_range": list(TFIDF_NGRAM_RANGE),
        "f3_f15_names": F3_F15_NAMES,
        "label_mapping": LABEL_MAPPING,
    }


def save_feature_config(path: Path, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    config = get_feature_config()
    if extra:
        config.update(extra)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)
    return config


def load_feature_config(models_dir: Path) -> Dict[str, Any]:
    config_path = models_dir / "feature_config.json"
    if not config_path.exists():
        raise FileNotFoundError(
            f"Thiếu {config_path}. Hãy chạy extract_features.py và train_model.py trước."
        )
    with open(config_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_training_vectors(x_path: Path, vectors_path: Path):
    if not x_path.exists():
        raise FileNotFoundError(f"Không tìm thấy file feature matrix: {x_path}")
    if not vectors_path.exists():
        raise FileNotFoundError(f"Không tìm thấy file labels/ids: {vectors_path}")

    X = sparse.load_npz(str(x_path))
    data = np.load(str(vectors_path))

    if "y" not in data or "ids" not in data:
        raise KeyError(
            f"{vectors_path} phải chứa hai mảng 'y' và 'ids' do build_vectors.py tạo ra."
        )

    y = data["y"]
    ids = data["ids"]
    return X, y, ids


def inspect_matrix(X) -> Dict[str, Any]:
    if sparse.issparse(X):
        data = X.data
        nnz = int(X.nnz)
    else:
        data = np.asarray(X)
        nnz = int(np.count_nonzero(data))

    finite_mask = np.isfinite(data) if data.size else np.array([], dtype=bool)
    return {
        "shape": list(X.shape),
        "nnz": nnz,
        "has_nan": bool(np.isnan(data).any()) if data.size else False,
        "has_inf": bool(np.isinf(data).any()) if data.size else False,
        "all_finite": bool(finite_mask.all()) if data.size else True,
    }


def label_distribution(y: np.ndarray) -> Dict[str, int]:
    values, counts = np.unique(y, return_counts=True)
    return {str(int(v)): int(c) for v, c in zip(values, counts)}


def ids_are_sorted(ids: np.ndarray) -> bool:
    if len(ids) <= 1:
        return True
    return bool(np.all(ids[:-1] <= ids[1:]))


def maybe_sort_by_ids(X, y: np.ndarray, ids: np.ndarray, enabled: bool):
    if not enabled:
        return X, y, ids, False
    order = np.argsort(ids)
    return X[order], y[order], ids[order], True


def copy_required_artifacts(models_dir: Path) -> Dict[str, str]:
    output_dir = DEFAULT_OUTPUT_DIR
    feature_config_src = output_dir / "feature_config.json"
    if not feature_config_src.exists():
        save_feature_config(feature_config_src)

    mapping = {
        output_dir / "tfidf_vectorizer.pkl": models_dir / "tfidf_vectorizer.pkl",
        output_dir / "url_tokenizer.pkl": models_dir / "url_tokenizer.pkl",
        feature_config_src: models_dir / "feature_config.json",
    }

    import shutil

    copied: Dict[str, str] = {}
    for src, dst in mapping.items():
        if not src.exists():
            raise FileNotFoundError(
                f"Thiếu artifact {src}. Hãy chạy extract_features.py trước khi train/infer."
            )
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        copied[src.name] = str(dst)
    return copied


def load_inference_artifacts(models_dir: Path) -> Dict[str, Any]:
    ensure_feature_extraction_import()
    from feature_extraction import HyperlinkFeatureExtractor, TextualContentExtractor

    model_path = models_dir / "xgb_phishing.pkl"
    vectorizer_path = models_dir / "tfidf_vectorizer.pkl"
    tokenizer_path = models_dir / "url_tokenizer.pkl"

    missing = [str(p) for p in (model_path, vectorizer_path, tokenizer_path) if not p.exists()]
    if missing:
        raise FileNotFoundError(
            "Thiếu artifact cho inference:\n- "
            + "\n- ".join(missing)
            + "\nHãy chạy extract_features.py và train_model.py trước."
        )

    model = joblib.load(model_path)
    vectorizer = joblib.load(vectorizer_path)
    url_tokenizer = joblib.load(tokenizer_path)
    feature_config = load_feature_config(models_dir)

    text_extractor = TextualContentExtractor(
        max_features=feature_config.get("tfidf_max_features", TFIDF_MAX_FEATURES)
    )
    text_extractor.vectorizer = vectorizer
    text_extractor._is_fitted = True

    hyperlink_extractor = HyperlinkFeatureExtractor()

    return {
        "model": model,
        "vectorizer": vectorizer,
        "url_tokenizer": url_tokenizer,
        "feature_config": feature_config,
        "text_extractor": text_extractor,
        "hyperlink_extractor": hyperlink_extractor,
    }


def normalize_candidate_url(url: str) -> List[str]:
    url = (url or "").strip()
    if not url:
        return []
    if url.startswith(("http://", "https://")):
        return [url]
    return [f"https://{url}", f"http://{url}"]


def normalize_url_for_features(url: str) -> str:
    """
    Chuẩn hóa URL đúng theo logic training hiện có trong extract_features.py:
    nếu thiếu scheme thì thêm http:// chứ không phải https://.
    """
    url = (url or "").strip()
    if not url:
        return url
    if url.startswith(("http://", "https://")):
        return url
    return f"http://{url}"


def build_feature_matrix_from_html(
    url: str,
    html: str,
    artifacts: Dict[str, Any],
    allow_url_only: bool = False,
) -> Tuple[sparse.csr_matrix, Dict[str, Any]]:
    feature_config = artifacts["feature_config"]
    text_extractor = artifacts["text_extractor"]
    hyperlink_extractor = artifacts["hyperlink_extractor"]
    url_tokenizer = artifacts["url_tokenizer"]
    vectorizer = artifacts["vectorizer"]

    full_url = normalize_url_for_features(url)
    if not full_url:
        raise ValueError("URL rỗng, không thể extract feature.")

    if html is None:
        html = ""

    used_url_only = False
    if not html and not allow_url_only:
        raise ValueError(
            "Không lấy được HTML và allow_url_only=False. "
            "Hãy bật --allow-url-only hoặc kiểm tra kết nối/fetch."
        )
    if not html and allow_url_only:
        used_url_only = True

    f1 = url_tokenizer.transform([full_url]).astype(np.float32)
    f1_sparse = csr_matrix(f1)

    if html:
        raw_text = text_extractor.extract_text_from_html(html)
        processed_text = text_extractor._preprocess_text(raw_text)
        f2_sparse = vectorizer.transform([processed_text]).tocsr()
        f3_f15_dict = hyperlink_extractor.extract(html, full_url)
        f3_f15_array = np.array(
            [[f3_f15_dict[name] for name in feature_config["f3_f15_names"]]],
            dtype=np.float32,
        )
    else:
        f2_sparse = csr_matrix((1, len(vectorizer.vocabulary_)), dtype=np.float32)
        f3_f15_dict = {name: 0.0 for name in feature_config["f3_f15_names"]}
        f3_f15_array = np.zeros((1, len(feature_config["f3_f15_names"])), dtype=np.float32)
        processed_text = ""

    f3_sparse = csr_matrix(f3_f15_array)
    X = hstack([f2_sparse, f1_sparse, f3_sparse]).tocsr()

    expected_order = feature_config.get("feature_order")
    if expected_order != FEATURE_ORDER:
        raise ValueError(
            f"feature_config.json có feature_order={expected_order}, expected={FEATURE_ORDER}"
        )

    breakdown = {
        "normalized_url": full_url,
        "used_url_only": used_url_only,
        "processed_text": processed_text,
        "feature_shape": list(X.shape),
        "f1_shape": list(f1_sparse.shape),
        "f2_shape": list(f2_sparse.shape),
        "f3_f15_shape": list(f3_sparse.shape),
        "f3_f15": f3_f15_dict,
    }
    return X, breakdown


def verify_model_feature_dim(model, X) -> None:
    model_features = getattr(model, "n_features_in_", None)
    if model_features is not None and X.shape[1] != model_features:
        raise ValueError(
            "Sai số chiều feature giữa inference và model: "
            f"X.shape[1]={X.shape[1]} nhưng model.n_features_in_={model_features}. "
            "Training và inference đang không đồng nhất."
        )
