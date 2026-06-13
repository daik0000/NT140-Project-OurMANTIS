# Hệ thống Phát hiện Website Phishing — Tái tạo Phương pháp từ Bài báo

Dự án này tái tạo lại phương pháp từ bài báo:

> *"An effective detection approach for phishing websites using URL and HTML features"*  
> Aljofey et al., Scientific Reports, 2022 — [DOI: 10.1038/s41598-022-10841-5](https://doi.org/10.1038/s41598-022-10841-5)

Kết hợp thêm **MANTIS - Phishing Detection via Benign Site Graph** để cải thiện độ chính xác.

---

## 📋 Tóm tắt Dự án

### ❌ Vấn đề

Website phishing giả mạo các trang web hợp pháp để đánh cắp thông tin đăng nhập. Các phương pháp phát hiện hiện tại dựa vào **các dịch vụ bên thứ ba** (WHOIS, Google PageRank, DNS) — chậm, không đáng tin cậy và dễ bị vượt qua.

### ✅ Giải pháp

Dự án đề xuất một phương pháp **chỉ phía người dùng** sử dụng **URL** và **mã HTML** — không cần tra cứu bên ngoài. Xử lý thời gian thực (~2-3 giây trên mỗi trang web).

### 🔄 Quy trình (3 Giai đoạn)

```
┌──────────────────────────────────────────────────────────────────┐
│  Phase 1: Feature Generation                                     │
│  ┌──────────────┐  ┌──────────────────┐  ┌────────────────────┐  │
│  │  URL String   │  │  HTML Source Code │  │  HTML Source Code  │  │
│  │      ↓        │  │        ↓          │  │        ↓          │  │
│  │  F1: Char     │  │  F2: Text → TF-IDF│  │  F3-F15: Links,  │  │
│  │  Sequences    │  │  (char-level)     │  │  Forms, Ratios   │  │
│  │  (200-dim)    │  │  (~20K-dim)       │  │  (13-dim)        │  │
│  └──────────────┘  └──────────────────┘  └────────────────────┘  │
└──────────────────────────────────────────────────────────────────┘
                              ↓
┌──────────────────────────────────────────────────────────────────┐
│  Phase 2: Feature Vectorization                                  │
│                                                                  │
│  F_V = F_T ∪ F_U ∪ F_H                                          │
│      = ⟨t₁,...,t_D, c₁,...,c₂₀₀, f₃,...,f₁₅⟩                    │
│      = ⟨── F2 ──, ── F1 ──, ── F3-F15 ──⟩                       │
│                                                                  │
│  Total dimensions: D + 200 + 13 ≈ 20,545                        │
└──────────────────────────────────────────────────────────────────┘
                              ↓
┌──────────────────────────────────────────────────────────────────┐
│  Phase 3: Detection (Classification)                             │
│                                                                  │
│  XGBoost Classifier → Phishing (+1) or Benign (-1)               │
│                                                                  │
│  Train/Test split: 80/20                                         │
│  Reported accuracy: 96.76% on D1 dataset                         │
└──────────────────────────────────────────────────────────────────┘
```

### 15 Features Detail

| Feature | Name | Type | Source | Output |
|---------|------|------|--------|--------|
| **F1** | URL character sequences | New | URL string | 200-dim int vector (char→index, padded) |
| **F2** | Textual content TF-IDF | New | HTML text + noisy tag attrs | ~20K-dim float vector (char-level TF-IDF) |
| **F3** | Script files ratio | New | HTML | `script[src] / total_links` |
| **F4** | CSS files ratio | New | HTML | `link[href] / total_links` |
| **F5** | Image files ratio | New | HTML | `img[src] / total_links` |
| **F6** | Anchor files ratio | New | HTML | `a[href] / total_links` |
| **F7** | Null hyperlinks ratio | New | HTML | `null_links / total_links` |
| **F8** | Anchor without href ratio | Adapted | HTML | `a_no_href / total_links` |
| **F9** | Total hyperlinks count | Adapted | HTML | count of all hyperlink tags |
| **F10** | Internal hyperlinks ratio | Adapted | HTML + URL | `internal / total_links` |
| **F11** | External hyperlinks ratio | Adapted | HTML + URL | `external / total_links` |
| **F12** | External/Internal ratio | Adapted | HTML + URL | `external / internal` |
| **F13** | Error hyperlinks ratio | Adapted | HTML | `invalid_links / total_links` |
| **F14** | Total forms count | New | HTML | count of all `<form>` tags |
| **F15** | Suspicious form action ratio | Adapted | HTML + URL | `suspicious_forms / total_forms` |

> **Null links (F7):** `href="#"`, `href="#section"`, `href="javascript:void(0);"`, empty href  
> **Suspicious form (F15):** action is empty, points to external domain, or is invalid URL

### Paper's Results

| Model | Accuracy | FPR | TPR | F-Score |
|-------|----------|-----|-----|---------|
| **XGBoost** | **96.76%** | 1.39% | 94.56% | 96.38% |
| Random Forest | 96.56% | 1.24% | 93.99% | 96.17% |
| DNN | 95.20% | — | — | — |
| CNN | 95.38% | — | — | — |

---

## Our Reproduction Pipeline

```
Step 1               Step 2                 Step 3               Step 4
download_dataset.py → extract_features.py → build_vectors.py → train_model.py (TODO)
       ↓                     ↓                     ↓                   ↓
  data/extracted/      output/features.csv    output/vectors.npz    model.pkl
                       output/f2_tfidf.npz
```

---

### Step 1: `download_dataset.py` — Download Dataset

Downloads the paper's dataset (D1) from Google Drive and extracts it.

```bash
python download_dataset.py
```

**Output:**

```
data/extracted/
├── ID__URLs_labell.csv          # 60,252 rows: id, url, label (+1/-1)
├── URLs_id_map.txt              # Same mapping in txt format
└── sourc_Data(D1)/              # HTML source files
    ├── 1304.txt                 # HTML for id=1304
    ├── 5535.txt                 # HTML for id=5535
    └── ...                      # ~60,246 files
```

> **Note:** If download fails, manually download from the Google Drive link in the paper and extract to `data/extracted/`.

---

### Step 2: `extract_features.py` — Extract F1–F15

Reads the dataset, extracts all 15 features, and saves results with per-step **checkpointing** (resumes from where it stopped if interrupted).

```bash
python extract_features.py          # run with checkpoints
python extract_features.py --clean  # delete checkpoints, start fresh
```

**Steps performed:**

| Step | What | Checkpoint file | Time (~60K pages) |
|------|------|----------------|-------------------|
| 1 | Load CSV + index HTML files | `checkpoints/records.json` | ~5s |
| 2 | Extract F3–F15 (hyperlinks, forms) | `checkpoints/f3_15.npy` | ~7 min |
| 3 | Extract F1 (URL char sequences) | `checkpoints/f1.npy` | ~5s |
| 4 | Extract F2 (TF-IDF from HTML text) | `checkpoints/f2_tfidf.npz` | ~15 min |
| 5 | Save final outputs | — | ~10s |

**Output:**

```
output/
├── features.csv               # id, url, label, F3..F15 (13 cols), F1_0..F1_199 (200 cols)
├── features_f2_tfidf.npz      # F2 TF-IDF sparse matrix (n × ~20K)
├── metadata.json              # dataset stats
└── checkpoints/               # intermediate checkpoints (safe to delete after done)
    ├── records.json
    ├── f3_15.npy
    ├── f1.npy
    └── f2_tfidf.npz
```

---

### Step 3: `build_vectors.py` — Combine into Training Vectors

Combines features into a single matrix ready for model training. Three modes available:

```bash
python build_vectors.py --mode full       # F2 + F1 + F3-F15 (~20,213 dims, highest accuracy)
python build_vectors.py --mode no_tfidf   # F1 + F3-F15 (213 dims, lighter)
python build_vectors.py --mode links      # F3-F15 only (13 dims, fastest)
python build_vectors.py --mode full --clean  # force rebuild
```

**Output (mode `full`):**

Vì mode `full` dùng **sparse matrix** (ma trận thưa, tiết kiệm bộ nhớ) nên output được tách thành **2 file**:

| File | Format | Chứa gì |
|------|--------|---------|
| `X_full.npz` | `scipy.sparse` | **Feature matrix** — mỗi hàng là 1 webpage, mỗi cột là 1 feature |
| `vectors_full.npz` | `numpy` | **Labels + IDs** — nhãn phishing/benign + id của từng webpage |

**Chi tiết `X_full.npz`** — Feature matrix `(n_samples, ~20213)`:

```
Mỗi hàng = 1 webpage, mỗi cột = 1 feature value

← ─── F2: TF-IDF (~20K cột) ─── →← ── F1: URL chars (200 cột) ── →← F3-F15 (13 cột) →
┌──────────────────────────────────┬────────────────────────────────┬───────────────────┐
│ 0.0  0.12  0.0  ...  0.05  0.0  │ 14  7  7  16  ...  0  0  0  0 │ 0.1  0.2  ... 1.0 │  ← webpage 1
│ 0.0  0.0   0.08 ...  0.0   0.03 │ 14  7  7  16  ...  0  0  0  0 │ 0.0  0.5  ... 0.0 │  ← webpage 2
│ ...                              │ ...                            │ ...               │
└──────────────────────────────────┴────────────────────────────────┴───────────────────┘
```

- Dùng **sparse format** vì F2 (TF-IDF) có ~20K cột nhưng hầu hết = 0, tiết kiệm RAM
- Load bằng `scipy.sparse.load_npz()`, trả về sparse matrix

**Chi tiết `vectors_full.npz`** — Labels và IDs:

```
y   = [1, 0, 1, 1, 0, ...]    ← 1 = phishing, 0 = benign
ids = [5535, 5704, 6123, ...]  ← ID tương ứng trong dataset gốc
```

**Output (mode `no_tfidf` / `links`):**

Gộp tất cả vào **1 file** `vectors_{mode}.npz` (dense, nhỏ hơn):

| Mode | File | X shape | Chứa |
|------|------|---------|------|
| `no_tfidf` | `vectors_no_tfidf.npz` | `(n, 213)` | F1 (200) + F3-F15 (13) |
| `links` | `vectors_links.npz` | `(n, 13)` | F3-F15 only |

---

**How to load for training:**

```python
# ══════════════════════════════════════════════════════
# Mode: full (sparse) — khuyến nghị, accuracy cao nhất
# ══════════════════════════════════════════════════════
from scipy import sparse
import numpy as np

X = sparse.load_npz("output/X_full.npz")           # (60100, ~20213) sparse matrix
data = np.load("output/vectors_full.npz")
y    = data["y"]                                     # (60100,) — labels: 1=phishing, 0=benign
ids  = data["ids"]                                   # (60100,) — webpage IDs

# Train XGBoost:
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
model = XGBClassifier()
model.fit(X_train, y_train)
print(f"Accuracy: {model.score(X_test, y_test):.4f}")

# ══════════════════════════════════════════════════════
# Mode: links hoặc no_tfidf (dense) — đơn giản hơn
# ══════════════════════════════════════════════════════
data = np.load("output/vectors_links.npz")
X, y = data["X"], data["y"]
# X shape: (60100, 13) — mỗi cột là F3, F4, ..., F15
```

---

### Step 4: `train_model.py` — Train XGBoost (TODO)

Load vectors từ Step 3 → train XGBoost → đánh giá → save model.

Mục tiêu: reproduce accuracy **96.76%** của paper trên dataset D1.

---

## Project Structure

```
├── download_dataset.py              # Step 1: download dataset from Google Drive
├── extract_features.py              # Step 2: extract F1-F15 features (with checkpoints)
├── build_vectors.py                 # Step 3: combine features into training vectors
├── requirements.txt                 # Python dependencies
├── paper.md                         # Detailed paper notes & feature formulas
├── README.md                        # This file
├── s41598-022-10841-5.pdf           # Original paper PDF
│
├── feature_extraction/              # Core feature extraction module
│   ├── feature_extraction.py        #   All 15 features (F1-F15) implementation
│   ├── utils.py                     #   URL parsing, domain extraction, text cleaning
│   ├── demo_features.py             #   Demo with sample pages
│   └── requirements.txt             #   Module-specific deps
│
├── data/extracted/                  # Downloaded dataset (Step 1 output)
│   ├── ID__URLs_labell.csv
│   └── sourc_Data(D1)/*.txt
│
└── output/                          # Extracted features & vectors (Steps 2-3 output)
    ├── features.csv
    ├── features_f2_tfidf.npz
    ├── vectors_*.npz
    └── checkpoints/
```

---

## Installation

```bash
pip install -r requirements.txt
```

**Dependencies:** beautifulsoup4, lxml, scikit-learn, numpy, pandas, nltk, tldextract, scipy

---

## Classes Reference

| Class | Feature | Input | Output |
|-------|---------|-------|--------|
| `URLCharSequenceExtractor` | F1 | `List[str]` (URLs) | `ndarray (n, 200)` |
| `TextualContentExtractor` | F2 | `List[str]` (HTMLs) | sparse `(n, D)` |
| `HyperlinkFeatureExtractor` | F3–F15 | `(html, url)` | `dict` or `ndarray (n, 13)` |
| `PhishingFeatureExtractor` | All | `(urls, htmls)` | `ndarray (n, D+213)` |

---

## Phishing Detector Package

Package `phishing_detector/` là bộ công cụ để **huấn luyện** và **suy luận** (inference) mô hình phát hiện phishing.

### Main Scripts

| Script | Purpose | Lệnh |
|--------|---------|------|
| `phishing_detector/train_model.py` | Train XGBoost từ vector `X_full.npz` + `vectors_full.npz` | `python -m phishing_detector.train_model --x-path output/X_full.npz --vectors-path output/vectors_full.npz --models-dir models` |
| `phishing_detector/infer.py` | Inference URL mới (fetch HTML + features + predict) | `python -m phishing_detector.infer --url "https://example.com"` |
| `phishing_detector/evaluate_model.py` | Evaluate trained model trên test set | `python -m phishing_detector.evaluate_model` |
| `phishing_detector/config.py` | Config & path constants | — |

### Usage

#### 1. Train Model

```bash
python -m phishing_detector.train_model \
    --x-path output/X_full.npz \
    --vectors-path output/vectors_full.npz \
    --models-dir models \
    --test-size 0.2 \
    --use-gpu
```

**Output:**
- `models/xgb_phishing.pkl` — Trained model
- `models/training_report.json` — Metrics, confusion matrix, etc.
- `models/feature_config.json` — Feature configuration

#### 2. Inference Single URL

```bash
python -m phishing_detector.infer \
    --url "https://suspicious-domain.com" \
    --models-dir models \
    --threshold 0.5
```

**Output:**
```json
{
  "url": "https://suspicious-domain.com",
  "prediction": "PHISHING",
  "prob_phishing": 0.92,
  "prob_benign": 0.08,
  "html_fetched": true
}
```

#### 3. Batch Inference (CSV)

```bash
python -m phishing_detector.infer \
    --input urls.csv \
    --output predictions.csv \
    --models-dir models \
    --timeout 10
```

#### 4. Evaluate Model

```bash
python -m phishing_detector.evaluate_model
```

---

## MANTIS Integration (Optional)

Thư mục `mantis_notebooks/` chứa notebooks để train **MANTIS detector** — sử dụng **graph của benign websites** để cải thiện phát hiện phishing.

### Setup MANTIS

```bash
cd mantis_notebooks
pip install -r requirements.txt
```

### Notebooks

| Notebook | Purpose |
|----------|---------|
| `01_mantis_train_local.ipynb` | Train MANTIS từ benign site graph |
| `03_phishing_train_local.ipynb` | Train XGBoost phishing detector (local version) |
| `05_mantis_plus_phishing.ipynb` | Combine MANTIS + phishing detector |

---

## Cấu trúc Thư mục Chi tiết

```
d:\HK4\NT140-AnToanMang\Project/
│
├── 📄 README.md                        ← Bạn đang đọc file này
├── 📄 requirements.txt                 ← Tất cả dependencies
├── 📄 paper.md                         ← Chi tiết công thức từ bài báo
│
├── 🐍 download_dataset.py              ← Tải dataset từ Google Drive
├── 🐍 extract_features.py              ← Trích xuất F1-F15 (có checkpoint)
├── 🐍 build_vectors.py                 ← Gộp features thành vector
├── 🐍 train_model.py                   ← Gọi train_model.py từ package
├── 🐍 evaluate_model.py                ← Gọi evaluate từ package
├── 🐍 infer.py                         ← Gọi inference từ package
│
├── 📁 feature_extraction/              ← Core feature extraction
│   ├── 🐍 feature_extraction.py        ← All 15 features
│   ├── 🐍 utils.py                     ← URL parsing, text cleaning
│   └── 📄 requirements.txt
│
├── 📁 phishing_detector/               ← Package: train + inference
│   ├── 🐍 __init__.py
│   ├── 🐍 config.py                    ← Configuration & paths
│   ├── 🐍 train_model.py               ← Train XGBoost
│   ├── 🐍 infer.py                     ← Inference on new URLs
│   ├── 🐍 evaluate_model.py            ← Evaluate test set
│   ├── 🐍 integrate_mantis.py          ← MANTIS integration
│   ├── 🐍 validate_pipeline.py         ← Validate pipeline
│   └── 📄 requirements.txt
│
├── 📁 mantis_notebooks/                ← MANTIS detector
│   ├── 📄 README_NOTEBOOKS.md
│   ├── 🐍 generate_notebooks.py
│   ├── 📁 notebooks/
│   │   ├── 📓 01_mantis_train_local.ipynb
│   │   ├── 📓 02_mantis_ondemand_local.ipynb
│   │   ├── 📓 03_phishing_train_local.ipynb
│   │   ├── 📓 04_phishing_inference_validate.ipynb
│   │   ├── 📓 05_mantis_plus_phishing.ipynb
│   │   ├── 📓 06_batch_predict_runner.ipynb
│   │   ├── 📓 07_lexical_rf_baseline.ipynb
│   │   └── 📓 08-09_comparison_notebooks.ipynb
│   ├── 📁 config/
│   │   └── vt_api_keys.txt
│   ├── 📁 data/
│   ├── 📁 models/
│   ├── 📁 outputs/
│   ├── 📁 src/
│   └── 📄 requirements.txt
│
├── 📁 data/                            ← Dataset (từ download_dataset.py)
│   ├── 📄 URLs_id_map.txt
│   └── 📁 extracted/
│       ├── 📄 ID__URLs_labell.csv      ← Labels
│       └── 📁 sourc_Data(D1)/          ← HTML files (~60K)
│
├── 📁 output/                          ← Features & vectors (từ extract/build)
│   ├── 📄 features.csv
│   ├── 📄 features_f2_tfidf.npz
│   ├── 📄 vectors_full.npz
│   ├── 📄 X_full.npz
│   ├── 📄 metadata.json
│   └── 📁 checkpoints/                 ← Intermediate checkpoints
│
├── 📁 models/                          ← Trained models
│   ├── 📄 feature_config.json
│   ├── 📄 training_report.json
│   └── 📁 phishing/
│
└── 📁 phishing_detector/               ← Package
    ├── 📁 README_PHISHING.md
    ├── 🐍 requirements.txt
    └── 🐍 validate_pipeline.py
```

---

## Các Bước Chạy Dự án (Quick Start)

### Option 1: Chạy Full Pipeline (Recommended)

```bash
# 1️⃣ Tải dataset
python download_dataset.py

# 2️⃣ Trích xuất features (15 phút)
python extract_features.py

# 3️⃣ Build vectors
python build_vectors.py --mode full

# 4️⃣ Train model
python -m phishing_detector.train_model \
    --x-path output/X_full.npz \
    --vectors-path output/vectors_full.npz \
    --models-dir models \
    --use-gpu
```

### Option 2: Dùng Vectors Có Sẵn (Nếu bạn có precomputed vectors)

```bash
# Bỏ qua steps 1-3, chỉ train
python -m phishing_detector.train_model \
    --x-path output/X_full.npz \
    --vectors-path output/vectors_full.npz \
    --models-dir models
```

### Option 3: Test Inference

```bash
# Single URL
python -m phishing_detector.infer --url "https://example.com" --models-dir models

# Batch (CSV)
python -m phishing_detector.infer --input urls.csv --output predictions.csv --models-dir models
```

---

## Performance Targets

| Metric | Paper | Our Reproduction | Notes |
|--------|-------|------------------|-------|
| **Accuracy** | 96.76% | TBD | Test set (20% of D1) |
| **Precision** | — | TBD | TP / (TP + FP) |
| **Recall** | 94.56% | TBD | TP / (TP + FN) |
| **F1-Score** | 96.38% | TBD | Harmonic mean |
| **FPR** | 1.39% | TBD | False positive rate |

---

## Dependencies & Installation

### Python Version
- Python 3.8+

### Install

```bash
pip install -r requirements.txt
```

### Requirements File

```
beautifulsoup4>=4.9.3          # HTML parsing
lxml>=4.6.3                    # XML/HTML processor
scikit-learn>=0.24.2           # ML utilities
xgboost>=1.5.0                 # XGBoost classifier
numpy>=1.20.0                  # Numerical
pandas>=1.3.0                  # Data frames
nltk>=3.6.0                    # NLP (stopwords, tokenization)
tldextract>=3.1.0              # TLD extraction
scipy>=1.7.0                   # Sparse matrices
requests>=2.26.0               # HTTP
gdown>=3.13.0                  # Google Drive download
joblib>=1.0.0                  # Model serialization
```

---

## Troubleshooting

### Q1: `download_dataset.py` bị lỗi network

**A:** Tải thủ công từ [Google Drive](https://drive.google.com/file/d/18ZZHsCeMmF9HKTaL_yd41oJ_3Fgk0gWE/view), giải nén vào `data/extracted/`

### Q2: `extract_features.py` quá lâu

**A:** 
- Dùng `--workers` để tăng số threads: `python extract_features.py --workers 32`
- Tương ứng CPU core của bạn
- Nếu bị interrupt, script sẽ resume từ checkpoint

### Q3: GPU memory error trong training

**A:** Dùng smaller batch size hoặc CPU:
```bash
python -m phishing_detector.train_model ... --use-gpu  # Disable GPU
```

### Q4: Lỗi `ModuleNotFoundError: phishing_detector`

**A:** Đảm bảo bạn đang chạy từ thư mục project root:
```bash
# ✅ Đúng
cd d:\HK4\NT140-AnToanMang\Project
python -m phishing_detector.train_model ...

# ❌ Sai
cd phishing_detector
python train_model.py
```

---

## License

Reproduction của bài báo: Aljofey et al., Scientific Reports, 2022  
[DOI: 10.1038/s41598-022-10841-5](https://doi.org/10.1038/s41598-022-10841-5)

---

## References

1. **Aljofey et al. (2022):** "An effective detection approach for phishing websites using URL and HTML features" — Scientific Reports
2. **MANTIS:** Phishing Detection via Benign Site Graph — [https://github.com/boromir674/mantis](https://github.com/boromir674/mantis)
3. **XGBoost:** [https://xgboost.readthedocs.io](https://xgboost.readthedocs.io)
4. **TF-IDF:** [https://scikit-learn.org/stable/modules/feature_extraction.html#text-feature-extraction](https://scikit-learn.org/stable/modules/feature_extraction.html#text-feature-extraction)
