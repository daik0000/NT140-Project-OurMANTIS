# Phishing Website Detection — Reproducing the Paper

Reproduction of the approach from:

> *"An effective detection approach for phishing websites using URL and HTML features"*  
> Aljofey et al., Scientific Reports, 2022 — [DOI: 10.1038/s41598-022-10841-5](https://doi.org/10.1038/s41598-022-10841-5)

---

## Paper Summary

### Problem

Phishing websites mimic legitimate sites to steal credentials. Existing detection methods rely on **third-party services** (WHOIS, Google PageRank, DNS) which are slow, unreliable, and can be evaded.

### Approach

The paper proposes a **client-side only** detection method that uses only the **URL** and **HTML source code** — no external lookups needed. It works in real-time (~2-3 seconds per webpage).

### Paper's Pipeline (3 Phases)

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

**Output:**

| Mode | Output files | Dimensions | Notes |
|------|-------------|-----------|-------|
| `full` | `X_full.npz` + `vectors_full.npz` | ~20,213 | Sparse; load with `scipy.sparse` |
| `no_tfidf` | `vectors_no_tfidf.npz` | 213 | Dense; load with `np.load` |
| `links` | `vectors_links.npz` | 13 | Dense; load with `np.load` |

**How to load:**

```python
# Mode: links or no_tfidf (dense)
import numpy as np
data = np.load("output/vectors_links.npz")
X, y = data["X"], data["y"]

# Mode: full (sparse)
from scipy import sparse
import numpy as np
X = sparse.load_npz("output/X_full.npz")
y = np.load("output/vectors_full.npz")["y"]
```

---

### Step 4: `train_model.py` — Train XGBoost (TODO)

Will load vectors and train XGBoost classifier to reproduce the paper's 96.76% accuracy.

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
