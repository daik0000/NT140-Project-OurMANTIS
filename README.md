# Hệ thống Phát hiện Tên miền Độc hại Zero-Day (MANTIS)

Dự án này tập trung vào việc tái tạo và phát triển hệ thống phát hiện các tên miền độc hại mới (zero-day) dựa trên bài báo khoa học:

> **"MANTIS: Detection of Zero-Day Malicious Domains Leveraging Low Reputed Hosting Infrastructure"**

Hệ thống được tăng cường bằng cách kết hợp tập đặc trưng bổ sung (URL và HTML) từ bài báo:
> *"An effective detection approach for phishing websites using URL and HTML features"* (Aljofey et al., 2022).

---

## 📋 Tổng quan Dự án

### ❌ Vấn đề
Các hệ thống phát hiện tên miền độc hại truyền thống thường dựa vào danh sách đen (blacklists) hoặc các dịch vụ danh tiếng bên thứ ba. Tuy nhiên, các tên miền độc hại mới (zero-day) thường chưa xuất hiện trong các danh sách này và có vòng đời rất ngắn, khiến chúng trở nên khó phát hiện.

### ✅ Giải pháp (MANTIS)
MANTIS đề xuất một phương pháp phát hiện dựa trên **Hạ tầng Lưu trữ (Hosting Infrastructure)**. Ý tưởng cốt lõi là các tên miền độc hại thường chia sẻ chung một hạ tầng lưu trữ có danh tiếng thấp (low reputation). Bằng cách mở rộng đồ thị từ các tên miền độc hại đã biết (seeds), chúng ta có thể phát hiện ra các tên miền "láng giềng" có nguy cơ cao.

---

## 🛠 Quy trình Thực hiện (Pipeline)

Hệ thống được chia thành 4 giai đoạn chính:

### Giai đoạn 1: Thu thập Seed (Seed Collection)
Thu thập các tên miền độc hại đã xác nhận từ các nguồn uy tín (URLhaus, PhishTank, OpenPhish) làm điểm bắt đầu cho việc mở rộng đồ thị.
- **Script:** `python src/collection/seed_collector.py`

### Giai đoạn 2: Mở rộng Đồ thị (Graph Expansion)
Từ các tên miền seed, hệ thống sử dụng lịch sử Passive DNS (PDNS) để tìm các địa chỉ IP liên quan, từ đó tìm ra các tên miền khác đang được lưu trữ trên cùng địa chỉ IP, mạng con (/24) hoặc số hiệu mạng (ASN) đó.
- **Script:** `python src/collection/graph_expander.py`

### Giai đoạn 3: Trích xuất Đặc trưng & Gán nhãn (Feature Extraction & Labeling)
Trích xuất các đặc trưng về hạ tầng (Hosting features) và đặc trưng từ vựng (Lexical features). Đồng thời, sử dụng VirusTotal API để gán nhãn cho dữ liệu phục vụ huấn luyện.
- **Script:** `python src/collection/mantis_main.py`

### Giai đoạn 4: Phát hiện Phishing (Phishing Detector Integration)
Tăng cường khả năng phát hiện bằng cách trích xuất 15 đặc trưng chuyên sâu từ URL và nội dung HTML của trang web (từ bài báo của Aljofey et al.).
- **Script:** 
  - Trích xuất: `python scripts/extract_features.py`
  - Huấn luyện: `python scripts/train_model.py`

---

## 📁 Cấu trúc Thư mục

Dự án được tổ chức theo chuẩn khoa học để dễ dàng quản lý và phát triển:

```text
.
├── data/                       # Dữ liệu dự án
│   ├── raw/                    # URLs, HTMLs, seeds thô
│   ├── processed/              # Đặc trưng và vector đã xử lý
│   └── external/               # Các file phụ trợ (TLD list, v.v.)
├── docs/                       # Tài liệu và các bài báo tham khảo (PDF)
├── models/                     # Lưu trữ model weights (.pkl) và config
├── notebooks/                  # Jupyter Notebooks thực nghiệm
│   └── mantis/                 # Phân tích đồ thị và MANTIS logic
├── src/                        # Mã nguồn lõi (Core logic)
│   ├── collection/             # Code Stage 1, 2, 3 (Thu thập & Gán nhãn)
│   ├── features/               # Code trích xuất đặc trưng (URL, HTML, Hosting)
│   ├── models/                 # Định nghĩa mô hình huấn luyện
│   └── utils/                  # Các hàm tiện ích chung
├── scripts/                    # Scripts chạy pipeline chính
├── results/                    # Kết quả thực nghiệm (logs, reports)
├── requirements.txt            # Thư viện yêu cầu
└── README.md                   # Hướng dẫn này
```

---

## 🚀 Hướng dẫn Sử dụng

### 1. Cài đặt môi trường
```bash
# Tạo môi trường ảo (khuyến nghị)
python -m venv .venv
source .venv/bin/activate  # Trên Linux/Mac
.venv\Scripts\activate     # Trên Windows

# Cài đặt thư viện
pip install -r requirements.txt
```

### 2. Thu thập dữ liệu và Mở rộng đồ thị (MANTIS)
```bash
# Thu thập seeds
python src/collection/seed_collector.py

# Mở rộng đồ thị (Cần WhoisFreaks API Key)
python src/collection/graph_expander.py --seeds output/seeds_2026-xx-xx.csv --wf-key YOUR_KEY
```

### 3. Huấn luyện mô hình Phishing Detector
```bash
# 1. Tải dataset D1
python scripts/download_dataset.py

# 2. Trích xuất đặc trưng URL/HTML (F1-F15)
python scripts/extract_features.py --workers 16

# 3. Tổng hợp vector huấn luyện
python scripts/build_vectors.py --mode full

# 4. Huấn luyện model XGBoost
python scripts/train_model.py
```

### 4. Kiểm tra (Inference)
```bash
python scripts/infer.py --url "https://example-suspicious.com"
```

---

## 📊 Kết quả Mục tiêu

Hệ thống hướng tới việc tái tạo lại độ chính xác của các bài báo gốc:
- **XGBoost (Phishing Detector):** ~96.76% độ chính xác trên dataset D1.
- **MANTIS:** Khả năng phát hiện tên miền zero-day sớm hơn so với các dịch vụ truyền thống.

---

## 📄 Bản quyền & Tham khảo

1. **MANTIS:** "Detection of Zero-Day Malicious Domains Leveraging Low Reputed Hosting Infrastructure".
2. **Aljofey et al. (2022):** "An effective detection approach for phishing websites using URL and HTML features" — Scientific Reports.
3. **MANTIS GitHub (Tham khảo):** [fatihdeniz/mantis](https://github.com/fatihdeniz/mantis)
