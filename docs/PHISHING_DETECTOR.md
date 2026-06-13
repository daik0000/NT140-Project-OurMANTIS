# Module Phishing Website Detector cho MANTIS

Module này bổ sung cho MANTIS một lớp phát hiện phishing dựa trên `URL + HTML`, nhằm bắt các trang phishing hoặc trang bị compromise mà module graph-based có thể bỏ sót.

## Vì sao cần thêm vào MANTIS

MANTIS mạnh ở phát hiện domain độc hại từ hạ tầng hosting và graph hành vi. Tuy nhiên, có những tình huống graph-based detector chưa đủ mạnh:

- Trang phishing nằm trên hạ tầng nhìn bề ngoài vẫn benign
- Website bị compromise nhưng domain gốc chưa bị MANTIS đánh giá là malicious
- URL/domain đang ở trạng thái `UNKNOWN` hoặc confidence thấp

Module này xử lý đúng khoảng trống đó bằng feature theo paper:

`An effective detection approach for phishing websites using URL and HTML features`  
Aljofey et al., Scientific Reports, 2022

## Feature được dùng

Vector cuối cùng bắt buộc theo đúng thứ tự:

`F2 | F1 | F3-F15`

- `F1`: URL character sequence, fixed length `200`
- `F2`: character-level TF-IDF từ plaintext HTML và noisy attributes của `div`, `h1`, `h2`, `body`, `form`
- `F3-F15`: hyperlink/form features, `13` chiều

## Cách chạy

1. Extract feature:

```bash
python extract_features.py
```

2. Build vector:

```bash
python build_vectors.py --mode full
```

3. Train model:

```bash
python train_model.py --x-path output/X_full.npz --vectors-path output/vectors_full.npz --models-dir models --use-gpu
```

4. Validate pipeline:

```bash
python validate_pipeline.py --x-path output/X_full.npz --vectors-path output/vectors_full.npz --csv-path data/extracted/ID__URLs_labell.csv --html-dir "data/extracted/sourc_Data(D1)" --models-dir models --num-samples 20
```

5. Inference:

```bash
python infer.py --url "https://example.com" --models-dir models
```

6. Demo tích hợp MANTIS:

```bash
python integrate_mantis.py --demo --models-dir models
```

## Artifacts

- `xgb_phishing.pkl`: model XGBoost đã train
- `tfidf_vectorizer.pkl`: TF-IDF vectorizer đã fit lúc training feature
- `url_tokenizer.pkl`: URL tokenizer/mapping đã fit lúc training feature
- `feature_config.json`: cấu hình feature order, kích thước F1, TF-IDF config, tên F3-F15
- `training_report.json`: thông tin train/test split, metrics, confusion matrix, AUC, config

## Lưu ý quan trọng

- Training và inference dùng cùng logic extractor
- Inference không được fit lại TF-IDF vectorizer
- Inference không được fit lại URL tokenizer
- Feature order luôn là `F2 | F1 | F3-F15`
- Nếu feature dimension lệch với model, chương trình sẽ báo lỗi và dừng predict

## Limitation

- Muốn khai thác đầy đủ sức mạnh của model thì cần fetch được HTML
- Khi website thực tế khác mạnh distribution của dataset gốc, có thể gặp data drift
- Module này không thay thế MANTIS, mà đóng vai trò detector bổ sung cho các case phishing/compromised
