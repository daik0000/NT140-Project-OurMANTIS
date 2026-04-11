import requests
import pandas as pd
import io
import os
import zipfile  # Thư viện để xử lý file ZIP
import sys

# Thêm đường dẫn gốc của project vào sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))
from scripts_data import config

def fetch_and_save_urlhaus_data():
    """
    Tải file ZIP từ URLHaus, giải nén và đọc file CSV bên trong,
    sau đó lọc các URL online và trả về một DataFrame.
    """
    print("Đang tải dữ liệu từ URLHaus (dưới dạng file ZIP)...")
    try:
        response = requests.get(config.URLHAUS_CSV_URL)
        response.raise_for_status()
    except requests.exceptions.RequestException as e:
        print(f"Lỗi khi tải dữ liệu từ URLHaus: {e}")
        return None

    # Tạo thư mục data nếu chưa tồn tại
    os.makedirs(config.DATA_DIR, exist_ok=True)
    
    # Lưu file ZIP raw để kiểm tra nếu cần
    with open(config.URLHAUS_RAW_PATH + ".zip", 'wb') as f:
        f.write(response.content)
    print(f"Đã lưu file ZIP raw vào: {config.URLHAUS_RAW_PATH + '.zip'}")

    try:
        # Mở file ZIP từ bộ nhớ
        with zipfile.ZipFile(io.BytesIO(response.content)) as z:
            # Tìm file CSV trong danh sách các file của ZIP
            csv_filename = next((name for name in z.namelist() if name == 'csv.txt'), None)
            
            if not csv_filename:
                print("Không tìm thấy file CSV nào trong file ZIP tải về.")
                return None
            
            print(f"Đang đọc file '{csv_filename}' từ trong file ZIP...")
            # Mở và đọc file CSV từ trong file ZIP
            with z.open(csv_filename) as csv_file:
                data = pd.read_csv(csv_file, comment='#', header=None,
                                   names=['id', 'dateadded', 'url', 'url_status', 'last_online', 'threat', 'tags', 'urlhaus_link', 'reporter'])
    
    except zipfile.BadZipFile:
        print("File tải về không phải là một file ZIP hợp lệ.")
        return None
    except Exception as e:
        print(f"Đã xảy ra lỗi khi xử lý file ZIP: {e}")
        return None

    # Lọc những URL đang "online"
    online_urls_df = data[data['url_status'] == 'online'].copy()
    print(f"Tìm thấy {len(online_urls_df)} URL đang online.")
    
    return online_urls_df

def test_urlhaus_collector():
    # Chạy thử để kiểm tra
    df = fetch_and_save_urlhaus_data()
    if df is not None:
        print("\n5 dòng dữ liệu đầu tiên từ URLHaus:")
        print(df.head())
