# Scripts Data - MANTIS Project

## 📋 Giới thiệu

`scripts_data` là module chính của dự án MANTIS, chuyên về **thu thập và xử lý dữ liệu URL độc hại** từ URLHaus. Module này xây dựng một **đồ thị dị thế (heterogeneous graph)** để biểu diễn các mối quan hệ phức tạp giữa:
- 🔗 URL độc hại
- 🌐 Domain và Apex Domain
- 🖥️ Địa chỉ IP
- 📡 Subnet (/24)
- 🏢 ASN (Autonomous System Number)

---

## 📝 Changelog

- v1.0: Tạo module chu của MANTIS
  - Implement URL collection từ URLHaus
  - Implement DNS lookup và ASN resolution
  - Implement heterogeneous graph building

- Còn thiếu: module **Feature Engineering**. 
---


## 📁 Cấu trúc thư mục

```
scripts_data/
├── config.py              # Cấu hình chung (URL, đường dẫn file)
├── main.py               
├── collectors/
│   └── urlhaus_collector.py    # Thu thập dữ liệu từ URLHaus
├── processing/
│   └── graph_builder.py        # Xây dựng và mở rộng đồ thị
└── untils/
    └── api_utils.py           # Các hàm tiện ích (DNS lookup, ASN query)
```

---

## 🔧 Các thành phần chính

### 1. **config.py** - Cấu hình
Chứa các hằng số cấu hình chung:
- `URLHAUS_CSV_URL`: URL để tải dữ liệu CSV từ URLHaus
- `DATA_DIR`: Thư mục lưu dữ liệu đầu ra
- `NODES_OUTPUT_PATH`: Đường dẫn file nodes.csv
- `EDGES_OUTPUT_PATH`: Đường dẫn file edges.csv
- `URLHAUS_RAW_PATH`: Đường dẫn file dữ liệu thô

**Sử dụng:**
```python
from scripts_data import config
print(config.NODES_OUTPUT_PATH)
```

---

### 2. **main.py** - Script chính
Điều phối toàn bộ quy trình thu thập và xử lý dữ liệu:

**Quy trình chính:**
1. ✅ Tải dữ liệu từ URLHaus
2. 📅 Lọc các URL trong khoảng thời gian cụ thể
3. 🌐 Trích xuất domain duy nhất từ URL
4. 🔍 Thực hiện DNS lookup để lấy IP
5. 🏗️ Xây dựng đồ thị cơ bản (domain-IP)
6. 📈 Mở rộng đồ thị (apex domain, subnet, ASN)
7. 💾 Xuất dữ liệu ra file CSV

**Đầu vào:**
- Dữ liệu từ URLHaus (tự động tải)

**Đầu ra:**
- `data/nodes.csv`: Danh sách các nút (node_id, node, type, org)
  - type: domain, ip, apex, subnet, asn
- `data/edges.csv`: Danh sách các cạnh (source_id, target_id, edge_type, ...)
- `data/urlhaus_raw.csv`: Dữ liệu thô từ URLHaus

**Chạy script:**
```bash
python main.py
```

---

### 3. **collectors/urlhaus_collector.py** - Thu thập dữ liệu
Tải danhdữ liệu URL độc hại từ URLHaus.

**Chức năng chính:**
- Tải file ZIP từ URLHaus
- Giải nén và đọc file CSV
- Lọc chỉ các URL đang online (url_status == 'online')
- Lưu trữ dữ liệu dưới dạng DataFrame Pandas

**Hàm chính:**
```python
def fetch_and_save_urlhaus_data():
    """
    Trả về DataFrame chứa dữ liệu URL online từ URLHaus
    Cột: id, dateadded, url, url_status, last_online, threat, tags, 
         urlhaus_link, reporter
    """
```

**Dữ liệu trả về:**
- DataFrame với các cột: id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter

---

### 4. **processing/graph_builder.py** - Xây dựng đồ thị
Mở rộng đồ thị cơ bản với các mối quan hệ bổ sung.

**Chức năng:**
1. **Apex Domain Extraction** - Trích xuất apex domain từ subdomain
   - Ví dụ: `mal.example.com` → `example.com`

2. **Subnet Extraction** - Nhóm IP vào subnet /24
   - Ví dụ: `192.168.1.100` → `192.168.1.0/24`

3. **ASN Information** - Lấy thông tin ASN cho subnet
   - Truy vấn ASN duy nhất cho mỗi subnet
   - Tránh truy vấn lặp lại

**Hàm chính:**
```python
def expand_hetero_graph(raw_nodes, raw_edges):
    """
    Mở rộng đồ thị heterogeneous
    
    Tham số:
    - raw_nodes: list of {'Id': val, 'Type': type}
    - raw_edges: list of {'Source': src, 'Target': tgt, 'Type': type}
    
    Trả về:
    - (final_nodes, final_edges): Nodes và edges đã mở rộng
    """
```

**Các loại node:**
- `domain`: Domain (FQDN)
- `ip`: Địa chỉ IPv4
- `apex`: Apex domain
- `subnet`: Subnet /24
- `asn`: Autonomous System Number

**Các loại cạnh:**
- `resolves_to`: Domain → IP (từ DNS lookup)
- `subdomain_of`: Domain → Apex domain
- `within`: IP → Subnet
- `belongs_to`: Subnet → ASN

---

### 5. **untils/api_utils.py** - Các hàm tiện ích

#### `get_ips_for_domain(domain)` - DNS Lookup
Thực hiện DNS lookup để lấy danh sách IP cho một domain.

```python
def get_ips_for_domain(domain):
    """
    Thực hiện DNS lookup trực tiếp bằng socket để lấy danh sách IP
    
    Tham số:
    - domain: Tên domain (string)
    
    Trả về:
    - List các IPv4 duy nhất, hoặc [] nếu lỗi
    
    Ví dụ:
    >>> get_ips_for_domain('example.com')
    ['93.184.216.34']
    """
```

**Cách hoạt động:**
- Sử dụng `socket.gethostbyname_ex()` để thực hiện DNS lookup
- Xử lý các ngoại lệ (gaierror, timeout, ...)
- Trả về danh sách các IPv4 duy nhất

#### `get_asn_info(ip_str)` - ASN Lookup
Lấy thông tin ASN cho một địa chỉ IP.

```python
def get_asn_info(ip_str):
    """
    Truy vấn thông tin ASN cho một địa chỉ IP sử dụng IPWhois (miễn phí)
    
    Tham số:
    - ip_str: Địa chỉ IP (string)
    
    Trả về:
    - Dict: {'asn': 'AS1234', 'org': 'Organization Name'}
    - None nếu lỗi
    
    Ví dụ:
    >>> get_asn_info('8.8.8.8')
    {'asn': 'AS15169', 'org': 'Google LLC'}
    """
```

**Cách hoạt động:**
- Sử dụng thư viện `ipwhois` (miễn phí)
- Truy vấn RDAP với `depth=0` để tốc độ nhanh nhất
- Trích xuất ASN và tên tổ chức
- Xử lý các ngoại lệ lặng lẽ

---

## 🚀 Hướng dẫn sử dụng

### Yêu cầu
Cài đặt các thư viện phụ thuộc:
```bash
pip install pandas requests ipwhois tqdm
```

### Chạy script chính
```bash
cd scripts_data
python main.py
```

**Quy trình tự động:**
1. Tải dữ liệu từ URLHaus
2. Lọc theo khoảng thời gian (mặc định: 01/04/2026 - 11/04/2026)
3. Trích xuất domain và thực hiện DNS lookup
4. Xây dựng và mở rộng đồ thị
5. Xuất kết quả ra `data/nodes.csv` và `data/edges.csv`

### Tùy chỉnh
Chỉnh sửa các tham số trong `main.py`:
```python
# Lọc dữ liệu từ đầu tháng 4/2026 trở đi
start_date = "2026-04-01"  # Thay đổi ngày bắt đầu
end_date = "2026-04-11"    # Thay đổi ngày kết thúc
```

---

## 📊 Cấu trúc dữ liệu đầu ra

### nodes.csv
| node_id | node | type | org |
|---------|------|------|-----|
| 1 | example.com | domain | NULL |
| 2 | 93.184.216.34 | ip | Google LLC |
| 3 | example.com | apex | NULL |
| 4 | 93.184.216.0/24 | subnet | NULL |
| 5 | AS15169 | asn | Google LLC |

### edges.csv
| source_id | target_id | edge_type |
|-----------|-----------|-----------|
| 1 | 2 | resolves_to |
| 1 | 3 | subdomain_of |
| 2 | 4 | within |
| 4 | 5 | belongs_to |

---

## 🔍 Ví dụ sử dụng

### Sử dụng collector riêng lẻ
```python
from collectors.urlhaus_collector import fetch_and_save_urlhaus_data

# Tải dữ liệu
urlhaus_df = fetch_and_save_urlhaus_data()
print(f"Tổng URL: {len(urlhaus_df)}")
```

### Sử dụng api_utils
```python
from untils.api_utils import get_ips_for_domain, get_asn_info

# DNS lookup
ips = get_ips_for_domain('google.com')
print(f"IPs: {ips}")

# ASN lookup
asn_info = get_asn_info('8.8.8.8')
print(f"ASN Info: {asn_info}")
```

### Sử dụng graph_builder
```python
from processing.graph_builder import expand_hetero_graph

raw_nodes = [
    {'Id': 'example.com', 'Type': 'domain'},
    {'Id': '93.184.216.34', 'Type': 'ip'}
]
raw_edges = [
    {'Source': 'example.com', 'Target': '93.184.216.34', 'Type': 'resolves_to'}
]

final_nodes, final_edges = expand_hetero_graph(raw_nodes, raw_edges)
print(f"Nodes sau mở rộng: {len(final_nodes)}")
print(f"Edges sau mở rộng: {len(final_edges)}")
```

---

## ⚠️ Lưu ý

1. **Thời gian chạy**: Quá trình có thể mất vài phút tùy vào số lượng URL
2. **Giới hạn API**: URLHaus có một số giới hạn rate-limiting
3. **Internet connection**: Cần kết nối internet ổn định để tải dữ liệu
4. **IPWhois queries**: Mỗi IP sẽ được truy vấn ASN một lần, có thể chậm với dataset lớn
5. **Dữ liệu output**: Các file CSV sẽ được lưu trong thư mục `data/`