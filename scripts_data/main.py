import pandas as pd
from urllib.parse import urlparse
import os
import sys
from tqdm import tqdm

# Thêm đường dẫn gốc của project vào sys.path để import các module tùy chỉnh
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scripts_data.collectors.urlhaus_collector import fetch_and_save_urlhaus_data
from scripts_data.untils.api_utils import get_ips_for_domain
from scripts_data.processing.graph_builder import expand_hetero_graph
from scripts_data import config

def main():
    """
    Hàm chính điều phối quá trình thu thập và xử lý dữ liệu.
    """
    print("Bắt đầu quy trình thu thập dữ liệu MANTIS...")

    # 1. Thu thập URL từ URLHaus
    urlhaus_df = fetch_and_save_urlhaus_data()
    if urlhaus_df is None or urlhaus_df.empty:
        print("Không có dữ liệu từ URLHaus để xử lý. Kết thúc.")
        return

    # Lọc dữ liệu từ đầu tháng 4/2026 trở đi
    start_date = "2026-04-01"
    end_date = "2026-04-11"
    print(f"Lọc các URL được thêm từ ngày {start_date} đến {end_date}...")
    urlhaus_df = urlhaus_df[(urlhaus_df['dateadded'] >= start_date) & (urlhaus_df['dateadded'] <= end_date)].copy()

    if urlhaus_df.empty:
        print(f"Không tìm thấy URL nào được thêm từ ngày {start_date} đến {end_date}. Kết thúc.")
        return
    print(f"Tìm thấy {len(urlhaus_df)} URL phù hợp.")

    # 2. Trích xuất các domain duy nhất từ URL
    print("Trích xuất các domain từ URL...")
    unique_domains = urlhaus_df['url'].apply(lambda url: urlparse(url).hostname).unique()
    unique_domains = [d for d in unique_domains if d]
    print(f"Tìm thấy {len(unique_domains)} host (domain/IP) duy nhất.")

    # 3. Lấy IP cho từng domain và xây dựng cấu trúc đồ thị cơ bản
    raw_nodes_data = []
    raw_edges_data = []
    seen_nodes_set = set() 

    print(f"Bắt đầu truy vấn IP cho {len(unique_domains)} host...")
    
    for domain in tqdm(unique_domains, desc="Đang xử lý host"):
        import re
        is_ip = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain)

        if is_ip:
            if domain not in seen_nodes_set:
                raw_nodes_data.append({'Id': domain, 'Type': 'ip'})
                seen_nodes_set.add(domain)
            continue

        ips = get_ips_for_domain(domain)
        
        if domain not in seen_nodes_set:
            raw_nodes_data.append({'Id': domain, 'Type': 'domain'})
            seen_nodes_set.add(domain)

        if ips:
            for ip in ips:
                if ip not in seen_nodes_set:
                    raw_nodes_data.append({'Id': ip, 'Type': 'ip'})
                    seen_nodes_set.add(ip)
                raw_edges_data.append({'Source': domain, 'Target': ip, 'Type': 'resolves_to'})

    if not raw_nodes_data:
        print("Không thể thu thập được bất kỳ thông tin nào. Kết thúc.")
        return

    # 4. Mở rộng đồ thị (Apex, Subnet, ASN)
    final_nodes_raw, final_edges_raw = expand_hetero_graph(raw_nodes_data, raw_edges_data)

    # 5. Xây dựng DataFrames với cấu trúc cột yêu cầu
    print("Đang chuẩn hóa dữ liệu đồ thị...")
    
    # Bảng Nodes: [node_id, node, type, org]
    nodes_df = pd.DataFrame(final_nodes_raw)
    nodes_df.insert(0, 'node_id', range(len(nodes_df)))
    nodes_df = nodes_df.rename(columns={'Id': 'node', 'Type': 'type', 'Org': 'org'})

    if 'org' not in nodes_df.columns:
        nodes_df['org'] = None
    nodes_df = nodes_df[['node_id', 'node', 'type', 'org']]

    # Mapping để tra cứu thông tin cho bảng Edges
    node_to_id = dict(zip(nodes_df['node'], nodes_df['node_id']))
    node_to_type = dict(zip(nodes_df['node'], nodes_df['type']))

    # Bảng Edges: [domain, ip, source_id, target_id, source_type, target_type, edge_type]
    edges_list = []
    for e in final_edges_raw:
        src = e['Source']
        tgt = e['Target']
        edges_list.append({
            'domain': src,
            'ip': tgt,
            'source_id': node_to_id[src],
            'target_id': node_to_id[tgt],
            'source_type': node_to_type[src],
            'target_type': node_to_type[tgt],
            'edge_type': e['Type']
        })
    
    edges_df = pd.DataFrame(edges_list).drop_duplicates()

    # 6. Lưu kết quả ra file CSV
    print("Đang lưu kết quả ra file...")
    os.makedirs(config.DATA_DIR, exist_ok=True)

    nodes_df.to_csv(config.NODES_OUTPUT_PATH, index=False)
    edges_df.to_csv(config.EDGES_OUTPUT_PATH, index=False)

    print("-" * 50)
    print("Quy trình hoàn tất!")
    print(f"Tổng số node: {len(nodes_df)}")
    print(f"Tổng số cạnh: {len(edges_df)}")
    print(f"Nodes đã lưu tại: {config.NODES_OUTPUT_PATH}")
    print(f"Edges đã lưu tại: {config.EDGES_OUTPUT_PATH}")
    print("-" * 50)

if __name__ == '__main__':
    main()
