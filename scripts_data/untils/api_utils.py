import socket
import os
import sys
from ipwhois import IPWhois

def get_ips_for_domain(domain):
    """
    Thực hiện DNS lookup trực tiếp bằng thư viện socket để lấy danh sách IP.
    """
    if not domain:
        return []

    try:
        # gethostbyname_ex trả về: (hostname, aliaslist, ipaddrlist)
        _, _, ipaddrlist = socket.gethostbyname_ex(domain)
        # Chỉ lấy các IPv4 duy nhất
        return list(set(ipaddrlist))
    except (socket.gaierror, socket.timeout, Exception):
        return []

def get_asn_info(ip_str):
    """
    Truy vấn thông tin ASN cho một địa chỉ IP sử dụng ipwhois (miễn phí).
    """
    if not ip_str:
        return None
    
    try:
        # Sử dụng IPWhois để lấy thông tin ASN
        obj = IPWhois(ip_str)
        # depth=0 cho tốc độ nhanh nhất chỉ lấy ASN/Description
        results = obj.lookup_rdap(depth=0)
        asn = results.get('asn')
        org = results.get('asn_description')
        if asn:
            return {
                'asn': f"AS{asn}",
                'org': org
            }
    except Exception:
        pass
    return None

if __name__ == '__main__':
    # Chạy thử để kiểm tra
    test_ips = ['8.8.8.8', '1.1.1.1']
    for ip in test_ips:
        print(f"Đang truy vấn ASN cho {ip}...")
        info = get_asn_info(ip)
        print(f"-> Kết quả: {info}")
