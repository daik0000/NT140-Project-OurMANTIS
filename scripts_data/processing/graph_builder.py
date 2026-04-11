import pandas as pd
import ipaddress
import os
import sys
from tqdm import tqdm

# Đảm bảo import được api_utils
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from untils.api_utils import get_asn_info

def get_apex_domain(hostname):
    if not hostname: return None
    parts = hostname.split('.')
    return '.'.join(parts[-2:]) if len(parts) >= 2 else hostname

def get_subnet_24(ip_str):
    try:
        return str(ipaddress.ip_network(f"{ip_str}/24", strict=False))
    except ValueError:
        return None

def expand_hetero_graph(raw_nodes, raw_edges):
    """
    Mở rộng đồ thị
    raw_nodes: list of {'Id': val, 'Type': type}
    raw_edges: list of {'Source': src, 'Target': tgt, 'Type': type}
    """
    nodes_map = {n['Id']: n for n in raw_nodes}
    edges = list(raw_edges)
    
    subnet_to_asn = {}
    
    print(f"Đang mở rộng đồ thị từ {len(nodes_map)} node ban đầu...")

    # 1. Domain -> Apex
    domain_names = [nid for nid, n in nodes_map.items() if n['Type'] == 'domain']
    for fqdn in domain_names:
        apex = get_apex_domain(fqdn)
        if apex and apex != fqdn:
            if apex not in nodes_map:
                nodes_map[apex] = {'Id': apex, 'Type': 'apex'}
            edges.append({'Source': fqdn, 'Target': apex, 'Type': 'subdomain_of'})

    # 2. IP -> Subnet -> ASN
    ip_addresses = [nid for nid, n in nodes_map.items() if n['Type'] == 'ip']
    for ip in tqdm(ip_addresses, desc="Phân tích hạ tầng IP (ASN/Subnet)"):
        subnet = get_subnet_24(ip)
        if subnet:
            if subnet not in nodes_map:
                nodes_map[subnet] = {'Id': subnet, 'Type': 'subnet'}
            edges.append({'Source': ip, 'Target': subnet, 'Type': 'within'})
            
            if subnet not in subnet_to_asn:
                asn_data = get_asn_info(ip)
                if asn_data:
                    asn_id = asn_data['asn']
                    org_name = asn_data['org']
                    subnet_to_asn[subnet] = asn_id
                    if asn_id not in nodes_map:
                        nodes_map[asn_id] = {'Id': asn_id, 'Type': 'asn', 'Org': org_name}
                else:
                    subnet_to_asn[subnet] = None

            asn_id = subnet_to_asn[subnet]
            if asn_id:
                edges.append({'Source': subnet, 'Target': asn_id, 'Type': 'within'})

    return list(nodes_map.values()), edges
