from __future__ import annotations

import importlib.util
import ipaddress
import os
import re
import sys
import time
import warnings
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import joblib
except Exception:  # pragma: no cover - optional at runtime for MANTIS-only flows
    joblib = None
import numpy as np
import pandas as pd
import requests
import torch
import torch.nn.functional as F
import tldextract
from scipy.sparse import csr_matrix, hstack
from torch_geometric.data import HeteroData
from torch_geometric.nn import SAGEConv, to_hetero

from .optional_utils import ensure_dir, extract_domain, load_json, save_json

warnings.filterwarnings("ignore")


def find_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def prepare_workspace_imports(root: Path) -> Path:
    workspace_root = root
    src_features_dir = root / "src" / "features"
    for pth in [root / "src", workspace_root, src_features_dir]:
        if str(pth) not in sys.path:
            sys.path.append(str(pth))

    utils_module_path = src_features_dir / "utils.py"
    feature_module_path = src_features_dir / "feature_extraction.py"

    if utils_module_path.exists():
        spec = importlib.util.spec_from_file_location("utils", utils_module_path)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        sys.modules["utils"] = module

    if feature_module_path.exists():
        spec = importlib.util.spec_from_file_location("feature_extraction", feature_module_path)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        sys.modules["feature_extraction"] = module

    return workspace_root


def get_device(device_value: str = "auto") -> torch.device:
    if device_value == "auto":
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    return torch.device(device_value)


def extract_target(value: str) -> str:
    value = (value or "").strip().lower()
    if not value:
        return ""
    if "://" in value:
        parsed = urlparse(value)
        return (parsed.hostname or "").lower()
    return value.split(":")[0].strip().lower()


def is_ip(target: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target or ""))


def get_apex_domain(value: str) -> str:
    target = extract_target(value)
    if not target or is_ip(target):
        return target
    ext = tldextract.extract(target)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return target.lower()


class MANTISBase(torch.nn.Module):
    def __init__(self, hidden_channels: int = 256, out_channels: int = 2, num_layers: int = 3):
        super().__init__()
        self.convs = torch.nn.ModuleList()
        self.convs.append(SAGEConv((-1, -1), hidden_channels))
        for _ in range(num_layers - 2):
            self.convs.append(SAGEConv((-1, -1), hidden_channels))
        self.convs.append(SAGEConv((-1, -1), out_channels))

    def forward(self, x, edge_index):
        for conv in self.convs[:-1]:
            x = conv(x, edge_index).relu()
        return self.convs[-1](x, edge_index)


def _build_mantis_graph(node_path: Path, edge_path: Path, feature_cols: list[str]) -> dict[str, Any]:
    df_nodes = pd.read_csv(node_path)
    df_edges = pd.read_csv(edge_path)
    node_type_names = ["domain", "ip", "subnet", "asn"]
    node_type_cols = ["feat_domain", "feat_ip", "feat_subnet", "feat_asn"]

    def infer_node_type(row):
        for col, name in zip(node_type_cols, node_type_names):
            if int(row.get(col, 0)) == 1:
                return name
        return "domain"

    df_nodes["node_type"] = df_nodes.apply(infer_node_type, axis=1)
    graph = HeteroData()
    node_to_idx: dict[str, tuple[str, int]] = {}
    type_subsets: dict[str, pd.DataFrame] = {}

    for nt in node_type_names:
        subset = df_nodes[df_nodes["node_type"] == nt].reset_index(drop=True).copy()
        type_subsets[nt] = subset
        for local_idx, row in enumerate(subset.itertuples()):
            node_to_idx[str(row.node).lower()] = (nt, local_idx)
        feats = subset[feature_cols].fillna(0).astype(float).values if len(subset) else np.zeros((0, len(feature_cols)))
        graph[nt].x = torch.tensor(feats, dtype=torch.float)
        if nt == "domain":
            graph[nt].y = torch.tensor(subset["label"].fillna(2).astype(int).values, dtype=torch.long)
        idx = torch.arange(graph[nt].num_nodes)
        graph[nt, "self_loop", nt].edge_index = (
            torch.stack([idx, idx], dim=0) if graph[nt].num_nodes > 0 else torch.empty((2, 0), dtype=torch.long)
        )

    edge_lists: dict[tuple[str, str, str], list[list[int]]] = {}
    for row in df_edges.itertuples(index=False):
        src = str(getattr(row, "src")).lower()
        dst = str(getattr(row, "dst")).lower()
        rel = str(getattr(row, "edge_type"))
        if src not in node_to_idx or dst not in node_to_idx:
            continue
        st, si = node_to_idx[src]
        dt, di = node_to_idx[dst]
        edge_lists.setdefault((st, rel, dt), [[], []])
        edge_lists[(st, rel, dt)][0].append(si)
        edge_lists[(st, rel, dt)][1].append(di)

    for key, (src_l, dst_l) in edge_lists.items():
        graph[key].edge_index = (
            torch.tensor([src_l, dst_l], dtype=torch.long) if len(src_l) else torch.empty((2, 0), dtype=torch.long)
        )

    return {
        "df_nodes": df_nodes,
        "df_edges": df_edges,
        "graph": graph,
        "node_to_idx": node_to_idx,
        "type_subsets": type_subsets,
        "domain_names": type_subsets["domain"]["node"].astype(str).str.lower().tolist(),
    }


def load_mantis_components(config: dict[str, Any], root: Path | None = None) -> dict[str, Any]:
    root = root or find_project_root()
    device = get_device(config.get("DEVICE", "auto"))
    mantis_dir = root / config["MANTIS_MODEL_DIR"]
    meta = load_json(mantis_dir / "mantis_metadata.json")
    graph_info = _build_mantis_graph(root / config["NODE_PATH"], root / config["EDGE_PATH"], meta["feature_cols"])
    graph = graph_info["graph"]

    base_model = MANTISBase(
        hidden_channels=meta["model_config"]["HIDDEN_CHANNELS"],
        out_channels=2,
        num_layers=meta["model_config"]["NUM_LAYERS"],
    )
    model = to_hetero(base_model, graph.metadata(), aggr="sum").to(device)
    model.load_state_dict(torch.load(mantis_dir / "mantis_model.pt", map_location=device))
    model.eval()

    tranco_top1m: set[str] = set()
    tranco_path = root / config.get("TRANCO_TOP1M_PATH", "")
    if config.get("ENABLE_TRANCO_BYPASS", False) and tranco_path.exists():
        df_tranco = pd.read_csv(tranco_path, header=None, names=["rank", "domain"])
        tranco_top1m = set(df_tranco["domain"].astype(str).str.lower())

    return {
        "root": root,
        "device": device,
        "meta": meta,
        "model": model,
        "graph_cpu": graph,
        "graph": graph.to(device),
        "node_to_idx": graph_info["node_to_idx"],
        "type_subsets": graph_info["type_subsets"],
        "domain_names": graph_info["domain_names"],
        "domain_name_to_idx": {name: idx for idx, name in enumerate(graph_info["domain_names"])},
        "feature_cols": meta["feature_cols"],
        "type_feature_means": {
            nt: graph_info["type_subsets"][nt][meta["feature_cols"]].fillna(0).astype(float).mean(axis=0).to_numpy(dtype=np.float32)
            if len(graph_info["type_subsets"][nt])
            else np.zeros(len(meta["feature_cols"]), dtype=np.float32)
            for nt in graph_info["type_subsets"]
        },
        "tranco_top1m": tranco_top1m,
        "vt_cache": {},
    }


def _mask_vt_key(api_key: str) -> str:
    api_key = str(api_key or "").strip()
    if len(api_key) <= 8:
        return "***"
    return f"{api_key[:4]}...{api_key[-4:]}"


def load_vt_api_keys(config: dict[str, Any], root: Path | None = None) -> list[str]:
    root = root or find_project_root()
    keys: list[str] = []

    for field in ["VT_API_KEY", "VT_API_KEY_VALUE"]:
        value = str(config.get(field) or "").strip()
        if value:
            keys.append(value)

    env_name = str(config.get("VT_API_KEY_ENV") or "").strip()
    if env_name:
        env_value = str(os.getenv(env_name, "")).strip()
        if env_value:
            keys.append(env_value)

    keys_file = str(config.get("VT_API_KEYS_FILE") or "").strip()
    if keys_file:
        file_path = root / keys_file
        if file_path.exists():
            for line in file_path.read_text(encoding="utf-8").splitlines():
                value = line.strip()
                if not value or value.startswith("#"):
                    continue
                keys.append(value)

    deduped: list[str] = []
    seen: set[str] = set()
    for key in keys:
        if key not in seen:
            deduped.append(key)
            seen.add(key)
    return deduped


@torch.no_grad()
def predict_mantis_domain(url_or_domain: str, mantis_ctx: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    domain = extract_target(url_or_domain)
    apex_domain = get_apex_domain(domain)

    if (
        config.get("ENABLE_TRANCO_BYPASS", False)
        and apex_domain
        and not is_ip(apex_domain)
        and apex_domain in mantis_ctx["tranco_top1m"]
    ):
        return {
            "available": True,
            "status": "skipped_tranco_top1m",
            "mode": "popular_domain_bypass",
            "domain": domain,
            "apex_domain": apex_domain,
            "prediction": "SKIP_POPULAR_DOMAIN",
            "prob_benign": None,
            "prob_malicious": None,
            "confidence": None,
        }

    if domain not in mantis_ctx["domain_names"]:
        return {
            "available": False,
            "status": "not_in_graph",
            "mode": "offline_graph_lookup",
            "domain": domain,
            "apex_domain": apex_domain,
            "prediction": "UNKNOWN",
            "prob_benign": None,
            "prob_malicious": None,
            "confidence": None,
        }

    idx = mantis_ctx["domain_name_to_idx"][domain]
    logits = mantis_ctx["model"](mantis_ctx["graph"].x_dict, mantis_ctx["graph"].edge_index_dict)["domain"][idx]
    prob = F.softmax(logits, dim=-1).detach().cpu().numpy()
    pred = int(np.argmax(prob))
    return {
        "available": True,
        "status": "ok_in_graph",
        "mode": "offline_graph_lookup",
        "domain": domain,
        "apex_domain": apex_domain,
        "prediction": "MALICIOUS" if pred == 1 else "BENIGN",
        "prob_benign": float(prob[0]),
        "prob_malicious": float(prob[1]),
        "confidence": float(prob[pred]),
    }


def _vt_get_json(
    path: str,
    api_keys: list[str],
    timeout: int = 20,
    params: dict[str, Any] | None = None,
    max_rounds: int = 2,
    retry_delay_seconds: int = 65,
) -> dict[str, Any]:
    if not api_keys:
        raise RuntimeError("Khong co VT API key hop le de goi VirusTotal")

    retryable_statuses = {401, 403, 408, 429, 500, 502, 503, 504}
    last_exc: Exception | None = None
    failure_logs: list[str] = []

    for round_idx in range(max_rounds):
        for key_idx, api_key in enumerate(api_keys, start=1):
            try:
                response = requests.get(
                    f"https://www.virustotal.com/api/v3/{path}",
                    headers={"x-apikey": api_key},
                    params=params,
                    timeout=timeout,
                )
                if response.status_code == 404:
                    return {
                        "data": None,
                        "_vt_status": 404,
                        "_vt_round": round_idx + 1,
                        "_vt_key_index": key_idx,
                    }
                if response.status_code in retryable_statuses:
                    failure_logs.append(
                        f"round={round_idx + 1} key={key_idx}:{_mask_vt_key(api_key)} status={response.status_code}"
                    )
                    if round_idx == max_rounds - 1 and key_idx == len(api_keys):
                        response.raise_for_status()
                    continue
                response.raise_for_status()
                payload = response.json()
                payload["_vt_status"] = response.status_code
                payload["_vt_round"] = round_idx + 1
                payload["_vt_key_index"] = key_idx
                return payload
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as exc:
                last_exc = exc
                failure_logs.append(
                    f"round={round_idx + 1} key={key_idx}:{_mask_vt_key(api_key)} exc={type(exc).__name__}"
                )
                continue
            except requests.exceptions.HTTPError as exc:
                last_exc = exc
                status_code = exc.response.status_code if exc.response is not None else None
                if status_code in retryable_statuses:
                    failure_logs.append(
                        f"round={round_idx + 1} key={key_idx}:{_mask_vt_key(api_key)} http={status_code}"
                    )
                    continue
                raise
            except requests.exceptions.RequestException as exc:
                last_exc = exc
                failure_logs.append(
                    f"round={round_idx + 1} key={key_idx}:{_mask_vt_key(api_key)} exc={type(exc).__name__}"
                )
                continue

        if round_idx < max_rounds - 1:
            time.sleep(retry_delay_seconds)

    if last_exc is not None:
        raise RuntimeError("VT key rotation exhausted all keys. " + " | ".join(failure_logs[-10:])) from last_exc
    raise RuntimeError("VT key rotation exhausted all keys without explicit exception")


def _extract_vt_ips(domain_payload: dict[str, Any], resolution_payload: dict[str, Any]) -> list[str]:
    ips: list[str] = []
    attrs = (domain_payload or {}).get("data", {}).get("attributes", {}) if domain_payload else {}
    for record in attrs.get("last_dns_records", []) or []:
        if str(record.get("type", "")).upper() in {"A", "AAAA"}:
            value = str(record.get("value", "")).strip().lower()
            if value:
                ips.append(value)

    for item in (resolution_payload or {}).get("data", []) or []:
        value = str(item.get("attributes", {}).get("ip_address", "")).strip().lower()
        if value:
            ips.append(value)

    deduped: list[str] = []
    seen: set[str] = set()
    for ip in ips:
        if ip not in seen:
            deduped.append(ip)
            seen.add(ip)
    return deduped


def _local_domain_rows(names: list[str], mantis_ctx: dict[str, Any]) -> pd.DataFrame:
    if not names:
        return mantis_ctx["type_subsets"]["domain"].iloc[0:0].copy()
    wanted = {str(name).lower() for name in names}
    subset = mantis_ctx["type_subsets"]["domain"]
    return subset[subset["node"].astype(str).str.lower().isin(wanted)].copy()


def _choose_domain_feature_vector(domain: str, sibling_domains: list[str], mantis_ctx: dict[str, Any]) -> np.ndarray:
    subset = _local_domain_rows([domain] + sibling_domains, mantis_ctx)
    if len(subset):
        return subset[mantis_ctx["feature_cols"]].fillna(0).astype(float).mean(axis=0).to_numpy(dtype=np.float32)
    return mantis_ctx["type_feature_means"]["domain"].copy()


def _choose_type_feature_vector(node_name: str, node_type: str, mantis_ctx: dict[str, Any]) -> np.ndarray:
    node_name = str(node_name).lower()
    subset = mantis_ctx["type_subsets"][node_type]
    matched = subset[subset["node"].astype(str).str.lower() == node_name]
    if len(matched):
        return matched.iloc[0][mantis_ctx["feature_cols"]].fillna(0).astype(float).to_numpy(dtype=np.float32)
    return mantis_ctx["type_feature_means"][node_type].copy()


def _predict_on_augmented_graph(
    target_domain: str,
    node_payloads: list[dict[str, Any]],
    edge_payloads: list[tuple[str, str, str]],
    mantis_ctx: dict[str, Any],
) -> tuple[np.ndarray, HeteroData]:
    base_graph = mantis_ctx["graph_cpu"]
    feature_cols = mantis_ctx["feature_cols"]
    node_type_names = ["domain", "ip", "subnet", "asn"]
    name_to_idx = dict(mantis_ctx["node_to_idx"])

    existing_x = {nt: base_graph[nt].x.detach().cpu() for nt in node_type_names}
    new_x: dict[str, list[np.ndarray]] = {nt: [] for nt in node_type_names}
    edge_lists: dict[tuple[str, str, str], list[list[int]]] = {}
    for key in base_graph.edge_types:
        ei = base_graph[key].edge_index.detach().cpu()
        edge_lists[key] = [ei[0].tolist(), ei[1].tolist()]

    def ensure_node(node_name: str, node_type: str, features: np.ndarray) -> int:
        normalized = str(node_name).lower()
        if normalized in name_to_idx:
            known_type, known_idx = name_to_idx[normalized]
            assert known_type == node_type, f"Node type mismatch for {normalized}: {known_type} vs {node_type}"
            return known_idx
        idx = existing_x[node_type].shape[0] + len(new_x[node_type])
        new_x[node_type].append(np.asarray(features, dtype=np.float32).reshape(len(feature_cols)))
        name_to_idx[normalized] = (node_type, idx)
        edge_lists.setdefault((node_type, "self_loop", node_type), [[], []])
        edge_lists[(node_type, "self_loop", node_type)][0].append(idx)
        edge_lists[(node_type, "self_loop", node_type)][1].append(idx)
        return idx

    for payload in node_payloads:
        ensure_node(payload["name"], payload["type"], payload["features"])

    for src_name, rel, dst_name in edge_payloads:
        src_type, src_idx = name_to_idx[str(src_name).lower()]
        dst_type, dst_idx = name_to_idx[str(dst_name).lower()]
        edge_lists.setdefault((src_type, rel, dst_type), [[], []])
        edge_lists[(src_type, rel, dst_type)][0].append(src_idx)
        edge_lists[(src_type, rel, dst_type)][1].append(dst_idx)

    augmented = HeteroData()
    for nt in node_type_names:
        if new_x[nt]:
            appended = torch.tensor(np.vstack(new_x[nt]), dtype=torch.float)
            augmented[nt].x = torch.cat([existing_x[nt], appended], dim=0)
        else:
            augmented[nt].x = existing_x[nt].clone()

    for key, (src_l, dst_l) in edge_lists.items():
        augmented[key].edge_index = torch.tensor([src_l, dst_l], dtype=torch.long)

    target_idx = name_to_idx[str(target_domain).lower()][1]
    device_graph = augmented.to(mantis_ctx["device"])
    logits = mantis_ctx["model"](device_graph.x_dict, device_graph.edge_index_dict)["domain"][target_idx]
    probs = F.softmax(logits, dim=-1).detach().cpu().numpy()
    return probs, augmented


def fetch_vt_domain_neighborhood(
    domain: str,
    api_keys: list[str],
    timeout: int = 20,
    resolution_limit: int = 10,
    ip_resolution_limit: int = 20,
    max_rounds: int = 2,
    retry_delay_seconds: int = 65,
    vt_cache: dict[str, Any] | None = None,
) -> dict[str, Any]:
    vt_cache = vt_cache if vt_cache is not None else {}

    def cached_fetch(cache_key: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if cache_key not in vt_cache:
            vt_cache[cache_key] = _vt_get_json(
                path,
                api_keys=api_keys,
                timeout=timeout,
                params=params,
                max_rounds=max_rounds,
                retry_delay_seconds=retry_delay_seconds,
            )
        return vt_cache[cache_key]

    domain_payload = cached_fetch(f"domain::{domain}", f"domains/{domain}")
    if domain_payload.get("_vt_status") == 404:
        return {
            "available": False,
            "status": "vt_domain_not_found",
            "domain": domain,
            "domain_payload": domain_payload,
            "resolution_payload": None,
            "ip_payloads": {},
            "ip_resolution_payloads": {},
        }

    resolution_payload = cached_fetch(
        f"domain-resolutions::{domain}::{resolution_limit}",
        f"domains/{domain}/resolutions",
        params={"limit": resolution_limit},
    )
    ips = _extract_vt_ips(domain_payload, resolution_payload)

    ip_payloads: dict[str, Any] = {}
    ip_resolution_payloads: dict[str, Any] = {}
    for ip in ips:
        ip_payloads[ip] = cached_fetch(f"ip::{ip}", f"ip_addresses/{ip}")
        ip_resolution_payloads[ip] = cached_fetch(
            f"ip-resolutions::{ip}::{ip_resolution_limit}",
            f"ip_addresses/{ip}/resolutions",
            params={"limit": ip_resolution_limit},
        )

    return {
        "available": True,
        "status": "vt_ok",
        "domain": domain,
        "domain_payload": domain_payload,
        "resolution_payload": resolution_payload,
        "ip_payloads": ip_payloads,
        "ip_resolution_payloads": ip_resolution_payloads,
    }


@torch.no_grad()
def predict_mantis_domain_on_demand(url_or_domain: str, mantis_ctx: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    offline_result = predict_mantis_domain(url_or_domain, mantis_ctx, config)
    if offline_result.get("status") != "not_in_graph":
        return offline_result

    domain = offline_result["domain"]
    apex_domain = offline_result["apex_domain"]
    vt_api_keys = load_vt_api_keys(config, mantis_ctx.get("root"))
    if not vt_api_keys:
        return {
            "available": False,
            "status": "vt_api_key_missing",
            "mode": "vt_on_demand_minigraph",
            "domain": domain,
            "apex_domain": apex_domain,
            "prediction": "VT_API_KEY_MISSING",
            "prob_benign": None,
            "prob_malicious": None,
            "confidence": None,
        }

    try:
        vt_ctx = fetch_vt_domain_neighborhood(
            domain=domain,
            api_keys=vt_api_keys,
            timeout=int(config.get("VT_TIMEOUT", 20)),
            resolution_limit=int(config.get("VT_RESOLUTION_LIMIT", 10)),
            ip_resolution_limit=int(config.get("VT_IP_RESOLUTION_LIMIT", 20)),
            max_rounds=int(config.get("VT_MAX_ROUNDS", 2)),
            retry_delay_seconds=int(config.get("VT_RETRY_DELAY_SECONDS", 65)),
            vt_cache=mantis_ctx.get("vt_cache"),
        )
    except Exception as exc:
        return {
            "available": False,
            "status": "vt_error",
            "mode": "vt_on_demand_minigraph",
            "domain": domain,
            "apex_domain": apex_domain,
            "prediction": "VT_ERROR",
            "prob_benign": None,
            "prob_malicious": None,
            "confidence": None,
            "error": str(exc),
        }

    if not vt_ctx.get("available"):
        return {
            "available": False,
            "status": vt_ctx.get("status", "vt_unavailable"),
            "mode": "vt_on_demand_minigraph",
            "domain": domain,
            "apex_domain": apex_domain,
            "prediction": "VT_NO_DATA",
            "prob_benign": None,
            "prob_malicious": None,
            "confidence": None,
        }

    sibling_candidates: list[str] = []
    ips = list(vt_ctx["ip_payloads"].keys())
    for ip, payload in vt_ctx["ip_resolution_payloads"].items():
        for item in payload.get("data", []) or []:
            host_name = str(item.get("attributes", {}).get("host_name", "")).strip().lower()
            if host_name and host_name != domain:
                sibling_candidates.append(host_name)

    domain_features = _choose_domain_feature_vector(domain, sibling_candidates, mantis_ctx)
    node_payloads = [{"name": domain, "type": "domain", "features": domain_features}]
    edge_payloads: list[tuple[str, str, str]] = []

    if apex_domain and apex_domain != domain:
        node_payloads.append(
            {
                "name": apex_domain,
                "type": "domain",
                "features": _choose_domain_feature_vector(apex_domain, sibling_candidates, mantis_ctx),
            }
        )
        edge_payloads.append((domain, "subdomain_of", apex_domain))

    for ip, ip_payload in vt_ctx["ip_payloads"].items():
        node_payloads.append({"name": ip, "type": "ip", "features": _choose_type_feature_vector(ip, "ip", mantis_ctx)})
        edge_payloads.append((ip, "hosted_on", domain))
        edge_payloads.append((domain, "resolves_to", ip))

        ip_attrs = ip_payload.get("data", {}).get("attributes", {}) if ip_payload else {}
        subnet_name = str(ip_attrs.get("network", "")).strip().lower()
        if subnet_name:
            node_payloads.append(
                {"name": subnet_name, "type": "subnet", "features": _choose_type_feature_vector(subnet_name, "subnet", mantis_ctx)}
            )
            edge_payloads.append((ip, "belongs_to", subnet_name))

            asn_node = f"asn_{subnet_name}"
            node_payloads.append({"name": asn_node, "type": "asn", "features": _choose_type_feature_vector(asn_node, "asn", mantis_ctx)})
            edge_payloads.append((subnet_name, "member_of", asn_node))
        else:
            try:
                ipv = ipaddress.ip_address(ip)
                fallback_subnet = str(ipaddress.ip_network(f"{ipv}/24", strict=False))
                fallback_asn = f"asn_{fallback_subnet}"
                node_payloads.append(
                    {
                        "name": fallback_subnet,
                        "type": "subnet",
                        "features": _choose_type_feature_vector(fallback_subnet, "subnet", mantis_ctx),
                    }
                )
                node_payloads.append(
                    {"name": fallback_asn, "type": "asn", "features": _choose_type_feature_vector(fallback_asn, "asn", mantis_ctx)}
                )
                edge_payloads.append((ip, "belongs_to", fallback_subnet))
                edge_payloads.append((fallback_subnet, "member_of", fallback_asn))
            except Exception:
                pass

        for item in (vt_ctx["ip_resolution_payloads"].get(ip, {}) or {}).get("data", []) or []:
            host_name = str(item.get("attributes", {}).get("host_name", "")).strip().lower()
            if not host_name or host_name == domain:
                continue
            node_payloads.append(
                {
                    "name": host_name,
                    "type": "domain",
                    "features": _choose_domain_feature_vector(host_name, [], mantis_ctx),
                }
            )
            edge_payloads.append((ip, "hosted_on", host_name))
            edge_payloads.append((host_name, "resolves_to", ip))
            host_apex = get_apex_domain(host_name)
            if host_apex and host_apex != host_name:
                node_payloads.append(
                    {
                        "name": host_apex,
                        "type": "domain",
                        "features": _choose_domain_feature_vector(host_apex, [], mantis_ctx),
                    }
                )
                edge_payloads.append((host_name, "subdomain_of", host_apex))

    if not ips:
        return {
            "available": False,
            "status": "vt_no_resolution",
            "mode": "vt_on_demand_minigraph",
            "domain": domain,
            "apex_domain": apex_domain,
            "prediction": "VT_NO_RESOLUTION",
            "prob_benign": None,
            "prob_malicious": None,
            "confidence": None,
        }

    probs, augmented_graph = _predict_on_augmented_graph(domain, node_payloads, edge_payloads, mantis_ctx)
    pred = int(np.argmax(probs))
    return {
        "available": True,
        "status": "ok_vt_minigraph",
        "mode": "vt_on_demand_minigraph",
        "domain": domain,
        "apex_domain": apex_domain,
        "prediction": "MALICIOUS" if pred == 1 else "BENIGN",
        "prob_benign": float(probs[0]),
        "prob_malicious": float(probs[1]),
        "confidence": float(probs[pred]),
        "vt_ip_count": len(ips),
        "vt_sibling_domain_count": len({d for d in sibling_candidates if d}),
        "augmented_graph_stats": {nt: int(augmented_graph[nt].x.shape[0]) for nt in ["domain", "ip", "subnet", "asn"]},
    }


def normalize_url_for_features(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return url
    if url.startswith(("http://", "https://")):
        return url
    return "http://" + url


def fetch_html(url: str, timeout: int = 10) -> dict[str, Any]:
    candidates = [url] if str(url).startswith(("http://", "https://")) else [f"https://{url}", f"http://{url}"]
    headers = {"User-Agent": "MANTIS-Notebook/1.0"}
    last_error = None
    for candidate in candidates:
        try:
            response = requests.get(candidate, timeout=timeout, headers=headers, allow_redirects=True)
            response.raise_for_status()
            return {"html": response.text, "final_url": response.url, "status_code": response.status_code, "error": None}
        except Exception as exc:
            last_error = exc
    return {"html": "", "final_url": url, "status_code": None, "error": str(last_error) if last_error else "fetch_failed"}


def load_phishing_components(config: dict[str, Any], root: Path | None = None) -> dict[str, Any]:
    root = root or find_project_root()
    if joblib is None:
        raise ImportError("joblib chua duoc cai dat. Hay pip install -r requirements.txt")
    prepare_workspace_imports(root)
    from feature_extraction import HyperlinkFeatureExtractor, TextualContentExtractor

    model_dir = root / config["PHISHING_MODEL_DIR"]
    return {
        "root": root,
        "model": joblib.load(model_dir / "xgb_phishing.pkl"),
        "vectorizer": joblib.load(model_dir / "tfidf_vectorizer.pkl"),
        "url_tokenizer": joblib.load(model_dir / "url_tokenizer.pkl"),
        "feature_config": load_json(model_dir / "feature_config.json"),
        "text_helper": TextualContentExtractor(max_features=25000),
        "link_helper": HyperlinkFeatureExtractor(),
    }


def build_phishing_feature_vector(
    url: str,
    html: str,
    phishing_ctx: dict[str, Any],
    allow_url_only: bool = False,
) -> tuple[Any, dict[str, Any]]:
    full_url = normalize_url_for_features(url)
    if not html and not allow_url_only:
        raise ValueError("Khong co HTML va allow_url_only=False")

    f1 = phishing_ctx["url_tokenizer"].transform([full_url]).astype(np.float32)
    f1_sparse = csr_matrix(f1)

    if html:
        raw_text = phishing_ctx["text_helper"].extract_text_from_html(html)
        processed = phishing_ctx["text_helper"]._preprocess_text(raw_text)
        f2_sparse = phishing_ctx["vectorizer"].transform([processed]).tocsr()
        f3_dict = phishing_ctx["link_helper"].extract(html, full_url)
    else:
        processed = ""
        f2_sparse = csr_matrix((1, len(phishing_ctx["vectorizer"].vocabulary_)), dtype=np.float32)
        f3_dict = {name: 0.0 for name in phishing_ctx["feature_config"]["f3_f15_names"]}

    f3_array = np.array(
        [[f3_dict[name] for name in phishing_ctx["feature_config"]["f3_f15_names"]]],
        dtype=np.float32,
    )
    f3_sparse = csr_matrix(f3_array)
    X = hstack([f2_sparse, f1_sparse, f3_sparse]).tocsr()
    return X, {
        "feature_url": full_url,
        "feature_shape": [int(X.shape[0]), int(X.shape[1])],
        "f1_shape": [int(f1_sparse.shape[0]), int(f1_sparse.shape[1])],
        "f2_shape": [int(f2_sparse.shape[0]), int(f2_sparse.shape[1])],
        "f3_f15": f3_dict,
        "processed_text": processed,
    }


def predict_phishing_url(
    url: str,
    phishing_ctx: dict[str, Any],
    config: dict[str, Any],
    threshold: float | None = None,
    allow_url_only: bool = False,
    timeout: int = 10,
) -> dict[str, Any]:
    threshold = config.get("THRESHOLD", 0.5) if threshold is None else threshold
    fetch_result = fetch_html(url, timeout=timeout)
    html = fetch_result["html"]

    if fetch_result["error"] and not allow_url_only:
        return {
            "available": False,
            "url": url,
            "final_url": fetch_result["final_url"],
            "html_fetched": False,
            "prediction": None,
            "raw_prediction": None,
            "prob_benign": None,
            "prob_phishing": None,
            "confidence": None,
            "threshold": threshold,
            "feature_shape": None,
            "f1_shape": None,
            "f2_shape": None,
            "f3_f15": None,
            "fetch_status_code": fetch_result["status_code"],
            "error": fetch_result["error"],
            "warning": None,
        }

    X_new, info = build_phishing_feature_vector(url, html, phishing_ctx, allow_url_only=allow_url_only)
    model = phishing_ctx["model"]
    if hasattr(model, "n_features_in_"):
        assert X_new.shape[1] == model.n_features_in_, f"Feature dim mismatch: {X_new.shape[1]} vs {model.n_features_in_}"
    probs = model.predict_proba(X_new)[0]
    raw_prediction = "PHISHING" if probs[1] >= threshold else "BENIGN"
    confidence = float(max(probs[0], probs[1]))
    final_prediction = (
        "PHISHING"
        if (
            probs[1] > config.get("PHISHING_PROB_THRESHOLD", 0.85)
            and confidence > config.get("PHISHING_CONFIDENCE_THRESHOLD", 0.90)
        )
        else "BENIGN_OR_LOW_CONFIDENCE"
    )

    return {
        "available": True,
        "url": url,
        "final_url": fetch_result["final_url"],
        "feature_url": info["feature_url"],
        "html_fetched": bool(html),
        "prediction": final_prediction,
        "raw_prediction": raw_prediction,
        "prob_benign": float(probs[0]),
        "prob_phishing": float(probs[1]),
        "confidence": confidence,
        "threshold": threshold,
        "feature_shape": info["feature_shape"],
        "f1_shape": info["f1_shape"],
        "f2_shape": info["f2_shape"],
        "f3_f15": info["f3_f15"],
        "fetch_status_code": fetch_result["status_code"],
        "error": fetch_result["error"],
        "warning": None if html else "Khong fetch duoc HTML, F2/F3-F15 co the bi zero hoa hoac kem tin cay.",
        "decision_rule": {
            "phishing_prob_threshold": config.get("PHISHING_PROB_THRESHOLD", 0.85),
            "phishing_confidence_threshold": config.get("PHISHING_CONFIDENCE_THRESHOLD", 0.90),
        },
    }


def predict_mantis_plus_phishing(
    url: str,
    mantis_ctx: dict[str, Any],
    phishing_ctx: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    mantis_result = predict_mantis_domain_on_demand(url, mantis_ctx, config)
    phishing_result = None

    if (
        mantis_result.get("available")
        and mantis_result.get("prob_malicious") is not None
        and mantis_result["prob_malicious"] >= config["MANTIS_THRESHOLD"]
    ):
        final = "MALICIOUS_DOMAIN"
        reason = "MANTIS flagged domain with high confidence"
    else:
        phishing_result = predict_phishing_url(url, phishing_ctx, config, allow_url_only=True)
        if phishing_result.get("available") and phishing_result.get("prediction") == "PHISHING":
            final = "PHISHING_URL"
            reason = "Phishing detector flagged URL under strict thresholds"
        else:
            final = "BENIGN_OR_LOW_RISK"
            reason = "Neither detector flagged high risk"

    return {
        "url": url,
        "domain": extract_target(url),
        "mantis_status": mantis_result.get("status"),
        "mantis_mode": mantis_result.get("mode"),
        "mantis_error": mantis_result.get("error"),
        "mantis_prob_malicious": mantis_result.get("prob_malicious"),
        "phishing_prob": None if phishing_result is None else phishing_result.get("prob_phishing"),
        "phishing_confidence": None if phishing_result is None else phishing_result.get("confidence"),
        "final_decision": final,
        "reason": reason,
        "mantis": mantis_result,
        "phishing": phishing_result,
    }


def normalize_truth(value: Any) -> int | None:
    value = str(value).strip().upper()
    if value in ["1", "PHISHING", "MALICIOUS", "MAL", "MALICIOUS_DOMAIN", "PHISHING_URL"]:
        return 1
    if value in ["0", "BENIGN", "LOW_RISK", "BENIGN_OR_LOW_RISK"]:
        return 0
    return None


def normalize_pred(decision: Any) -> int | None:
    decision = str(decision).strip().upper()
    if decision in ["MALICIOUS", "MAL", "PHISHING", "MALICIOUS_DOMAIN", "PHISHING_URL"]:
        return 1
    if decision in ["BENIGN", "LOW_RISK", "BENIGN_OR_LOW_RISK", "BENIGN_OR_LOW_CONFIDENCE", "SKIP_POPULAR_DOMAIN", "UNKNOWN", "VT_LOOKUP_FAILED"]:
        return 0
    return None


def simplify_decision_label(value: Any) -> str:
    value = str(value).strip().upper()
    if value in {
        "1",
        "MALICIOUS",
        "MALICIOUS_DOMAIN",
        "MAL",
    }:
        return "MALICIOUS"
    if value in {
        "PHISHING",
        "PHISHING_URL",
    }:
        return "MALICIOUS"
    if value in {
        "0",
        "BENIGN",
        "BENIGN_OR_LOW_RISK",
        "BENIGN_OR_LOW_CONFIDENCE",
        "LOW_RISK",
        "SKIP_POPULAR_DOMAIN",
        "SKIP",
    }:
        return "BENIGN"
    return "BENIGN"


def standardize_prediction_output(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    if "url" not in df.columns:
        if "input_value" in df.columns:
            df["url"] = df["input_value"].astype(str)
        elif "domain" in df.columns:
            df["url"] = df["domain"].astype(str)
        else:
            df["url"] = ""

    if "domain" not in df.columns:
        df["domain"] = df["url"].astype(str).apply(extract_target)
    else:
        missing = df["domain"].isna() | (df["domain"].astype(str).str.strip() == "")
        if missing.any():
            df.loc[missing, "domain"] = df.loc[missing, "url"].astype(str).apply(extract_target)

    if "decision" not in df.columns:
        if "final_decision" in df.columns:
            source = df["final_decision"]
        elif "prediction" in df.columns:
            source = df["prediction"]
        elif "raw_prediction" in df.columns:
            source = df["raw_prediction"]
        else:
            source = pd.Series(["UNKNOWN"] * len(df), index=df.index)
        df["decision"] = source.apply(simplify_decision_label)

    front_cols = [col for col in ["url", "domain", "decision"] if col in df.columns]
    other_cols = [col for col in df.columns if col not in front_cols]
    return df[front_cols + other_cols]


def compute_simple_metrics(df_mode: pd.DataFrame) -> dict[str, Any]:
    from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

    df_eval = df_mode.copy()
    df_eval["y_true"] = df_eval["label"].apply(normalize_truth)
    pred_source = df_eval["decision"] if "decision" in df_eval.columns else df_eval["final_decision"]
    df_eval["y_pred"] = pred_source.apply(normalize_pred)
    known = df_eval.dropna(subset=["y_true", "y_pred"]).copy()
    if known.empty:
        return {"coverage": 0.0}

    y_true = known["y_true"].astype(int).values
    y_pred = known["y_pred"].astype(int).values
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    return {
        "coverage": float(len(known) / len(df_eval)) if len(df_eval) else 0.0,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "fpr": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "tpr": float(tp / (tp + fn)) if (tp + fn) else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def predict_origin(url: str, mantis_ctx: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    mantis_result = predict_mantis_domain_on_demand(url, mantis_ctx, config)
    if mantis_result.get("status") == "skipped_tranco_top1m":
        final = "BENIGN_OR_LOW_RISK"
    elif mantis_result.get("available") and mantis_result.get("prob_malicious") is not None:
        final = "MALICIOUS_DOMAIN" if mantis_result["prob_malicious"] >= config["MANTIS_THRESHOLD"] else "BENIGN_OR_LOW_RISK"
    else:
        final = "VT_LOOKUP_FAILED"
    return {
        "url": url,
        "domain": extract_target(url),
        "mode": "MANTIS",
        "final_decision": final,
        "mantis_status": mantis_result.get("status"),
        "mantis_mode": mantis_result.get("mode"),
        "mantis_error": mantis_result.get("error"),
        "mantis_prob_malicious": mantis_result.get("prob_malicious"),
        "phishing_prob": None,
    }


def run_batch_predictions(
    urls: list[str],
    mode: str,
    mantis_ctx: dict[str, Any],
    phishing_ctx: dict[str, Any],
    config: dict[str, Any],
) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    for url in urls:
        if mode in ["MANTIS", "BOTH"]:
            rows.append(predict_origin(url, mantis_ctx, config))
        if mode in ["MANTIS_PLUS_PHISHING", "BOTH"]:
            result = predict_mantis_plus_phishing(url, mantis_ctx, phishing_ctx, config)
            rows.append(
                {
                    "url": result["url"],
                    "domain": result["domain"],
                    "mode": "MANTIS_PLUS_PHISHING",
                    "final_decision": result["final_decision"],
                    "reason": result["reason"],
                    "mantis_status": result["mantis_status"],
                    "mantis_mode": result["mantis_mode"],
                    "mantis_error": result["mantis_error"],
                    "mantis_prob_malicious": result["mantis_prob_malicious"],
                    "phishing_prob": result["phishing_prob"],
                    "phishing_confidence": result["phishing_confidence"],
                }
            )
    return pd.DataFrame(rows)
