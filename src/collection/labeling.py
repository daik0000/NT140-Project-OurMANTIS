"""
Stage 3 labeling for MANTIS-style node features.

This module rebuilds labels independently from Stage 2 graph-expansion labels and
emits the compact MANTIS-compatible scheme:

  - 0 => benign
  - 1 => malicious
  - 2 => unknown

The implementation intentionally focuses on domain-like nodes (fqdn/apex). Infra
nodes such as IPs, subnets, and ASNs remain unlabeled and are used as graph
context by later stages.
"""

from __future__ import annotations

import csv
import hashlib
import json
import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from src.features.hosting_features import (
    VirusTotalAuthError,
    VirusTotalClient,
    VirusTotalError,
    VirusTotalForbiddenError,
    VirusTotalQuotaError,
    days_since,
    extract_creation_datetime_from_domain_object,
)


LOGGER = logging.getLogger("mantis.stage3.labeling")

CHECKPOINT_FILENAME = "labeling_checkpoint.json"
DOMAIN_CACHE_DIRNAME = "domain_objects"
DEFAULT_CHECKPOINT_EVERY = 50

LABEL_BENIGN = 0
LABEL_MALICIOUS = 1
LABEL_UNKNOWN = 2

MALICIOUS_LABEL_SOURCE = "vt_mixed"
BENIGN_LABEL_SOURCE = "benign4"

LOW_REP_TLDS = frozenset({".gq", ".ml", ".cf", ".tk", ".ga"})

BRAND_KEYWORDS = frozenset(
    {
        "paypal",
        "amazon",
        "google",
        "microsoft",
        "apple",
        "facebook",
        "netflix",
        "instagram",
        "twitter",
        "linkedin",
        "dropbox",
        "docusign",
        "wellsfargo",
        "bankofamerica",
        "chase",
        "citibank",
        "dhl",
        "fedex",
        "ups",
        "usps",
        "irs",
        "gov",
        "covid",
        "binance",
        "coinbase",
        "metamask",
        "opensea",
        "steam",
        "roblox",
        "discord",
        "whatsapp",
        "telegram",
        "zoom",
    }
)

CURATED_HOSTING_APEXES = frozenset(
    {
        "wordpress.com",
        "blogspot.com",
        "weebly.com",
        "wix.com",
        "squarespace.com",
        "webflow.io",
        "strikingly.com",
        "yolasite.com",
        "jimdo.com",
        "tumblr.com",
        "medium.com",
        "substack.com",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "web.app",
        "azurewebsites.net",
        "cloudfront.net",
        "fastly.net",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "gitlab.io",
        "bitbucket.io",
        "codepen.io",
        "repl.co",
        "replit.dev",
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "ow.ly",
    }
)


def _load_psl_private_suffixes() -> frozenset[str]:
    try:
        import os
        import publicsuffix2

        dat_path = os.path.join(
            os.path.dirname(publicsuffix2.__file__),
            "public_suffix_list.dat",
        )
        with open(dat_path, encoding="utf-8") as handle:
            content = handle.read()

        in_private = False
        entries: set[str] = set()
        for line in content.splitlines():
            if "===BEGIN PRIVATE DOMAINS===" in line:
                in_private = True
                continue
            if "===END PRIVATE DOMAINS===" in line:
                break
            if in_private and line and not line.startswith("//"):
                entries.add(line.strip().lstrip("*.").lower())
        return frozenset(entries)
    except Exception:
        return frozenset(
            {
                "github.io",
                "glitch.me",
                "firebaseapp.com",
                "herokuapp.com",
                "githubusercontent.com",
            }
        )


PSL_PRIVATE = _load_psl_private_suffixes()


@dataclass
class LabelingConfig:
    nodes_path: Path
    seed_dir: Path
    vt_api_key: str
    cache_dir: Path
    resume: bool
    malicious_threshold: int = 5
    benign_min_harmless: int = 1
    benign_min_age_days: int = 30
    benign_max_popular_rank: int = 1_000_000

    def __post_init__(self):
        self.nodes_path = Path(self.nodes_path)
        self.seed_dir = Path(self.seed_dir)
        self.cache_dir = Path(self.cache_dir)


@dataclass
class NodeLabel:
    label: int
    label_source: str


class PersistentVirusTotalClient(VirusTotalClient):
    """
    VT client with a persistent on-disk cache for raw domain objects.
    """

    def __init__(self, *args, cache_dir: Path, **kwargs):
        self.cache_dir = Path(cache_dir)
        self.domain_cache_dir = self.cache_dir / DOMAIN_CACHE_DIRNAME
        self.domain_cache_dir.mkdir(parents=True, exist_ok=True)
        super().__init__(*args, **kwargs)

    def _domain_cache_path(self, domain: str) -> Path:
        digest = hashlib.sha256(domain.encode("utf-8")).hexdigest()
        return self.domain_cache_dir / f"{digest}.json"

    def cached_domain_count(self) -> int:
        return len(list(self.domain_cache_dir.glob("*.json")))

    def get_domain_object(self, domain: str) -> dict:
        domain = normalize_domain(domain)
        if domain in self._domain_cache:
            return self._domain_cache[domain]

        cache_path = self._domain_cache_path(domain)
        if cache_path.exists():
            try:
                with open(cache_path, encoding="utf-8") as handle:
                    payload = json.load(handle)
                cached_domain = normalize_domain(payload.get("domain", ""))
                cached_data = payload.get("data", {})
                if cached_domain == domain and isinstance(cached_data, dict):
                    self._domain_cache[domain] = cached_data
                    return cached_data
            except (OSError, ValueError, TypeError):
                LOGGER.warning("Ignoring unreadable VT cache file: %s", cache_path)

        data = super().get_domain_object(domain)
        try:
            with open(cache_path, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "domain": domain,
                        "cached_at": datetime.now(timezone.utc).isoformat(),
                        "data": data,
                    },
                    handle,
                    ensure_ascii=True,
                )
        except OSError:
            LOGGER.warning("Could not persist VT cache file: %s", cache_path)
        return data


def normalize_domain(domain: str) -> str:
    return (domain or "").strip().lower().rstrip(".")


def extract_apex(domain: str) -> str:
    domain = normalize_domain(domain)
    if not domain:
        return domain

    try:
        import publicsuffix2

        apex = publicsuffix2.get_sld(domain)
        return normalize_domain(apex) if apex else domain
    except Exception:
        parts = domain.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def is_public_hosting(domain: str) -> bool:
    normalized = normalize_domain(domain)
    for suffix in PSL_PRIVATE:
        if normalized == suffix or normalized.endswith("." + suffix):
            return True
    for apex in CURATED_HOSTING_APEXES:
        if normalized == apex or normalized.endswith("." + apex):
            return True
    return False


def has_brand_keyword(domain: str) -> bool:
    label = normalize_domain(domain).split(".", 1)[0]
    return any(keyword in label and label != keyword for keyword in BRAND_KEYWORDS)


def is_low_rep_tld(domain: str) -> bool:
    normalized = normalize_domain(domain)
    if "." not in normalized:
        return False
    return "." + normalized.rsplit(".", 1)[-1] in LOW_REP_TLDS


def _to_bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "y"}


def _label_from_dict(payload: dict) -> NodeLabel:
    return NodeLabel(
        label=int(payload.get("label", LABEL_UNKNOWN)),
        label_source=str(payload.get("label_source", "")),
    )


def _label_to_dict(label: NodeLabel) -> dict[str, object]:
    return asdict(label)


def _get_node_key(row: dict) -> str:
    return str(row.get("node_id") or row.get("node") or "").strip()


def _get_node_type(row: dict) -> str:
    return str(row.get("type") or "").strip().lower()


def _is_domain_like(row: dict) -> bool:
    return _get_node_type(row) in {"fqdn", "apex"}


def _is_benign_candidate(domain: str, domain_data: dict, config: LabelingConfig) -> bool:
    attrs = domain_data.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}

    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)

    if malicious != 0 or suspicious != 0 or harmless < config.benign_min_harmless:
        return False

    if is_public_hosting(domain) or is_low_rep_tld(domain) or has_brand_keyword(domain):
        return False

    creation_dt = extract_creation_datetime_from_domain_object(domain_data)
    if days_since(creation_dt) < float(config.benign_min_age_days):
        return False

    return _has_popular_rank_within_threshold(domain_data, config)


def _has_popular_rank_within_threshold(
    domain_data: dict,
    config: LabelingConfig,
) -> bool:
    attrs = domain_data.get("attributes", {})
    popularity_ranks = attrs.get("popularity_ranks", {}) or {}
    threshold = int(config.benign_max_popular_rank)

    for rank_info in popularity_ranks.values():
        if not isinstance(rank_info, dict):
            continue
        try:
            rank = int(rank_info.get("rank"))
        except (TypeError, ValueError):
            continue
        if 0 < rank <= threshold:
            return True

    return False


def _is_malicious_by_vt(domain_data: dict, config: LabelingConfig) -> bool:
    attrs = domain_data.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    malicious = int(stats.get("malicious", 0) or 0)
    return malicious >= config.malicious_threshold


def label_single_node(
    node: str,
    node_type: str,
    vt_client: VirusTotalClient,
    seed_gt: set[str],
    config: LabelingConfig,
) -> NodeLabel:
    """
    Label a single node using the current MANTIS-style policy.
    """
    normalized_type = str(node_type).strip().lower()
    if normalized_type not in {"fqdn", "apex"}:
        return NodeLabel(LABEL_UNKNOWN, "")

    domain = normalize_domain(node)
    if domain in seed_gt:
        return NodeLabel(LABEL_MALICIOUS, MALICIOUS_LABEL_SOURCE)

    domain_data = vt_client.get_domain_object(domain)
    if domain_data and _is_malicious_by_vt(domain_data, config):
        return NodeLabel(LABEL_MALICIOUS, MALICIOUS_LABEL_SOURCE)

    if domain_data and _is_benign_candidate(domain, domain_data, config):
        return NodeLabel(LABEL_BENIGN, BENIGN_LABEL_SOURCE)

    return NodeLabel(LABEL_UNKNOWN, "")


def load_confirmed_seed_gt(seed_dir: Path) -> set[str]:
    """
    Load the union of confirmed Stage 1 seed domains.
    """
    confirmed_domains: set[str] = set()
    seed_dir = Path(seed_dir)
    if not seed_dir.exists():
        return confirmed_domains

    for csv_path in sorted(seed_dir.rglob("*.csv")):
        try:
            with open(csv_path, newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle)
                for row in reader:
                    if not _to_bool(row.get("is_seed_confirmed", "")):
                        continue
                    domain = normalize_domain(row.get("domain", ""))
                    if domain:
                        confirmed_domains.add(domain)
        except (OSError, csv.Error):
            LOGGER.warning("Skipping unreadable seed CSV: %s", csv_path)
    return confirmed_domains


def load_malicious_ground_truth(nodes_path: Path, seed_dir: Path) -> set[str]:
    """
    Load malicious GT from confirmed Stage 1 seeds, or fall back to Stage 2
    labels only when no confirmed seeds are available.
    """
    confirmed_seed_gt = load_confirmed_seed_gt(seed_dir)
    if confirmed_seed_gt:
        return confirmed_seed_gt
    return _load_stage2_fallback_malicious_gt(nodes_path)


def _load_stage2_fallback_malicious_gt(nodes_path: Path) -> set[str]:
    fallback_domains: set[str] = set()
    try:
        with open(nodes_path, newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                if _get_node_type(row) not in {"fqdn", "apex"}:
                    continue
                if str(row.get("label", "")).strip() != "1":
                    continue
                domain = normalize_domain(_get_node_key(row))
                if domain:
                    fallback_domains.add(domain)
    except (OSError, csv.Error):
        LOGGER.warning("Could not load Stage 2 fallback malicious GT from %s", nodes_path)
    return fallback_domains


def _checkpoint_path(cache_dir: Path) -> Path:
    return Path(cache_dir) / CHECKPOINT_FILENAME


def _save_checkpoint(
    *,
    config: LabelingConfig,
    next_index: int,
    label_map: dict[str, NodeLabel],
    vt_client: Optional[PersistentVirusTotalClient],
    vt_failure_reason: str = "",
):
    config.cache_dir.mkdir(parents=True, exist_ok=True)
    checkpoint = {
        "nodes_path": str(config.nodes_path),
        "seed_dir": str(config.seed_dir),
        "next_index": next_index,
        "label_count": len(label_map),
        "labels": {node: _label_to_dict(label) for node, label in label_map.items()},
        "cache_metadata": {
            "cache_dir": str(config.cache_dir),
            "cached_domains": vt_client.cached_domain_count() if vt_client else 0,
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "vt_failure_reason": vt_failure_reason,
        },
    }
    with open(_checkpoint_path(config.cache_dir), "w", encoding="utf-8") as handle:
        json.dump(checkpoint, handle, ensure_ascii=True, indent=2)


def _load_checkpoint(config: LabelingConfig) -> tuple[int, dict[str, NodeLabel]]:
    checkpoint_path = _checkpoint_path(config.cache_dir)
    if not config.resume or not checkpoint_path.exists():
        return 0, {}

    try:
        with open(checkpoint_path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        LOGGER.warning("Ignoring unreadable checkpoint: %s", checkpoint_path)
        return 0, {}

    checkpoint_nodes_path = str(payload.get("nodes_path", ""))
    if checkpoint_nodes_path and checkpoint_nodes_path != str(config.nodes_path):
        LOGGER.warning(
            "Ignoring checkpoint for different nodes file: %s",
            checkpoint_nodes_path,
        )
        return 0, {}

    next_index = int(payload.get("next_index", 0) or 0)
    labels_payload = payload.get("labels", {}) or {}
    label_map = {
        str(node): _label_from_dict(label_payload)
        for node, label_payload in labels_payload.items()
    }
    LOGGER.info(
        "Resuming labeling from checkpoint: next_index=%s, labels=%s",
        next_index,
        len(label_map),
    )
    return max(next_index, 0), label_map


def build_label_map(
    nodes_rows: Iterable[dict],
    config: LabelingConfig,
    vt_client: Optional[VirusTotalClient] = None,
) -> dict[str, NodeLabel]:
    """
    Build a fresh MANTIS-style label map for the supplied node rows.
    """
    rows = list(nodes_rows)

    confirmed_seed_gt = load_confirmed_seed_gt(config.seed_dir)
    if not confirmed_seed_gt:
        confirmed_seed_gt = _load_stage2_fallback_malicious_gt(config.nodes_path)
        if confirmed_seed_gt:
            LOGGER.info(
                "Using Stage 2 fallback malicious GT with %s domains",
                len(confirmed_seed_gt),
            )

    if vt_client is None:
        if not config.vt_api_key:
            raise ValueError("VT API key is required for Stage 3 labeling")
        vt_client = PersistentVirusTotalClient(
            api_key=config.vt_api_key,
            cache_dir=config.cache_dir,
        )

    persistent_client = (
        vt_client if isinstance(vt_client, PersistentVirusTotalClient) else None
    )

    start_index, label_map = _load_checkpoint(config)
    vt_unavailable = False
    vt_failure_reason = ""
    last_safe_next_index = start_index

    try:
        for index in range(start_index, len(rows)):
            row = rows[index]
            last_safe_next_index = index + 1
            node_key = _get_node_key(row)
            if not node_key:
                continue
            if node_key in label_map:
                continue

            node_type = _get_node_type(row)
            if node_type not in {"fqdn", "apex"}:
                label_map[node_key] = NodeLabel(LABEL_UNKNOWN, "")
            else:
                domain = normalize_domain(node_key)
                if domain in confirmed_seed_gt:
                    label_map[node_key] = NodeLabel(
                        LABEL_MALICIOUS,
                        MALICIOUS_LABEL_SOURCE,
                    )
                elif vt_unavailable:
                    label_map[node_key] = NodeLabel(LABEL_UNKNOWN, "")
                else:
                    try:
                        domain_data = vt_client.get_domain_object(domain)
                        if domain_data and _is_malicious_by_vt(domain_data, config):
                            label_map[node_key] = NodeLabel(
                                LABEL_MALICIOUS,
                                MALICIOUS_LABEL_SOURCE,
                            )
                        elif domain_data and _is_benign_candidate(domain, domain_data, config):
                            label_map[node_key] = NodeLabel(
                                LABEL_BENIGN,
                                BENIGN_LABEL_SOURCE,
                            )
                        else:
                            label_map[node_key] = NodeLabel(LABEL_UNKNOWN, "")
                    except (
                        VirusTotalAuthError,
                        VirusTotalForbiddenError,
                        VirusTotalQuotaError,
                    ) as exc:
                        vt_unavailable = True
                        vt_failure_reason = str(exc)
                        LOGGER.warning(
                            "VT became unavailable at node %s: %s",
                            node_key,
                            exc,
                        )
                        label_map[node_key] = NodeLabel(LABEL_UNKNOWN, "")
                    except VirusTotalError as exc:
                        LOGGER.warning("VT lookup failed for %s: %s", node_key, exc)
                        label_map[node_key] = NodeLabel(LABEL_UNKNOWN, "")

            if (index + 1) % DEFAULT_CHECKPOINT_EVERY == 0:
                _save_checkpoint(
                    config=config,
                    next_index=index + 1,
                    label_map=label_map,
                    vt_client=persistent_client,
                    vt_failure_reason=vt_failure_reason,
                )
    except KeyboardInterrupt:
        _save_checkpoint(
            config=config,
            next_index=min(len(rows), last_safe_next_index),
            label_map=label_map,
            vt_client=persistent_client,
            vt_failure_reason=vt_failure_reason,
        )
        raise
    except Exception:
        _save_checkpoint(
            config=config,
            next_index=min(len(rows), last_safe_next_index),
            label_map=label_map,
            vt_client=persistent_client,
            vt_failure_reason=vt_failure_reason,
        )
        raise

    _save_checkpoint(
        config=config,
        next_index=len(rows),
        label_map=label_map,
        vt_client=persistent_client,
        vt_failure_reason=vt_failure_reason,
    )
    return label_map


__all__ = [
    "BENIGN_LABEL_SOURCE",
    "DOMAIN_CACHE_DIRNAME",
    "LABEL_BENIGN",
    "LABEL_MALICIOUS",
    "LABEL_UNKNOWN",
    "LabelingConfig",
    "NodeLabel",
    "PersistentVirusTotalClient",
    "build_label_map",
    "extract_apex",
    "has_brand_keyword",
    "is_low_rep_tld",
    "is_public_hosting",
    "label_single_node",
    "load_confirmed_seed_gt",
    "load_malicious_ground_truth",
    "normalize_domain",
]
