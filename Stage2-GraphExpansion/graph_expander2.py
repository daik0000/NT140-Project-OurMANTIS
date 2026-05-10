"""
MANTIS - Stage 2: Graph Expansion (VirusTotal backend)
======================================================
Input:  output/seeds_<YYYY-MM-DD>.csv   (from Stage 1)
Output: output/graph_<YYYY-MM-DD>/
          nodes.csv   — all graph nodes with type and label
          edges.csv   — all edges with type
          stats.json  — expansion summary

Algorithm (paper Section IV-B):
  Hop 0 — seed domains          (known malicious, labeled)
  Hop 1 — IPs the seeds resolve to   via PDNS history (7-day window)
  Hop 2 — other domains on those IPs via PDNS history (7-day window)
           → add their IPs, /24 subnets, ASNs as infrastructure nodes

VirusTotal notes:
  - Domain historical resolutions:
      GET /api/v3/domains/{domain}/resolutions
  - Reverse DNS / IP historical resolutions:
      GET /api/v3/ip_addresses/{ip}/resolutions
  - VT public/community API uses a shared global rate limit, so this script
    uses one global delay across all VT API requests.
  - VT does not provide a direct "live DNS" endpoint like WhoisFreaks, so
    current DNS resolution uses the local system resolver.

Important compatibility goals:
  - Checkpoint file names and core metadata stay compatible with
    graph_expander2.py, so this script can resume from old WhoisFreaks
    checkpoints.
  - Persisted `api_dead` is ignored on load. Each new run validates the
    current API key using live VT responses only.
  - The script does not stop based on any manual quota counter. It stops only
    when VT returns quota/auth/forbidden errors indicating the run cannot
    continue right now.
"""

import os
import csv
import json
import math
import time
import logging
import ipaddress
import subprocess
import requests
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional
from collections import defaultdict

# ── Config ─────────────────────────────────────────────────────────────────────
VT_API_KEY = os.environ.get("VT_API_KEY", "YOUR_VT_API_KEY_HERE")
OUTPUT_DIR = Path("output")
LOG_DIR    = Path("logs")

# Paper: 7-day PDNS window
PDNS_WINDOW_DAYS = 14

# Paper: top-N most recent domains per IP during hop-2 expansion
TOP_N_DOMAINS_PER_IP = 50

# VirusTotal community/public API defaults to 4 requests/minute globally.
# Use one conservative shared delay across all VT API calls.
VT_REQUEST_DELAY           = 16.0
VT_TOO_MANY_REQUESTS_SLEEP = 60.0
VT_TRANSIENT_SLEEP         = 30.0
VT_MAX_PAGE_LIMIT          = 40
VT_MAX_RETRIES             = 1
VT_MAX_HISTORY_PAGES       = 5
HTTP_LIVE_CHECK_CONNECT_TIMEOUT = 5
HTTP_LIVE_CHECK_TIMEOUT         = 10

VT_BASE_URL = "https://www.virustotal.com/api/v3"

# ── Logging ────────────────────────────────────────────────────────────────────
LOG_DIR.mkdir(exist_ok=True)
OUTPUT_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(LOG_DIR / f"graph_expander3_{datetime.now().strftime('%Y%m%d')}.log"),
    ],
)
log = logging.getLogger("mantis.graph.vt")


# ── Rate limiter ───────────────────────────────────────────────────────────────
class RateLimiter:
    """Simple fixed-delay limiter shared across all VT API endpoints."""

    def __init__(self, delay: float):
        self.delay      = delay
        self.last_call  = 0.0
        self.calls_made = 0

    def wait(self):
        elapsed = time.time() - self.last_call
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self.last_call = time.time()
        self.calls_made += 1


_vt_limiter = RateLimiter(delay=VT_REQUEST_DELAY)

# Global per-process stop flag.
_api_dead: bool = False
_api_dead_reason: str = ""


# ── VirusTotal API client ──────────────────────────────────────────────────────
def _vt_error_details(resp: requests.Response) -> tuple[str, str]:
    """Extract VT error code/message from JSON error body when available."""
    try:
        payload = resp.json()
    except ValueError:
        return "", resp.text.strip()

    error = payload.get("error", {})
    code = error.get("code", "") if isinstance(error, dict) else ""
    message = error.get("message", "") if isinstance(error, dict) else ""
    return code, message


def _set_api_dead(reason: str):
    """Remember why the current run must stop making VT calls."""
    global _api_dead, _api_dead_reason
    _api_dead = True
    _api_dead_reason = reason


def _stop_reason() -> str:
    return _api_dead_reason or "VT API signaled stop"


def _vt_get(url: str, params: Optional[dict] = None, retry_count: int = 0) -> Optional[dict]:
    """
    Core GET helper for VirusTotal.

    Stops immediately (without retry) when `_api_dead` is already set.
    Stops the run when VT returns quota/auth/forbidden responses.

    Retry behavior:
      - 429 TooManyRequestsError: back off once, then retry
      - 503/504 transient errors: back off once, then retry
    """
    if _api_dead:
        return None

    _vt_limiter.wait()

    headers = {"x-apikey": VT_API_KEY}

    try:
        resp = requests.get(url, params=params, headers=headers, timeout=30)
    except requests.RequestException as e:
        log.error(f"VT request error: {e}")
        return None

    if resp.status_code == 200:
        try:
            return resp.json()
        except Exception as e:
            log.error(f"VT JSON parse error: {e}")
            return None

    code, message = _vt_error_details(resp)
    detail = f"{code}: {message}".strip(": ") if code or message else f"HTTP {resp.status_code}"

    if resp.status_code == 429:
        if code == "TooManyRequestsError" and retry_count < VT_MAX_RETRIES:
            log.warning(
                f"VT 429 TooManyRequestsError — backing off {VT_TOO_MANY_REQUESTS_SLEEP:.0f}s"
            )
            time.sleep(VT_TOO_MANY_REQUESTS_SLEEP)
            return _vt_get(url, params=params, retry_count=retry_count + 1)

        _set_api_dead(f"quota exhausted or rate limited ({detail})")
        log.error(
            "VT 429 — quota exhausted or rate limit exceeded. "
            "No further VT calls will be made. Saving and stopping ..."
        )
        return None

    if resp.status_code == 401:
        _set_api_dead(f"authentication failed ({detail})")
        log.error(
            "VT 401 — invalid/inactive API key or missing authentication. "
            "No further VT calls will be made. Saving and stopping ..."
        )
        return None

    if resp.status_code == 403:
        _set_api_dead(f"forbidden ({detail})")
        log.error(
            "VT 403 — access forbidden for this key/account. "
            "No further VT calls will be made. Saving and stopping ..."
        )
        return None

    if resp.status_code == 404:
        log.debug(f"VT 404 — not found: {url}")
        return None

    if resp.status_code in (503, 504) and retry_count < VT_MAX_RETRIES:
        log.warning(f"VT {resp.status_code} transient error — backing off {VT_TRANSIENT_SLEEP:.0f}s")
        time.sleep(VT_TRANSIENT_SLEEP)
        return _vt_get(url, params=params, retry_count=retry_count + 1)

    if resp.status_code == 400:
        log.debug(f"VT 400 — bad request: {url} params={params} detail={detail}")
        return None

    log.error(f"VT unexpected status {resp.status_code}: {detail}")
    return None


def _vt_timestamp_to_date_str(ts: Optional[int]) -> str:
    """Convert VT UTC timestamp to YYYY-MM-DD string."""
    if ts is None:
        return ""
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return ""


def _limit_for_request(limit: int) -> int:
    """VT rejects limits > 40; cap requests accordingly."""
    return max(1, min(limit, VT_MAX_PAGE_LIMIT))


def get_domain_dns_history(domain: str) -> list[dict]:
    """
    GET /api/v3/domains/{domain}/resolutions

    Normalized to the same internal shape used by graph_expander2.py:
      [{"first_seen": "YYYY-MM-DD", "last_seen": None, "values": [{"ip": "..."}]}]

    Important semantic difference from WhoisFreaks:
      - VT `resolutions` gives point-in-time observations (`date`)
      - it does NOT give an active interval (`first_seen`..`last_seen`)
      - therefore `last_seen=None` here means "unknown end date", not "still
        active now"
      - the 7-day window is enforced strictly from the VT observation date

    Pagination strategy:
      - fetch up to 40 items/page
      - continue only while the oldest item on the page is still inside the
        PDNS time window, or until VT provides no next page
      - hard cap page count to avoid runaway quota usage
    """
    url = f"{VT_BASE_URL}/domains/{domain}/resolutions"
    next_url: Optional[str] = url
    next_params: Optional[dict] = {"limit": VT_MAX_PAGE_LIMIT}
    page_count = 0
    seen: set[tuple[str, str]] = set()
    records: list[dict] = []

    while next_url and page_count < VT_MAX_HISTORY_PAGES:
        data = _vt_get(next_url, params=next_params)
        if not data:
            break

        page_count += 1
        items = data.get("data", [])
        if not items:
            break

        page_dates: list[datetime] = []
        for item in items:
            attrs = item.get("attributes", {})
            ip = attrs.get("ip_address", "").strip()
            date_str = _vt_timestamp_to_date_str(attrs.get("date"))
            if not ip:
                continue

            key = (ip, date_str)
            if key in seen:
                continue
            seen.add(key)

            records.append({
                "first_seen": date_str,
                "last_seen": None,
                "values": [{"ip": ip}],
            })

            dt = parse_date(date_str)
            if dt is not None:
                page_dates.append(dt)

        next_url = data.get("links", {}).get("next")
        next_params = None

        if not next_url:
            break

        oldest_page_dt = min(page_dates) if page_dates else None
        if oldest_page_dt is None or oldest_page_dt < _WINDOW_CUTOFF:
            break

    log.debug(f"VT domain resolutions: {domain} -> {len(records)} records across {page_count} pages")
    return records


def get_domains_on_ip(ip: str) -> list[tuple[str, str]]:
    """
    GET /api/v3/ip_addresses/{ip}/resolutions

    Returns list of (domainName, date) tuples, newest-first per VT page order.
    Pagination is capped to the minimum number of pages needed to reach the
    requested top-N size, with VT's hard limit of 40 items/page.
    """
    url = f"{VT_BASE_URL}/ip_addresses/{ip}/resolutions"
    target = max(1, TOP_N_DOMAINS_PER_IP)
    page_limit = _limit_for_request(target)
    max_pages = max(1, math.ceil(target / VT_MAX_PAGE_LIMIT))

    next_url: Optional[str] = url
    next_params: Optional[dict] = {"limit": page_limit}
    page_count = 0
    seen: set[tuple[str, str]] = set()
    results: list[tuple[str, str]] = []

    while next_url and page_count < max_pages and len(results) < target:
        data = _vt_get(next_url, params=next_params)
        if not data:
            break

        page_count += 1
        items = data.get("data", [])
        if not items:
            break

        for item in items:
            attrs = item.get("attributes", {})
            name = attrs.get("host_name", "").strip().lower()
            date_str = _vt_timestamp_to_date_str(attrs.get("date"))
            key = (name, date_str)

            if not name or key in seen:
                continue

            seen.add(key)
            results.append((name, date_str))
            if len(results) >= target:
                break

        next_url = data.get("links", {}).get("next")
        next_params = None

    log.debug(f"VT reverse resolutions: {ip} -> {len(results)} records across {page_count} pages")
    return results


def get_domain_current_ips(domain: str) -> list[str]:
    """
    Resolve current IPv4s using the local system resolver.

    VT's `resolutions` relationship is passive/historical rather than a true
    "live DNS" endpoint, so current-IP expansion is intentionally free and
    quota-less here.
    """
    return _live_dns_resolve(domain)


# ── Helpers ────────────────────────────────────────────────────────────────────
_NOW_UTC = datetime.now(timezone.utc)
_WINDOW_CUTOFF = _NOW_UTC - timedelta(days=PDNS_WINDOW_DAYS)


def parse_date(date_str: Optional[str]) -> Optional[datetime]:
    """Parse YYYY-MM-DD date string → UTC datetime."""
    if not date_str:
        return None
    try:
        return datetime.strptime(date_str.strip(), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def is_within_window(first_seen: str, last_seen: Optional[str]) -> bool:
    """
    Returns True if the DNS record was active within the last PDNS_WINDOW_DAYS.
    A record is "active in window" if:
      - last_seen is null and the observation date itself is within the window
        (used for VT point-in-time resolution records), OR
      - last_seen >= window cutoff
    AND first_seen <= now (sanity check)
    """
    fs = parse_date(first_seen)
    ls = parse_date(last_seen) if last_seen else None

    if fs is None:
        return True

    # VT resolutions store a single observed date rather than an active
    # interval. For those records, keep only observations inside the window.
    if ls is None:
        return fs >= _WINDOW_CUTOFF

    if ls and ls < _WINDOW_CUTOFF:
        return False

    return True


def ip_to_subnet(ip: str) -> Optional[str]:
    """Convert IP to /24 subnet string. Returns None for invalid IPs."""
    try:
        network = ipaddress.ip_network(f"{ip}/24", strict=False)
        return str(network)
    except ValueError:
        return None


def extract_apex(domain: str) -> str:
    """
    Extract apex/e2LD from a FQDN.
    e.g. sub.evil.xyz → evil.xyz
         evil.xyz     → evil.xyz
    """
    try:
        import publicsuffix2
        apex = publicsuffix2.get_sld(domain)
        return apex if apex else domain
    except Exception:
        parts = domain.rstrip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def filter_records_by_window(records: list[dict]) -> list[dict]:
    """Filter PDNS records to those active within the 7-day window."""
    return [
        r for r in records
        if is_within_window(r.get("first_seen", ""), r.get("last_seen"))
    ]


def extract_ips_from_records(records: list[dict]) -> list[tuple[str, str, str]]:
    """
    Extract (ip, first_seen, last_seen) tuples from PDNS A-record history.
    Each record has a 'values' list with one or more IPs.
    """
    results = []
    for record in records:
        fs = record.get("first_seen", "")
        ls = record.get("last_seen", "")
        for val in record.get("values", []):
            ip = val.get("ip", "").strip()
            if ip:
                results.append((ip, fs, ls))
    return results


# ── Graph data structures ──────────────────────────────────────────────────────
class Graph:
    """
    Lightweight heterogeneous graph stored as dicts.
    Nodes: {node_id: {type, label, meta}}
    Edges: set of (src_id, dst_id, edge_type)
    """

    def __init__(self):
        self.nodes: dict[str, dict] = {}
        self.edges: set[tuple] = set()

    def add_node(self, node_id: str, node_type: str, label: int = -1, **meta):
        if node_id not in self.nodes:
            self.nodes[node_id] = {"type": node_type, "label": label, **meta}
        else:
            if label != -1 and self.nodes[node_id]["label"] == -1:
                self.nodes[node_id]["label"] = label
            self.nodes[node_id].update({k: v for k, v in meta.items() if v})

    def add_edge(self, src: str, dst: str, edge_type: str):
        self.edges.add((src, dst, edge_type))

    def add_domain_chain(self, fqdn: str, label: int = -1, first_seen: str = ""):
        apex = extract_apex(fqdn)
        self.add_node(fqdn, "fqdn", label=label, first_seen=first_seen)
        self.add_node(apex, "apex", label=label)
        if fqdn != apex:
            self.add_edge(fqdn, apex, "subdomain_of")

    def add_ip_chain(self, apex: str, ip: str, first_seen: str = "", last_seen: str = ""):
        """
        Add IP node + subnet node + ASN placeholder + all edges.
        """
        subnet = ip_to_subnet(ip)
        if not subnet:
            return

        self.add_node(ip, "ip", first_seen=first_seen, last_seen=last_seen)
        self.add_edge(apex, ip, "resolves_to")
        self.add_edge(ip, apex, "hosted_on")

        self.add_node(subnet, "subnet")
        self.add_edge(ip, subnet, "belongs_to")

        asn_id = f"asn_{subnet}"
        self.add_node(asn_id, "asn")
        self.add_edge(subnet, asn_id, "member_of")

    @property
    def node_counts(self) -> dict:
        counts = defaultdict(int)
        for n in self.nodes.values():
            counts[n["type"]] += 1
        return dict(counts)

    @property
    def label_counts(self) -> dict:
        counts = {1: 0, 0: 0, -1: 0}
        for n in self.nodes.values():
            if n["type"] in ("fqdn", "apex"):
                label = n.get("label", -1)
                counts[label] = counts.get(label, 0) + 1
        return counts


# ── PDNS cache ─────────────────────────────────────────────────────────────────
_dns_history_cache: dict[str, list[dict]] = {}
_reverse_cache: dict[str, list] = {}


# ── Expansion logic ────────────────────────────────────────────────────────────
def _live_dns_resolve(domain: str) -> list[str]:
    """
    Resolve domain using the system resolver.
    Free, no VT quota, no VT rate limit.
    """
    import socket

    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        ips = list({info[4][0] for info in infos})
        return ips
    except (socket.gaierror, OSError):
        return []


def _http_probe_domain(domain: str) -> tuple[bool, str]:
    """
    Probe a domain with curl over plain HTTP and classify it as live when curl
    returns a real HTTP status code.

    We intentionally do not follow redirects here:
      - 301/302 on base HTTP already proves the domain is alive
      - avoiding redirect-following prevents HTTPS certificate errors from
        turning an otherwise-live domain into a false negative

    Returns:
      (is_live, http_code)
      - http_code is a 3-digit HTTP code string on success
      - "000" means no HTTP response was obtained
      - "ERR" means curl itself could not be executed
    """
    url = f"http://{domain}/"
    cmd = [
        "curl",
        "-sS",
        "--connect-timeout",
        str(HTTP_LIVE_CHECK_CONNECT_TIMEOUT),
        "-m",
        str(HTTP_LIVE_CHECK_TIMEOUT),
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        url,
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        log.error("curl not found — cannot perform HTTP live-domain probe")
        return False, "ERR"
    except OSError as e:
        log.error(f"HTTP live probe failed for {domain}: {e}")
        return False, "ERR"

    http_code = (result.stdout or "").strip() or "000"
    is_live = len(http_code) == 3 and http_code.isdigit() and http_code != "000"
    return is_live, http_code


def expand_seed(domain: str, graph: Graph, seed_first_seen: str = "") -> list[str]:
    """
    Perform guided expansion for one seed domain.

    Hop 1: get IPs this domain resolved to within 7-day window
           → result cached by apex; re-used for all seeds sharing the same apex
    Hop 2: for each of those IPs, find other recent domains (top N)
           → result cached by IP; re-used if another seed resolves to same IP

    Returns list of candidate domain strings found in hop 2.
    """
    apex = extract_apex(domain)
    log.info(f"Expanding seed: {domain} (apex: {apex})")

    graph.add_domain_chain(domain, label=1, first_seen=seed_first_seen)

    if apex in _dns_history_cache:
        records = _dns_history_cache[apex]
        log.info(f"  Hop 1: cache hit for apex {apex} ({len(records)} records, 0 VT requests)")
    else:
        records = get_domain_dns_history(apex)
        _dns_history_cache[apex] = records
        log.info(f"  Hop 1: fetched VT resolutions for {apex} ({len(records)} records)")

    windowed = filter_records_by_window(records)
    seed_ips = extract_ips_from_records(windowed)

    if not seed_ips:
        live_ips = _live_dns_resolve(apex)
        if live_ips:
            log.info(f"  Hop 1: VT no recent history → live DNS resolved {apex} → {live_ips}")
            seed_ips = [(ip, "", "") for ip in live_ips]
        else:
            log.info(f"  No IPs found for {apex} (VT history + live DNS both empty)")
            return []

    log.info(
        f"  Hop 1: {len(seed_ips)} IP resolutions in window → "
        f"{[ip for ip, _, _ in seed_ips[:5]]}{'...' if len(seed_ips) > 5 else ''}"
    )

    for ip, fs, ls in seed_ips:
        graph.add_ip_chain(apex, ip, first_seen=fs, last_seen=ls)

    candidates = []
    unique_ips = list({ip for ip, _, _ in seed_ips})

    for ip in unique_ips:
        if _api_dead:
            log.warning(f"VT stopped ({_stop_reason()}) during hop-2 expansion")
            break

        if ip in _reverse_cache:
            raw_neighbors = _reverse_cache[ip]
            log.info(f"  Hop 2: cache hit for IP {ip} ({len(raw_neighbors)} records, 0 VT requests)")
        else:
            raw_neighbors = get_domains_on_ip(ip)
            _reverse_cache[ip] = raw_neighbors
            log.info(f"  Hop 2: IP {ip} → {len(raw_neighbors)} raw records from VT")

        if not raw_neighbors:
            continue

        sorted_neighbors = sorted(
            raw_neighbors,
            key=lambda t: t[1] or "",
            reverse=True,
        )[:TOP_N_DOMAINS_PER_IP]

        log.info(
            f"  Hop 2: top {len(sorted_neighbors)} most recent candidates "
            f"(newest: {sorted_neighbors[0][1] if sorted_neighbors else 'N/A'}, "
            f"oldest: {sorted_neighbors[-1][1] if sorted_neighbors else 'N/A'})"
        )

        added = 0
        for neighbor, query_time in sorted_neighbors:
            neighbor = neighbor.strip().lower()
            if not neighbor or neighbor == domain or neighbor == apex:
                continue

            is_live, http_code = _http_probe_domain(neighbor)
            if not is_live:
                log.debug(
                    f"    Skip inactive candidate: {neighbor} "
                    f"(date: {query_time}, http_code: {http_code})"
                )
                continue

            neighbor_apex = extract_apex(neighbor)

            graph.add_domain_chain(neighbor, label=-1)
            graph.add_edge(neighbor_apex, ip, "resolves_to")
            graph.add_edge(ip, neighbor_apex, "hosted_on")

            candidates.append(neighbor)
            added += 1
            log.info(
                f"    + Candidate: {neighbor:45s} "
                f"date: {query_time}  http_code: {http_code}"
            )

        log.info(f"  Hop 2: {added}/{len(sorted_neighbors)} candidates active and added")

    return candidates


def expand_candidates(
    candidates: list[str],
    graph: Graph,
    out_dir: Optional[Path] = None,
    all_candidates: Optional[list[str]] = None,
):
    """
    For each hop-2 candidate domain, resolve current IPs using the system DNS.
    This preserves the old graph expansion behavior without consuming VT quota.

    If VT quota/auth is exhausted before or during this phase, checkpoint + graph
    are still saved immediately by the caller logic.
    """
    log.info(f"Expanding {len(candidates)} hop-2 candidates (system DNS) …")
    seen = set()

    for i, domain in enumerate(candidates, 1):
        if domain in seen:
            continue
        seen.add(domain)

        if _api_dead:
            log.warning(
                f"VT stopped ({_stop_reason()}) at candidate {i}/{len(candidates)} — "
                f"saving checkpoint and graph ..."
            )
            if out_dir is not None:
                save_checkpoint(
                    graph,
                    completed_idx=-1,
                    total=len(candidates),
                    candidates=all_candidates or candidates,
                    out_dir=out_dir,
                )
                write_graph(graph, datetime.now().strftime("%Y-%m-%d"), out_dir=out_dir)
            break

        apex = extract_apex(domain)
        ips = get_domain_current_ips(apex)

        for ip in ips:
            graph.add_ip_chain(apex, ip)

        if i % 20 == 0:
            log.info(
                f"  Candidates processed: {i}/{len(candidates)} | "
                f"VT requests made: {_vt_limiter.calls_made}"
            )


# ── CSV field definitions ─────────────────────────────────────────────────────
NODE_FIELDS = ["node_id", "type", "label", "first_seen", "last_seen"]
EDGE_FIELDS = ["src", "dst", "edge_type"]


# ── Seed loaders ───────────────────────────────────────────────────────────────
def load_seeds_txt(seeds_txt: Path) -> list[str]:
    """
    Load domains from a plain-text file.
    """
    import re

    md_link = re.compile(r"\[([^\]]+)\]\([^)]+\)")
    domains = []
    seen = set()

    with open(seeds_txt, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            if md_link.match(line):
                domain = md_link.match(line).group(1).strip()
            elif "," in line:
                domain = line.split(",")[0].strip()
            else:
                domain = line

            domain = domain.lower().rstrip(".")
            if domain and domain not in seen:
                seen.add(domain)
                domains.append(domain)

    log.info(f"Loaded {len(domains)} unique domains from {seeds_txt}")
    return domains


def load_seeds_csv(seeds_csv: Path) -> list[str]:
    """Load confirmed seeds from Stage 1 CSV — returns list of domain strings."""
    domains = []
    with open(seeds_csv, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("is_seed_confirmed", "").lower() == "true":
                domains.append(row["domain"].strip().lower())
    log.info(f"Loaded {len(domains)} confirmed seeds from {seeds_csv}")
    return domains


# ── Checkpoint system ───────────────────────────────────────────────────────────
def _checkpoint_paths(out_dir: Path) -> tuple[Path, Path, Path]:
    return (
        out_dir / "checkpoint.json",
        out_dir / "checkpoint_nodes.json",
        out_dir / "checkpoint_edges.json",
    )


def save_checkpoint(graph: Graph, completed_idx: int, total: int, candidates: list[str], out_dir: Path):
    """
    Persist graph state, progress, and caches to disk.

    Compatibility:
      - keeps old checkpoint keys like `wf_credits_used`
      - does not persist `_api_dead`
    """
    ck_path, nodes_path, edges_path = _checkpoint_paths(out_dir)
    out_dir.mkdir(exist_ok=True)

    with open(ck_path, "w") as f:
        json.dump(
            {
                "completed_idx": completed_idx,
                "total_seeds": total,
                "wf_credits_used": _vt_limiter.calls_made,
                "vt_requests_made": _vt_limiter.calls_made,
                "candidates": list(set(candidates)),
                "dns_history_cache": _dns_history_cache,
                "reverse_cache": _reverse_cache,
                "saved_at": datetime.now(timezone.utc).isoformat(),
            },
            f,
            indent=2,
        )

    with open(nodes_path, "w") as f:
        json.dump(graph.nodes, f)

    with open(edges_path, "w") as f:
        json.dump([list(e) for e in graph.edges], f)

    log.info(
        f"Checkpoint saved: {completed_idx}/{total} seeds done | "
        f"{len(graph.nodes)} nodes | {len(graph.edges)} edges | "
        f"VT requests: {_vt_limiter.calls_made} | "
        f"apex cache: {len(_dns_history_cache)} | ip cache: {len(_reverse_cache)}"
    )


def load_checkpoint(out_dir: Path) -> Optional[tuple[int, Graph, list[str]]]:
    """
    Load a previous checkpoint if it exists.

    Compatible with graph_expander2.py checkpoints:
      - restores graph/caches/progress
      - restores old `wf_credits_used` as a generic request counter for logging
      - always ignores persisted `api_dead`
    """
    ck_path, nodes_path, edges_path = _checkpoint_paths(out_dir)

    if not ck_path.exists():
        return None

    try:
        with open(ck_path) as f:
            meta = json.load(f)
        with open(nodes_path) as f:
            nodes_raw = json.load(f)
        with open(edges_path) as f:
            edges_raw = json.load(f)

        graph = Graph()
        graph.nodes = nodes_raw
        graph.edges = {tuple(e) for e in edges_raw}

        _vt_limiter.calls_made = meta.get("vt_requests_made", meta.get("wf_credits_used", 0))

        global _api_dead, _api_dead_reason, _dns_history_cache, _reverse_cache
        _api_dead = False
        _api_dead_reason = ""

        if meta.get("api_dead", False):
            log.info(
                "Ignoring persisted API-dead state from checkpoint — "
                "the current run will validate the current VT key again."
            )

        _dns_history_cache = meta.get("dns_history_cache", {})
        _reverse_cache = meta.get("reverse_cache", {})

        completed_idx = meta["completed_idx"]
        candidates = meta.get("candidates", [])

        log.info(
            f"Resumed from checkpoint: {completed_idx}/{meta['total_seeds']} seeds done | "
            f"{len(graph.nodes)} nodes | {len(graph.edges)} edges | "
            f"VT requests recorded: {_vt_limiter.calls_made} | "
            f"apex cache: {len(_dns_history_cache)} | ip cache: {len(_reverse_cache)}"
        )
        return completed_idx, graph, candidates

    except Exception as e:
        log.warning(f"Checkpoint load failed ({e}) — starting fresh")
        return None


# ── Main orchestrator ───────────────────────────────────────────────────────────
def expand_graph(seeds_file: Path, out_dir: Path, expand_candidates_hop: bool = True) -> Path:
    """
    Full graph expansion pipeline with checkpoint/resume support.
    """
    import signal

    suffix = seeds_file.suffix.lower()
    if suffix == ".txt":
        all_domains = load_seeds_txt(seeds_file)
    else:
        all_domains = load_seeds_csv(seeds_file)

    if not all_domains:
        log.error("No seeds found. Check your input file.")
        raise SystemExit(1)

    total = len(all_domains)
    out_dir.mkdir(parents=True, exist_ok=True)

    resume = load_checkpoint(out_dir)
    if resume:
        start_idx, graph, all_candidates = resume
        start_idx += 1
        log.info(f"Resuming from seed {start_idx + 1}/{total}")
    else:
        start_idx = 0
        graph = Graph()
        all_candidates = []
        log.info(f"Starting fresh expansion of {total} seeds")

    interrupted = False

    def _handle_interrupt(sig, frame):
        nonlocal interrupted
        interrupted = True
        print()
        log.warning("Interrupted — saving checkpoint and graph …")

    signal.signal(signal.SIGINT, _handle_interrupt)

    i = -1
    for i, domain in enumerate(all_domains):
        if i < start_idx:
            continue

        if interrupted:
            break

        if _api_dead:
            log.warning(
                f"VT stopped ({_stop_reason()}) at seed {i + 1}/{total} — "
                f"saving checkpoint and graph ..."
            )
            save_checkpoint(graph, completed_idx=i - 1, total=total, candidates=all_candidates, out_dir=out_dir)
            write_graph(graph, datetime.now().strftime("%Y-%m-%d"), out_dir=out_dir)
            log.info(f"Run again to resume from seed {i + 1}.")
            break

        log.info(
            f"[{i + 1}/{total}] Seed: {domain} | "
            f"VT requests made: {_vt_limiter.calls_made}"
        )

        candidates = expand_seed(domain, graph, seed_first_seen="")
        all_candidates.extend(candidates)

        save_checkpoint(graph, completed_idx=i, total=total, candidates=all_candidates, out_dir=out_dir)

    if not interrupted and expand_candidates_hop and not _api_dead:
        log.info("Starting hop-2 candidate expansion …")
        unique_candidates = list(set(all_candidates))
        expand_candidates(unique_candidates, graph, out_dir=out_dir, all_candidates=all_candidates)

    date_str = datetime.now().strftime("%Y-%m-%d")
    write_graph(graph, date_str, out_dir=out_dir)

    seeds_exhausted = (i + 1 >= total) and not interrupted and not _api_dead
    if seeds_exhausted:
        for p in _checkpoint_paths(out_dir):
            if p.exists():
                p.unlink()
        log.info("All seeds processed — checkpoint files removed")
    else:
        if interrupted:
            reason = "interrupted"
        elif _api_dead:
            reason = _stop_reason()
        else:
            reason = "stopped early"
        log.info(
            f"Stopped ({reason}) at seed {i + 1}/{total}. "
            f"Run again to resume from seed {i + 2}."
        )

    log.info(
        f"Graph complete:\n"
        f"  Node counts:  {graph.node_counts}\n"
        f"  Label counts: {graph.label_counts}\n"
        f"  Edges:        {len(graph.edges)}\n"
        f"  VT requests:  {_vt_limiter.calls_made}"
    )

    return out_dir


# ── CSV writers ────────────────────────────────────────────────────────────────
def write_graph(graph: Graph, date_str: str, out_dir: Optional[Path] = None) -> Path:
    if out_dir is None:
        out_dir = OUTPUT_DIR / f"graph_{date_str}"
    out_dir.mkdir(exist_ok=True)

    nodes_path = out_dir / "nodes.csv"
    with open(nodes_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=NODE_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for node_id, attrs in graph.nodes.items():
            writer.writerow({"node_id": node_id, **attrs})
    log.info(f"Wrote {len(graph.nodes)} nodes → {nodes_path}")

    edges_path = out_dir / "edges.csv"
    with open(edges_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=EDGE_FIELDS)
        writer.writeheader()
        for src, dst, etype in graph.edges:
            writer.writerow({"src": src, "dst": dst, "edge_type": etype})
    log.info(f"Wrote {len(graph.edges)} edges → {edges_path}")

    stats = {
        "date": date_str,
        "node_counts": graph.node_counts,
        "label_counts": graph.label_counts,
        "edge_count": len(graph.edges),
        "vt_requests_made": _vt_limiter.calls_made,
        "generated_at": _NOW_UTC.isoformat(),
    }
    stats_path = out_dir / "stats.json"
    with open(stats_path, "w") as f:
        json.dump(stats, f, indent=2)
    log.info(f"Stats: {stats}")

    return out_dir


# ── CLI ────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="MANTIS Stage 2: Graph Expansion (VirusTotal backend)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Expand from plain-text domain list (one domain per line)
  python graph_expander3.py --seeds seeds.txt --vt-key YOUR_KEY

  # Expand from Stage 1 CSV
  python graph_expander3.py --seeds output/seeds_2026-05-03.csv --vt-key YOUR_KEY

  # Resume automatically from previous interrupted run (same --out-dir)
  python graph_expander3.py --seeds seeds.txt --vt-key YOUR_KEY

  # Custom output directory
  python graph_expander3.py --seeds seeds.txt --vt-key YOUR_KEY --out-dir output/mygraph

  # Skip candidate hop-2 expansion
  python graph_expander3.py --seeds seeds.txt --vt-key YOUR_KEY --no-candidate-expand

  # Custom PDNS window and top-N cap
  python graph_expander3.py --seeds seeds.txt --vt-key YOUR_KEY --pdns-window 7 --top-n 30
        """,
    )
    parser.add_argument("--seeds", type=Path, required=True, help="Path to seeds.txt or Stage 1 CSV")
    parser.add_argument("--vt-key", type=str, default="", help="VirusTotal API key (overrides VT_API_KEY env var)")
    parser.add_argument("--out-dir", type=Path, default=None, help="Output directory")
    parser.add_argument("--no-candidate-expand", action="store_true", help="Skip hop-2 candidate expansion")
    parser.add_argument("--pdns-window", type=int, default=7, help="PDNS lookback window in days")
    parser.add_argument("--top-n", type=int, default=TOP_N_DOMAINS_PER_IP, help="Max domains per IP in hop-2")
    parser.add_argument(
        "--vt-delay",
        type=float,
        default=VT_REQUEST_DELAY,
        help="Seconds between VT API requests (default: 16.0)",
    )
    args = parser.parse_args()

    if args.vt_key:
        VT_API_KEY = args.vt_key
    if VT_API_KEY == "YOUR_VT_API_KEY_HERE":
        log.error("No VirusTotal API key. Use --vt-key or set VT_API_KEY env var.")
        raise SystemExit(1)

    PDNS_WINDOW_DAYS = args.pdns_window
    TOP_N_DOMAINS_PER_IP = args.top_n
    _WINDOW_CUTOFF = _NOW_UTC - timedelta(days=PDNS_WINDOW_DAYS)
    _vt_limiter.delay = max(args.vt_delay, 0.0)

    if not args.seeds.exists():
        log.error(f"Seeds file not found: {args.seeds}")
        raise SystemExit(1)

    out_dir = args.out_dir or (OUTPUT_DIR / f"graph_{datetime.now().strftime('%Y-%m-%d')}")

    expand_graph(
        seeds_file=args.seeds,
        out_dir=out_dir,
        expand_candidates_hop=not args.no_candidate_expand,
    )
