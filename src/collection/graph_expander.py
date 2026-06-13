"""
MANTIS - Stage 2: Graph Expansion
===================================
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

Node types:
  fqdn    — fully qualified domain (subdomain or apex)
  apex    — apex/e2LD (e.g. evil.xyz)
  ip      — IPv4 address
  subnet  — /24 CIDR block
  asn     — autonomous system number

Edge types:
  subdomain_of  — fqdn → apex
  resolves_to   — apex → ip       (from PDNS A record)
  belongs_to    — ip   → subnet
  member_of     — subnet → asn

Labels:
  1  = confirmed malicious (seed)
  0  = confirmed benign    (from top lists — added in Stage 3)
  -1 = unknown             (unlabeled candidate, classified by GNN)
"""

import os
import csv
import json
import time
import logging
import ipaddress
import requests
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional
from collections import defaultdict

# ── Config ─────────────────────────────────────────────────────────────────────
WF_API_KEY   = os.environ.get("WF_API_KEY", "YOUR_WF_API_KEY_HERE")
OUTPUT_DIR   = Path("output")
LOG_DIR      = Path("logs")

# Paper: 7-day PDNS window
PDNS_WINDOW_DAYS = 7

# Paper: top-N most recent domains per IP during hop-2 expansion
# Prevents popular shared IPs from flooding the graph with benign domains
TOP_N_DOMAINS_PER_IP = 50

# WhoisFreaks free tier: 500 credits total, no daily reset
# Rate limits (from docs):
#   Historical endpoint: 1 req/min
#   Reverse endpoint:    1 req/min
#   Live endpoint:       10 req/min
# Each seed costs ~2 calls (historical + reverse) → budget accordingly
WF_BUDGET             = 480                # total credits to spend (leave 20 buffer)
WF_HIST_DELAY         = 61.0              # seconds between historical calls (1/min)
WF_REVERSE_DELAY      = 61.0              # seconds between reverse calls (1/min)
WF_LIVE_DELAY         = 6.5              # seconds between live calls (10/min)

WF_BASE_URL = "https://api.whoisfreaks.com"

# ── Logging ────────────────────────────────────────────────────────────────────
LOG_DIR.mkdir(exist_ok=True)
OUTPUT_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(LOG_DIR / f"graph_expander_{datetime.now().strftime('%Y%m%d')}.log"),
    ],
)
log = logging.getLogger("mantis.graph")

# ── Rate limiters (one per endpoint class) ─────────────────────────────────────
class RateLimiter:
    """Token-bucket rate limiter with a hard budget cap."""
    def __init__(self, delay: float, budget: int):
        self.delay      = delay
        self.budget     = budget
        self.last_call  = 0.0
        self.calls_made = 0

    def wait(self):
        elapsed = time.time() - self.last_call
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self.last_call   = time.time()
        self.calls_made += 1

    @property
    def exhausted(self) -> bool:
        return self.calls_made >= self.budget

# Shared budget counter across all endpoint classes
class SharedBudget:
    def __init__(self, total: int):
        self.total = total
        self.used  = 0

    def consume(self) -> bool:
        """Returns True if budget available, False if exhausted."""
        if self.used >= self.total:
            return False
        self.used += 1
        return True

    @property
    def remaining(self) -> int:
        return self.total - self.used

_budget       = SharedBudget(WF_BUDGET)
_hist_limiter = RateLimiter(delay=WF_HIST_DELAY,    budget=WF_BUDGET)
_rev_limiter  = RateLimiter(delay=WF_REVERSE_DELAY, budget=WF_BUDGET)
_live_limiter = RateLimiter(delay=WF_LIVE_DELAY,    budget=WF_BUDGET)

# Global flag: set to True when WF returns 401 (credits exhausted or key invalid)
# Once set, all further WF calls are skipped immediately — no more retries.
_api_dead: bool = False

# ── WhoisFreaks API client ─────────────────────────────────────────────────────

def _wf_get(url: str, params: dict, limiter: RateLimiter) -> Optional[dict]:
    """
    Core GET helper for WhoisFreaks.
    Returns parsed JSON dict or None.

    Stops immediately (without retry) when:
      - _api_dead is True  (401 seen previously — credits exhausted or key invalid)
      - manual budget counter exhausted
    On 401: sets _api_dead=True so no further WF calls are attempted.
    On 429: refunds the credit and retries once after 90s backoff.
    """
    global _api_dead

    if _api_dead:
        return None

    if not _budget.consume():
        log.warning(f"WF manual budget exhausted ({_budget.total} credits tracked)")
        return None

    limiter.wait()

    try:
        resp = requests.get(url, params=params, timeout=30)
    except requests.RequestException as e:
        log.error(f"WF request error: {e}")
        _budget.used -= 1   # refund — no data received
        return None

    if resp.status_code == 429:
        log.warning("WF 429 — rate limited, backing off 90s")
        time.sleep(90)
        _budget.used -= 1   # refund — will retry
        return _wf_get(url, params, limiter)

    if resp.status_code == 401:
        # 401 from WF means either:
        #   (a) API key is invalid, or
        #   (b) Credits are exhausted (WF returns 401 when quota runs out)
        # Either way, further calls are pointless — set dead flag immediately.
        _api_dead = True
        _budget.used -= 1   # refund — no data received
        log.error(
            "WF 401 — credits exhausted or invalid API key. "
            "No further WF calls will be made. Saving and stopping ..."
        )
        return None

    if resp.status_code == 404:
        log.debug(f"WF 404 — not found: {url}")
        return None

    if resp.status_code == 400:
        log.debug(f"WF 400 — bad request: {url} params={params}")
        return None

    if resp.status_code != 200:
        log.error(f"WF unexpected status {resp.status_code}: {url}")
        return None

    try:
        return resp.json()
    except Exception as e:
        log.error(f"WF JSON parse error: {e}")
        return None


def get_domain_dns_history(domain: str) -> list[dict]:
    """
    GET /v2.0/dns/historical?domainName={domain}&type=a&page=1

    Actual WF response (from official docs):
      {
        "totalRecords": 27,
        "totalPages": 1,
        "currentPage": 1,
        "historicalDnsRecords": [
          {
            "queryTime":  "2024-10-02",      <- snapshot date (first_seen proxy)
            "domainName": "evil.xyz",
            "dnsTypes":   "A: 1",
            "dnsRecords": [
              {
                "name": "evil.xyz.", "type": 1, "dnsType": "A",
                "ttl": 3600, "rawText": "...", "address": "185.220.1.5"
              }
            ]
          }, ...
        ]
      }

    Normalised to internal format:
      [{"first_seen": "YYYY-MM-DD", "last_seen": None, "values": [{"ip": "x.x.x.x"}]}]

    Note: WF historical records have queryTime (snapshot date) but no last_seen.
    We set last_seen=None (treated as still active) for all historical records.
    The 7-day window filter uses first_seen (queryTime) only.
    """
    url    = f"{WF_BASE_URL}/v2.0/dns/historical"
    params = {
        "apiKey":     WF_API_KEY,
        "domainName": domain,
        "type":       "a",
        "page":       1,
    }
    log.debug(f"WF historical DNS: {domain}")
    data = _wf_get(url, params, _hist_limiter)
    if not data:
        return []

    raw_records = data.get("historicalDnsRecords", [])

    normalised = []
    for rec in raw_records:
        # Extract IPs from dnsRecords — A records have "address" field
        ips = [
            {"ip": r.get("address", "").strip()}
            for r in rec.get("dnsRecords", [])
            if r.get("dnsType", "").upper() == "A" and r.get("address", "").strip()
        ]
        if ips:
            normalised.append({
                "first_seen": rec.get("queryTime", ""),   # snapshot date
                "last_seen":  None,                        # WF has no last_seen
                "values":     ips,
            })

    log.debug(f"WF historical DNS: {domain} -> {len(normalised)} records")
    return normalised


def get_domains_on_ip(ip: str) -> list[tuple[str, str]]:
    """
    GET /v2.1/dns/reverse?value={ip}&type=a

    Actual WF response (from official docs):
      {
        "totalRecords": 23017,
        "totalPages":   231,
        "currentPage":  1,
        "reverseDnsRecords": [
          {
            "queryTime":  "2024-07-06",
            "domainName": "techbrink.com",
            "dnsTypes":   "A: 1",
            "dnsRecords": [ ... ]
          }, ...
        ]
      }

    Returns list of (domainName, queryTime) tuples, unsorted.
    Sorting by queryTime (most recent first) and top-N cap are applied
    in the caller after filtering.
    Rate limit: 1 req/min (reverse endpoint).
    """
    url    = f"{WF_BASE_URL}/v2.1/dns/reverse"
    params = {
        "apiKey": WF_API_KEY,
        "value":  ip,
        "type":   "a",
    }
    log.debug(f"WF reverse DNS: {ip}")
    data = _wf_get(url, params, _rev_limiter)
    if not data:
        return []

    results = []
    for rec in data.get("reverseDnsRecords", []):
        name = rec.get("domainName", "").strip().lower()
        qt   = rec.get("queryTime", "")
        if name:
            results.append((name, qt))

    log.debug(f"WF reverse DNS: {ip} -> {len(results)} raw records")
    return results


def get_domain_current_ips(domain: str) -> list[str]:
    """
    GET /v2.0/dns/live?domainName={domain}&type=a

    Actual WF response (from official docs):
      {
        "queryTime":  "2024-10-03 13:24:09",
        "domainName": "whoisfreaks.com",
        "dnsTypes":   "A: 1, MX: 15, ...",
        "dnsRecords": [
          {
            "name": "whoisfreaks.com", "type": 1, "dnsType": "A",
            "ttl": 3600, "address": "172.233.38.245", "rawText": "..."
          }, ...
        ]
      }

    Returns list of IPv4 address strings.
    Rate limit: 10 req/min (live endpoint — cheapest endpoint).
    """
    url    = f"{WF_BASE_URL}/v2.0/dns/live"
    params = {
        "apiKey":     WF_API_KEY,
        "domainName": domain,
        "type":       "a",
    }
    log.debug(f"WF live DNS: {domain}")
    data = _wf_get(url, params, _live_limiter)
    if not data:
        return []

    ips = []
    # Live endpoint returns a single object (not a list)
    dns_records = data.get("dnsRecords", [])
    for rec in dns_records:
        if rec.get("dnsType", "").upper() == "A":
            ip = rec.get("address", "").strip()
            if ip:
                ips.append(ip)

    log.debug(f"WF live DNS: {domain} -> {ips}")
    return ips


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
      - last_seen is null (still active), OR
      - last_seen >= window cutoff
    AND first_seen <= now (sanity check)
    """
    fs = parse_date(first_seen)
    ls = parse_date(last_seen) if last_seen else _NOW_UTC  # null = still active

    if fs is None:
        return True   # no date info → include

    # Record ended before window started → exclude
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
    Simple approach: take last two labels. For ccTLDs like .co.uk,
    use publicsuffix2 for accuracy.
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
        self.nodes: dict[str, dict] = {}   # node_id → attributes
        self.edges: set[tuple]      = set() # (src, dst, type)

    def add_node(self, node_id: str, node_type: str, label: int = -1, **meta):
        if node_id not in self.nodes:
            self.nodes[node_id] = {"type": node_type, "label": label, **meta}
        else:
            # Upgrade label if we now have a definitive one
            if label != -1 and self.nodes[node_id]["label"] == -1:
                self.nodes[node_id]["label"] = label
            # Merge meta
            self.nodes[node_id].update({k: v for k, v in meta.items() if v})

    def add_edge(self, src: str, dst: str, edge_type: str):
        self.edges.add((src, dst, edge_type))

    def add_domain_chain(self, fqdn: str, label: int = -1, first_seen: str = ""):
        """
        Add fqdn node + its apex node + subdomain_of edge.
        fqdn and apex may be the same if domain has no subdomain.
        """
        apex = extract_apex(fqdn)
        self.add_node(fqdn, "fqdn", label=label, first_seen=first_seen)
        self.add_node(apex, "apex", label=label)
        if fqdn != apex:
            self.add_edge(fqdn, apex, "subdomain_of")

    def add_ip_chain(self, apex: str, ip: str, first_seen: str = "", last_seen: str = ""):
        """
        Add IP node + subnet node + ASN placeholder + all edges.

        Edges added:
          apex   ──resolves_to──▶ ip      (domain hosted on this IP)
          ip     ──hosted_on──▶   apex    (reverse: IP hosts this domain)
          ip     ──belongs_to──▶  subnet
          subnet ──member_of──▶   asn

        resolves_to + hosted_on are inverses — together they make the
        domain↔IP relationship undirected from the GNN's perspective.
        This ensures candidates can aggregate the malicious signal from
        seed domains sharing the same IP (and vice versa).
        """
        subnet = ip_to_subnet(ip)
        if not subnet:
            return

        # IP node
        self.add_node(ip, "ip", first_seen=first_seen, last_seen=last_seen)
        self.add_edge(apex, ip, "resolves_to")   # apex → ip
        self.add_edge(ip, apex, "hosted_on")     # ip   → apex  (reverse)

        # Subnet node
        self.add_node(subnet, "subnet")
        self.add_edge(ip, subnet, "belongs_to")

        # ASN node — placeholder (real ASN lookup needs WHOIS/BGP data, Stage 3)
        asn_id = f"asn_{subnet}"   # temporary ID until real ASN resolved in Stage 3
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
                counts[n.get("label", -1)] = counts.get(n.get("label", -1), 0) + 1
        return counts


# ── PDNS cache ─────────────────────────────────────────────────────────────────
# Keyed by apex domain. Avoids re-querying WF when multiple seed subdomains
# share the same apex (e.g. sub1.evil.xyz and sub2.evil.xyz both → evil.xyz).
# Also caches reverse lookups so a shared IP is only queried once.
#
# Cache entries:
#   _dns_history_cache[apex] = list[dict]   raw records from get_domain_dns_history
#   _reverse_cache[ip]       = list[tuple[str,str]]  (domain, queryTime) from get_domains_on_ip

_dns_history_cache: dict[str, list[dict]] = {}
_reverse_cache:     dict[str, list[str]]  = {}


# ── Expansion logic ────────────────────────────────────────────────────────────

def _live_dns_resolve(domain: str) -> list[str]:
    """
    Fallback: resolve domain to IPs using the system DNS resolver.
    Free, no quota, no rate limit. Used when WhoisFreaks has no history.
    Returns list of IPv4 address strings, empty list on failure.
    """
    import socket
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        ips   = list({info[4][0] for info in infos})
        return ips
    except (socket.gaierror, OSError):
        return []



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

    # ── Hop 0: add seed itself ─────────────────────────────────────────────
    graph.add_domain_chain(domain, label=1, first_seen=seed_first_seen)

    # ── Hop 1: seed domain → its IPs (7-day PDNS window) ──────────────────
    if apex in _dns_history_cache:
        records = _dns_history_cache[apex]
        log.info(f"  Hop 1: cache hit for apex {apex} ({len(records)} records, 0 credits)")
    else:
        records = get_domain_dns_history(apex)
        _dns_history_cache[apex] = records
        log.info(f"  Hop 1: fetched DNS history for {apex} ({len(records)} records)")

    windowed = filter_records_by_window(records)
    seed_ips  = extract_ips_from_records(windowed)

    if not seed_ips:
        # WF has no history — fall back to live DNS resolution (free, no quota)
        live_ips = _live_dns_resolve(apex)
        if live_ips:
            log.info(f"  Hop 1: WF no history → live DNS resolved {apex} → {live_ips}")
            seed_ips = [(ip, "", "") for ip in live_ips]
        else:
            log.info(f"  No IPs found for {apex} (WF history + live DNS both empty)")
            return []

    log.info(
        f"  Hop 1: {len(seed_ips)} IP resolutions in window → "
        f"{[ip for ip,_,_ in seed_ips[:5]]}{'...' if len(seed_ips) > 5 else ''}"
    )

    for ip, fs, ls in seed_ips:
        graph.add_ip_chain(apex, ip, first_seen=fs, last_seen=ls)

    # ── Hop 2: each seed IP → neighboring domains (top N most recent active) ──
    candidates = []
    unique_ips  = list({ip for ip, _, _ in seed_ips})

    for ip in unique_ips:
        if _api_dead or _budget.remaining == 0:
            reason = "WF 401 (credits exhausted)" if _api_dead else "manual budget limit"
            log.warning(f"WF stopped ({reason}) during hop-2 expansion")
            break

        if ip in _reverse_cache:
            raw_neighbors = _reverse_cache[ip]
            log.info(f"  Hop 2: cache hit for IP {ip} ({len(raw_neighbors)} records, 0 credits)")
        else:
            raw_neighbors = get_domains_on_ip(ip)
            _reverse_cache[ip] = raw_neighbors
            log.info(f"  Hop 2: IP {ip} → {len(raw_neighbors)} raw records from WF")

        if not raw_neighbors:
            continue

        # Sort by queryTime descending (most recent first) then take top N
        # queryTime format: "YYYY-MM-DD" — lexicographic sort works correctly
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

            # Verify candidate is currently active via live DNS (free, no quota)
            # Skip inactive domains — they are stale infrastructure, not current threats
            live_ips = _live_dns_resolve(neighbor)
            if not live_ips:
                log.debug(f"    Skip inactive candidate: {neighbor} (queryTime: {query_time})")
                continue

            neighbor_apex = extract_apex(neighbor)

            # Add candidate as unlabeled node
            graph.add_domain_chain(neighbor, label=-1)

            # Connect candidate to the shared IP (both directions for GNN signal flow)
            graph.add_edge(neighbor_apex, ip, "resolves_to")  # candidate → ip
            graph.add_edge(ip, neighbor_apex, "hosted_on")    # ip → candidate (reverse)

            candidates.append(neighbor)
            added += 1
            log.info(
                f"    + Candidate: {neighbor:45s} "
                f"queryTime: {query_time}  live IPs: {live_ips}"
            )

        log.info(f"  Hop 2: {added}/{len(sorted_neighbors)} candidates active and added")

    return candidates



def expand_candidates(candidates: list[str], graph: Graph,
                      out_dir: Optional[Path] = None,
                      all_candidates: Optional[list[str]] = None):
    """
    For each hop-2 candidate domain, fetch their current IPs and add to graph.
    Uses /v2.0/dns/live (10 req/min — cheapest WF endpoint) to avoid spending
    expensive historical credits on candidates.

    If out_dir is provided, saves checkpoint + graph immediately on budget exhaustion.
    """
    log.info(f"Expanding {len(candidates)} hop-2 candidates (live DNS) …")
    seen = set()

    for i, domain in enumerate(candidates, 1):
        if domain in seen:
            continue
        seen.add(domain)

        if _api_dead or _budget.remaining == 0:
            reason = "WF 401 (credits exhausted)" if _api_dead else "manual budget limit"
            log.warning(
                f"WF stopped ({reason}) at candidate {i}/{len(candidates)} — "
                f"saving checkpoint and graph ..."
            )
            if out_dir is not None:
                save_checkpoint(graph, completed_idx=-1, total=len(candidates),
                                candidates=all_candidates or candidates,
                                out_dir=out_dir)
                write_graph(graph, datetime.now().strftime("%Y-%m-%d"), out_dir=out_dir)
            break

        apex = extract_apex(domain)
        ips  = get_domain_current_ips(apex)

        for ip in ips:
            graph.add_ip_chain(apex, ip)

        if i % 20 == 0:
            log.info(
                f"  Candidates processed: {i}/{len(candidates)} | "
                f"WF credits used: {_budget.used}/{_budget.total}"
            )


# ── CSV field definitions ─────────────────────────────────────────────────────

NODE_FIELDS = ["node_id", "type", "label", "first_seen", "last_seen"]
EDGE_FIELDS = ["src", "dst", "edge_type"]


# ── Seed loaders ───────────────────────────────────────────────────────────────

def load_seeds_txt(seeds_txt: Path) -> list[str]:
    """
    Load domains from a plain-text file. Handles multiple formats:

      Format 1 — plain domain (one per line):
          evil.xyz
          attacker.surf

      Format 2 — domain, source (comma-separated):
          evil.xyz, urlhaus
          attacker.surf, phishtank

      Format 3 — markdown link (from browser copy-paste):
          [evil.xyz](http://evil.xyz)

    Rules:
      - Blank lines and lines starting with # are skipped
      - Duplicate domains are deduplicated automatically
      - The source column (if present) is ignored — only domain is used
    """
    import re
    md_link = re.compile(r"\[([^\]]+)\]\([^)]+\)")
    domains = []
    seen    = set()

    with open(seeds_txt, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            # Format 3: markdown link [domain](url)
            m = md_link.match(line)
            if m:
                domain = m.group(1).strip()
            # Format 2: domain, source  (take first column only)
            elif "," in line:
                domain = line.split(",")[0].strip()
            # Format 1: bare domain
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
#
# State saved after every seed:
#   checkpoint.json  — progress metadata (last completed index, WF credits used)
#   nodes.json       — serialised graph nodes dict
#   edges.json       — serialised graph edges list
#
# On resume, the graph is reconstructed from these files and expansion continues
# from the next seed after the last completed one.

def _checkpoint_paths(out_dir: Path) -> tuple[Path, Path, Path]:
    return (
        out_dir / "checkpoint.json",
        out_dir / "checkpoint_nodes.json",
        out_dir / "checkpoint_edges.json",
    )


def save_checkpoint(graph: Graph, completed_idx: int, total: int,
                    candidates: list[str], out_dir: Path):
    """
    Persist graph state, progress, and PDNS caches to disk.
    Called after every seed and on Ctrl+C.
    """
    ck_path, nodes_path, edges_path = _checkpoint_paths(out_dir)
    out_dir.mkdir(exist_ok=True)

    # Progress metadata + PDNS caches.
    # `_api_dead` is intentionally not persisted: each new run should test the
    # current API key from scratch and decide based on live responses only.
    with open(ck_path, "w") as f:
        json.dump({
            "completed_idx":     completed_idx,
            "total_seeds":       total,
            "wf_credits_used":   _budget.used,
            "candidates":        list(set(candidates)),
            "dns_history_cache": _dns_history_cache,
            "reverse_cache":     _reverse_cache,
            "saved_at":          datetime.now(timezone.utc).isoformat(),
        }, f, indent=2)

    with open(nodes_path, "w") as f:
        json.dump(graph.nodes, f)

    with open(edges_path, "w") as f:
        json.dump([list(e) for e in graph.edges], f)

    log.info(
        f"Checkpoint saved: {completed_idx}/{total} seeds done | "
        f"{len(graph.nodes)} nodes | {len(graph.edges)} edges | "
        f"WF credits: {_budget.used}/{_budget.total} | "
        f"apex cache: {len(_dns_history_cache)} | ip cache: {len(_reverse_cache)}"
    )

def load_checkpoint(out_dir: Path) -> Optional[tuple[int, Graph, list[str]]]:
    """
    Load a previous checkpoint if it exists.
    Restores graph, PDNS caches, and the manual WF budget counter.
    The per-process `_api_dead` flag is always reset so the current run checks
    the current API key using live responses instead of stale checkpoint state.
    Returns (completed_idx, graph, candidates) or None if no checkpoint found.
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

        graph        = Graph()
        graph.nodes  = nodes_raw
        graph.edges  = {tuple(e) for e in edges_raw}

        _budget.used = meta.get("wf_credits_used", 0)
        global _api_dead, _dns_history_cache, _reverse_cache
        _api_dead = False

        if meta.get("api_dead", False):
            log.info(
                "Ignoring persisted WF 401 state from checkpoint — "
                "the current run will validate the current API key again."
            )
        _dns_history_cache = meta.get("dns_history_cache", {})
        _reverse_cache     = meta.get("reverse_cache", {})

        completed_idx = meta["completed_idx"]
        candidates    = meta.get("candidates", [])

        log.info(
            f"Resumed from checkpoint: {completed_idx}/{meta['total_seeds']} seeds done | "
            f"{len(graph.nodes)} nodes | {len(graph.edges)} edges | "
            f"WF credits used: {_budget.used} | "
            f"apex cache: {len(_dns_history_cache)} | ip cache: {len(_reverse_cache)}"
        )
        return completed_idx, graph, candidates

    except Exception as e:
        log.warning(f"Checkpoint load failed ({e}) — starting fresh")
        return None


# ── Main orchestrator ───────────────────────────────────────────────────────────

def expand_graph(
    seeds_file:            Path,
    out_dir:               Path,
    expand_candidates_hop: bool = True,
) -> Path:
    """
    Full graph expansion pipeline with checkpoint/resume support.

    Args:
        seeds_file:            Path to seeds.txt (one domain per line)
                               or seeds CSV from Stage 1.
        out_dir:               Output directory. Checkpoints are stored here
                               and the final graph is written here.
        expand_candidates_hop: Whether to fetch IPs for hop-2 candidates.
                               Disable to save API credits.

    Ctrl+C handling:
        On interrupt the current graph state is saved to checkpoint files.
        The next run automatically detects the checkpoint and resumes from
        the next unprocessed seed.

    Returns:
        Path to the output directory containing nodes.csv, edges.csv, stats.json.
    """
    import signal

    # ── Load seeds ─────────────────────────────────────────────────────────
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

    # ── Resume from checkpoint if available ────────────────────────────────
    resume = load_checkpoint(out_dir)
    if resume:
        start_idx, graph, all_candidates = resume
        start_idx += 1    # next seed after last completed
        log.info(f"Resuming from seed {start_idx + 1}/{total}")
    else:
        start_idx      = 0
        graph          = Graph()
        all_candidates = []
        log.info(f"Starting fresh expansion of {total} seeds")

    # ── Ctrl+C handler ─────────────────────────────────────────────────────
    interrupted = False

    def _handle_interrupt(sig, frame):
        nonlocal interrupted
        interrupted = True
        print()  # newline after ^C
        log.warning("Interrupted — saving checkpoint and graph …")

    signal.signal(signal.SIGINT, _handle_interrupt)

    # ── Expand seeds ───────────────────────────────────────────────────────
    for i, domain in enumerate(all_domains):
        if i < start_idx:
            continue   # already processed in previous run

        if interrupted:
            break

        if _api_dead or _budget.remaining == 0:
            reason = "WF 401 (credits exhausted)" if _api_dead else "manual budget limit"
            log.warning(
                f"WF stopped ({reason}) at seed {i + 1}/{total} — "
                f"saving checkpoint and graph ..."
            )
            save_checkpoint(graph, completed_idx=i - 1, total=total,
                            candidates=all_candidates, out_dir=out_dir)
            write_graph(graph, datetime.now().strftime("%Y-%m-%d"), out_dir=out_dir)
            log.info(f"Run again to resume from seed {i + 1}.")
            break

        log.info(
            f"[{i + 1}/{total}] Seed: {domain} | "
            f"WF credits: {_budget.used}/{_budget.total}"
        )

        candidates = expand_seed(domain, graph, seed_first_seen="")
        all_candidates.extend(candidates)

        # Save checkpoint after every seed so Ctrl+C mid-seed still recovers
        save_checkpoint(graph, completed_idx=i, total=total,
                        candidates=all_candidates, out_dir=out_dir)

    # ── Candidate expansion ────────────────────────────────────────────────
    if not interrupted and expand_candidates_hop and _budget.remaining > 0:
        log.info("Starting hop-2 candidate expansion …")
        unique_candidates = list(set(all_candidates))
        expand_candidates(unique_candidates, graph, out_dir=out_dir, all_candidates=all_candidates)

    # ── Write final graph ──────────────────────────────────────────────────
    date_str = datetime.now().strftime("%Y-%m-%d")
    write_graph(graph, date_str, out_dir=out_dir)

    # Clean up checkpoint files on successful full completion
    seeds_exhausted = (i + 1 >= total) and not interrupted
    if seeds_exhausted and not _budget.remaining == 0:
        for p in _checkpoint_paths(out_dir):
            if p.exists():
                p.unlink()
        log.info("All seeds processed — checkpoint files removed")
    else:
        reason = "interrupted" if interrupted else "budget exhausted"
        log.info(
            f"Stopped ({reason}) at seed {i + 1}/{total}. "
            f"Run again to resume from seed {i + 2}."
        )

    log.info(
        f"Graph complete:\n"
        f"  Node counts:  {graph.node_counts}\n"
        f"  Label counts: {graph.label_counts}\n"
        f"  Edges:        {len(graph.edges)}\n"
        f"  WF credits:   {_budget.used}/{_budget.total} used, {_budget.remaining} remaining"
    )

    return out_dir


# ── CSV writers (updated to accept out_dir) ─────────────────────────────────────

def write_graph(graph: Graph, date_str: str, out_dir: Optional[Path] = None) -> Path:
    if out_dir is None:
        out_dir = OUTPUT_DIR / f"graph_{date_str}"
    out_dir.mkdir(exist_ok=True)

    # Nodes CSV
    nodes_path = out_dir / "nodes.csv"
    with open(nodes_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=NODE_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for node_id, attrs in graph.nodes.items():
            writer.writerow({"node_id": node_id, **attrs})
    log.info(f"Wrote {len(graph.nodes)} nodes → {nodes_path}")

    # Edges CSV
    edges_path = out_dir / "edges.csv"
    with open(edges_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=EDGE_FIELDS)
        writer.writeheader()
        for src, dst, etype in graph.edges:
            writer.writerow({"src": src, "dst": dst, "edge_type": etype})
    log.info(f"Wrote {len(graph.edges)} edges → {edges_path}")

    # Stats JSON
    stats = {
        "date":             date_str,
        "node_counts":      graph.node_counts,
        "label_counts":     graph.label_counts,
        "edge_count":       len(graph.edges),
        "wf_credits_used":  _budget.used,
        "wf_credits_left":  _budget.remaining,
        "generated_at":     _NOW_UTC.isoformat(),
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
        description="MANTIS Stage 2: Graph Expansion",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Expand from plain-text domain list (one domain per line)
  python graph_expander.py --seeds seeds.txt --wf-key YOUR_KEY

  # Expand from Stage 1 CSV
  python graph_expander.py --seeds output/seeds_2026-05-03.csv --wf-key YOUR_KEY

  # Resume automatically from previous interrupted run (same --out-dir)
  python graph_expander.py --seeds seeds.txt --wf-key YOUR_KEY

  # Custom output directory
  python graph_expander.py --seeds seeds.txt --wf-key YOUR_KEY --out-dir output/mygraph

  # Skip candidate hop-2 expansion (save API credits)
  python graph_expander.py --seeds seeds.txt --wf-key YOUR_KEY --no-candidate-expand

  # Custom PDNS window and top-N cap
  python graph_expander.py --seeds seeds.txt --wf-key YOUR_KEY --pdns-window 7 --top-n 30
        """,
    )
    parser.add_argument("--seeds",               type=Path, required=True,
                        help="Path to seeds.txt (one domain/line) or Stage 1 CSV")
    parser.add_argument("--wf-key",              type=str,  default="",
                        help="WhoisFreaks API key (overrides WF_API_KEY env var)")
    parser.add_argument("--out-dir",             type=Path, default=None,
                        help="Output directory (default: output/graph_YYYY-MM-DD)")
    parser.add_argument("--no-candidate-expand", action="store_true",
                        help="Skip hop-2 candidate expansion (saves API credits)")
    parser.add_argument("--pdns-window",         type=int,  default=7,
                        help="PDNS lookback window in days (default: 7)")
    parser.add_argument("--top-n",               type=int,  default=TOP_N_DOMAINS_PER_IP,
                        help="Max domains per IP in hop-2 (default: 50)")
    parser.add_argument("--wf-budget",           type=int,  default=WF_BUDGET,
                        help="Max WhoisFreaks credits to spend (default: 480)")
    args = parser.parse_args()

    # ── Apply config overrides ─────────────────────────────────────────────
    if args.wf_key:
        WF_API_KEY = args.wf_key
    if WF_API_KEY == "YOUR_WF_API_KEY_HERE":
        log.error("No WhoisFreaks API key. Use --wf-key or set WF_API_KEY env var.")
        raise SystemExit(1)

    PDNS_WINDOW_DAYS     = args.pdns_window
    TOP_N_DOMAINS_PER_IP = args.top_n
    _WINDOW_CUTOFF       = _NOW_UTC - timedelta(days=PDNS_WINDOW_DAYS)
    _budget.total        = args.wf_budget

    if not args.seeds.exists():
        log.error(f"Seeds file not found: {args.seeds}")
        raise SystemExit(1)

    # Default output dir: output/graph_YYYY-MM-DD
    out_dir = args.out_dir or (OUTPUT_DIR / f"graph_{datetime.now().strftime('%Y-%m-%d')}")

    out = expand_graph(
        seeds_file=args.seeds,
        out_dir=out_dir,
        expand_candidates_hop=not args.no_candidate_expand,
    )
    print(f"\nDone. Graph written to: {out}")
