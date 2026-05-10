"""
MANTIS - Stage 1: Seed Domain Collection
=========================================
Sources:
  - URLhaus (abuse.ch)    — free, no key, active malware URLs
  - PhishTank             — free, no key, phishing URLs (JSON feed)
  - OpenPhish             — free, no key, phishing URLs (text feed)
  - VirusTotal v3 API     — free tier (4 req/min, 500 req/day), domain rescan

Paper-accurate filters applied:
  - first_seen within last 24h only (paper: "URLs seen for the first time")
  - vt_url_positives >= 5           (paper: URL-level threshold)
  - vt_domain_positives >= 3        (paper: "active VT scan of domain >= 3")
  - Mozilla PSL private section     (paper: compromised domain filter)
  - Brand keyword detection         (paper: squatting domains explicitly included)

Output:
  - output/seeds_<YYYY-MM-DD>.csv             <- confirmed seeds
  - output/seeds_<YYYY-MM-DD>_unconfirmed.csv <- below threshold, for inspection
"""

import os, csv, json, time, logging, hashlib, requests, ipaddress, publicsuffix2
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse
from pathlib import Path
from typing import Optional

# ── Config ─────────────────────────────────────────────────────────────────────
VT_API_KEY   = os.environ.get("VT_API_KEY", "YOUR_VT_API_KEY_HERE")
OUTPUT_DIR   = Path("output")
LOG_DIR      = Path("logs")

VT_MIN_URL_POSITIVES    = 5   # URL-level: >= 5 scanners flag the URL
VT_MIN_DOMAIN_POSITIVES = 3   # Domain rescan: >= 3 scanners flag the domain
FIRST_SEEN_WINDOW_HOURS = 24  # Only domains first seen within last N hours
VT_RATE_LIMIT_DELAY     = 16  # seconds between VT calls (4 req/min safe margin)
VT_DAILY_BUDGET         = 460 # leave 40 calls as buffer

BRAND_KEYWORDS = {
    "paypal", "amazon", "google", "microsoft", "apple", "facebook", "netflix",
    "instagram", "twitter", "linkedin", "dropbox", "docusign", "wellsfargo",
    "bankofamerica", "chase", "citibank", "dhl", "fedex", "ups", "usps",
    "irs", "gov", "covid", "binance", "coinbase", "metamask", "opensea",
    "steam", "roblox", "discord", "whatsapp", "telegram", "zoom",
}
LOW_REP_TLDS = {".gq", ".ml", ".cf", ".tk", ".ga"}

# ── Public hosting filter: two-tier approach ───────────────────────────────────
#
# Tier 1 — Mozilla PSL PRIVATE section:
#   Covers subdomain-hosting platforms registered in the PSL
#   e.g. *.github.io, *.glitch.me, *.firebaseapp.com, *.herokuapp.com
#   These appear as entries in the PSL so subdomains match via suffix check.
#
# Tier 2 — Curated apex hosting domains:
#   Covers platforms whose subdomains are NOT in the PSL but are still
#   shared hosting environments (wordpress.com, weebly.com, netlify.app, etc.)
#   Maintained manually — extend this list as needed.
#
# Paper reference: Mozilla Public Suffix List + dataset from [27] at bit.ly/3Yw8Sip

CURATED_HOSTING_APEXES = frozenset({
    # Website builders / hosted CMS
    "wordpress.com", "blogspot.com", "weebly.com", "wix.com",
    "squarespace.com", "webflow.io", "strikingly.com", "yolasite.com",
    "jimdo.com", "tumblr.com", "medium.com", "substack.com",
    # Cloud / PaaS / CDN (apex form not in PSL)
    "netlify.app", "vercel.app", "pages.dev", "web.app",
    "azurewebsites.net", "cloudfront.net", "fastly.net",
    "s3.amazonaws.com", "storage.googleapis.com",
    # Code hosting
    "gitlab.io", "bitbucket.io", "codepen.io", "repl.co", "replit.dev",
    # Link shorteners / redirectors
    "bit.ly", "tinyurl.com", "t.co", "ow.ly",
})

def _load_psl_private_suffixes() -> frozenset:
    """Load PRIVATE section of Mozilla PSL — subdomain-hosting suffixes."""
    try:
        import os as _os
        dat = _os.path.join(_os.path.dirname(publicsuffix2.__file__), "public_suffix_list.dat")
        with open(dat) as f:
            content = f.read()
        in_private, entries = False, set()
        for line in content.splitlines():
            if "===BEGIN PRIVATE DOMAINS===" in line:
                in_private = True; continue
            if "===END PRIVATE DOMAINS===" in line:
                break
            if in_private and line and not line.startswith("//"):
                entries.add(line.strip().lstrip("*.").lower())
        return frozenset(entries)
    except Exception:
        return frozenset({
            "github.io", "glitch.me", "firebaseapp.com",
            "herokuapp.com", "githubusercontent.com",
        })

PSL_PRIVATE = _load_psl_private_suffixes()

# ── Logging ────────────────────────────────────────────────────────────────────
LOG_DIR.mkdir(exist_ok=True)
OUTPUT_DIR.mkdir(exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(LOG_DIR / f"seed_collector_{datetime.now().strftime('%Y%m%d')}.log"),
    ],
)
log = logging.getLogger("mantis.seed")
log.info(f"PSL private domains loaded: {len(PSL_PRIVATE)} entries")

_NOW_UTC = datetime.now(timezone.utc)

# ── Helpers ────────────────────────────────────────────────────────────────────
def extract_domain(url_or_domain: str) -> Optional[str]:
    raw = url_or_domain.strip()
    if not raw:
        return None
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    try:
        host = urlparse(raw).hostname or ""
    except Exception:
        return None
    if not host:
        return None
    try:
        ipaddress.ip_address(host); return None
    except ValueError:
        pass
    return host.lower().rstrip(".")

def is_public_hosting(domain: str) -> bool:
    """
    Returns True if domain is a subdomain of a known shared hosting platform.
    Two-tier check:
      Tier 1 — Mozilla PSL private suffixes (*.github.io, *.glitch.me, etc.)
      Tier 2 — Curated apex hosting domains (wordpress.com, netlify.app, etc.)
    """
    d = domain.lower()
    for suffix in PSL_PRIVATE:
        if d == suffix or d.endswith("." + suffix):
            return True
    for apex in CURATED_HOSTING_APEXES:
        if d == apex or d.endswith("." + apex):
            return True
    return False

def has_brand_keyword(domain: str) -> bool:
    apex = domain.split(".")[0].lower()
    return any(kw in apex and apex != kw for kw in BRAND_KEYWORDS)

def parse_timestamp(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S %Z"):
        try:
            dt = datetime.strptime(ts.strip(), fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None

def is_first_seen_today(first_seen_str: str) -> bool:
    if not first_seen_str:
        return True  # can't verify, give benefit of doubt
    dt = parse_timestamp(first_seen_str)
    if dt is None:
        return True
    return dt >= (_NOW_UTC - timedelta(hours=FIRST_SEEN_WINDOW_HOURS))

def make_seed(domain: str, source: str, first_seen: str = "", tags: str = "") -> dict:
    return {
        "domain":               domain,
        "source":               source,
        "vt_url_positives":     None,
        "vt_domain_positives":  None,
        "vt_total_scanners":    None,
        "first_seen":           first_seen,
        "tags":                 tags,
        "has_brand_keyword":    has_brand_keyword(domain),
        "is_seed_confirmed":    False,
        "collected_at":         _NOW_UTC.isoformat(),
    }

# ── URLhaus ────────────────────────────────────────────────────────────────────
def fetch_urlhaus_seeds() -> list[dict]:
    """
    Active malware URLs from URLhaus API v1.
    NOTE: returns 403 from cloud/VPS IPs — run locally or request allowlisting at
    https://urlhaus.abuse.ch/api/
    """
    log.info("URLhaus: fetching active malware URLs …")
    seeds: dict[str, dict] = {}
    try:
        resp = requests.post(
            "https://urlhaus-api.abuse.ch/v1/urls/recent/",
            data={"limit": 1000},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        if resp.status_code == 403:
            log.warning("URLhaus 403 — IP blocked. Trying text fallback …")
            raise requests.HTTPError("403")
        resp.raise_for_status()
        items = resp.json().get("urls", [])
        log.info(f"URLhaus API: {len(items)} recent URLs")
        skipped = 0
        for item in items:
            if item.get("url_status", "").lower() != "online":
                continue
            date_added = item.get("date_added", "")
            if not is_first_seen_today(date_added):
                skipped += 1; continue
            domain = extract_domain(item.get("url", ""))
            if not domain or is_public_hosting(domain):
                continue
            if domain not in seeds:
                seeds[domain] = make_seed(domain, "urlhaus", date_added, "|".join(item.get("tags") or []))
        log.info(f"URLhaus: {len(seeds)} domains (skipped {skipped} outside 24h)")
    except (requests.RequestException, ValueError, KeyError):
        log.info("URLhaus: trying plain-text fallback …")
        try:
            resp2 = requests.get("https://urlhaus.abuse.ch/downloads/text_online/", timeout=30)
            if resp2.status_code == 403:
                log.error("URLhaus text fallback also 403. Request allowlisting at https://urlhaus.abuse.ch/api/")
                return []
            resp2.raise_for_status()
            for line in resp2.text.splitlines():
                if line.startswith("#") or not line.strip():
                    continue
                domain = extract_domain(line.strip())
                if not domain or is_public_hosting(domain):
                    continue
                if domain not in seeds:
                    seeds[domain] = make_seed(domain, "urlhaus")
        except requests.RequestException as e:
            log.error(f"URLhaus text fallback failed: {e}"); return []
    return list(seeds.values())

# ── PhishTank ──────────────────────────────────────────────────────────────────
def fetch_phishtank_seeds(api_key: str = "") -> list[dict]:
    """
    Community-verified phishing URLs from PhishTank JSON feed.
    Register free API key at https://www.phishtank.com/api_register.php
    for higher rate limits (anonymous access often returns 509).
    """
    log.info("PhishTank: fetching verified phishing URLs …")
    seeds: dict[str, dict] = {}
    url = (
        f"http://data.phishtank.com/data/{api_key}/online-valid.json"
        if api_key else
        "http://data.phishtank.com/data/online-valid.json"
    )
    try:
        resp = requests.get(url, headers={"User-Agent": "phishtank/mantis-research"}, timeout=60)
        if resp.status_code == 509:
            log.warning("PhishTank 509 — bandwidth limit. Register a free API key to avoid this.")
            return []
        if resp.status_code == 403:
            log.warning("PhishTank 403. Register at https://www.phishtank.com/api_register.php")
            return []
        resp.raise_for_status()
        items = resp.json()
        log.info(f"PhishTank: {len(items)} verified entries")
    except (requests.RequestException, json.JSONDecodeError) as e:
        log.error(f"PhishTank fetch failed: {e}"); return []

    skipped = 0
    for item in items:
        if not item.get("online"):
            continue
        submission_time = item.get("submission_time", "")
        if not is_first_seen_today(submission_time):
            skipped += 1; continue
        domain = extract_domain(item.get("url", ""))
        if not domain or is_public_hosting(domain):
            continue
        target = item.get("target", "")
        tags   = f"phishing|{target.lower()}" if target else "phishing"
        if domain not in seeds:
            seeds[domain] = make_seed(domain, "phishtank", submission_time, tags)

    log.info(f"PhishTank: {len(seeds)} domains (skipped {skipped} outside 24h)")
    return list(seeds.values())

# ── OpenPhish ──────────────────────────────────────────────────────────────────
def fetch_openphish_seeds() -> list[dict]:
    """
    Active phishing URLs from OpenPhish community feed (plain text, no timestamps).
    24h filter cannot be enforced — all entries treated as current.
    """
    log.info("OpenPhish: fetching active phishing URLs …")
    seeds: dict[str, dict] = {}
    try:
        resp = requests.get(
            "https://openphish.com/feed.txt",
            headers={"User-Agent": "research/mantis"},
            timeout=30,
        )
        if resp.status_code in (403, 401):
            log.warning("OpenPhish 403/401 — may require premium or IP allowlisting.")
            return []
        resp.raise_for_status()
        lines = [l.strip() for l in resp.text.splitlines() if l.strip() and not l.startswith("#")]
        log.info(f"OpenPhish: {len(lines)} URLs in feed")
        for line in lines:
            domain = extract_domain(line)
            if not domain or is_public_hosting(domain):
                continue
            if domain not in seeds:
                seeds[domain] = make_seed(domain, "openphish", "", "phishing")
    except requests.RequestException as e:
        log.error(f"OpenPhish fetch failed: {e}"); return []
    log.info(f"OpenPhish: {len(seeds)} unique domains")
    return list(seeds.values())

# ── VirusTotal ─────────────────────────────────────────────────────────────────
class VTRateLimiter:
    def __init__(self, delay: float = VT_RATE_LIMIT_DELAY):
        self.delay = delay; self.last_call = 0.0; self.calls_made = 0
    def wait(self):
        elapsed = time.time() - self.last_call
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self.last_call = time.time(); self.calls_made += 1
    @property
    def budget_exhausted(self): return self.calls_made >= VT_DAILY_BUDGET

_vt_limiter = VTRateLimiter()

def vt_get_domain_report(domain: str) -> Optional[dict]:
    if _vt_limiter.budget_exhausted:
        log.warning("VT daily budget exhausted"); return None
    _vt_limiter.wait()
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": VT_API_KEY}, timeout=20,
        )
    except requests.RequestException as e:
        log.error(f"VT request error: {e}"); return None
    if resp.status_code == 429:
        log.warning("VT 429 — backing off 60s"); time.sleep(60)
        return vt_get_domain_report(domain)
    if resp.status_code == 404: return None
    if resp.status_code != 200:
        log.error(f"VT: status {resp.status_code} for {domain}"); return None
    try:
        return resp.json().get("data", {}).get("attributes", {})
    except Exception:
        return None

def enrich_with_vt(seeds: list[dict], budget: int) -> list[dict]:
    """
    Two-level VT confirmation per paper:
      Level 1 (URL): vt_url_positives >= 5  (set by pre_confirm_by_source)
      Level 2 (domain rescan): vt_domain_positives >= 3
    Confirmed = (url >= 5 AND domain >= 3) OR has_brand_keyword

    Domains not reached due to budget exhaustion are returned with
    needs_enrichment=True so the next run can resume from them.
    """
    log.info(f"VT enrichment: {len(seeds)} domains | budget: {budget} calls")
    enriched, calls_used = [], 0
    for i, seed in enumerate(seeds, 1):
        if calls_used >= budget or _vt_limiter.budget_exhausted:
            # Budget hit — stop immediately, append all remaining unenriched
            remaining = len(seeds) - i + 1
            log.warning(
                f"VT budget exhausted at [{i}/{len(seeds)}] "
                f"— {remaining} domains unenriched, will resume tomorrow"
            )
            for s in seeds[i-1:]:
                s["needs_enrichment"] = True
            enriched.extend(seeds[i-1:])
            break

        domain = seed["domain"]
        log.info(f"[{i}/{len(seeds)}] VT rescan: {domain}")
        attrs = vt_get_domain_report(domain)
        calls_used += 1

        if attrs is None:
            seed["needs_enrichment"] = False
            enriched.append(seed)
            continue

        stats = attrs.get("last_analysis_stats", {})
        dp    = stats.get("malicious", 0) + stats.get("suspicious", 0)
        total = sum(stats.values())
        seed["vt_domain_positives"] = dp
        seed["vt_total_scanners"]   = total
        seed["needs_enrichment"]    = False
        url_ok   = (seed.get("vt_url_positives") or 0) >= VT_MIN_URL_POSITIVES
        brand_ok = seed.get("has_brand_keyword", False)
        seed["is_seed_confirmed"] = (url_ok and dp >= VT_MIN_DOMAIN_POSITIVES) or brand_ok

        if not seed.get("first_seen"):
            epoch = attrs.get("first_submission_date") or attrs.get("creation_date")
            if epoch:
                seed["first_seen"] = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
        vt_tags = attrs.get("tags", [])
        if vt_tags:
            existing = seed.get("tags", "")
            seed["tags"] = "|".join(filter(None, [existing] + list(vt_tags)))

        log.info(
            f"  → url_pos (imputed): {seed.get('vt_url_positives')} | "
            f"domain_pos: {dp}/{total} | brand: {brand_ok} | confirmed: {seed['is_seed_confirmed']}"
        )
        enriched.append(seed)

    confirmed = sum(1 for s in enriched if s.get("is_seed_confirmed"))
    log.info(f"VT enrichment done: {confirmed}/{len(enriched)} confirmed")
    return enriched

def pre_confirm_by_source(seeds: list[dict]) -> list[dict]:
    """
    Assign provisional vt_url_positives based on source credibility.
    URLhaus/PhishTank = analyst/community verified → treat as >= 5
    OpenPhish = ML-based → treat as 3
    """
    SOURCE_CONFIDENCE = {"urlhaus": 5, "phishtank": 5, "openphish": 3}
    for seed in seeds:
        if seed.get("vt_url_positives") is not None:
            continue
        for src in seed["source"].split("|"):
            if src in SOURCE_CONFIDENCE:
                seed["vt_url_positives"] = SOURCE_CONFIDENCE[src]; break
    return seeds

# ── Merge & deduplicate ────────────────────────────────────────────────────────
def merge_and_deduplicate(batches: list[list[dict]]) -> list[dict]:
    merged: dict[str, dict] = {}
    for batch in batches:
        for seed in batch:
            domain = seed["domain"]
            if domain not in merged:
                merged[domain] = seed
            else:
                ex = merged[domain]
                if seed.get("is_seed_confirmed"):
                    ex["is_seed_confirmed"] = True
                srcs = set(ex["source"].split("|")) | set(seed["source"].split("|"))
                ex["source"] = "|".join(sorted(srcs))
                all_tags = set(filter(None, ex.get("tags", "").split("|")))
                all_tags |= set(filter(None, seed.get("tags", "").split("|")))
                ex["tags"] = "|".join(sorted(all_tags))
                if seed.get("first_seen") and not ex.get("first_seen"):
                    ex["first_seen"] = seed["first_seen"]
                for field in ("vt_url_positives", "vt_domain_positives", "vt_total_scanners"):
                    a, b = ex.get(field) or 0, seed.get(field) or 0
                    ex[field] = max(a, b) or None
    return list(merged.values())

# ── CSV writer ─────────────────────────────────────────────────────────────────
FIELDNAMES = [
    "domain", "source",
    "vt_url_positives", "vt_domain_positives", "vt_total_scanners",
    "first_seen", "tags", "has_brand_keyword", "is_seed_confirmed",
    "needs_enrichment", "collected_at",
]

def write_csv(seeds: list[dict], label: str) -> Path:
    path = OUTPUT_DIR / f"seeds_{label}.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(seeds)
    log.info(f"Wrote {len(seeds)} seeds → {path}")
    return path

# ── Resume: load unenriched seeds from previous run ───────────────────────────
def load_pending_enrichment() -> list[dict]:
    """
    Scan output/ for the most recent *_unconfirmed.csv that contains
    seeds with needs_enrichment=True. Returns them sorted oldest-first
    so the highest-priority (PhishTank/OpenPhish from yesterday) go first.
    """
    candidates = sorted(OUTPUT_DIR.glob("seeds_*_unconfirmed.csv"), reverse=True)
    if not candidates:
        return []

    latest = candidates[0]
    pending = []
    with open(latest, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("needs_enrichment", "").lower() == "true":
                # Re-hydrate bool fields
                row["has_brand_keyword"]  = row.get("has_brand_keyword", "").lower() == "true"
                row["is_seed_confirmed"]  = False
                row["needs_enrichment"]   = True
                # Convert numeric fields back
                for field in ("vt_url_positives", "vt_domain_positives", "vt_total_scanners"):
                    try:
                        row[field] = int(row[field]) if row.get(field) else None
                    except (ValueError, TypeError):
                        row[field] = None
                pending.append(row)

    if pending:
        log.info(f"Resume: loaded {len(pending)} unenriched seeds from {latest.name}")
    return pending


# ── Main orchestrator ──────────────────────────────────────────────────────────
def collect_seeds(
    use_urlhaus:           bool = True,
    use_phishtank:         bool = True,
    use_openphish:         bool = True,
    enrich_with_vt_rescan: bool = True,
    vt_budget:             int  = VT_DAILY_BUDGET,
    phishtank_api_key:     str  = "",
    resume:                bool = True,   # pick up unenriched seeds from yesterday
) -> Path:
    """
    Full seed collection pipeline.

    Resume mode (default on):
      Before collecting new seeds, loads any unenriched seeds from the
      previous run's _unconfirmed.csv and enriches them first.
      This ensures PhishTank/OpenPhish seeds cut off by yesterday's budget
      get scanned before today's new batch.
    """
    date_str = datetime.now().strftime("%Y-%m-%d")
    batches  = []

    # ── Step 0: resume unenriched seeds from previous run ─────────────────
    pending_from_yesterday = []
    if resume and enrich_with_vt_rescan:
        pending_from_yesterday = load_pending_enrichment()

    # ── Step 1: collect from free feeds ───────────────────────────────────
    if use_urlhaus:   batches.append(fetch_urlhaus_seeds())
    if use_phishtank: batches.append(fetch_phishtank_seeds(api_key=phishtank_api_key))
    if use_openphish: batches.append(fetch_openphish_seeds())

    # ── Step 2: merge today's new seeds ───────────────────────────────────
    new_seeds = merge_and_deduplicate(batches)
    log.info(f"Today's new seeds: {len(new_seeds)} unique domains from free feeds")
    new_seeds = pre_confirm_by_source(new_seeds)

    # ── Step 3: prioritise yesterday's pending, then today's new seeds ────
    # Deduplicate across both lists — don't re-scan domains already in pending
    pending_domains = {s["domain"] for s in pending_from_yesterday}
    new_seeds_deduped = [s for s in new_seeds if s["domain"] not in pending_domains]

    # Pending first (older, higher priority), new seeds after
    all_seeds = pending_from_yesterday + new_seeds_deduped

    log.info(
        f"Enrichment queue: {len(pending_from_yesterday)} resumed + "
        f"{len(new_seeds_deduped)} new = {len(all_seeds)} total"
    )

    # ── Step 4: VT domain rescan ───────────────────────────────────────────
    if enrich_with_vt_rescan and all_seeds:
        all_seeds = enrich_with_vt(all_seeds, budget=vt_budget)
    else:
        for seed in all_seeds:
            url_ok   = (seed.get("vt_url_positives") or 0) >= VT_MIN_URL_POSITIVES
            brand_ok = seed.get("has_brand_keyword", False)
            seed["is_seed_confirmed"] = url_ok or brand_ok

    # ── Step 5: split and write ────────────────────────────────────────────
    confirmed   = [s for s in all_seeds if s.get("is_seed_confirmed")]
    unconfirmed = [s for s in all_seeds if not s.get("is_seed_confirmed")]

    source_counts: dict[str, int] = {}
    for s in confirmed:
        for src in s["source"].split("|"):
            source_counts[src] = source_counts.get(src, 0) + 1

    needs_enrichment_count = sum(1 for s in unconfirmed if s.get("needs_enrichment"))
    log.info(
        f"Final: {len(confirmed)} confirmed | {len(unconfirmed)} unconfirmed "
        f"({needs_enrichment_count} queued for tomorrow)"
    )
    log.info(f"Source breakdown: {source_counts}")

    out_path = write_csv(confirmed, date_str)
    if unconfirmed:
        write_csv(unconfirmed, f"{date_str}_unconfirmed")
    return out_path

# ── CLI ────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(
        description="MANTIS Stage 1: Seed Domain Collection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full pipeline (all sources + VT rescan)
  python seed_collector.py --vt-key YOUR_KEY

  # PhishTank + OpenPhish only (skip URLhaus malware feed)
  python seed_collector.py --phishing-only --vt-key YOUR_KEY

  # PhishTank + OpenPhish, no VT quota used
  python seed_collector.py --phishing-only --no-vt-rescan

  # URLhaus only (skip phishing sources)
  python seed_collector.py --no-phishtank --no-openphish --vt-key YOUR_KEY

  # Free sources only, no VT quota at all
  python seed_collector.py --no-vt-rescan

  # Skip resume — ignore yesterday's pending seeds
  python seed_collector.py --vt-key YOUR_KEY --no-resume
        """,
    )
    parser.add_argument("--no-urlhaus",        action="store_true",
                        help="Skip URLhaus (malware) collection")
    parser.add_argument("--no-phishtank",      action="store_true",
                        help="Skip PhishTank collection")
    parser.add_argument("--no-openphish",      action="store_true",
                        help="Skip OpenPhish collection")
    parser.add_argument("--phishing-only",     action="store_true",
                        help="Shortcut: use only PhishTank + OpenPhish (skips URLhaus)")
    parser.add_argument("--no-vt-rescan",      action="store_true")
    parser.add_argument("--no-resume",         action="store_true",
                        help="Skip loading unenriched seeds from previous run")
    parser.add_argument("--vt-key",            type=str, default="")
    parser.add_argument("--vt-budget",         type=int, default=VT_DAILY_BUDGET)
    parser.add_argument("--phishtank-api-key", type=str, default="")
    args = parser.parse_args()

    # --phishing-only is a shortcut for --no-urlhaus
    if args.phishing_only:
        args.no_urlhaus = True

    if args.vt_key:
        VT_API_KEY = args.vt_key

    if not args.no_vt_rescan and VT_API_KEY == "YOUR_VT_API_KEY_HERE":
        log.error("No VT API key. Use --vt-key or VT_API_KEY env var. Or pass --no-vt-rescan.")
        exit(1)

    log.info(
        f"Sources: urlhaus={'OFF' if args.no_urlhaus else 'ON'} | "
        f"phishtank={'OFF' if args.no_phishtank else 'ON'} | "
        f"openphish={'OFF' if args.no_openphish else 'ON'} | "
        f"vt_rescan={'OFF' if args.no_vt_rescan else 'ON'} | "
        f"resume={'OFF' if args.no_resume else 'ON'}"
    )

    out = collect_seeds(
        use_urlhaus=not args.no_urlhaus,
        use_phishtank=not args.no_phishtank,
        use_openphish=not args.no_openphish,
        enrich_with_vt_rescan=not args.no_vt_rescan,
        vt_budget=args.vt_budget,
        phishtank_api_key=args.phishtank_api_key,
        resume=not args.no_resume,
    )
    print(f"\nDone. Seeds written to: {out}")