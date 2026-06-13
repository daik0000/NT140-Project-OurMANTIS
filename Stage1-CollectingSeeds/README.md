# MANTIS — Stage 1: Seed Domain Collection

This stage collects **attacker-created malicious domains** that serve as the starting
point for graph expansion in Stage 2. The paper calls these *seed domains* — a high-confidence
set of domains confirmed to be malicious today, used to find neighboring infrastructure.

---

## Background: what makes a good seed

The paper draws a hard distinction between two types of malicious domains:

- **Attacker-created** — domains registered by the attacker specifically for the attack
  (e.g. `paypal-secure-login.xyz`). These are what we want as seeds.
- **Compromised** — legitimate domains hacked by the attacker
  (e.g. `my-bakery.com/malware.exe`). These are excluded because their hosting
  infrastructure is shared with innocent sites and would poison the graph.

The seed collector enforces this by filtering out domains hosted under known
public hosting platforms (WordPress, GitHub Pages, Netlify, etc.) using the
Mozilla Public Suffix List.

---

## How the script works

The pipeline runs in five steps:

```
Step 1 — Free feed collection
        URLhaus  →┐
       PhishTank  →├─ raw candidate domains
       OpenPhish  →┘

Step 2 — Merge & deduplicate
        Combine all sources, merge tags, keep earliest first_seen

Step 3 — Source-level pre-confirmation
        Assign provisional vt_url_positives based on source credibility:
          URLhaus / PhishTank → 5  (analyst/community verified)
          OpenPhish           → 3  (ML-based, slightly lower)

Step 4 — VirusTotal domain rescan  (uses API quota)
        Query /api/v3/domains/{domain} for each candidate
        Apply two-level confirmation (paper methodology):
          confirmed = (url_positives >= 5 AND domain_positives >= 3)
                      OR has brand keyword

Step 5 — Write output
        seeds_YYYY-MM-DD.csv             ← confirmed seeds → Stage 2
        seeds_YYYY-MM-DD_unconfirmed.csv ← below threshold → manual review
```

---

## Data sources

| Source | Type | Timestamps | Free |
|---|---|---|---|
| URLhaus (abuse.ch) | Active malware URLs | ✅ `date_added` | ✅ No key |
| PhishTank | Community-verified phishing | ✅ `submission_time` | ✅ Optional key |
| OpenPhish | ML-verified phishing | ❌ | ✅ No key |
| VirusTotal v3 | Domain reputation rescan | ✅ | ✅ Free tier (500 req/day) |

### Why multiple sources?

The paper uses VT Intelligence (premium, ~2–5 million URLs/day). On the free tier
we cannot access that feed, so we compensate with multiple free feeds that collectively
cover both malware and phishing, from both analyst-verified and automated sources.

---

## Filters applied

### 1. First-seen window (24 hours)
Seeds must be domains observed **for the first time** within the last 24 hours.
This is a direct requirement from the paper:

> *"URLs seen for the first time in the VT feed within the past 24 hours"*

URLhaus and PhishTank provide timestamps so this filter is enforced precisely.
OpenPhish has no timestamps — entries are passed through with benefit of the doubt
since the feed only contains currently active URLs.

### 2. Public hosting filter (compromised domain exclusion)
Domains hosted under known shared platforms are excluded. This uses two tiers:

**Tier 1 — Mozilla PSL private section (1,480 entries)**
Subdomain-hosting platforms registered in the Public Suffix List:
`*.github.io`, `*.glitch.me`, `*.firebaseapp.com`, `*.herokuapp.com`, etc.

**Tier 2 — Curated apex hosting domains (30 entries)**
Platforms whose subdomains are not in the PSL but are still shared hosting:
`wordpress.com`, `weebly.com`, `netlify.app`, `vercel.app`, `blogspot.com`, etc.

### 3. Two-level VT confirmation (paper methodology)
The paper applies two independent checks:

```
URL scan score   >= 5  →  "this specific URL is malicious"
Domain scan score >= 3  →  "this domain itself has bad reputation"
```

Both must pass. Using only the URL score allows false positives (one noisy page on a
clean domain). Using only the domain score misses brand-new domains with no VT history.

### 4. Brand keyword bypass
Domains containing popular brand names in their apex label are confirmed as seeds
regardless of scanner scores. A newly registered domain like `paypa1-secure.xyz`
will have zero VT history but is clearly attacker-created.

The 30 brand keywords currently tracked:
`paypal`, `amazon`, `google`, `microsoft`, `apple`, `facebook`, `netflix`,
`instagram`, `discord`, `binance`, `coinbase`, `metamask`, `steam`, `zoom`, and others.

---

## Setup

```bash
pip install requests publicsuffix2

export VT_API_KEY="your_virustotal_api_key"
```

Get a free VirusTotal API key at: https://www.virustotal.com/gui/join-us

---

## Usage

```bash
# Full pipeline (all sources + VT domain rescan)
python seed_collector.py --vt-key YOUR_KEY

# Set key via environment variable instead
export VT_API_KEY=YOUR_KEY
python seed_collector.py

# Free sources only — zero VT quota used
# Confirmation based on source credibility + brand keywords only
python seed_collector.py --no-vt-rescan

# Skip individual sources
python seed_collector.py --no-openphish --vt-key YOUR_KEY
python seed_collector.py --no-urlhaus --no-openphish --vt-key YOUR_KEY

# Control VT budget (default: 460 calls)
python seed_collector.py --vt-key YOUR_KEY --vt-budget 200

# PhishTank with registered API key (avoids 509 bandwidth errors)
python seed_collector.py --phishtank-api-key YOUR_PT_KEY --vt-key YOUR_VT_KEY
```

### All CLI flags

| Flag | Default | Description |
|---|---|---|
| `--vt-key KEY` | env `VT_API_KEY` | VirusTotal API key |
| `--vt-budget N` | 460 | Max VT API calls to spend |
| `--phishtank-api-key KEY` | none | PhishTank API key (optional, reduces 509 errors) |
| `--no-urlhaus` | off | Skip URLhaus collection |
| `--no-phishtank` | off | Skip PhishTank collection |
| `--no-openphish` | off | Skip OpenPhish collection |
| `--no-vt-rescan` | off | Skip VT domain rescan entirely |

---

## Output

```
output/
  seeds_2024-03-15.csv               ← confirmed seeds (feed to Stage 2)
  seeds_2024-03-15_unconfirmed.csv   ← candidates below threshold

logs/
  seed_collector_20240315.log
```

### CSV columns

| Column | Description |
|---|---|
| `domain` | Apex domain or FQDN (e.g. `evil-login.xyz`) |
| `source` | Pipe-separated source list (e.g. `phishtank\|urlhaus`) |
| `vt_url_positives` | URL-level scanner count (imputed from source on free tier) |
| `vt_domain_positives` | Domain rescan positives from `/api/v3/domains/{domain}` |
| `vt_total_scanners` | Total scanners that checked the domain |
| `first_seen` | ISO timestamp of first observation in source feed |
| `tags` | Pipe-separated threat tags (e.g. `malware\|elf\|botnet_cc`) |
| `has_brand_keyword` | `True` if domain contains a tracked brand name |
| `is_seed_confirmed` | `True` if passed all confirmation thresholds |
| `collected_at` | ISO timestamp when this script ran |

### Typical daily yield (free tier)

| Mode | Approximate seeds/day |
|---|---|
| Full pipeline (all sources + VT rescan) | 200–400 |
| Free sources only (`--no-vt-rescan`) | 100–300 |
| Paper (VT Intelligence premium) | ~3,000 |

The yield gap vs the paper is almost entirely due to the VT Intelligence feed
(2–5 million URLs/day) being premium-only. The free `/api/v3/urls` endpoint
is not a list endpoint — it returns 405 on GET requests.

---

## Important notes

### URLhaus returns 403 from cloud/datacenter IPs
URLhaus actively blocks automated requests from VPS, cloud, and datacenter IP ranges.
If you see `403` in the logs, run the script from your local machine or a university network.
Alternatively, request IP allowlisting at: https://urlhaus.abuse.ch/api/

### PhishTank returns 509 without an API key
Anonymous access to the PhishTank JSON feed is bandwidth-limited and often returns
`509 Bandwidth Limit Exceeded`. Register a free API key at
https://www.phishtank.com/api_register.php and pass it via `--phishtank-api-key`.

### VT free tier constraints
- **Rate limit**: 4 requests/minute → script enforces 16s delay between calls
- **Daily quota**: 500 requests/day → script stops at 460 (leaves 40 buffer)
- **No URL feed**: `GET /api/v3/urls` returns 405 — listing recent malicious URLs
  requires VT Intelligence (premium). We compensate by treating URLhaus/PhishTank
  source membership as a proxy for URL-level confidence.
- **Current verdicts only**: `GET /api/v3/domains/{domain}` returns the domain's
  current scanner verdict, not a historical snapshot. A domain taken down a month ago
  may now return 0 positives even if it was malicious then.

### Historical data collection
The paper collects seeds daily and evaluates over a 1-year window (June 2022–June 2023).
To collect historical seeds for research purposes:

1. Download the URLhaus full historical dump (~50 MB, free):
   `https://urlhaus.abuse.ch/downloads/csv/`
2. Filter by `date_added` to your target date range
3. Disable the 24h filter by setting `FIRST_SEEN_WINDOW_HOURS = 999999` in the config
4. Skip VT rescan with `--no-vt-rescan` — VT only returns current verdicts, not
   historical ones, so enrichment on old domains is unreliable

### The `_unconfirmed.csv` file is useful
Domains in the unconfirmed file passed source collection but failed the scanner
thresholds. They are worth reviewing manually — some may be:
- Very new domains not yet scanned by VT (legitimate seeds with no history)
- Domains from OpenPhish that score low on VT but are genuinely phishing
- False positives caught by URLhaus but not confirmed elsewhere

---

## Differences from the paper

| Aspect | Paper | This implementation |
|---|---|---|
| Primary source | VT Intelligence feed (premium) | URLhaus + PhishTank + OpenPhish |
| URL-level score | Real VT scanner count from feed | Imputed from source credibility |
| Daily volume | ~2–5M URLs processed, ~3K seeds | ~500–2K URLs processed, ~200–400 seeds |
| Domain rescan | ✅ identical | ✅ identical |
| 24h window filter | ✅ | ✅ (URLhaus + PhishTank only) |
| Compromised domain filter | Full Mozilla PSL + [27] dataset | Mozilla PSL + curated apex list |
| Brand keyword seeds | ✅ | ✅ |

---

## Next step — Stage 2: Graph Expansion

The confirmed seeds CSV is the input to Stage 2, which queries Passive DNS
to find all other domains that share infrastructure with the seeds:

```bash
python graph_expander.py --seeds output/seeds_2024-03-15.csv
```

Stage 2 builds a heterogeneous graph with nodes for domains, IPs, /24 subnets,
and ASNs — connected by DNS resolution relationships observed within a 7-day window.