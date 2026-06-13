# MANTIS — Stage 2: Graph Expander

## Overview

Stage 2 takes confirmed malicious seed domains from Stage 1 and builds a **heterogeneous graph** around their shared hosting infrastructure. The core insight from the MANTIS paper: attackers reuse infrastructure. A domain registered for a phishing campaign today will likely be hosted on the same IP that hosted other malicious domains last week. By expanding outward from known-malicious seeds through shared IPs, the script surfaces unknown candidate domains — ones that the GNN in Stage 4 will later classify.

---

## How it works — the expansion algorithm

The script performs a **guided 2-hop expansion** for each seed:

```
Hop 0  — Add seed domain to graph (label = 1, confirmed malicious)

Hop 1  — Query WhoisFreaks historical DNS for the seed's apex domain
          → get all IPs it resolved to in the last 7 days
          → add each IP to the graph, along with its /24 subnet and ASN

Hop 2  — For each seed IP, query WhoisFreaks reverse DNS
          → get all domains that resolved to that IP
          → sort by queryTime (most recent first), take top 50
          → verify each candidate is currently active (live DNS check)
          → add active candidates as unlabeled nodes (label = -1)
          → connect each candidate ↔ shared IP (both directions)
```

### Why "guided"

Three constraints keep the graph from exploding in size:

**7-day PDNS window** — only DNS records active in the last 7 days are considered. The paper shows that over 80% of attacker infrastructure reuse happens within 7 days. Going further back adds noise.

**Top-N cap per IP (default: 50)** — after sorting by most recent queryTime, only the top 50 domains are taken per IP. Without this, a single bulletproof hosting IP could flood the graph with thousands of benign neighbors.

**Active-only candidates** — each candidate from the reverse DNS lookup is verified with a live system DNS resolution. Domains that no longer resolve are skipped — they are stale infrastructure, not current threats.

### The graph structure

Five node types connected by five edge types:

```
sub.evil.xyz  ──subdomain_of──▶  evil.xyz
                                     │
                               resolves_to        ◀──hosted_on──  candidate.surf
                                     │
                               185.220.1.5
                                     │
                               belongs_to
                                     │
                             185.220.1.0/24
                                     │
                                member_of
                                     │
                             asn_185.220.1.0/24
```

| Node type | Example | Meaning |
|---|---|---|
| `fqdn` | `sub.evil.xyz` | Full subdomain or bare apex |
| `apex` | `evil.xyz` | Registrable domain (e2LD) |
| `ip` | `185.220.1.5` | IPv4 address |
| `subnet` | `185.220.1.0/24` | /24 network block |
| `asn` | `asn_185.220.1.0/24` | Autonomous system (placeholder ID) |

| Edge type | Direction | Meaning |
|---|---|---|
| `subdomain_of` | fqdn → apex | Domain ownership |
| `resolves_to` | apex → ip | This apex hosted on this IP |
| `hosted_on` | ip → apex | This IP hosts this domain (reverse) |
| `belongs_to` | ip → subnet | IP is in this /24 block |
| `member_of` | subnet → asn | Subnet in this ASN |

`resolves_to` and `hosted_on` are intentional inverses. Having both directions means the GNN can propagate malicious signal through the shared IP in both directions — from seed to candidate and vice versa.

### Node labels

| Label | Meaning |
|---|---|
| `1` | Confirmed malicious (seed from Stage 1) |
| `0` | Confirmed benign (added in Stage 3 from top lists) |
| `-1` | Unknown candidate (to be classified by GNN in Stage 4) |

---

## Data source — WhoisFreaks

Three endpoints are used, each with different rate limits:

| Endpoint | Used for | Rate limit | Cost per call |
|---|---|---|---|
| `GET /v2.0/dns/historical` | Hop 1: apex → IPs | 1 req/min | 1 credit |
| `GET /v2.1/dns/reverse` | Hop 2: IP → domains | 1 req/min | 1 credit |
| `GET /v2.0/dns/live` | Candidate IP verification | 10 req/min | 1 credit |

The free tier gives **500 credits total** (not per day — total lifetime). Each seed typically costs 2–4 credits (1 historical + 1–3 reverse depending on how many unique IPs it resolves to).

### Live DNS fallback

When WhoisFreaks has no history for a domain (returns 0 records), the script falls back to a free system DNS resolution (`socket.getaddrinfo`). This is especially important for newly registered malicious domains that WhoisFreaks hasn't crawled yet. The fallback is free, has no quota, and requires no API call.

### Credit refunds

Failed API calls (connection timeouts, 401 responses, 429 retries) do not consume credits — the script refunds the counter before returning.

---

## API error handling

### 429 — Rate limited
The script waits 90 seconds and retries once. The credit consumed before the call is refunded before retrying.

### 401 — Credits exhausted or invalid API key
Sets a global `_api_dead = True` flag. All further WF calls return `None` immediately without hitting the network or waiting rate limit delays. The graph and checkpoint are saved immediately, and the run stops cleanly.

This is the correct behavior because WhoisFreaks returns 401 both for invalid keys and for exhausted credits — there is no point making further calls in either case.

---

## Caching

Two in-memory caches prevent redundant API calls:

**Apex cache** (`_dns_history_cache`) — keyed by apex domain. When multiple seed subdomains share the same apex (e.g. `sub1.evil.xyz` and `sub2.evil.xyz`), the PDNS history for `evil.xyz` is fetched once and reused. Cache hit saves 1 credit and 61 seconds of rate limit wait.

**IP cache** (`_reverse_cache`) — keyed by IP. When multiple seed domains resolve to the same IP, the reverse lookup is performed once and reused. Cache hit saves 1 credit and 61 seconds.

Both caches are serialised into the checkpoint file and restored on resume, so previously queried apexes and IPs are never re-queried even after a restart.

---

## Checkpoint and resume system

The script saves its full state after every completed seed. This enables two things: safe interruption and automatic resume.

### Files written to the output directory

```
output/graph_2026-05-05/
  checkpoint.json         ← progress + WF budget counter + PDNS caches
  checkpoint_nodes.json   ← full graph nodes dict
  checkpoint_edges.json   ← full graph edges list
  nodes.csv               ← written after every seed + on interrupt/budget stop
  edges.csv               ← written after every seed + on interrupt/budget stop
  stats.json              ← summary statistics
```

### Ctrl+C behavior

When you press Ctrl+C:
1. A signal handler sets `interrupted = True`
2. The current seed finishes its API calls (no partial seed state)
3. The checkpoint (written after the last completed seed) is already valid
4. `nodes.csv`, `edges.csv`, and `stats.json` are written with all progress so far
5. The script exits cleanly

### Budget exhaustion behavior

When WF returns 401 or the manual budget counter hits zero:
1. `_api_dead` is set to `True` (on 401) or budget check fires (on counter)
2. Checkpoint is saved immediately
3. `nodes.csv` / `edges.csv` / `stats.json` are written
4. Script logs the next seed to resume from and exits

### Resume

On next run with the same `--out-dir`, the checkpoint is detected automatically:
- Graph is reconstructed from `checkpoint_nodes.json` and `checkpoint_edges.json`
- PDNS caches are restored — no re-querying of already-seen apexes and IPs
- WF budget counter is restored — credits spent before interruption are accounted for
- Seed loop skips all previously processed seeds instantly (no API calls)

The same command works for both fresh runs and resumes — no extra flag needed.

---

## Setup

```bash
pip install requests publicsuffix2

export WF_API_KEY="your_whoisfreaks_api_key"
```

Get a free WhoisFreaks API key (500 credits, no credit card) at: https://whoisfreaks.com

---

## Input formats

### Plain-text file (recommended)

```
# Seeds collected 2026-05-05
everycarebd.com, urlhaus
pulse8sitebox.ferrumgateweb.garden, urlhaus
[malware.xyz](http://malware.xyz)
bare-domain.net
```

Supported formats per line:
- `domain, source` — comma-separated (source column is ignored)
- `[domain](url)` — markdown link (stripped to domain only)
- `domain` — bare domain
- Lines starting with `#` and blank lines are skipped
- Duplicates are deduplicated automatically

### Stage 1 CSV

The output from Stage 1's `seed_collector.py`. Only rows where `is_seed_confirmed = True` are loaded.

---

## Usage

```bash
# Basic — expand seeds.txt with default settings
python graph_expander.py --seeds seeds.txt --wf-key YOUR_KEY

# Set API key via environment variable
export WF_API_KEY="YOUR_KEY"
python graph_expander.py --seeds seeds.txt

# Use Stage 1 CSV as input
python graph_expander.py --seeds output/seeds_2026-05-03.csv

# Custom output directory (checkpoint tied to this directory)
python graph_expander.py --seeds seeds.txt --out-dir output/campaign_may

# Skip candidate hop-2 expansion (saves ~half the credits, faster)
python graph_expander.py --seeds seeds.txt --no-candidate-expand

# Adjust PDNS window (paper uses 7 days)
python graph_expander.py --seeds seeds.txt --pdns-window 7

# Adjust top-N cap per IP (paper uses 50)
python graph_expander.py --seeds seeds.txt --top-n 30

# Limit credit spending
python graph_expander.py --seeds seeds.txt --wf-budget 100

# Resume an interrupted run — exact same command, same --out-dir
python graph_expander.py --seeds seeds.txt --out-dir output/campaign_may
```

### All flags

| Flag | Default | Description |
|---|---|---|
| `--seeds PATH` | required | seeds.txt or Stage 1 CSV |
| `--wf-key KEY` | env `WF_API_KEY` | WhoisFreaks API key |
| `--out-dir PATH` | `output/graph_YYYY-MM-DD` | Output and checkpoint directory |
| `--no-candidate-expand` | off | Skip live DNS IP lookup for hop-2 candidates |
| `--pdns-window N` | `7` | Days to look back in PDNS history |
| `--top-n N` | `50` | Max domains per IP in hop-2 (applied after sort by recency) |
| `--wf-budget N` | `480` | Max WhoisFreaks credits to spend this run |

---

## Output

```
output/graph_2026-05-05/
  nodes.csv     ← all graph nodes with type and label
  edges.csv     ← all directed edges with edge type
  stats.json    ← run summary
```

### `nodes.csv` columns

| Column | Description |
|---|---|
| `node_id` | Node identifier (domain name, IP string, subnet CIDR, or ASN placeholder) |
| `type` | One of: `fqdn`, `apex`, `ip`, `subnet`, `asn` |
| `label` | `1` = malicious seed, `0` = benign (Stage 3), `-1` = unknown candidate |
| `first_seen` | ISO date when first observed in PDNS (from WhoisFreaks queryTime) |
| `last_seen` | ISO date of last PDNS record (`""` = still active or unknown) |

### `edges.csv` columns

| Column | Description |
|---|---|
| `src` | Source node ID |
| `dst` | Destination node ID |
| `edge_type` | One of: `subdomain_of`, `resolves_to`, `hosted_on`, `belongs_to`, `member_of` |

### `stats.json` example

```json
{
  "date": "2026-05-05",
  "node_counts": {
    "fqdn": 450,
    "apex": 420,
    "ip": 310,
    "subnet": 285,
    "asn": 285
  },
  "label_counts": {"1": 120, "0": 0, "-1": 750},
  "edge_count": 3840,
  "wf_credits_used": 245,
  "wf_credits_left": 235,
  "generated_at": "2026-05-05T16:22:10+00:00"
}
```

---

## Important notes

### WhoisFreaks 500-credit total budget

Credits do **not** reset daily — 500 credits is the total lifetime allowance for the free tier. Once spent they are gone. Before a full run:

1. Test with `--wf-budget 10 --top-n 5` on 3–5 seeds to verify the API key works and data is returned
2. Use `--no-candidate-expand` on the first real run to stretch credits further
3. Monitor the `WF credits:` line in the log — stop early if you want to preserve credits for a second run with a larger seed set

### ASN nodes are placeholders

The `asn` nodes currently use `asn_{subnet}` as their ID (e.g. `asn_185.220.1.0/24`) rather than real ASN numbers. Real BGP ASN resolution via WHOIS lookup is deferred to Stage 3. The placeholder is sufficient for graph connectivity but should be replaced with real ASN identifiers before GNN training.

### WhoisFreaks returns 401 for credit exhaustion

Unlike most APIs that use 429 for quota limits, WhoisFreaks returns **401** when credits are exhausted. The script handles this correctly — 401 is treated as a hard stop, not an authentication error. If you see `WF 401` followed by the script stopping and saving, your credits are exhausted. Get a new API key or purchase more credits.

### Repeated 429 → 401 pattern

As seen in production logs, WhoisFreaks sometimes returns 429 (rate limited) immediately followed by 401 (credits exhausted) after the 90-second backoff. This happens when the rate limit window resets but the credit balance hits zero simultaneously. The script handles this correctly in both cases.

### The `r2.dev` / Cloudflare false positive problem

Seeds hosted on popular CDN infrastructure (Cloudflare, Fastly, AWS CloudFront) will produce hundreds of `pub-*.r2.dev` or similar CDN-hosted candidates. These are almost certainly benign. The top-N cap and recency sort reduce but don't eliminate this. Stage 3's feature extraction and Stage 4's GNN classification will down-weight these based on their hosting features (many co-hosted domains, well-known ASN, long TTLs).

### Credit cost estimation

```
Per seed (typical):
  1 credit   — historical DNS (hop 1)
  1–3 credits — reverse DNS per unique IP (hop 2)
  ~2–4 credits total per seed

50 seeds × 3 avg = ~150 credits for hop 1+2
+ candidate live DNS: free (system resolver, no WF credits)

Realistic free-tier capacity: 100–200 seeds with full expansion
```

---

## Next step — Stage 3: Feature Extraction

`nodes.csv` and `edges.csv` are the input to Stage 3, which computes lexical features (from domain name strings), hosting features (from PDNS data), and IP features (from co-hosting relationships in the graph), then feeds the feature matrix into the GraphSAGE GNN.

```bash
python feature_extractor.py \
    --nodes output/graph_2026-05-05/nodes.csv \
    --edges output/graph_2026-05-05/edges.csv \
    --out   output/graph_2026-05-05/nodes_features.csv
```