"""
Hosting feature extraction for Stage 3.

This module is designed around the hosting-related columns observed in the
MANTIS sample `node_features.csv`:

  - feat_query_count
  - feat_ip_count
  - feat_ns_count
  - feat_isns_domain
  - feat_issoa_domain
  - feat_duration
  - feat_ip_duration
  - feat_ip_query
  - feat_ip_apexcount

Design notes:
  - Uses VirusTotal v3 as the backing source.
  - Uses VT passive DNS "resolution records" rather than true DNS traffic.
  - Does not use `feat_soadomain_count` as requested.
  - Returns raw numeric values; scaling/normalization belongs in a later step.

The endpoints below were verified with a live API key on 2026-05-07:
  - GET /api/v3/domains/{domain}
  - GET /api/v3/domains/{domain}/resolutions
  - GET /api/v3/ip_addresses/{ip}
  - GET /api/v3/ip_addresses/{ip}/resolutions
"""

from __future__ import annotations

import os
import json
import time
import subprocess
import re
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Optional
from urllib.parse import urlencode


VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_API_KEY = os.environ.get("VT_API_KEY", "")

# VT relationship endpoints reject limits above 40.
VT_MAX_PAGE_LIMIT = 40

# Conservative defaults for Community API. Callers can override them.
DEFAULT_REQUEST_DELAY = 16.0
DEFAULT_TIMEOUT = 30
DEFAULT_429_BACKOFF = 60.0
DEFAULT_TRANSIENT_BACKOFF = 30.0
DEFAULT_MAX_RETRIES = 1

# Paper-aligned time windows requested by the user.
DEFAULT_DOMAIN_IP_WINDOW_DAYS = 30
DEFAULT_IP_APEX_WINDOW_DAYS = 30

# Keep PDNS pagination small by default so Stage 3 workers do not get stuck on
# very large historical resolution sets. Callers can still override this with a
# larger integer or `None` for full traversal when needed.
DEFAULT_RESOLUTION_MAX_PAGES = 3

HOSTING_FEATURE_COLUMNS = [
    "feat_query_count",
    "feat_ip_count",
    "feat_ns_count",
    "feat_isns_domain",
    "feat_issoa_domain",
    "feat_duration",
    "feat_ip_duration",
    "feat_ip_query",
    "feat_ip_apexcount",
]


class VirusTotalError(RuntimeError):
    """Base error for VT API failures."""


class VirusTotalAuthError(VirusTotalError):
    """Raised when VT authentication fails."""


class VirusTotalQuotaError(VirusTotalError):
    """Raised when VT quota/rate limits prevent continuing."""


class VirusTotalForbiddenError(VirusTotalError):
    """Raised when VT denies access for the current key/account."""


class RateLimiter:
    """Simple fixed-delay limiter shared across VT requests."""

    def __init__(self, delay: float):
        self.delay = delay
        self.last_call = 0.0

    def wait(self):
        elapsed = time.time() - self.last_call
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self.last_call = time.time()


@dataclass
class VirusTotalClient:
    """
    Thin VT v3 client tailored for hosting-feature extraction.

    The client:
      - rate-limits requests
      - retries 429/503/504 once by default
      - caches domain/IP objects and collected resolution records
    """

    api_key: str = VT_API_KEY
    request_delay: float = DEFAULT_REQUEST_DELAY
    timeout: int = DEFAULT_TIMEOUT
    too_many_requests_backoff: float = DEFAULT_429_BACKOFF
    transient_backoff: float = DEFAULT_TRANSIENT_BACKOFF
    max_retries: int = DEFAULT_MAX_RETRIES

    def __post_init__(self):
        if not self.api_key:
            raise ValueError("VirusTotal API key is required")
        self._limiter = RateLimiter(delay=max(self.request_delay, 0.0))
        self._domain_cache: dict[str, dict] = {}
        self._ip_cache: dict[str, dict] = {}
        self._resolution_cache: dict[tuple, list[dict]] = {}

    def _error_details(self, body: str) -> tuple[str, str]:
        try:
            payload = json.loads(body)
        except ValueError:
            return "", body.strip()

        error = payload.get("error", {})
        if isinstance(error, dict):
            return error.get("code", ""), error.get("message", "")
        return "", ""

    def _get(self, url: str, params: Optional[dict] = None, retry_count: int = 0) -> dict:
        self._limiter.wait()

        full_url = url
        if params:
            separator = "&" if "?" in full_url else "?"
            full_url = f"{full_url}{separator}{urlencode(params)}"

        cmd = [
            "curl",
            "-sS",
            "--connect-timeout",
            "30",
            "-m",
            str(self.timeout),
            "--request",
            "GET",
            "--header",
            f"x-apikey: {self.api_key}",
            "-w",
            "\n%{http_code}",
            full_url,
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise VirusTotalError(f"VT request error: {exc}") from exc

        raw_output = result.stdout or ""
        if "\n" in raw_output:
            body, status_text = raw_output.rsplit("\n", 1)
        else:
            body, status_text = "", raw_output.strip()

        try:
            status_code = int(status_text.strip())
        except ValueError:
            status_code = 0

        if result.returncode != 0 and status_code == 0:
            stderr = (result.stderr or "").strip()
            raise VirusTotalError(f"VT request error: curl exited {result.returncode}: {stderr}")

        if status_code == 200:
            try:
                return json.loads(body)
            except ValueError as exc:
                raise VirusTotalError(f"VT JSON parse error: {exc}") from exc

        code, message = self._error_details(body)
        detail = f"{code}: {message}".strip(": ") if code or message else f"HTTP {status_code}"

        if status_code == 429:
            if code == "TooManyRequestsError" and retry_count < self.max_retries:
                time.sleep(self.too_many_requests_backoff)
                return self._get(url, params=params, retry_count=retry_count + 1)
            raise VirusTotalQuotaError(detail)

        if status_code == 401:
            raise VirusTotalAuthError(detail)

        if status_code == 403:
            raise VirusTotalForbiddenError(detail)

        if status_code in (503, 504) and retry_count < self.max_retries:
            time.sleep(self.transient_backoff)
            return self._get(url, params=params, retry_count=retry_count + 1)

        if status_code == 404:
            return {}

        raise VirusTotalError(detail)

    def get_domain_object(self, domain: str) -> dict:
        domain = normalize_domain(domain)
        if domain not in self._domain_cache:
            url = f"{VT_BASE_URL}/domains/{domain}"
            self._domain_cache[domain] = self._get(url).get("data", {})
        return self._domain_cache[domain]

    def get_ip_object(self, ip: str) -> dict:
        if ip not in self._ip_cache:
            url = f"{VT_BASE_URL}/ip_addresses/{ip}"
            self._ip_cache[ip] = self._get(url).get("data", {})
        return self._ip_cache[ip]

    def get_domain_resolution_records(
        self,
        domain: str,
        *,
        window_days: Optional[int] = None,
        max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
    ) -> list[dict]:
        domain = normalize_domain(domain)
        cache_key = ("domain", domain, window_days, max_pages)
        if cache_key not in self._resolution_cache:
            self._resolution_cache[cache_key] = self._collect_resolution_records(
                url=f"{VT_BASE_URL}/domains/{domain}/resolutions",
                window_days=window_days,
                max_pages=max_pages,
            )
        return self._resolution_cache[cache_key]

    def get_ip_resolution_records(
        self,
        ip: str,
        *,
        window_days: Optional[int] = None,
        max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
    ) -> list[dict]:
        cache_key = ("ip", ip, window_days, max_pages)
        if cache_key not in self._resolution_cache:
            self._resolution_cache[cache_key] = self._collect_resolution_records(
                url=f"{VT_BASE_URL}/ip_addresses/{ip}/resolutions",
                window_days=window_days,
                max_pages=max_pages,
            )
        return self._resolution_cache[cache_key]

    def _collect_resolution_records(
        self,
        *,
        url: str,
        window_days: Optional[int],
        max_pages: Optional[int],
    ) -> list[dict]:
        next_url: Optional[str] = url
        next_params: Optional[dict] = {"limit": VT_MAX_PAGE_LIMIT}
        page_count = 0
        cutoff = datetime.now(timezone.utc) - timedelta(days=window_days) if window_days else None
        records: list[dict] = []

        while next_url and (max_pages is None or page_count < max_pages):
            payload = self._get(next_url, params=next_params)
            items = payload.get("data", [])
            if not items:
                break

            page_count += 1
            found_in_window = False

            for item in items:
                attrs = item.get("attributes", {})
                record = {
                    "date": attrs.get("date"),
                    "host_name": normalize_domain(attrs.get("host_name", "")),
                    "ip_address": attrs.get("ip_address", ""),
                    "resolver": attrs.get("resolver", ""),
                }

                dt = vt_timestamp_to_datetime(record["date"])
                if cutoff is not None and (dt is None or dt < cutoff):
                    continue

                found_in_window = True
                records.append(record)

            next_url = payload.get("links", {}).get("next")
            next_params = None

            # VT returns newest-first in practice. Once a whole page falls outside
            # the time window we can stop without burning more quota.
            if cutoff is not None and not found_in_window:
                break

        return records


def normalize_domain(domain: str) -> str:
    return (domain or "").strip().lower().rstrip(".")


def vt_timestamp_to_datetime(timestamp: Optional[int]) -> Optional[datetime]:
    if timestamp is None:
        return None
    try:
        return datetime.fromtimestamp(int(timestamp), tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def days_since(dt: Optional[datetime], *, now: Optional[datetime] = None) -> float:
    if dt is None:
        return 0.0
    current = now or datetime.now(timezone.utc)
    return max((current - dt).total_seconds() / 86400.0, 0.0)


def parse_datetime_string(value: str) -> Optional[datetime]:
    """
    Parse common WHOIS/RDAP datetime formats to a UTC-aware datetime.
    """
    raw = (value or "").strip()
    if not raw:
        return None

    candidates = [
        raw,
        raw.replace("Z", "+00:00"),
    ]

    for candidate in candidates:
        try:
            dt = datetime.fromisoformat(candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass

    formats = [
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(raw, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue

    return None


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


def zero_hosting_features() -> dict[str, float]:
    return {column: 0.0 for column in HOSTING_FEATURE_COLUMNS}


def extract_nameservers_from_domain_object(domain_data: dict) -> set[str]:
    """
    Extract nameservers from VT domain data using progressively weaker sources:
      1. last_dns_records (NS)
      2. rdap.nameservers
      3. raw whois text lines
    """
    attrs = domain_data.get("attributes", {})
    nameservers: set[str] = set()

    for record in attrs.get("last_dns_records", []):
        if record.get("type") == "NS":
            ns_value = normalize_domain(record.get("value", ""))
            if ns_value:
                nameservers.add(ns_value)

    if nameservers:
        return nameservers

    rdap = attrs.get("rdap", {})
    for ns_obj in rdap.get("nameservers", []):
        ns_value = normalize_domain(ns_obj.get("ldh_name", ""))
        if ns_value:
            nameservers.add(ns_value)

    if nameservers:
        return nameservers

    whois_text = attrs.get("whois", "") or ""
    for line in whois_text.splitlines():
        match = re.match(r"^\s*Name Server\s*:\s*(.+?)\s*$", line, flags=re.IGNORECASE)
        if match:
            ns_value = normalize_domain(match.group(1))
            if ns_value:
                nameservers.add(ns_value)

    return nameservers


def extract_current_hosting_ips_from_domain_object(domain_data: dict) -> set[str]:
    """
    Extract currently advertised IPs from VT domain metadata.

    This uses `last_dns_records` as a fallback when passive DNS resolution
    history does not yield any IPs in the requested window.
    """
    attrs = domain_data.get("attributes", {})
    ips: set[str] = set()

    for record in attrs.get("last_dns_records", []):
        if record.get("type") not in {"A", "AAAA"}:
            continue
        ip_value = str(record.get("value", "")).strip()
        if ip_value:
            ips.add(ip_value)

    return ips


def extract_creation_datetime_from_domain_object(domain_data: dict) -> Optional[datetime]:
    """
    Extract the best available domain registration/creation datetime from VT data.

    Fallback order:
      1. attributes.creation_date
      2. attributes.rdap.events[*] with event_action == registration
      3. raw whois text "Creation Date:"
    """
    attrs = domain_data.get("attributes", {})

    creation_dt = vt_timestamp_to_datetime(attrs.get("creation_date"))
    if creation_dt is not None:
        return creation_dt

    rdap = attrs.get("rdap", {})
    for event in rdap.get("events", []):
        if str(event.get("event_action", "")).strip().lower() == "registration":
            parsed = parse_datetime_string(str(event.get("event_date", "")))
            if parsed is not None:
                return parsed

    whois_text = attrs.get("whois", "") or ""
    for line in whois_text.splitlines():
        match = re.match(r"^\s*Creation Date\s*:\s*(.+?)\s*$", line, flags=re.IGNORECASE)
        if match:
            parsed = parse_datetime_string(match.group(1))
            if parsed is not None:
                return parsed

    return None


def count_domain_resolution_records(
    domain: str,
    client: VirusTotalClient,
    *,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> int:
    """Count all VT resolution records observed for the domain."""
    records = client.get_domain_resolution_records(domain, window_days=None, max_pages=max_pages)
    return len(records)


def count_domain_distinct_ips(
    domain: str,
    client: VirusTotalClient,
    *,
    window_days: int = DEFAULT_DOMAIN_IP_WINDOW_DAYS,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> int:
    """
    Count distinct IPs that hosted the domain within the requested window.

    Fallback:
      - if VT passive DNS returns no IPs in the window, use current A/AAAA
        records from `last_dns_records` so domains with present-day DNS data do
        not collapse to zero too aggressively.
    """
    records = client.get_domain_resolution_records(domain, window_days=window_days, max_pages=max_pages)
    distinct_ips = {record["ip_address"] for record in records if record["ip_address"]}
    if distinct_ips:
        return len(distinct_ips)

    domain_data = client.get_domain_object(domain)
    return len(extract_current_hosting_ips_from_domain_object(domain_data))


def count_domain_nameservers(domain: str, client: VirusTotalClient) -> int:
    """
    Count distinct nameservers for the domain.

    Fallback order:
      1. last_dns_records NS records
      2. RDAP nameservers
      3. WHOIS "Name Server" lines
    """
    domain_data = client.get_domain_object(domain)
    return len(extract_nameservers_from_domain_object(domain_data))


def domain_is_ns_hostname(domain: str, client: VirusTotalClient) -> int:
    """
    Return 1 if the domain itself appears as a nameserver hostname.

    Uses the same fallback chain as `count_domain_nameservers()`.
    """
    target = normalize_domain(domain)
    domain_data = client.get_domain_object(domain)
    return 1 if target in extract_nameservers_from_domain_object(domain_data) else 0


def domain_is_soa_mname(domain: str, client: VirusTotalClient) -> int:
    """
    Return 1 if the domain itself appears as the SOA MNAME/value in last_dns_records.
    """
    target = normalize_domain(domain)
    attrs = client.get_domain_object(domain).get("attributes", {})
    for record in attrs.get("last_dns_records", []):
        if record.get("type") == "SOA" and normalize_domain(record.get("value", "")) == target:
            return 1
    return 0


def domain_registration_duration_days(
    domain: str,
    client: VirusTotalClient,
    *,
    now: Optional[datetime] = None,
) -> float:
    """
    Compute now - registration date using VT domain metadata.

    Fallback order:
      1. creation_date
      2. RDAP registration event
      3. WHOIS Creation Date lines
    """
    domain_data = client.get_domain_object(domain)
    creation_dt = extract_creation_datetime_from_domain_object(domain_data)
    return days_since(creation_dt, now=now)


def count_ip_resolution_records(
    ip: str,
    client: VirusTotalClient,
    *,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> int:
    """Count all VT resolution records observed for the IP."""
    records = client.get_ip_resolution_records(ip, window_days=None, max_pages=max_pages)
    return len(records)


def ip_first_seen_in_vt(
    ip: str,
    client: VirusTotalClient,
    *,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> Optional[datetime]:
    """
    Approximate the IP's first-seen time in VT from the oldest accessible
    reverse-resolution record.
    """
    records = client.get_ip_resolution_records(ip, window_days=None, max_pages=max_pages)
    dates = [vt_timestamp_to_datetime(record["date"]) for record in records]
    dates = [dt for dt in dates if dt is not None]
    return min(dates) if dates else None


def ip_duration_days(
    ip: str,
    client: VirusTotalClient,
    *,
    now: Optional[datetime] = None,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> float:
    """Compute now - first_seen_of_ip_in_vt_dataset, in days."""
    first_seen = ip_first_seen_in_vt(ip, client, max_pages=max_pages)
    return days_since(first_seen, now=now)


def count_ip_hosted_apexes(
    ip: str,
    client: VirusTotalClient,
    *,
    window_days: int = DEFAULT_IP_APEX_WINDOW_DAYS,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> int:
    """
    Count distinct apexes hosted by the IP within the requested window.

    This intentionally does not perform any live-domain check.
    """
    records = client.get_ip_resolution_records(ip, window_days=window_days, max_pages=max_pages)
    return len({
        extract_apex(record["host_name"])
        for record in records
        if record["host_name"]
    })


def calculate_domain_hosting_features(
    domain: str,
    client: VirusTotalClient,
    *,
    now: Optional[datetime] = None,
    domain_ip_window_days: int = DEFAULT_DOMAIN_IP_WINDOW_DAYS,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> dict[str, float]:
    """
    Calculate hosting-related features for a domain/FQDN node.

    Returned keys match the MANTIS sample naming convention.
    """
    features = zero_hosting_features()
    features["feat_query_count"] = float(count_domain_resolution_records(domain, client, max_pages=max_pages))
    features["feat_ip_count"] = float(
        count_domain_distinct_ips(
            domain,
            client,
            window_days=domain_ip_window_days,
            max_pages=max_pages,
        )
    )
    features["feat_ns_count"] = float(count_domain_nameservers(domain, client))
    features["feat_isns_domain"] = float(domain_is_ns_hostname(domain, client))
    features["feat_issoa_domain"] = float(domain_is_soa_mname(domain, client))
    features["feat_duration"] = float(domain_registration_duration_days(domain, client, now=now))
    return features


def calculate_ip_hosting_features(
    ip: str,
    client: VirusTotalClient,
    *,
    now: Optional[datetime] = None,
    apex_window_days: int = DEFAULT_IP_APEX_WINDOW_DAYS,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> dict[str, float]:
    """
    Calculate hosting-related features for an IP node.

    Returned keys match the MANTIS sample naming convention.
    """
    features = zero_hosting_features()
    features["feat_ip_duration"] = float(ip_duration_days(ip, client, now=now, max_pages=max_pages))
    features["feat_ip_query"] = float(count_ip_resolution_records(ip, client, max_pages=max_pages))
    features["feat_ip_apexcount"] = float(
        count_ip_hosted_apexes(
            ip,
            client,
            window_days=apex_window_days,
            max_pages=max_pages,
        )
    )
    return features


def calculate_subnet_hosting_features(subnet: str) -> dict[str, float]:
    """
    Placeholder for subnet-node hosting features.

    The provided MANTIS sample only showed zero-filled hosting columns for the
    subnet row, so this currently returns zeros.
    """
    _ = subnet
    return zero_hosting_features()


def calculate_asn_hosting_features(asn: str) -> dict[str, float]:
    """
    Placeholder for ASN-node hosting features.

    No ASN sample row was provided yet, so this currently returns zeros.
    """
    _ = asn
    return zero_hosting_features()


def calculate_node_hosting_features(
    node: str,
    node_type: str,
    client: VirusTotalClient,
    *,
    now: Optional[datetime] = None,
    domain_ip_window_days: int = DEFAULT_DOMAIN_IP_WINDOW_DAYS,
    apex_window_days: int = DEFAULT_IP_APEX_WINDOW_DAYS,
    max_pages: Optional[int] = DEFAULT_RESOLUTION_MAX_PAGES,
) -> dict[str, float]:
    """
    Dispatch hosting-feature extraction by node type.
    """
    normalized_type = str(node_type).strip().lower()

    if normalized_type in {"fqdn", "apex"}:
        return calculate_domain_hosting_features(
            node,
            client,
            now=now,
            domain_ip_window_days=domain_ip_window_days,
            max_pages=max_pages,
        )

    if normalized_type == "ip":
        return calculate_ip_hosting_features(
            node,
            client,
            now=now,
            apex_window_days=apex_window_days,
            max_pages=max_pages,
        )

    if normalized_type == "subnet":
        return calculate_subnet_hosting_features(node)

    if normalized_type == "asn":
        return calculate_asn_hosting_features(node)

    return zero_hosting_features()


__all__ = [
    "DEFAULT_DOMAIN_IP_WINDOW_DAYS",
    "DEFAULT_IP_APEX_WINDOW_DAYS",
    "DEFAULT_RESOLUTION_MAX_PAGES",
    "HOSTING_FEATURE_COLUMNS",
    "VirusTotalAuthError",
    "VirusTotalClient",
    "VirusTotalError",
    "VirusTotalForbiddenError",
    "VirusTotalQuotaError",
    "calculate_asn_hosting_features",
    "calculate_domain_hosting_features",
    "calculate_ip_hosting_features",
    "calculate_node_hosting_features",
    "calculate_subnet_hosting_features",
    "days_since",
    "extract_apex",
    "extract_creation_datetime_from_domain_object",
    "zero_hosting_features",
]
