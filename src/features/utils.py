import re
from urllib.parse import urlparse, urljoin
import tldextract


def extract_domain(url: str) -> str:
    """Extract registered domain from URL, e.g. https://www.google.com/a -> google.com"""
    if not url:
        return ""

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    ext = tldextract.extract(url)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return ext.domain or ""


def is_valid_url(url: str) -> bool:
    """Check if URL has a valid scheme/netloc or is a relative path."""
    if not url:
        return False

    url = url.strip()

    if url.startswith(("/", "#", "mailto:", "tel:", "javascript:")):
        return True

    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def is_empty_link(href: str) -> bool:
    """Detect null/empty links."""
    if href is None:
        return True

    href = href.strip().lower()

    return (
        href == ""
        or href == "#"
        or href.startswith("#")
        or href.startswith("javascript:void")
        or href == "javascript:;"
        or href == "javascript:void(0)"
        or href == "javascript:void(0);"
    )


def is_external_link(href: str, page_domain: str) -> bool:
    """Check whether href points to another registered domain."""
    if not href or is_empty_link(href):
        return False

    href = href.strip()

    if href.startswith(("mailto:", "tel:", "javascript:", "#", "/")):
        return False

    parsed = urlparse(href)

    if not parsed.netloc:
        return False

    link_domain = extract_domain(href)
    return bool(link_domain and page_domain and link_domain != page_domain)


def is_internal_link(href: str, page_domain: str) -> bool:
    """Check whether href is relative or same registered domain."""
    if not href or is_empty_link(href):
        return False

    href = href.strip()

    if href.startswith(("/", "./", "../")):
        return True

    parsed = urlparse(href)

    if not parsed.netloc:
        return True

    link_domain = extract_domain(href)
    return bool(link_domain and page_domain and link_domain == page_domain)


def clean_text_for_nlp(text: str) -> str:
    """Basic text cleanup for TF-IDF preprocessing."""
    if not text:
        return ""

    text = text.lower()

    # Remove JS/CSS-like fragments roughly
    text = re.sub(r"\{.*?\}", " ", text)
    text = re.sub(r"<script.*?>.*?</script>", " ", text, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<style.*?>.*?</style>", " ", text, flags=re.DOTALL | re.IGNORECASE)

    # Keep letters/spaces only, same spirit as your extractor
    text = re.sub(r"[^a-z\s]", " ", text)

    # Normalize spaces
    text = re.sub(r"\s+", " ", text).strip()

    return text