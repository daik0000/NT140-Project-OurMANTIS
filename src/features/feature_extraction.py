"""
Feature Extraction Module for Phishing Website Detection
=========================================================
Implements all 15 features (F1-F15) as described in:

    "An effective detection approach for phishing websites using URL and HTML features"
    Aljofey et al., Scientific Reports, 2022
    DOI: 10.1038/s41598-022-10841-5

Features:
    F1  - URL character sequence features (200-dim vector)
    F2  - Textual content TF-IDF char-level features (D-dim vector)
    F3  - Script files ratio
    F4  - CSS files ratio
    F5  - Image files ratio
    F6  - Anchor files ratio
    F7  - Null/empty hyperlinks ratio
    F8  - Anchor tags without href ratio
    F9  - Total hyperlinks count
    F10 - Internal hyperlinks ratio
    F11 - External hyperlinks ratio
    F12 - External/Internal hyperlinks ratio
    F13 - Error in hyperlinks ratio
    F14 - Suspicious form action ratio
    F15 - Login form presence (binary)
"""

import re
import warnings
from typing import Dict, List, Optional, Tuple, Any
from urllib.parse import urlparse

import numpy as np
from bs4 import BeautifulSoup

from .utils import (
    extract_domain,
    is_valid_url,
    is_empty_link,
    is_external_link,
    is_internal_link,
    clean_text_for_nlp,
)

warnings.filterwarnings("ignore")


# =============================================================================
# F1: URL Character Sequence Features
# =============================================================================

class URLCharSequenceExtractor:
    """
    F1 — URL Character Sequence Features (200-dimensional vector)

    Extracts character-level sequence features from URLs.
    Each character is mapped to an integer index, then the sequence
    is padded/truncated to a fixed length of 200.

    Pure Python implementation (no keras/tensorflow needed).

    Why: Phishers imitate URLs by changing unnoticeable characters,
    e.g., 'www.icbc.com' → 'www.1cbc.com'. Character-level processing
    captures these subtle differences.
    """

    def __init__(self, max_len: int = 200):
        """
        Args:
            max_len: Fixed length for URL sequences. Default 200 as in paper.
                     URLs longer than this are truncated; shorter ones are padded with 0.
        """
        self.max_len = max_len
        self.char_to_idx = {}  # character → integer mapping
        self._is_fitted = False

    def fit(self, urls: List[str]):
        """
        Build the character vocabulary from a corpus of URLs.

        Args:
            urls: List of URL strings to build vocabulary from.
        """
        # Count character frequencies
        char_freq = {}
        for url in urls:
            for ch in url.lower():
                char_freq[ch] = char_freq.get(ch, 0) + 1

        # Sort by frequency (most common first), like Keras Tokenizer
        sorted_chars = sorted(char_freq.keys(), key=lambda c: char_freq[c], reverse=True)

        # Index 0 = padding, Index 1 = UNK (unknown)
        self.char_to_idx = {"<PAD>": 0, "<UNK>": 1}
        for i, ch in enumerate(sorted_chars, start=2):
            self.char_to_idx[ch] = i

        self._is_fitted = True
        print(f"[F1] URL tokenizer fitted. Vocabulary size: {len(self.char_to_idx)}")

    def transform(self, urls: List[str]) -> np.ndarray:
        """
        Transform URLs into padded character sequences.

        Args:
            urls: List of URL strings to transform.

        Returns:
            np.ndarray of shape (len(urls), max_len) — padded sequences.
        """
        if not self._is_fitted:
            raise RuntimeError("URLCharSequenceExtractor must be fitted before transform. Call fit() first.")

        unk_idx = self.char_to_idx["<UNK>"]
        result = np.zeros((len(urls), self.max_len), dtype=np.int32)

        for i, url in enumerate(urls):
            chars = url.lower()
            seq_len = min(len(chars), self.max_len)
            for j in range(seq_len):
                result[i, j] = self.char_to_idx.get(chars[j], unk_idx)

        return result

    def fit_transform(self, urls: List[str]) -> np.ndarray:
        """Fit the tokenizer and transform URLs in one step."""
        self.fit(urls)
        return self.transform(urls)


# =============================================================================
# F2: Textual Content-Based Features (TF-IDF Character Level)
# =============================================================================

class TextualContentExtractor:
    """
    F2 — Textual Content TF-IDF Character-Level Features

    Extracts TF-IDF features at the character level from:
    - Plaintext content of the webpage
    - Noisy data (attribute values from div, h1, h2, body, form tags)

    The text is cleaned by removing JavaScript, CSS, punctuation, and
    numbers, then processed with NLP tools (tokenization, lemmatization,
    stemming) before TF-IDF vectorization.

    Why: Phishers mimic textual content but may override some texts
    (title, copyright, metadata). Character-level TF-IDF captures
    subtle differences that word-level misses.
    """

    def __init__(self, max_features: int = 25000):
        """
        Args:
            max_features: Maximum number of features for TF-IDF. Default 25000 as in paper.
        """
        self.max_features = max_features
        self.vectorizer = None
        self._is_fitted = False

        # Try importing NLTK components (optional, used for text preprocessing)
        try:
            import nltk
            nltk.download("punkt", quiet=True)
            nltk.download("punkt_tab", quiet=True)
            nltk.download("wordnet", quiet=True)
            nltk.download("stopwords", quiet=True)
            self._nltk_available = True
        except ImportError:
            self._nltk_available = False
            print("[F2] Warning: NLTK not available. Text preprocessing will be simplified.")

    @staticmethod
    def extract_text_from_html(html: str) -> str:
        """
        Extract plaintext + noisy data from HTML source code.

        Noisy data = attribute values from div, h1, h2, body, form tags.
        This is important because phishers keep tag attributes the same
        to preserve visual similarity.

        Args:
            html: Raw HTML source code string.

        Returns:
            Combined text string (plaintext + noisy data).
        """
        if not html:
            return ""

        soup = BeautifulSoup(html, "lxml")

        # Remove script and style elements entirely
        for element in soup(["script", "style"]):
            element.decompose()

        # 1. Extract plaintext
        plaintext = soup.get_text(separator=" ", strip=True)

        # 2. Extract noisy data — attribute values from specific tags
        noisy_tags = ["div", "h1", "h2", "body", "form"]
        noisy_parts = []
        for tag_name in noisy_tags:
            for tag in soup.find_all(tag_name):
                # Collect all attribute values
                for attr_name, attr_value in tag.attrs.items():
                    if isinstance(attr_value, list):
                        noisy_parts.extend(attr_value)
                    elif isinstance(attr_value, str):
                        noisy_parts.append(attr_value)

        noisy_text = " ".join(noisy_parts)

        # Combine plaintext + noisy data
        combined = f"{plaintext} {noisy_text}"
        return combined

    def _preprocess_text(self, text: str) -> str:
        """
        Apply NLP preprocessing to clean text.
        Steps: clean → tokenize → lemmatize → stem → rejoin.
        """
        # Basic cleaning (remove JS, CSS, numbers, punctuation)
        text = clean_text_for_nlp(text)

        if not text:
            return ""

        if self._nltk_available:
            from nltk.tokenize import word_tokenize
            from nltk.stem import WordNetLemmatizer, PorterStemmer
            from nltk.corpus import stopwords

            try:
                stop_words = set(stopwords.words("english"))
                lemmatizer = WordNetLemmatizer()
                stemmer = PorterStemmer()

                tokens = word_tokenize(text)
                # Remove stopwords, lemmatize, then stem
                processed = []
                for token in tokens:
                    if token not in stop_words and len(token) > 1:
                        lemma = lemmatizer.lemmatize(token)
                        stemmed = stemmer.stem(lemma)
                        processed.append(stemmed)

                return " ".join(processed)
            except Exception:
                return text
        else:
            return text

    def fit(self, html_list: List[str]):
        """
        Fit the TF-IDF vectorizer on a corpus of HTML documents.

        Args:
            html_list: List of raw HTML strings.
        """
        from sklearn.feature_extraction.text import TfidfVectorizer

        # Extract and preprocess text from all HTMLs
        corpus = []
        for html in html_list:
            raw_text = self.extract_text_from_html(html)
            processed = self._preprocess_text(raw_text)
            corpus.append(processed)

        # TF-IDF at CHARACTER level with n-grams (as specified in the paper)
        # Paper's dictionary size D ≈ 20,332 → requires char n-grams, not single chars
        # ngram_range=(1,3) produces uni/bi/trigrams: 'a', 'ab', 'abc', etc.
        self.vectorizer = TfidfVectorizer(
            analyzer="char",
            ngram_range=(1, 3),
            max_features=self.max_features,
            lowercase=True,
            sublinear_tf=True,   # Apply sublinear TF scaling (1 + log(tf))
        )
        self.vectorizer.fit(corpus)
        self._is_fitted = True

        actual_features = len(self.vectorizer.vocabulary_)
        print(f"[F2] TF-IDF vectorizer fitted. Dictionary size: {actual_features}")

    def transform(self, html_list: List[str]) -> np.ndarray:
        """
        Transform HTML documents into TF-IDF character-level feature vectors.

        Args:
            html_list: List of raw HTML strings.

        Returns:
            np.ndarray of shape (len(html_list), D) — TF-IDF feature matrix.
        """
        if not self._is_fitted:
            raise RuntimeError("TextualContentExtractor must be fitted before transform. Call fit() first.")

        corpus = []
        for html in html_list:
            raw_text = self.extract_text_from_html(html)
            processed = self._preprocess_text(raw_text)
            corpus.append(processed)

        tfidf_matrix = self.vectorizer.transform(corpus)
        return tfidf_matrix.toarray()

    def fit_transform(self, html_list: List[str]) -> np.ndarray:
        """Fit and transform in one step."""
        self.fit(html_list)
        return self.transform(html_list)


# =============================================================================
# F3–F15: Hyperlink & Login Form Features
# =============================================================================

class HyperlinkFeatureExtractor:
    """
    F3–F15 — Hyperlink and Login Form Features (13-dimensional vector)

    Extracts structural features from HTML hyperlinks and login forms.
    These features capture the relationship between the content and URL
    of a webpage.

    Features:
        F3  - Script files ratio:           script[src] / total_links
        F4  - CSS files ratio:              link[href] / total_links
        F5  - Image files ratio:            img[src] / total_links
        F6  - Anchor files ratio:           a[href] / total_links
        F7  - Null hyperlinks ratio:        null_links / total_links
        F8  - Anchor without href ratio:    a_no_href / total_links
        F9  - Total hyperlinks count:       count of all hyperlink tags
        F10 - Internal hyperlinks ratio:    internal / total_links
        F11 - External hyperlinks ratio:    external / total_links
        F12 - External/Internal ratio:      external / internal
        F13 - Error hyperlinks ratio:       invalid_links / total_links
        F14 - Total forms count:            count of all <form> tags (NEW)
        F15 - Suspicious form action ratio: suspicious_forms / total_forms (adapted)
    """

    def __init__(self):
        pass

    def extract(self, html: str, url: str) -> Dict[str, float]:
        """
        Extract all 13 hyperlink and login form features from a single webpage.

        Args:
            html: Raw HTML source code string.
            url:  The URL of the webpage (used to determine internal/external links).

        Returns:
            Dictionary with keys 'F3' through 'F15' and their computed values.
        """
        if not html:
            return self._empty_features()

        soup = BeautifulSoup(html, "lxml")
        page_domain = extract_domain(url)

        # ── Collect all hyperlink elements ──────────────────────────────
        # Script tags with src
        script_tags = soup.find_all("script", src=True)
        # Link tags with href (CSS files)
        link_tags = soup.find_all("link", href=True)
        # Img tags with src
        img_tags = soup.find_all("img", src=True)
        # Anchor tags with href
        a_tags_with_href = soup.find_all("a", href=True)
        # Anchor tags WITHOUT href attribute
        all_a_tags = soup.find_all("a")
        a_tags_without_href = [a for a in all_a_tags if not a.get("href")]

        # ── Collect all hyperlink URLs ──────────────────────────────────
        all_links = []

        for tag in script_tags:
            all_links.append(("script", tag.get("src", "")))

        for tag in link_tags:
            all_links.append(("link", tag.get("href", "")))

        for tag in img_tags:
            all_links.append(("img", tag.get("src", "")))

        for tag in a_tags_with_href:
            all_links.append(("a", tag.get("href", "")))

        # Also include frame/iframe tags for internal/external detection
        for tag in soup.find_all(["frame", "iframe"], src=True):
            all_links.append(("frame", tag.get("src", "")))

        # Also include form action for internal/external detection
        for tag in soup.find_all("form", action=True):
            all_links.append(("form", tag.get("action", "")))

        # ── Calculate counts ────────────────────────────────────────────
        total_links = len(all_links)
        n_script = len(script_tags)
        n_css = len(link_tags)
        n_img = len(img_tags)
        n_anchor = len(a_tags_with_href)
        n_anchor_no_href = len(a_tags_without_href)

        # Null/empty links
        n_null = sum(1 for _, href in all_links if is_empty_link(href))

        # Internal and external links
        n_internal = 0
        n_external = 0
        n_error = 0

        for _, href in all_links:
            if is_empty_link(href):
                continue  # Already counted as null
            if is_internal_link(href, page_domain):
                n_internal += 1
            elif is_external_link(href, page_domain):
                n_external += 1

            # Check if the link is a valid URL format
            if not is_empty_link(href) and not is_valid_url(href):
                n_error += 1

        # ── Login form features ─────────────────────────────────────────
        forms = soup.find_all("form")
        total_forms = len(forms)
        n_suspicious_forms = 0

        for form in forms:
            action = form.get("action", "")
            if not action or is_empty_link(action):
                # Empty action is suspicious
                n_suspicious_forms += 1
            elif is_external_link(action, page_domain):
                # External action URL is suspicious
                n_suspicious_forms += 1
            elif not is_valid_url(action) and not action.startswith("/"):
                # Invalid URL (and not a relative path) is suspicious
                n_suspicious_forms += 1

        # ── Compute feature values ──────────────────────────────────────
        features = {}

        # F3: Script files ratio
        features["F3"] = self._safe_divide(n_script, total_links)

        # F4: CSS files ratio
        features["F4"] = self._safe_divide(n_css, total_links)

        # F5: Image files ratio
        features["F5"] = self._safe_divide(n_img, total_links)

        # F6: Anchor files ratio
        features["F6"] = self._safe_divide(n_anchor, total_links)

        # F7: Null hyperlinks ratio
        features["F7"] = self._safe_divide(n_null, total_links)

        # F8: Anchor tags without href ratio
        features["F8"] = self._safe_divide(n_anchor_no_href, total_links)

        # F9: Total hyperlinks count (raw count, not a ratio)
        features["F9"] = float(total_links)

        # F10: Internal hyperlinks ratio
        features["F10"] = self._safe_divide(n_internal, total_links)

        # F11: External hyperlinks ratio
        features["F11"] = self._safe_divide(n_external, total_links)

        # F12: External / Internal ratio
        features["F12"] = self._safe_divide(n_external, n_internal)

        # F13: Error hyperlinks ratio
        features["F13"] = self._safe_divide(n_error, total_links)

        # F14: Total forms count (Eq. 12 in paper — NEW proposed feature)
        features["F14"] = float(total_forms)

        # F15: Suspicious form action ratio (Eq. 14 in paper — adapted)
        #      = number of suspicious forms / total forms
        features["F15"] = self._safe_divide(n_suspicious_forms, total_forms)

        return features

    def extract_batch(self, html_list: List[str], url_list: List[str]) -> np.ndarray:
        """
        Extract hyperlink features for a batch of webpages.

        Args:
            html_list: List of raw HTML strings.
            url_list:  Corresponding list of URLs.

        Returns:
            np.ndarray of shape (len(html_list), 13) — features F3 to F15.
        """
        assert len(html_list) == len(url_list), "html_list and url_list must have same length"

        feature_names = [f"F{i}" for i in range(3, 16)]
        results = []

        for html, url in zip(html_list, url_list):
            features = self.extract(html, url)
            row = [features[f] for f in feature_names]
            results.append(row)

        return np.array(results, dtype=np.float32)

    @staticmethod
    def _safe_divide(numerator: float, denominator: float) -> float:
        """Safe division that returns 0 when denominator is 0."""
        if denominator == 0:
            return 0.0
        return numerator / denominator

    @staticmethod
    def _empty_features() -> Dict[str, float]:
        """Return all-zero features when HTML is empty."""
        return {f"F{i}": 0.0 for i in range(3, 16)}

    @staticmethod
    def get_feature_names() -> List[str]:
        """Return ordered list of feature names."""
        return [f"F{i}" for i in range(3, 16)]

    @staticmethod
    def get_feature_descriptions() -> Dict[str, str]:
        """Return human-readable description for each feature."""
        return {
            "F3":  "Script files ratio (script[src] / total_links)",
            "F4":  "CSS files ratio (link[href] / total_links)",
            "F5":  "Image files ratio (img[src] / total_links)",
            "F6":  "Anchor files ratio (a[href] / total_links)",
            "F7":  "Null/empty hyperlinks ratio",
            "F8":  "Anchor tags without href ratio",
            "F9":  "Total hyperlinks count",
            "F10": "Internal hyperlinks ratio",
            "F11": "External hyperlinks ratio",
            "F12": "External/Internal hyperlinks ratio",
            "F13": "Error in hyperlinks ratio",
            "F14": "Total forms count (Eq. 12)",
            "F15": "Suspicious form action ratio (Eq. 14)",
        }


# =============================================================================
# Combined Feature Extractor (F1 + F2 + F3–F15)
# =============================================================================

class PhishingFeatureExtractor:
    """
    Combined Feature Extractor — integrates all 15 features.

    Final feature vector:
        F_V = F_T ∪ F_U ∪ F_H
        F_V = ⟨t₁,...,t_D, c₁,...,c₂₀₀, f₃,...,f₁₅⟩

    Where:
        F_T = TF-IDF char-level features (D-dimensional, D ≈ 20,332)
        F_U = URL char sequence features (200-dimensional)
        F_H = Hyperlink features (13-dimensional: F3 to F15)
    """

    def __init__(
        self,
        url_max_len: int = 200,
        tfidf_max_features: int = 25000,
    ):
        """
        Args:
            url_max_len:        Fixed length for URL character sequences (F1).
            tfidf_max_features: Max features for TF-IDF vectorizer (F2).
        """
        self.url_extractor = URLCharSequenceExtractor(max_len=url_max_len)
        self.text_extractor = TextualContentExtractor(max_features=tfidf_max_features)
        self.hyperlink_extractor = HyperlinkFeatureExtractor()
        self._is_fitted = False

    def fit(self, urls: List[str], html_list: List[str]):
        """
        Fit the URL tokenizer (F1) and TF-IDF vectorizer (F2).
        F3–F15 do not require fitting.

        Args:
            urls:      List of URL strings.
            html_list: List of corresponding HTML source code strings.
        """
        print("=" * 60)
        print("Fitting PhishingFeatureExtractor...")
        print("=" * 60)

        # Fit F1: URL character sequence tokenizer
        self.url_extractor.fit(urls)

        # Fit F2: TF-IDF vectorizer on HTML text content
        self.text_extractor.fit(html_list)

        self._is_fitted = True
        print("Fitting complete.\n")

    def transform(self, urls: List[str], html_list: List[str]) -> np.ndarray:
        """
        Extract all features and combine into final feature vector.

        Args:
            urls:      List of URL strings.
            html_list: List of corresponding HTML source code strings.

        Returns:
            np.ndarray of shape (n_samples, D + 200 + 13) — combined features.
        """
        if not self._is_fitted:
            raise RuntimeError("PhishingFeatureExtractor must be fitted before transform.")

        assert len(urls) == len(html_list), "urls and html_list must have same length"

        n = len(urls)
        print(f"Extracting features for {n} webpages...")

        # F1: URL character sequence features (n, 200)
        print("  [F1] Extracting URL character sequences...")
        f1 = self.url_extractor.transform(urls)

        # F2: TF-IDF char-level features (n, D)
        print("  [F2] Extracting TF-IDF textual content features...")
        f2 = self.text_extractor.transform(html_list)

        # F3–F15: Hyperlink + login form features (n, 13)
        print("  [F3-F15] Extracting hyperlink and form features...")
        f3_15 = self.hyperlink_extractor.extract_batch(html_list, urls)

        # Combine: F_V = F_T ∪ F_U ∪ F_H
        # Order: TF-IDF (F2) | URL sequences (F1) | Hyperlinks (F3-F15)
        combined = np.hstack([f2, f1, f3_15])

        print(f"  Final feature vector shape: {combined.shape}")
        print(f"    - F2 (TF-IDF):     {f2.shape[1]} dims")
        print(f"    - F1 (URL chars):  {f1.shape[1]} dims")
        print(f"    - F3-F15 (Links):  {f3_15.shape[1]} dims")
        print(f"    - Total:           {combined.shape[1]} dims")

        return combined

    def fit_transform(self, urls: List[str], html_list: List[str]) -> np.ndarray:
        """Fit and transform in one step."""
        self.fit(urls, html_list)
        return self.transform(urls, html_list)

    def extract_hyperlink_features_only(
        self, html: str, url: str
    ) -> Dict[str, float]:
        """
        Extract only F3–F15 for a single webpage (no fitting required).
        Useful for quick inspection of individual pages.

        Args:
            html: Raw HTML source code.
            url:  URL of the webpage.

        Returns:
            Dict with feature names and values.
        """
        return self.hyperlink_extractor.extract(html, url)


# =============================================================================
# Standalone convenience function
# =============================================================================

def extract_hyperlink_features(html: str, url: str) -> Dict[str, float]:
    """
    Convenience function to extract F3–F15 from a single webpage.
    No fitting/training required.

    Args:
        html: Raw HTML source code string.
        url:  The URL of the webpage.

    Returns:
        Dictionary with keys 'F3' through 'F15'.
    
    Example:
        >>> features = extract_hyperlink_features(html_content, "https://example.com")
        >>> print(features)
        {'F3': 0.05, 'F4': 0.02, ..., 'F15': 1.0}
    """
    extractor = HyperlinkFeatureExtractor()
    return extractor.extract(html, url)
