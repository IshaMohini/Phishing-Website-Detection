"""
Feature Extraction module for Phishing Website Detection.
Extracts lexical, domain, structural, and typosquatting security features.
"""
import re
import math
import urllib.parse
from collections import Counter
import requests
from bs4 import BeautifulSoup
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

FEATURE_NAMES = [
    "url_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "has_at_symbol",
    "has_https",
    "domain_length",
    "is_ip_address",
    "num_subdomains",
    "has_redirection",
    "has_submit_in_html",
    "num_hyphens_domain",
    "has_suspicious_keyword",
    "has_suspicious_tld",
    "is_shortened",
    "digit_ratio",
    "domain_entropy",
    "has_punycode",
    "is_typosquat",
]

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification", "account", "update", "banking",
    "secure", "security", "password", "credential", "wallet", "confirm", "confirmation",
    "authenticate", "authentication", "billing", "suspended", "restore", "unlock",
    "kyc", "claim", "bonus", "free", "support", "service", "ebayisapi", "webscr"
]

SUSPICIOUS_TLDS = {
    "xyz", "top", "buzz", "fit", "work", "click", "link", "rest", "club",
    "surf", "monster", "site", "online", "info", "tk", "ml", "ga", "cf",
    "gq", "cc", "icu", "cam", "vip", "live", "space"
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "cutt.ly",
    "bit.do", "adf.ly", "goo.gl", "rebrand.ly"
}

# Known trusted authority domains (Whitelisted)
TRUSTED_AUTHORITY_DOMAINS = {
    "google.com", "youtube.com", "facebook.com", "instagram.com", "twitter.com",
    "x.com", "linkedin.com", "microsoft.com", "apple.com", "github.com",
    "gitlab.com", "wikipedia.org", "amazon.com", "amazon.in", "amazon.co.uk",
    "netflix.com", "reddit.com", "stackoverflow.com", "yahoo.com", "bing.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "paypal.com",
    "stripe.com", "cloudflare.com", "adobe.com", "spotify.com", "zoom.us",
    "irs.gov", "cdc.gov", "nasa.gov", "harvard.edu", "mit.edu", "stanford.edu"
}

# Target brands frequently targeted by typosquatting and combosquatting
TARGET_BRANDS = [
    "google", "paypal", "microsoft", "apple", "amazon", "netflix",
    "facebook", "instagram", "twitter", "linkedin", "github", "gitlab",
    "chase", "wellsfargo", "bankofamerica", "citi", "yahoo", "bing",
    "wikipedia", "walmart", "ebay", "dropbox", "spotify", "adobe",
    "telegram", "whatsapp", "binance", "coinbase", "steam", "reddit",
    "tiktok", "cloudflare", "stripe"
]

# Common visual homoglyphs
HOMOGLYPHS = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s", "8": "b", "v": "u"
}


def damerau_levenshtein(s1, s2):
    """Calculates Damerau-Levenshtein distance including transpositions."""
    d = {}
    len1, len2 = len(s1), len(s2)
    for i in range(-1, len1 + 1):
        d[(i, -1)] = i + 1
    for j in range(-1, len2 + 1):
        d[(-1, j)] = j + 1

    for i in range(len1):
        for j in range(len2):
            cost = 0 if s1[i] == s2[j] else 1
            d[(i, j)] = min(
                d[(i - 1, j)] + 1,
                d[(i, j - 1)] + 1,
                d[(i - 1, j - 1)] + cost
            )
            if i > 0 and j > 0 and s1[i] == s2[j - 1] and s1[i - 1] == s2[j]:
                d[(i, j)] = min(d[(i, j)], d[(i - 2, j - 2)] + cost)

    return d[(len1 - 1, len2 - 1)]


def normalize_homoglyphs(text):
    """Replaces common visual homoglyphs with standard ASCII letters."""
    return "".join(HOMOGLYPHS.get(c, c) for c in text.lower())


def calculate_entropy(text):
    """Calculates Shannon entropy to detect randomness / DGA domain generation."""
    if not text:
        return 0.0
    counter = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counter.values())


def is_trusted_domain(hostname):
    """Checks if hostname strictly belongs to a verified trusted authority domain."""
    hostname = hostname.lower().strip()
    for trusted in TRUSTED_AUTHORITY_DOMAINS:
        if hostname == trusted or hostname.endswith("." + trusted):
            return True
    return False


def detect_typosquatting(hostname):
    """
    Detects if a domain is an impersonation, typosquat, or deceptive variation
    of a high-profile brand (e.g. 'goofle' vs 'google', 'paypa1' vs 'paypal').
    """
    hostname = hostname.lower().strip()
    if is_trusted_domain(hostname):
        return {"is_typosquat": False, "reason": None}

    domain_parts = hostname.split(".")
    # Second-level domain or parts
    tokens = re.split(r"[\.\-_]", hostname)
    tokens = [t for t in tokens if len(t) >= 3 and t not in ["com", "net", "org", "co", "io", "edu", "gov"]]

    deceptive_prefix = None
    if hostname.startswith("ww.") or hostname.startswith("wvw.") or hostname.startswith("wwww.") or hostname.startswith("ww1."):
        deceptive_prefix = "Deceptive prefix detected ('ww.' mimicking 'www.')."

    for token in tokens:
        norm_token = normalize_homoglyphs(token)
        for brand in TARGET_BRANDS:
            # 1. Exact brand keyword contained in an unauthorized domain (combosquatting)
            if brand in token or brand in norm_token:
                reason = f"Brand impersonation: Domain contains '{brand}' but is not an official {brand.capitalize()} website."
                if deceptive_prefix:
                    reason += f" {deceptive_prefix}"
                return {"is_typosquat": True, "reason": reason}

            # 2. Typosquatting / Edit distance
            dist = damerau_levenshtein(token, brand)
            norm_dist = damerau_levenshtein(norm_token, brand)
            min_dist = min(dist, norm_dist)

            # Thresholds: distance 1 for length >= 5, distance 2 for length >= 6
            is_close = False
            if len(brand) == 5 and min_dist == 1 and abs(len(token) - len(brand)) <= 1:
                is_close = True
            elif len(brand) >= 6 and min_dist <= 2 and abs(len(token) - len(brand)) <= 1:
                is_close = True

            if is_close:
                reason = f"Typosquatting detected: '{token}' appears to imitate the legitimate brand '{brand}'."
                if deceptive_prefix:
                    reason += f" {deceptive_prefix}"
                return {"is_typosquat": True, "reason": reason}

    if deceptive_prefix:
        return {"is_typosquat": True, "reason": deceptive_prefix}

    return {"is_typosquat": False, "reason": None}


def extract_features(url, check_live=False):
    """Extracts numerical feature vector from a URL."""
    url = url.strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url

    parsed_url = urllib.parse.urlparse(url)
    hostname = parsed_url.netloc.lower().split(":")[0]
    path = parsed_url.path.lower()
    query = parsed_url.query.lower()
    full_url_lower = url.lower()

    features = {}

    features["url_length"] = len(url)
    features["num_dots"] = url.count(".")
    features["num_hyphens"] = url.count("-")
    num_digits = sum(c.isdigit() for c in url)
    features["num_digits"] = num_digits
    features["has_at_symbol"] = 1 if "@" in url else 0
    features["has_https"] = 1 if parsed_url.scheme == "https" else 0
    features["domain_length"] = len(hostname)

    ip_pattern = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
    features["is_ip_address"] = 1 if ip_pattern.match(hostname) else 0

    domain_parts = hostname.split(".")
    if len(domain_parts) > 2:
        features["num_subdomains"] = len(domain_parts) - 2
    else:
        features["num_subdomains"] = 0

    has_redirect = 1 if ("//" in parsed_url.path or "http://" in path or "https://" in path or "url=" in query) else 0
    features["has_redirection"] = has_redirect

    features["has_submit_in_html"] = 1 if any(k in (path + "?" + query) for k in ["login", "signin", "submit", "auth", "verify", "password", "cmd=_"]) else 0
    features["num_hyphens_domain"] = hostname.count("-")
    features["has_suspicious_keyword"] = 1 if any(keyword in full_url_lower for keyword in SUSPICIOUS_KEYWORDS) else 0

    tld = domain_parts[-1] if domain_parts else ""
    features["has_suspicious_tld"] = 1 if tld in SUSPICIOUS_TLDS else 0
    features["is_shortened"] = 1 if hostname in SHORTENER_DOMAINS else 0
    features["digit_ratio"] = round(num_digits / max(len(url), 1), 4)
    features["domain_entropy"] = round(calculate_entropy(hostname), 4)
    features["has_punycode"] = 1 if "xn--" in hostname else 0

    typosquat_check = detect_typosquatting(hostname)
    features["is_typosquat"] = 1 if typosquat_check["is_typosquat"] else 0

    # Optional Live Webpage Inspection
    if check_live:
        try:
            response = requests.get(
                url,
                timeout=2.0,
                allow_redirects=True,
                verify=False,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
            )
            if len(response.history) > 0:
                features["has_redirection"] = 1

            soup = BeautifulSoup(response.text, "html.parser")
            if soup.find("form") or soup.find("input", {"type": "password"}) or soup.find("input", {"type": "submit"}):
                features["has_submit_in_html"] = 1
        except Exception:
            pass

    return {name: features[name] for name in FEATURE_NAMES}


def analyze_url_details(url):
    """Provides detailed risk and safety diagnostics for a given URL."""
    if not url.startswith("http://") and not url.startswith("https://"):
        norm_url = "http://" + url
    else:
        norm_url = url

    parsed = urllib.parse.urlparse(norm_url)
    hostname = parsed.netloc.lower().split(":")[0]
    features = extract_features(url, check_live=False)

    risk_factors = []
    safety_indicators = []

    is_whitelisted = is_trusted_domain(hostname)
    typosquat_info = detect_typosquatting(hostname)

    if typosquat_info["is_typosquat"]:
        risk_factors.append(typosquat_info["reason"])
    if features["is_ip_address"] == 1:
        risk_factors.append("Host is an IP address instead of a standard domain name.")
    if features["has_at_symbol"] == 1:
        risk_factors.append("URL contains '@' symbol (often used to obscure the true target host).")
    if features["has_redirection"] == 1:
        risk_factors.append("URL contains abnormal path redirection or double slashes ('//').")
    if features["num_subdomains"] >= 2:
        risk_factors.append(f"Excessive subdomains detected ({features['num_subdomains']} levels).")
    if features["has_suspicious_tld"] == 1:
        tld = hostname.split(".")[-1]
        risk_factors.append(f"Domain uses high-risk TLD (.{tld}) heavily abused in phishing.")
    if features["num_hyphens_domain"] >= 2:
        risk_factors.append(f"Domain contains {features['num_hyphens_domain']} hyphens (common brand impersonation tactic).")
    if features["has_suspicious_keyword"] == 1:
        risk_factors.append("Contains sensitive action keywords (login, verify, account, secure, etc.).")
    if features["is_shortened"] == 1:
        risk_factors.append("URL uses a shortening service to hide the final destination.")
    if features["has_punycode"] == 1:
        risk_factors.append("Punycode (xn--) detected; possible IDN homograph impersonation.")
    if features["has_https"] == 0:
        risk_factors.append("No HTTPS encryption (unsecured HTTP connection).")

    # Safety indicators
    if is_whitelisted:
        safety_indicators.append("Verified trusted authority domain.")
    if features["has_https"] == 1:
        safety_indicators.append("Connection uses HTTPS encryption.")
    if not typosquat_info["is_typosquat"] and features["is_ip_address"] == 0 and features["has_at_symbol"] == 0:
        safety_indicators.append("Standard domain syntax without obfuscation.")
    if features["num_subdomains"] <= 1:
        safety_indicators.append("Normal subdomain structure.")
    if features["domain_entropy"] < 4.0:
        safety_indicators.append("Normal domain name character entropy.")

    return {
        "features": features,
        "hostname": hostname,
        "is_whitelisted": is_whitelisted,
        "typosquat_info": typosquat_info,
        "risk_factors": risk_factors,
        "safety_indicators": safety_indicators
    }