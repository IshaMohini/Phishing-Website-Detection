"""
Dataset generator for Phishing Website Detection.
Generates a realistic, diverse dataset of legitimate and phishing URLs.
"""
import random
import pandas as pd
import os

# Set random seed for reproducibility
random.seed(42)

# Top legitimate domains across diverse sectors
LEGITIMATE_DOMAINS = [
    # Search & Portals
    "google.com", "bing.com", "yahoo.com", "duckduckgo.com", "baidu.com", "yandex.com",
    # Tech & Software
    "microsoft.com", "apple.com", "github.com", "gitlab.com", "stackoverflow.com",
    "adobe.com", "oracle.com", "ibm.com", "salesforce.com", "atlassian.com", "cloudflare.com",
    "docker.com", "python.org", "kernel.org", "mozilla.org", "w3.org", "apache.org",
    # Social & Media
    "youtube.com", "facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com",
    "reddit.com", "pinterest.com", "tumblr.com", "twitch.tv", "discord.com", "telegram.org",
    "whatsapp.com", "slack.com", "zoom.us", "spotify.com", "vimeo.com", "tiktok.com",
    # E-commerce & Retail
    "amazon.com", "amazon.in", "amazon.co.uk", "ebay.com", "walmart.com", "target.com",
    "bestbuy.com", "aliexpress.com", "shopify.com", "etsy.com", "homedepot.com", "ikea.com",
    # Finance & Banking (Real official domains)
    "paypal.com", "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com",
    "americanexpress.com", "capitalone.com", "fidelity.com", "schwab.com", "stripe.com",
    "mastercard.com", "visa.com", "hsbc.com", "barclays.co.uk", "intuit.com",
    # News & Reference
    "wikipedia.org", "nytimes.com", "bbc.com", "cnn.com", "theguardian.com",
    "reuters.com", "bloomberg.com", "forbes.com", "wsj.com", "nationalgeographic.com",
    # Education & Government
    "harvard.edu", "mit.edu", "stanford.edu", "ox.ac.uk", "cam.ac.uk", "berkeley.edu",
    "irs.gov", "cdc.gov", "nasa.gov", "nih.gov", "usa.gov", "gov.uk", "india.gov.in",
    # Streaming & Entertainment
    "netflix.com", "hulu.com", "disneyplus.com", "hbo.com", "primevideo.com", "steampowered.com",
    # Cloud & Infrastructure
    "aws.amazon.com", "azure.microsoft.com", "digitalocean.com", "heroku.com", "linode.com"
]

LEGIT_SUBDOMAINS = [
    "www", "mail", "docs", "support", "help", "blog", "developer", "api", "account",
    "app", "portal", "en", "login", "store", "community", "my", "auth"
]

LEGIT_PATHS = [
    "",
    "about",
    "contact",
    "faq",
    "terms",
    "privacy",
    "products/item/1029",
    "article/2024/05/overview",
    "documentation/api/v2",
    "download/release/latest",
    "category/technology/software",
    "search?q=machine+learning&category=all",
    "watch?v=dQw4w9WgXcQ",
    "wiki/Artificial_intelligence",
    "dashboard/overview",
    "settings/profile",
    "user/profile/activity",
    "explore/trending",
    "press-releases/latest-news",
    "services/cloud/pricing"
]

# Targeted brands that phishers imitate
TARGET_BRANDS = [
    "paypal", "chase", "bankofamerica", "wellsfargo", "netflix", "apple", "appleid",
    "microsoft", "office365", "google", "gmail", "amazon", "facebook", "instagram",
    "binance", "coinbase", "metamask", "steam", "dhl", "fedex", "usps", "ups",
    "ebay", "yahoo", "dropbox", "irs-tax-refund", "whatsapp", "telegram", "citi"
]

# Deceptive keywords phishers inject into domains/paths
PHISH_ACTION_KEYWORDS = [
    "login", "signin", "verify", "verification", "secure", "security", "account",
    "update", "confirm", "auth", "authorize", "recovery", "support", "wallet",
    "suspended", "billing", "alert", "notice", "claim", "reward", "urgent",
    "restore", "password-reset", "unlock", "kyc-verify", "refund-status"
]

# High-risk TLDs heavily abused by phishing campaigns
SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".buzz", ".fit", ".work", ".click", ".link", ".rest",
    ".club", ".surf", ".monster", ".site", ".online", ".info", ".tk", ".ml",
    ".ga", ".cf", ".gq", ".cc", ".icu", ".cam", ".vip", ".live", ".space"
]

# Free hosting and subdomain services abused by phishers
ABUSED_PLATFORMS = [
    "firebaseapp.com", "webflow.io", "glitch.me", "weebly.com", "wixsite.com",
    "000webhostapp.com", "blogspot.com", "pages.dev", "workers.dev"
]

# Known URL shorteners
SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "cutt.ly"
]


def generate_legitimate_url():
    """Generates a realistic legitimate URL."""
    domain = random.choice(LEGITIMATE_DOMAINS)
    protocol = "https://" if random.random() < 0.95 else "http://"
    
    # Optionally add subdomain
    if random.random() < 0.4 and not domain.startswith("aws.") and not domain.startswith("azure."):
        sub = random.choice(LEGIT_SUBDOMAINS)
        domain = f"{sub}.{domain}"
        
    path = random.choice(LEGIT_PATHS)
    
    if path:
        return f"{protocol}{domain}/{path}"
    else:
        return f"{protocol}{domain}"


def generate_phishing_url():
    """Generates a realistic phishing URL matching common cyber attack patterns."""
    pattern_type = random.choice([
        "brand_subdomain_spoof",
        "hyphenated_brand_domain",
        "ip_address_host",
        "shortener_spoof",
        "abused_free_platform",
        "punycode_homograph",
        "double_slash_redirect",
        "fake_security_portal",
        "excessive_subdomains"
    ])
    
    brand = random.choice(TARGET_BRANDS)
    action = random.choice(PHISH_ACTION_KEYWORDS)
    tld = random.choice(SUSPICIOUS_TLDS)
    protocol = "http://" if random.random() < 0.65 else "https://"
    
    if pattern_type == "brand_subdomain_spoof":
        # e.g., paypal.com.account-update.xyz/signin
        fake_root = f"{action}-{random.randint(10, 999)}{tld}"
        return f"{protocol}{brand}.com.{fake_root}/{action}.php"
        
    elif pattern_type == "hyphenated_brand_domain":
        # e.g., secure-chase-account-verify.top/login/
        rand_word = random.choice(["service", "auth", "portal", "system", "web", "online"])
        host = f"{brand}-{action}-{rand_word}{tld}"
        return f"{protocol}{host}/{action}"
        
    elif pattern_type == "ip_address_host":
        # e.g., http://192.168.1.45:8080/paypal/login.html
        ip = f"{random.randint(45, 215)}.{random.randint(10, 240)}.{random.randint(1, 250)}.{random.randint(1, 250)}"
        return f"http://{ip}/{brand}/{action}.php?session_id={random.randint(100000, 999999)}"
        
    elif pattern_type == "shortener_spoof":
        # e.g., http://bit.ly/3xUrgentVerify
        shortener = random.choice(SHORTENERS)
        slug = f"{brand}_{action}_{random.randint(100, 999)}"
        return f"http://{shortener}/{slug}"
        
    elif pattern_type == "abused_free_platform":
        # e.g., https://netflix-billing-update.firebaseapp.com/login
        platform = random.choice(ABUSED_PLATFORMS)
        sub = f"{brand}-{action}-{random.randint(1, 99)}"
        return f"https://{sub}.{platform}/{action}.html"
        
    elif pattern_type == "punycode_homograph":
        # e.g., http://xn--pypal-4ve.com/account/login
        punycodes = ["xn--pypal-4ve.com", "xn--app-9pa.com", "xn--microsft-p2a.com", "xn--amzn-4qa.org"]
        host = random.choice(punycodes)
        return f"{protocol}{host}/{brand}/{action}"
        
    elif pattern_type == "double_slash_redirect":
        # e.g., http://legit-looking.xyz//paypal.com/webscr?cmd=_login
        fake_host = f"service-{action}{tld}"
        return f"{protocol}{fake_host}//{brand}.com/webscr?cmd=_{action}-run&id={random.randint(1000, 9999)}"
        
    elif pattern_type == "fake_security_portal":
        # e.g., http://account-security-center-2024.online/netflix/update-card.php
        rand_id = random.randint(1000, 99999)
        host = f"security-center-{rand_id}{tld}"
        return f"{protocol}{host}/{brand}/{action}-card.php?user_token={random.randint(10000, 99999)}"
        
    else: # excessive_subdomains
        # e.g., http://login.verify.update.account.chase.com.security-alert.click
        fake_root = f"alert-check{tld}"
        return f"{protocol}login.{action}.{brand}.com.{fake_root}/auth"


def build_dataset(num_samples=3000):
    half = num_samples // 2
    
    urls = []
    labels = []
    
    seen = set()
    
    # Generate Legitimate URLs
    while len(urls) < half:
        url = generate_legitimate_url()
        if url not in seen:
            seen.add(url)
            urls.append(url)
            labels.append(0)
            
    # Generate Phishing URLs
    while len(urls) < num_samples:
        url = generate_phishing_url()
        if url not in seen:
            seen.add(url)
            urls.append(url)
            labels.append(1)
            
    df = pd.DataFrame({"url": urls, "label": labels})
    # Shuffle dataset
    df = df.sample(frac=1.0, random_state=42).reset_index(drop=True)
    return df


if __name__ == "__main__":
    out_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "phishing_dataset.csv")
    
    print("Generating balanced phishing detection dataset...")
    df = build_dataset(num_samples=3000)
    df.to_csv(out_path, index=False)
    print(f"Saved {len(df)} URLs to {out_path}")
    print("Class distribution:")
    print(df["label"].value_counts())
