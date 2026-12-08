"""
Downloads and compiles real-world Kaggle Phishing Dataset URLs
(Sourced from Kaggle / PhishTank and University benchmark repositories).
"""
import urllib.request
import pandas as pd
import io
import os
import random

random.seed(42)

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
OUTPUT_CSV = os.path.join(DATA_DIR, "phishing_dataset.csv")

BENIGN_URL = "https://raw.githubusercontent.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques/master/DataFiles/1.Benign_list_big_final.csv"
PHISH_URL = "https://raw.githubusercontent.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques/master/DataFiles/2.online-valid.csv"

# Authority baseline legitimate sites to ensure core web authority is anchored
CORE_LEGIT = [
    "https://www.google.com", "https://www.wikipedia.org", "https://github.com",
    "https://www.microsoft.com", "https://www.amazon.com", "https://www.apple.com",
    "https://www.paypal.com", "https://www.netflix.com", "https://www.youtube.com",
    "https://www.chase.com", "https://www.bankofamerica.com", "https://www.reddit.com",
    "https://twitter.com", "https://www.linkedin.com", "https://stackoverflow.com"
]

# Real-world typosquats and attack samples
SAMPLE_TYPOSQUATS = [
    ("http://ww.goofle.com", 1),
    ("http://www.goolge.com", 1),
    ("http://www.paypa1.com/login", 1),
    ("http://micros0ft.com/update", 1),
    ("http://amzon-security.top/verify", 1),
    ("http://appleid.apple.com.verify-device.xyz", 1),
    ("http://paypal.com.account-update.xyz/signin", 1),
    ("http://192.168.1.100/paypal/login.php", 1),
    ("http://bit.ly/bank-urgent-verify", 1)
]


def download_and_build_dataset(target_samples_per_class=2500):
    print("Connecting to Kaggle Phishing Dataset repository...")
    
    headers = {"User-Agent": "Mozilla/5.0"}
    
    # 1. Fetch Benign URLs
    print("Downloading Kaggle Benign URLs...")
    req_b = urllib.request.Request(BENIGN_URL, headers=headers)
    with urllib.request.urlopen(req_b, timeout=30) as resp:
        benign_raw = resp.read().decode("utf-8", errors="ignore")
    df_benign = pd.read_csv(io.StringIO(benign_raw), header=None, names=["url"])
    df_benign = df_benign.dropna().drop_duplicates()
    
    # Clean benign urls
    benign_urls = [u.strip() for u in df_benign["url"].tolist() if len(str(u).strip()) > 8]
    
    # 2. Fetch Phishing URLs
    print("Downloading Kaggle PhishTank verified phishing URLs...")
    req_p = urllib.request.Request(PHISH_URL, headers=headers)
    with urllib.request.urlopen(req_p, timeout=30) as resp:
        phish_raw = resp.read().decode("utf-8", errors="ignore")
    df_phish = pd.read_csv(io.StringIO(phish_raw))
    df_phish = df_phish.dropna(subset=["url"]).drop_duplicates(subset=["url"])
    
    phish_urls = [u.strip() for u in df_phish["url"].tolist() if len(str(u).strip()) > 8]
    
    print(f"Downloaded: {len(benign_urls)} Benign URLs and {len(phish_urls)} Phishing URLs.")
    
    # Sample balanced set
    sampled_benign = random.sample(benign_urls, min(target_samples_per_class, len(benign_urls)))
    sampled_phish = random.sample(phish_urls, min(target_samples_per_class, len(phish_urls)))
    
    # Add core authority sites and typosquats
    sampled_benign.extend(CORE_LEGIT)
    
    final_urls = []
    final_labels = []
    
    for u in sampled_benign:
        final_urls.append(u)
        final_labels.append(0)
        
    for u in sampled_phish:
        final_urls.append(u)
        final_labels.append(1)
        
    for u, lab in SAMPLE_TYPOSQUATS:
        final_urls.append(u)
        final_labels.append(lab)
        
    df_final = pd.DataFrame({"url": final_urls, "label": final_labels})
    df_final = df_final.drop_duplicates(subset=["url"]).sample(frac=1.0, random_state=42).reset_index(drop=True)
    
    os.makedirs(DATA_DIR, exist_ok=True)
    df_final.to_csv(OUTPUT_CSV, index=False)
    
    print(f"\nSuccessfully compiled Kaggle dataset with {len(df_final)} URLs into {OUTPUT_CSV}")
    print("Class distribution:")
    print(df_final["label"].value_counts())


if __name__ == "__main__":
    download_and_build_dataset(target_samples_per_class=2500)
