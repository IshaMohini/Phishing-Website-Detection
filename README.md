# Phishing Website Detection using Machine Learning & Generative AI

## Overview
An end-to-end cyber security application combining Machine Learning classification with Generative AI (LLM) explainability to detect phishing websites and provide transparent, actionable security analysis in real time.

The system uses a trained Machine Learning model (XGBoost / Random Forest) trained on lexical, domain, and structural URL features to predict whether a website URL is **Legitimate** or **Phishing**. Following the classification, an integrated Generative AI module powered by the OpenAI API generates an interpretable, fact-grounded security breakdown explaining the model's verdict without overriding it.

---

## Key Features

1. **Machine Learning-Based Classification:**
   - Evaluates 19 extracted lexical, domain, structural, and typosquatting features.
   - Calculates real-time Risk Score (%) and Model Confidence (%).
   - Identifies specific security red flags (e.g. IP addresses, brand impersonation, high-risk TLDs, excessive subdomains, sensitive keywords) and safety indicators.

2. **Generative AI Security Explanation:**
   - Modular AI explainer module (`backend/ai_explainer.py`).
   - Powered by OpenAI API (Responses API with Chat Completions fallback).
   - Strict cyber security guardrails to prevent hallucination, prompt injection, or overriding the ML decision.
   - Provides plain-English explanations of model reasoning, suspicious indicators, security risks, and actionable precautions.
   - On-demand generation via a dedicated UI trigger button to avoid unnecessary API consumption.
   - Fault-tolerant architecture: the ML prediction remains 100% operational even if the API key is missing or the external API is unreachable.

3. **User Interfaces & Storage:**
   - Clean, interactive web interface built with **Streamlit**.
   - Terminal CLI scanner utility (`test_url.py`) supporting both ML checks and `--ai` explanations.
   - SQLite database logging every scan event, verdict, risk score, and timestamp.

---

## Architecture Pipeline

```text
 [ User Inputs URL ]
          │
          ▼
 [ Feature Extraction Pipeline ]  ──► (Extracts 19 lexical, domain & structural features)
          │
          ▼
 [ Machine Learning Model ]       ──► (XGBoost / Random Forest Inference)
          │
          ▼
 [ Output: Verdict & Risk Score ] ──► (Logged to SQLite Database)
          │
          ▼
 [ On-Demand AI Security Trigger ]
          │
          ▼
 [ backend/ai_explainer.py ]      ──► (Strict Prompt + Guardrails + OpenAI API)
          │
          ▼
 [ Structured Security Report ]
   ├─ Executive Security Summary
   ├─ Plain-English Model Reasoning
   ├─ Potential Warning Signs (based on observed features)
   ├─ Identified Security Risks
   └─ Recommended User Safety Precautions
```

---

## Tech Stack

* **Programming Language:** Python 3.11+
* **Machine Learning:** Scikit-learn, XGBoost
* **Data Processing:** Pandas, NumPy
* **Generative AI:** OpenAI Python SDK (`openai>=1.0.0`), `python-dotenv`
* **Frontend:** Streamlit
* **Database:** SQLite3
* **Web Scraping & Parsing:** Requests, BeautifulSoup4, Urllib3

---

## Project Structure

```text
Phishing Website Detection/
├── .env.example               # Template for environment variables
├── .env                       # Local environment variables (API key - gitignored)
├── .gitignore                 # Git ignore file (excludes venv, .env, __pycache__)
├── app.py                     # Streamlit web application with GenAI integration
├── ai_explainer.py            # Root re-export module for GenAI explainer
├── requirements.txt           # Project dependencies
├── test_url.py                # Command-line scanner utility (supports --ai)
├── backend/
│   ├── __init__.py
│   ├── ai_explainer.py        # GenAI integration module using OpenAI API
│   ├── database.py            # SQLite database initialization & logging
│   ├── feature_extraction.py  # 19-feature extraction & heuristic indicators
│   └── predictor.py           # ML inference engine & decision logic
├── data/
│   ├── download_kaggle_dataset.py
│   ├── generate_dataset.py
│   └── phishing_dataset.csv   # Training dataset
├── database/
│   └── phishing_detection.db  # SQLite database for scan logs
└── model/
    ├── best_model.pkl         # Trained ML model package
    └── train_model.py         # Multi-classifier training & benchmark script
```

---

## Installation & Setup Instructions

### 1. Clone or Open the Project
Navigate to the project root directory:
```bash
cd "Phishing Website Detection"
```

### 2. Set Up Virtual Environment
```bash
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure OpenAI API Key
Copy `.env.example` to `.env`:
```bash
# Windows PowerShell:
Copy-Item .env.example .env
# Linux / macOS:
cp .env.example .env
```

Open `.env` and insert your OpenAI API key:
```env
OPENAI_API_KEY=sk-your-actual-openai-api-key-here
OPENAI_MODEL=gpt-4o-mini
```
> **Security Note:** `.env` is listed in `.gitignore` and should never be committed to source control.

---

## Running the Application

### Streamlit Web Interface
Run the web application:
```bash
streamlit run app.py
```
Open your browser at `http://localhost:8501`.
1. Enter any URL (e.g. `https://www.google.com` or `http://paypal.com.account-update.xyz/signin`).
2. Click **Check Website** to view the immediate ML classification verdict and risk score.
3. Click **Generate AI Security Analysis** to produce the GenAI security breakdown.

### Command-Line Scanner (`test_url.py`)
Run scan from the terminal:
```bash
# Standard ML scan:
python test_url.py "https://www.google.com"

# ML scan with Generative AI security explanation:
python test_url.py "http://paypal.com.account-update.xyz/signin" --ai
```

---

## Testing & Verification

1. **Legitimate URL Verification:**
   - Input: `https://www.google.com`
   - ML Verdict: `Legitimate Website` (Risk Score: low, e.g. 7%).
   - AI Analysis: Highlights benign syntax, active HTTPS, explains that no red flags were detected, and reminds users that good hygiene is still recommended.

2. **Phishing URL Verification:**
   - Input: `http://paypal.com.account-update.xyz/signin`
   - ML Verdict: `Phishing Website` (Risk Score: high, e.g. 100%).
   - AI Analysis: Identifies brand impersonation, high-risk `.xyz` TLD, sensitive credential keywords (`signin`, `account-update`), unencrypted HTTP, and warns against entering credentials.

3. **Missing / Invalid API Key Handling:**
   - If `OPENAI_API_KEY` is unset or invalid, the ML prediction functions normally without crashing.
   - Streamlit displays an informative warning box with configuration instructions.
