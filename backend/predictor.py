"""
Predictor module for Phishing Website Detection.
Loads the trained ML model, runs feature extraction, evaluates risk indicators,
and returns rich threat analysis and classification results.
"""
import os
import pickle
import pandas as pd
from backend.feature_extraction import (
    extract_features,
    analyze_url_details,
    is_trusted_domain,
    FEATURE_NAMES
)

# Robust path resolution
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, 'model', 'best_model.pkl')


def load_model_package():
    """Loads the model package containing the classifier, metrics, and metadata."""
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(f"Model file not found at '{MODEL_PATH}'. Please train the model first.")

    with open(MODEL_PATH, 'rb') as file:
        package = pickle.load(file)
    return package


def get_model():
    """Returns the trained scikit-learn/xgboost estimator."""
    package = load_model_package()
    if isinstance(package, dict) and "model" in package:
        return package["model"]
    return package


def get_model_info():
    """Returns metadata and metrics about the active model."""
    try:
        package = load_model_package()
        if isinstance(package, dict):
            return {
                "model_name": package.get("model_name", "Machine Learning Classifier"),
                "metrics": package.get("metrics", {}),
                "all_results": package.get("all_results", [])
            }
    except Exception:
        pass
    return {"model_name": "Machine Learning Classifier", "metrics": {}, "all_results": []}


def predict_url(url, check_live=False, return_full_report=False):
    """
    Validates URL, extracts features, evaluates security indicators,
    and returns detection results.

    Returns:
    - If return_full_report is False: Returns 'Phishing Website' or 'Legitimate Website' (or 'Error: ...')
    - If return_full_report is True: Returns a comprehensive dictionary with risk score, probabilities,
      detected red flags, and extracted features.
    """
    if not url or not str(url).strip():
        if return_full_report:
            return {"error": "Empty URL provided"}
        return "Error: Empty URL"

    url = str(url).strip()

    try:
        package = load_model_package()
        model = package["model"] if isinstance(package, dict) and "model" in package else package
        model_name = package.get("model_name", "Random Forest") if isinstance(package, dict) else "ML Model"

        # Detailed lexical and domain analysis
        details = analyze_url_details(url)
        hostname = details["hostname"]
        is_whitelisted = details["is_whitelisted"]
        risk_factors = list(details["risk_factors"])
        safety_indicators = list(details["safety_indicators"])

        # Extract features (optionally ping live webpage if check_live=True)
        features_dict = extract_features(url, check_live=check_live)
        features_df = pd.DataFrame([features_dict], columns=FEATURE_NAMES)

        # ML Model Inference
        prediction_int = int(model.predict(features_df)[0])

        # Calculate prediction probabilities if supported by the model
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(features_df)[0]
            phishing_prob = float(probabilities[1])
            legit_prob = float(probabilities[0])
        else:
            phishing_prob = 1.0 if prediction_int == 1 else 0.0
            legit_prob = 1.0 - phishing_prob

        # Whitelist override: official apex domains / official subdomains of trusted global authorities
        if is_whitelisted and prediction_int == 1:
            # Verified safe authority (e.g. google.com, github.com)
            prediction_int = 0
            phishing_prob = min(phishing_prob, 0.05)
            legit_prob = 1.0 - phishing_prob

        # Red-flag override: raw IP address or punycode with sensitive keywords
        if (features_dict["is_ip_address"] == 1 or features_dict["has_punycode"] == 1) and features_dict["has_suspicious_keyword"] == 1:
            prediction_int = 1
            phishing_prob = max(phishing_prob, 0.95)
            legit_prob = 1.0 - phishing_prob

        # Red-flag override: URL shorteners obscuring sensitive phishing keywords
        if features_dict["is_shortened"] == 1 and features_dict["has_suspicious_keyword"] == 1:
            prediction_int = 1
            phishing_prob = max(phishing_prob, 0.90)
            legit_prob = 1.0 - phishing_prob

        # Red-flag override: Typosquatting / Brand Impersonation
        if features_dict.get("is_typosquat", 0) == 1:
            prediction_int = 1
            phishing_prob = max(phishing_prob, 0.98)
            legit_prob = 1.0 - phishing_prob

        verdict = "Phishing Website" if prediction_int == 1 else "Legitimate Website"
        risk_score = round(phishing_prob * 100, 2)
        confidence = round(max(phishing_prob, legit_prob) * 100, 2)

        if return_full_report:
            return {
                "url": url,
                "hostname": hostname,
                "verdict": verdict,
                "is_phishing": (prediction_int == 1),
                "risk_score": risk_score,
                "confidence": confidence,
                "model_name": model_name,
                "features": features_dict,
                "risk_factors": risk_factors,
                "safety_indicators": safety_indicators,
                "is_whitelisted": is_whitelisted
            }

        return verdict

    except Exception as e:
        if return_full_report:
            return {"error": f"Error analyzing URL: {str(e)}"}
        return f"Error analyzing URL: {str(e)}"