"""
CLI utility to scan and test any URL directly from the terminal.
Supports both ML prediction and optional GenAI security explanation.
Usage:
    python test_url.py <URL>
    python test_url.py <URL> --ai
    python test_url.py (runs default interactive prompt)
"""
import sys
import os

# Ensure project root is in sys.path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Ensure clean UTF-8 terminal output on Windows
if sys.stdout.encoding != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

from backend.predictor import predict_url
from backend.ai_explainer import generate_security_explanation


def test_url(url, include_ai=False):
    print("\n" + "=" * 70)
    print(f"ANALYZING URL: {url}")
    print("=" * 70)

    report = predict_url(url, return_full_report=True)

    if "error" in report:
        print(f"[-] Error: {report['error']}")
        return

    verdict = report["verdict"]
    is_phishing = report["is_phishing"]
    risk = report["risk_score"]
    confidence = report["confidence"]
    hostname = report["hostname"]
    model_name = report["model_name"]
    risk_factors = report.get("risk_factors", [])
    safety_indicators = report.get("safety_indicators", [])
    features = report.get("features", {})

    badge = "[PHISHING DETECTED]" if is_phishing else "[LEGITIMATE WEBSITE]"

    print(f"Verdict:         {badge} {verdict}")
    print(f"Risk Score:      {risk}%")
    print(f"ML Confidence:   {confidence}%")
    print(f"Evaluated Host:  {hostname}")
    print(f"Classifier:      {model_name}")

    print("\n--- Security Red Flags ---")
    if risk_factors:
        for f in risk_factors:
            print(f"  - {f}")
    else:
        print("  None detected.")

    print("\n--- Verified Safety Indicators ---")
    if safety_indicators:
        for s in safety_indicators:
            print(f"  - {s}")
    else:
        print("  None verified.")

    if include_ai:
        print("\n" + "-" * 70)
        print("GENERATIVE AI SECURITY EXPLANATION (OpenAI)")
        print("-" * 70)
        ai_exp = generate_security_explanation(
            url=url,
            prediction=verdict,
            risk_score=risk,
            confidence=confidence,
            features=features,
            risk_factors=risk_factors,
            safety_indicators=safety_indicators,
            model_name=model_name
        )

        if not ai_exp.get("success"):
            print(f"[-] GenAI Notice: {ai_exp.get('error')}")
        else:
            print(f"Summary: {ai_exp.get('summary')}\n")
            print(f"Model Reasoning:\n{ai_exp.get('model_reasoning')}\n")

            indicators = ai_exp.get("suspicious_indicators", [])
            if indicators:
                print("Observed Potential Warning Signs:")
                for ind in indicators:
                    print(f"  * {ind}")

            risks = ai_exp.get("security_risks", [])
            if risks:
                print("\nIdentified Security Risks:")
                for r in risks:
                    print(f"  * {r}")

            precautions = ai_exp.get("safety_precautions", [])
            if precautions:
                print("\nRecommended Safety Precautions:")
                for p in precautions:
                    print(f"  * {p}")

    print("=" * 70 + "\n")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--ai"]
    with_ai = "--ai" in sys.argv

    if args:
        target_url = args[0]
        test_url(target_url, include_ai=with_ai)
    else:
        print("Phishing Website Detection - Terminal Scanner")
        target_url = input("Enter a website URL to scan: ").strip()
        if target_url:
            test_url(target_url, include_ai=with_ai)
        else:
            print("No URL entered. Running demo examples:")
            test_url("https://www.google.com", include_ai=with_ai)
            test_url("http://paypal.com.account-update.xyz/signin", include_ai=with_ai)
