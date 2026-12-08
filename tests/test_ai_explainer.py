"""
Automated test suite for AI Explainer and ML Predictor integration.
Tests:
1. ML prediction on legitimate URLs
2. ML prediction on phishing URLs
3. GenAI prompt creation and feature alignment
4. Error handling for missing / placeholder API key
5. Error handling for invalid API key
6. JSON parsing & response structuring
"""
import os
import sys
import unittest

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.predictor import predict_url
from backend.ai_explainer import (
    generate_security_explanation,
    build_system_instructions,
    build_user_prompt,
    _parse_llm_json
)


class TestPhishingDetectionAndGenAI(unittest.TestCase):

    def test_01_ml_legitimate_url(self):
        """Verify ML prediction and feature extraction on legitimate URL."""
        report = predict_url("https://www.google.com", return_full_report=True)
        self.assertNotIn("error", report)
        self.assertEqual(report["verdict"], "Legitimate Website")
        self.assertFalse(report["is_phishing"])
        self.assertLess(report["risk_score"], 20.0)
        self.assertIn("features", report)
        self.assertEqual(len(report["features"]), 19)

    def test_02_ml_phishing_url(self):
        """Verify ML prediction and red-flag detection on phishing URL."""
        report = predict_url("http://paypal.com.account-update.xyz/signin", return_full_report=True)
        self.assertNotIn("error", report)
        self.assertEqual(report["verdict"], "Phishing Website")
        self.assertTrue(report["is_phishing"])
        self.assertGreaterEqual(report["risk_score"], 80.0)
        self.assertTrue(len(report["risk_factors"]) > 0)

    def test_03_prompt_construction(self):
        """Verify prompt maintains strict alignment with model prediction and features."""
        report = predict_url("http://paypal.com.account-update.xyz/signin", return_full_report=True)
        prompt = build_user_prompt(
            url=report["url"],
            prediction=report["verdict"],
            risk_score=report["risk_score"],
            confidence=report["confidence"],
            features=report["features"],
            risk_factors=report["risk_factors"],
            safety_indicators=report["safety_indicators"],
            model_name=report["model_name"]
        )
        self.assertIn("Phishing Website", prompt)
        self.assertIn("paypal.com.account-update.xyz", prompt)
        self.assertIn("extracted_feature_highlights", prompt)

        system_instructions = build_system_instructions()
        self.assertIn("STRICT CONSISTENCY", system_instructions)
        self.assertIn("PROMPT INJECTION DEFENSE", system_instructions)
        self.assertIn("NO HALLUCINATION OF EVIDENCE", system_instructions)

    def test_04_missing_api_key(self):
        """Verify graceful error handling when API key is missing or placeholder."""
        old_key = os.environ.get("OPENAI_API_KEY")
        try:
            os.environ["OPENAI_API_KEY"] = ""
            res = generate_security_explanation(
                url="https://www.google.com",
                prediction="Legitimate Website",
                risk_score=7.0
            )
            self.assertFalse(res["success"])
            self.assertIn("OpenAI API key not found", res["error"])

            os.environ["OPENAI_API_KEY"] = "your_openai_api_key_here"
            res2 = generate_security_explanation(
                url="https://www.google.com",
                prediction="Legitimate Website",
                risk_score=7.0
            )
            self.assertFalse(res2["success"])
            self.assertIn("Default placeholder API key detected", res2["error"])
        finally:
            if old_key is not None:
                os.environ["OPENAI_API_KEY"] = old_key

    def test_05_invalid_api_key(self):
        """Verify graceful handling of invalid OpenAI credentials."""
        old_key = os.environ.get("OPENAI_API_KEY")
        try:
            os.environ["OPENAI_API_KEY"] = "sk-invalidkeyforunittest123456789"
            res = generate_security_explanation(
                url="http://paypal.com.account-update.xyz/signin",
                prediction="Phishing Website",
                risk_score=100.0
            )
            self.assertFalse(res["success"])
            self.assertEqual(res["error_type"], "AuthenticationError")
            self.assertIn("Authentication failed", res["error"])
        finally:
            if old_key is not None:
                os.environ["OPENAI_API_KEY"] = old_key

    def test_06_json_parsing(self):
        """Verify parsing of valid JSON and markdown-wrapped responses."""
        mock_output = (
            "```json\n"
            "{\n"
            '  "summary": "This URL mimics PayPal using deceptive subdomains.",\n'
            '  "model_reasoning": "The XGBoost model flagged suspicious keywords and high-risk TLD.",\n'
            '  "suspicious_indicators": ["Domain contains paypal in subdomain", "Unencrypted HTTP"],\n'
            '  "security_risks": ["Credential theft", "Financial fraud"],\n'
            '  "safety_precautions": ["Do not click", "Enter address manually in browser"]\n'
            "}\n"
            "```"
        )
        parsed = _parse_llm_json(mock_output)
        self.assertEqual(parsed["summary"], "This URL mimics PayPal using deceptive subdomains.")
        self.assertEqual(len(parsed["suspicious_indicators"]), 2)
        self.assertEqual(len(parsed["security_risks"]), 2)
        self.assertEqual(len(parsed["safety_precautions"]), 2)


if __name__ == "__main__":
    unittest.main()

