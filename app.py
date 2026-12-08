import streamlit as st
from backend.predictor import predict_url
from backend.database import init_db, log_prediction
from backend.ai_explainer import generate_security_explanation

# Initialize SQLite Database
init_db()

st.set_page_config(page_title="Phishing Website Detection", layout="centered")

# Sidebar - Project Details
st.sidebar.title("Project Details")
st.sidebar.markdown("""
**Developed by:** Isha Mohini  
**Reg No:** 2341013399  
**Roll No:** 46  
**Location:** Bhubaneswar
""")

st.title("Phishing Website Detection using Machine Learning & GenAI")
st.markdown("Enter a website URL below to analyze whether it is legitimate or phishing based on URL, domain, and webpage features.")

# Input URL
url_input = st.text_input("Enter Website URL:", placeholder="e.g., https://www.google.com")

# Initialize session state for analysis and AI explanation persistence
if "scan_report" not in st.session_state:
    st.session_state["scan_report"] = None
if "scan_url" not in st.session_state:
    st.session_state["scan_url"] = ""
if "ai_explanation" not in st.session_state:
    st.session_state["ai_explanation"] = None

# Button: Check Website
if st.button("Check Website", type="primary"):
    if url_input and url_input.strip():
        with st.spinner("Analyzing website features..."):
            report = predict_url(url_input, return_full_report=True)
            st.session_state["scan_report"] = report
            st.session_state["scan_url"] = url_input.strip()
            st.session_state["ai_explanation"] = None  # Reset AI explanation for new scan

            if "error" not in report:
                # Log to database
                log_prediction(url_input.strip(), report["verdict"], risk_score=report["risk_score"])
    else:
        st.warning("Please enter a URL to check.")
        st.session_state["scan_report"] = None
        st.session_state["ai_explanation"] = None

# Display ML Results if available
report = st.session_state.get("scan_report")
if report:
    if "error" in report:
        st.error(report["error"])
    else:
        verdict = report["verdict"]
        risk_score = report["risk_score"]
        confidence = report["confidence"]
        is_phishing = report["is_phishing"]
        risk_factors = report.get("risk_factors", [])
        safety_indicators = report.get("safety_indicators", [])
        model_name = report.get("model_name", "XGBoost Classifier")
        features = report.get("features", {})

        if is_phishing:
            st.error(f"Prediction: {verdict}")
            st.markdown(f"**Risk Score:** {risk_score}% | **Confidence:** {confidence}%")
            if risk_factors:
                st.markdown("**Identified Risk Factors:**")
                for factor in risk_factors:
                    st.markdown(f"- {factor}")
        else:
            st.success(f"Prediction: {verdict}")
            st.markdown(f"**Risk Score:** {risk_score}% | **Confidence:** {confidence}%")
            if safety_indicators:
                st.markdown("**Safety Indicators:**")
                for ind in safety_indicators:
                    st.markdown(f"- {ind}")

        st.info("Analysis Complete. Result logged to database.")

        # Dedicated GenAI Section
        st.markdown("---")
        st.subheader("AI-Powered Security Analysis")
        st.markdown(
            "Generate an AI-driven security explanation explaining the model's classification, "
            "evaluating observed URL indicators, potential security risks, and recommended user precautions."
        )

        # Trigger button for GenAI explanation to avoid unnecessary API consumption
        if st.button("Generate AI Security Analysis", type="secondary"):
            with st.spinner("Generating AI security explanation..."):
                ai_result = generate_security_explanation(
                    url=st.session_state["scan_url"],
                    prediction=verdict,
                    risk_score=risk_score,
                    confidence=confidence,
                    features=features,
                    risk_factors=risk_factors,
                    safety_indicators=safety_indicators,
                    model_name=model_name
                )
                st.session_state["ai_explanation"] = ai_result

        # Render AI Explanation if available
        ai_exp = st.session_state.get("ai_explanation")
        if ai_exp:
            if not ai_exp.get("success", False):
                st.warning(f"⚠️ {ai_exp.get('error', 'AI explanation unavailable.')}")
                with st.expander("Configuration Instructions"):
                    st.markdown("""
                    To enable AI-Powered Security Analysis:
                    1. Create or edit the `.env` file in the project root directory.
                    2. Add your valid OpenAI API key:
                       ```env
                       OPENAI_API_KEY=sk-your-actual-api-key-here
                       ```
                    3. Restart or reload the Streamlit app.
                    """)
            else:
                # Security analysis of the submitted URL
                st.markdown(f"**Security Overview:** {ai_exp.get('summary', '')}")

                # Explanation of why the ML model classified the URL
                st.markdown("#### Why the Model Classified this URL")
                st.markdown(ai_exp.get("model_reasoning", ""))

                # Potential suspicious indicators based on supplied features
                indicators = ai_exp.get("suspicious_indicators", [])
                if indicators:
                    st.markdown("#### Potential Warning Signs")
                    for ind in indicators:
                        st.markdown(f"- {ind}")

                # Security risks
                risks = ai_exp.get("security_risks", [])
                if risks:
                    st.markdown("#### Security Risks")
                    for r in risks:
                        st.markdown(f"- {r}")

                # Recommended safety precautions
                precautions = ai_exp.get("safety_precautions", [])
                if precautions:
                    st.markdown("#### Recommended Security Precautions")
                    for p in precautions:
                        st.markdown(f"- {p}")
