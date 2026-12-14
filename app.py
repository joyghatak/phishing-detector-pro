import streamlit as st
import joblib
import pandas as pd
from pathlib import Path
from feature_extraction_improved import extract_features, is_legitimate_domain
from blacklist_check import is_blacklisted
from urllib.parse import urlparse
import warnings

warnings.filterwarnings('ignore')

# ====================== PAGE CONFIG ======================
st.set_page_config(
    page_title="AI Phishing Detector Pro",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ====================== CUSTOM CSS ======================
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&display=swap');

html, body, [class*="css"] { font-family: 'Space Grotesk', sans-serif; }

.big-title {
    font-size: 48px;
    font-weight: 700;
    letter-spacing: -1.6px;
    background: linear-gradient(135deg, #60a5fa, #a78bfa, #f472b6);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    line-height: 1.1;
}

.disclaimer-box {
    background: #7f1d1d;
    border: 2px solid #ef4444;
    border-radius: 14px;
    padding: 18px 24px;
    margin: 20px 0 30px 0;
    color: #fee2e2;
    font-size: 1.02rem;
}

.result-card {
    border-radius: 16px;
    padding: 28px;
    margin: 20px 0;
    border: 2px solid;
}

.phishing-card { background: #450a0a; border-color: #ef4444; }
.legitimate-card { background: #052e16; border-color: #4ade80; }
</style>
""", unsafe_allow_html=True)

# ====================== SIDEBAR ======================
with st.sidebar:
    tab_about, tab_settings = st.tabs(["📌 About", "⚙️ Settings"])

    with tab_about:
        st.markdown("### 🔐 AI Phishing Detector Pro")
        st.write("""
**Three-stage URL screening prototype:**

- **Layer 1**: Blacklist Check (Known threats)
- **Layer 2**: Whitelist Verification (Trusted domains)
- **Layer 3**: ML Model (RandomForest Retrained)

Combines local threat-list checks, URL features, and a machine-learning signal. Results are not security guarantees.
        """)
        st.divider()
        st.markdown("**Model Info**")
        st.write("Algorithm: RandomForest (Retrained)")
        st.write("Features: 13 optimized indicators")
        st.caption("March 2026")

    with tab_settings:
        st.markdown("### Detection Settings")
        phishing_threshold = st.slider(
            "Phishing Threshold (0.0 - 1.0)",
            min_value=0.10,
            max_value=0.80,
            value=0.30,
            step=0.01,
            help="Lower = more sensitive to phishing. Higher = fewer false positives."
        )
        st.caption("Recommended range: 0.25 - 0.35 for better phishing detection.")

# ====================== DISCLAIMER ======================
st.markdown("""
<div class="disclaimer-box">
    <strong>⚠️ SECURITY DISCLAIMER</strong><br>
    This tool is for educational and demonstration purposes only. 
    It is <strong>NOT 100% foolproof</strong>. Always verify important links manually.
</div>
""", unsafe_allow_html=True)

# ====================== HEADER ======================
st.markdown('<div class="big-title">🔐 AI Phishing Detector Pro</div>', unsafe_allow_html=True)
st.caption("Threat-list checks • URL features • Random Forest")

st.divider()

# ====================== INPUT ======================
col1, col2 = st.columns([4, 1])
with col1:
    url = st.text_input(
        "🔗 Enter URL to analyze",
        placeholder="https://example.com or suspicious-link.net",
        label_visibility="collapsed"
    )
with col2:
    check_button = st.button("🔍 Analyze URL", use_container_width=True, type="primary")

if st.button("🔄 Reset Analysis"):
    st.rerun()

st.divider()

# ====================== ANALYSIS LOGIC ======================
if check_button and url.strip():
    try:
        st.subheader("🔍 Detection Analysis")
        
        with st.spinner("Running 3-layer analysis..."):
            progress = st.progress(0)
            features = extract_features(url)

            # Layer 1: Blacklist
            progress.progress(33)
            if is_blacklisted(url):
                st.markdown('<div class="result-card phishing-card">', unsafe_allow_html=True)
                st.error("🚨 **PHISHING DETECTED** - Blacklist Match")
                c1, c2, c3 = st.columns(3)
                c1.metric("Signal", "Blacklist match", "Listed in the local threat list")
                c2.metric("Detection Layer", "Layer 1", "Blacklist")
                c3.metric("Threat Level", "CRITICAL", "✗")
                st.subheader("⛔ Recommended Actions:")
                st.write("• ❌ Do not click or enter any information")
                st.write("• ✅ Report this URL immediately")
                progress.progress(100)
                st.markdown('</div>', unsafe_allow_html=True)
                st.stop()

            # Layer 2: Trusted-domain list
            progress.progress(66)
            domain = urlparse(url.lower()).netloc
            if is_legitimate_domain(domain):
                st.markdown('<div class="result-card legitimate-card">', unsafe_allow_html=True)
                st.success("ℹ️ **TRUSTED-DOMAIN MATCH** - Review the URL independently")
                c1, c2, c3 = st.columns(3)
                c1.metric("Signal", "Trusted-domain match", "Not a safety guarantee")
                c2.metric("Detection Layer", "Layer 2", "Whitelist")
                c3.metric("Threat Level", "REVIEW", "Verify independently")
                st.balloons()
                progress.progress(100)
                st.markdown('</div>', unsafe_allow_html=True)
                st.stop()

            # Layer 3: ML model + heuristic rule
            progress.progress(90)
            features_df = pd.DataFrame([features], columns=[
                "url_length", "domain_length", "path_length", "num_dots", "num_hyphens",
                "num_slashes", "has_https", "has_ip", "suspicious_word_count",
                "brand_in_domain", "abnormal_subdomain", "has_at", "has_double_slash"
            ])
            
            scaler = joblib.load("scaler_phishing_noleak.pkl")
            model = joblib.load("model_phishing_noleak.pkl")
            
            features_scaled = scaler.transform(features_df)
            proba = model.predict_proba(features_scaled)[0]
            phishing_prob = proba[1]

            # Manual brand spoofing rule
            domain_lower = url.lower()
            manual_phishing = any(brand in domain_lower for brand in ["microsoft", "paypal", "google", "facebook", "amazon"]) and \
                             any(s in domain_lower for s in ["login", "support", "verify", "account", "recover", "verification"])

            # Decision
            if manual_phishing or phishing_prob >= phishing_threshold:
                prediction = 1
                confidence = max(phishing_prob * 100, 70.0)
            else:
                prediction = 0
                confidence = (1 - phishing_prob) * 100

            progress.progress(100)

            if prediction == 1:
                st.markdown('<div class="result-card phishing-card">', unsafe_allow_html=True)
                st.error("🚨 **PHISHING WEBSITE DETECTED** - ML Model")
                c1, c2, c3 = st.columns(3)
                c1.metric("Model score", f"{confidence:.1f}%", "Uncalibrated score")
                c2.metric("Detection Layer", "Layer 3", "ML Model")
                c3.metric("Threat Level", "HIGH", "✗")
                
                st.subheader("⚠️ Red Flags Detected:")
                red_flags = []
                if features[9] >= 1: red_flags.append("🔴 Brand name spoofing detected")
                if features[8] >= 3: red_flags.append(f"🔴 {features[8]} suspicious keywords")
                if features[10]: red_flags.append("🔴 Abnormal subdomain")
                if features[7]: red_flags.append("🔴 Uses raw IP address")
                if not features[6]: red_flags.append("🔴 Missing HTTPS")
                
                for flag in red_flags or ["• Strong phishing pattern detected"]:
                    st.write(flag)
                
                st.subheader("⛔ Recommended Actions:")
                st.write("• ❌ Do not click or enter any information")
                st.write("• ✅ Report this URL as phishing")
                st.markdown('</div>', unsafe_allow_html=True)
            else:
                st.markdown('<div class="result-card legitimate-card">', unsafe_allow_html=True)
                st.success("ℹ️ **LOWER-RISK MODEL SIGNAL** - Verify independently")
                c1, c2, c3 = st.columns(3)
                c1.metric("Model score", f"{confidence:.1f}%", "Uncalibrated score")
                c2.metric("Detection Layer", "Layer 3", "ML Model")
                c3.metric("Threat Level", "LOW", "✓")
                st.balloons()
                st.markdown('</div>', unsafe_allow_html=True)

    except Exception as e:
        st.error(f"❌ Analysis error: {str(e)}")

st.caption("AI Phishing Detector Pro • URL risk screening prototype")