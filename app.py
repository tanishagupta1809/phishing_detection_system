import streamlit as st
import joblib
from src.feature_extraction import extract_urls_from_text, extract_features, analyze_email_content

st.set_page_config(page_title="Multi-Layer Phishing Detector", page_icon="🛡️", layout="centered")

@st.cache_resource
def load_model():
    try:
        # Loading the NEW optimized model
        return joblib.load('models/optimized_rf.pkl')
    except FileNotFoundError:
        st.error("Model not found! Please run `python src/model_training.py` first.")
        return None

model = load_model()

st.title("🛡️ Multi-Layer Phishing Detection System")
st.markdown("Analyzes URLs via Machine Learning and parses email body text using NLP heuristics for social engineering.")

tab1, tab2 = st.tabs(["Scan Single URL", "Scan Email Body"])

# --- Tab 1: Single URL ---
with tab1:
    st.subheader("Check a specific link")
    user_url = st.text_input("Enter URL here:", placeholder="e.g., http://secure-login.com")
    
    if st.button("Scan URL", type="primary"):
        if user_url and model:
            with st.spinner("Analyzing ML features..."):
                try:
                    features = extract_features(user_url)
                    prediction = model.predict(features)[0]
                    if prediction == -1:
                        st.error(f"🚨 **PHISHING DETECTED!** \n\nThe link `{user_url}` is malicious.")
                    else:
                        st.success(f"✅ **SAFE** \n\nThe link `{user_url}` appears legitimate.")
                except Exception as e:
                    st.warning("⚠️ Invalid URL format. Please remove brackets or spaces.")
        else:
            st.warning("Please enter a valid URL.")

# --- Tab 2: Email Body (Now with NLP) ---
with tab2:
    st.subheader("Multi-Layer Email Analysis")
    email_text = st.text_area("Paste raw email text here:", height=200)
    
    if st.button("Scan Email", type="primary"):
        if email_text and model:
            
            # LAYER 1: NLP Text Analysis
            st.markdown("### 1. Content Analysis (NLP)")
            nlp_results = analyze_email_content(email_text)
            
            if nlp_results["is_threat"]:
                st.warning(f"⚠️ **Social Engineering Detected!** This email uses manipulative language.\n\n*Threat Breakdown:* {nlp_results['details']}")
            else:
                st.info(f"✅ Email language appears normal. \n\n*Threat Breakdown:* {nlp_results['details']}")
            
            # LAYER 2: Link Extraction & ML Scan
            st.markdown("### 2. URL Machine Learning Scan")
            found_urls = extract_urls_from_text(email_text)
            
            if not found_urls:
                st.write("No links found in the provided text.")
            else:
                safe_count, phishing_count = 0, 0
                for url in found_urls:
                    try:
                        features = extract_features(url)
                        prediction = model.predict(features)[0]
                        if prediction == -1:
                            phishing_count += 1
                            st.error(f"🚨 **MALICIOUS:** `{url}`")
                        else:
                            safe_count += 1
                            st.success(f"✅ **SAFE:** `{url}`")
                    except:
                        pass
                
                st.markdown("---")
                st.write(f"**Link Summary:** {phishing_count} Phishing | {safe_count} Safe")
        else:
            st.warning("Please paste some email text.")

st.markdown("---")
st.caption("Presented by: Harsh Pratap Singh, Vaishnavi Mishra, Theresa Francis, Tanisha Gupta")