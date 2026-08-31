import streamlit as st
import numpy as np
import re
import socket
import ssl
import json
import hashlib
import requests
from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier
import plotly.graph_objects as go

# ==========================================
# 1. Page Configuration & Custom UI Styling
# ==========================================
st.set_page_config(
    page_title="AI CyberThreat Intelligence Engine",
    page_icon="🛡️",
    layout="wide"
)

# Custom Cyber Dark Theme CSS
st.markdown("""
    <style>
    .stApp {
        background-color: #0e1117;
        color: #ffffff;
    }
    .metric-card {
        background-color: #1f2937;
        padding: 15px;
        border-radius: 10px;
        border: 1px solid #374151;
    }
    .stButton>button {
        width: 100%;
        background: linear-gradient(90deg, #00c6ff 0%, #0072ff 100%);
        color: white;
        font-weight: bold;
        border: none;
        border-radius: 8px;
        height: 3.2em;
        font-size: 16px;
    }
    </style>
""", unsafe_allow_html=True)

# Initialize Session State for Scan History
if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

# ==========================================
# 2. Advanced Security Helper Functions
# ==========================================
def check_ssl_certificate(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = cert.get('issuer', ((('commonName', 'Valid SSL'),),))[0][0][1]
                return True, issuer
    except Exception:
        return False, "No Valid SSL / Self-Signed"

def get_ip_geolocation(hostname):
    try:
        ip_address = socket.gethostbyname(hostname)
        response = requests.get(f"http://ip-api.com/json/{ip_address}?fields=status,country,isp,query", timeout=3)
        if response.status_code == 200 and response.json().get("status") == "success":
            data = response.json()
            return ip_address, data.get("country", "Unknown"), data.get("isp", "Unknown")
        return ip_address, "Unknown Country", "Unknown ISP"
    except Exception:
        return "Unresolvable IP", "Unknown", "Unknown"

# VirusTotal API v3 Check Function
def check_virustotal_api(url, api_key):
    if not api_key:
        return None, "No API Key Provided"
    try:
        headers = {"accept": "application/json", "x-apikey": api_key}
        response = requests.post("https://www.virustotal.com/api/v3/urls", data={"url": url}, headers=headers, timeout=5)
        
        if response.status_code == 200:
            analysis_id = response.json()['data']['id']
            res = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", headers=headers, timeout=5)
            if res.status_code == 200:
                stats = res.json()['data']['attributes']['stats']
                malicious_count = stats.get('malicious', 0)
                suspicious_count = stats.get('suspicious', 0)
                total_threats = malicious_count + suspicious_count
                return total_threats, f"Flagged by {total_threats} engines"
        return None, "VirusTotal Scan Limit / Invalid Key"
    except Exception as e:
        return None, f"VT Error: {str(e)}"

# Ultra-Precise Feature Extraction
def extract_features(url):
    features = []
    features.append(len(url))
    
    ip_pattern = r"(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])"
    features.append(1 if re.search(ip_pattern, url) else 0)
    
    features.append(url.count('@'))
    features.append(url.count('-'))
    features.append(url.count('.'))
    
    parsed = urlparse(url)
    features.append(1 if parsed.scheme == 'https' else 0)
    
    keywords = [
        'login', 'verify', 'update', 'account', 'banking', 'secure', 'cmd', 'admin',
        'phish', 'test_indicator', 'malware', 'signin', 'confirm', 'password',
        'pay', 'wallet', 'free', 'bonus', 'security', 'support'
    ]
    features.append(1 if any(kw in url.lower() for kw in keywords) else 0)
    
    return np.array(features).reshape(1, -1)

# ==========================================
# 3. Model Training (High-Precision AI Engine)
# ==========================================
@st.cache_resource
def train_ai_model():
    X_train = np.array([
        [15, 0, 0, 0, 1, 1, 0],
        [20, 0, 0, 0, 2, 1, 0],
        [25, 0, 0, 1, 2, 1, 0],
        [18, 0, 0, 0, 1, 1, 0],
        [40, 0, 0, 0, 2, 0, 1],
        [85, 1, 1, 3, 4, 0, 1],
        [110, 0, 1, 4, 5, 0, 1],
        [95, 1, 0, 2, 3, 0, 1],
        [75, 0, 1, 3, 4, 0, 1],
    ])
    y_train = np.array([0, 0, 0, 0, 1, 1, 1, 2, 1])

    model = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42)
    model.fit(X_train, y_train)
    return model

model = train_ai_model()

# ==========================================
# 4. Sidebar Options & History
# ==========================================
st.sidebar.title("External API Settings")

# Direct Link to VirusTotal
st.sidebar.markdown("[Click here to get a free VirusTotal API Key](https://www.virustotal.com/gui/my-apikey)")

vt_api_key = st.sidebar.text_input("Enter VirusTotal API Key:", type="password", help="Paste your key here to enable global intelligence lookup.")

st.sidebar.divider()
st.sidebar.title("Recent Audits")
if st.session_state.scan_history:
    for item in st.session_state.scan_history[::-1]:
        st.sidebar.text(f"- {item['url']} ({item['score']}%)")
else:
    st.sidebar.caption("No scans performed yet.")

# ==========================================
# 5. Streamlit Main Interface
# ==========================================
st.title("AI CyberThreat & Malicious URL Intelligence Engine")
st.markdown("Automated real-time security auditing powered by Machine Learning, Network Geolocation & SSL Verification.")

st.divider()

url_input = st.text_input("Enter Target URL to Audit:", placeholder="https://example.com")

if st.button("RUN FULL DEEP AUDIT"):
    if url_input:
        clean_url = url_input.strip()
        clean_url = re.sub(r'\[.*?\]\((.*?)\)', r'\1', clean_url)
        clean_url = re.sub(r'[\[\]\(\)]', '', clean_url)

        formatted_url = clean_url if clean_url.startswith(('http://', 'https://')) else 'https://' + clean_url
        parsed_url = urlparse(formatted_url)
        hostname = parsed_url.netloc if parsed_url.netloc else parsed_url.path.split('/')[0]

        url_hash = hashlib.sha256(formatted_url.encode()).hexdigest()

        # Local ML Prediction
        features = extract_features(formatted_url)
        prediction = model.predict(features)[0]
        probabilities = model.predict_proba(features)[0]
        base_score = int(np.max(probabilities[1:]) * 100) if len(probabilities) > 1 else 0

        # Live Network Checks
        ssl_valid, ssl_issuer = check_ssl_certificate(hostname)
        ip_addr, country, isp = get_ip_geolocation(hostname)

        # External VirusTotal API Check (If Key Provided)
        vt_threats, vt_msg = check_virustotal_api(formatted_url, vt_api_key)

        # Hybrid Scoring (Considers ML + SSL + IP + VirusTotal)
        phishing_score = base_score
        if not ssl_valid:
            phishing_score = min(100, phishing_score + 20)
        if re.search(r"(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])", formatted_url):
            phishing_score = min(100, phishing_score + 30)
        
        # Override with VirusTotal if detected global threats
        if vt_threats and vt_threats > 0:
            phishing_score = max(phishing_score, min(100, 50 + (vt_threats * 10)))

        st.session_state.scan_history.append({"url": hostname, "score": phishing_score})

        # Executive Summary
        st.subheader("Executive Audit Summary")
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("AI Threat Index", f"{phishing_score}%")
        with col2:
            if phishing_score >= 55 or prediction == 1:
                st.error("Threat Type: Phishing Site")
            elif phishing_score >= 30 or prediction == 2:
                st.warning("Threat Type: Malicious / Malware")
            else:
                st.success("Threat Type: Clean Status")
        with col3:
            if ssl_valid:
                st.success(f"SSL: Valid ({ssl_issuer})")
            else:
                st.error(f"SSL Status: {ssl_issuer}")

        if vt_api_key:
            if vt_threats is not None and vt_threats > 0:
                st.error(f"VirusTotal Global Intelligence: {vt_msg}")
            elif vt_threats == 0:
                st.success("VirusTotal Global Intelligence: Clean according to global security engines.")
            else:
                st.info(f"VirusTotal Global Intelligence: {vt_msg}")

        st.divider()

        # Visualization & Network Info
        vcol1, vcol2 = st.columns([1, 1])

        with vcol1:
            st.subheader("Threat Probability Distribution")
            fig = go.Figure(data=[go.Pie(
                labels=['Safe Probability', 'Threat Probability'],
                values=[100 - phishing_score, phishing_score],
                hole=.6,
                marker_colors=['#00cc96', '#ef553b']
            )])
            fig.update_layout(showlegend=True, margin=dict(t=0, b=0, l=0, r=0), height=250, paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font=dict(color="white"))
            st.plotly_chart(fig, use_container_width=True)

        with vcol2:
            st.subheader("Server Intelligence & Hashes")
            st.write(f"Target IP: `{ip_addr}`")
            st.write(f"Hosting Server Location: `{country}`")
            st.write(f"Hosting Provider (ISP): `{isp}`")
            st.write(f"SHA-256 Hash: `{url_hash[:25]}...`")

        st.divider()

        # Heuristic Analysis
        st.subheader("Heuristic Feature Breakdown")
        has_ip_in_url = "Yes" if re.search(r"(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])", formatted_url) else "No"
        keywords_check = ['login', 'verify', 'update', 'account', 'banking', 'secure', 'cmd', 'admin', 'phish', 'test_indicator', 'malware']
        has_suspicious_kw = "Detected" if any(kw in formatted_url.lower() for kw in keywords_check) else "None"

        feat_col1, feat_col2, feat_col3 = st.columns(3)
        feat_col1.write(f"URL Length: {len(formatted_url)} chars")
        feat_col1.write(f"Protocol: {parsed_url.scheme.upper()}")
        feat_col2.write(f"Special Symbols (@ / -): {formatted_url.count('@')} / {formatted_url.count('-')}")
        feat_col2.write(f"Subdomains (Dots): {formatted_url.count('.')}")
        feat_col3.write(f"IP in Hostname: {has_ip_in_url}")
        feat_col3.write(f"Suspicious Keywords: {has_suspicious_kw}")

        # Download Report Feature
        st.divider()
        report_data = {
            "target_url": formatted_url,
            "url_hash_sha256": url_hash,
            "threat_score": f"{phishing_score}%",
            "threat_type": "Phishing" if phishing_score >= 55 else ("Suspicious" if phishing_score >= 30 else "Clean"),
            "ip_address": ip_addr,
            "country": country,
            "isp": isp,
            "ssl_valid": ssl_valid,
            "ssl_issuer": ssl_issuer,
            "virustotal_status": vt_msg if vt_api_key else "Not Checked"
        }
        json_report = json.dumps(report_data, indent=4)
        st.download_button(
            label="Download Security Audit Report (JSON)",
            data=json_report,
            file_name=f"audit_{hostname}.json",
            mime="application/json"
        )
    else:
        st.warning("Please enter a valid URL first.")