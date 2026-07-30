from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
import joblib
import pandas as pd
import re
from urllib.parse import urlparse


model = joblib.load("url_phishing_model.pkl")
url_features = joblib.load("url_features.pkl")

app = FastAPI()

# -----------------------------
# Enable CORS (for frontend)
# -----------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# -----------------------------
# Input Schema
# -----------------------------
class URLRequest(BaseModel):
    url: str


# -----------------------------
# Feature Extraction Function
# -----------------------------
def extract_url_features(url):
    parsed = urlparse(url)
    features = {}

    features['length_url'] = len(url)
    features['length_hostname'] = len(parsed.netloc)
    features['ip'] = 1 if re.match(r'\d+\.\d+\.\d+\.\d+', parsed.netloc) else 0

    features['nb_dots'] = url.count('.')
    features['nb_hyphens'] = url.count('-')
    features['nb_at'] = url.count('@')
    features['nb_qm'] = url.count('?')
    features['nb_and'] = url.count('&')
    features['nb_or'] = url.count('|')
    features['nb_eq'] = url.count('=')
    features['nb_underscore'] = url.count('_')
    features['nb_percent'] = url.count('%')
    features['nb_slash'] = url.count('/')
    features['nb_star'] = url.count('*')
    features['nb_colon'] = url.count(':')
    features['nb_comma'] = url.count(',')
    features['nb_semicolumn'] = url.count(';')
    features['nb_dollar'] = url.count('$')
    features['nb_space'] = url.count(' ')
    features['nb_www'] = url.count('www')
    features['nb_com'] = url.count('.com')
    features['nb_dslash'] = url.count('//')

    features['http_in_path'] = 1 if 'http' in parsed.path else 0
    features['https_token'] = 1 if 'https' in parsed.netloc else 0

    features['ratio_digits_url'] = sum(c.isdigit() for c in url) / max(len(url), 1)
    features['ratio_digits_host'] = sum(c.isdigit() for c in parsed.netloc) / max(len(parsed.netloc), 1)

    features['punycode'] = 1 if 'xn--' in url else 0
    features['port'] = 1 if parsed.port else 0
    features['tld_in_path'] = 1 if '.com' in parsed.path else 0
    features['tld_in_subdomain'] = 1 if parsed.netloc.count('.') > 2 else 0
    features['abnormal_subdomain'] = 1 if parsed.netloc.count('.') > 3 else 0
    features['nb_subdomains'] = parsed.netloc.count('.') - 1
    features['prefix_suffix'] = 1 if '-' in parsed.netloc else 0
    features['random_domain'] = 0
    features['shortening_service'] = 1 if any(short in url for short in ['bit.ly','tinyurl','goo.gl']) else 0
    features['path_extension'] = 1 if parsed.path.endswith(('.exe','.zip','.rar')) else 0

    return features


# -----------------------------
# Root Endpoint
# -----------------------------
@app.get("/")
def home():
    return {"message": "Phishing Detection API Running Successfully"}


# -----------------------------
# Prediction Endpoint
# -----------------------------
@app.post("/predict")
def predict(data: URLRequest):

    features = extract_url_features(data.url)

    # Convert to DataFrame
    input_df = pd.DataFrame([features])

    # IMPORTANT: Ensure correct feature order
    input_df = input_df[url_features]

    prediction = model.predict(input_df)[0]
    probs = model.predict_proba(input_df)[0]

    if prediction == 1:
        result = "Phishing Website"
        confidence = probs[1]
    else:
        result = "Legitimate Website"
        confidence = probs[0]

    return {
        "prediction": result,
        "confidence": float(confidence)
    }

