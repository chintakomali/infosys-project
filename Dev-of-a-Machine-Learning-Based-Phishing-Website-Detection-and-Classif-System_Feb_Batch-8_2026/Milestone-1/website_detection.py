import pandas as pd
import numpy as np
df = pd.read_csv("dataset_phishing.csv")
print(df.head())
print(df.shape)

df['status'].value_counts()
df['status'] = df['status'].map({
    'legitimate': 0,
    'phishing': 1
})
df = df.drop(columns=['url'])

url_features = [
    'length_url',
    'length_hostname',
    'ip',
    'nb_dots',
    'nb_hyphens',
    'nb_at',
    'nb_qm',
    'nb_and',
    'nb_or',
    'nb_eq',
    'nb_underscore',
    'nb_percent',
    'nb_slash',
    'nb_star',
    'nb_colon',
    'nb_comma',
    'nb_semicolumn',
    'nb_dollar',
    'nb_space',
    'nb_www',
    'nb_com',
    'nb_dslash',
    'http_in_path',
    'https_token',
    'ratio_digits_url',
    'ratio_digits_host',
    'punycode',
    'port',
    'tld_in_path',
    'tld_in_subdomain',
    'abnormal_subdomain',
    'nb_subdomains',
    'prefix_suffix',
    'random_domain',
    'shortening_service',
    'path_extension'
]
X = df[url_features]
y = df['status']
from sklearn.model_selection import train_test_split

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)
from xgboost import XGBClassifier

model = XGBClassifier(
    n_estimators=300,
    max_depth=6,
    learning_rate=0.1,
    random_state=42,
    eval_metric='logloss'
)

model.fit(X_train, y_train)
from sklearn.metrics import accuracy_score

y_pred = model.predict(X_test)
print("Accuracy:", accuracy_score(y_test, y_pred))

import joblib

joblib.dump(model, "url_phishing_model.pkl")
joblib.dump(url_features, "url_features.pkl")

import re
import socket
from urllib.parse import urlparse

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

    features['ratio_digits_url'] = sum(c.isdigit() for c in url) / len(url)
    features['ratio_digits_host'] = sum(c.isdigit() for c in parsed.netloc) / max(len(parsed.netloc),1)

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

import joblib
import pandas as pd

model = joblib.load("url_phishing_model.pkl")
url_features = joblib.load("url_features.pkl")

url = input("Enter URL: ")

features = extract_url_features(url)

input_df = pd.DataFrame([features])

prediction = model.predict(input_df)

if prediction[0] == 1:
    print("⚠️ Phishing Website")
else:
    print("✅ Legitimate Website")
