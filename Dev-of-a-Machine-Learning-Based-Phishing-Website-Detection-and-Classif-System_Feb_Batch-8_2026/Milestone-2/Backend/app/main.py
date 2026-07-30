from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
import joblib
import numpy as np
import re
from urllib.parse import urlparse
from typing import List, Optional
from pathlib import Path
import secrets
import os
import google.generativeai as genai
from dotenv import dotenv_values

from app import models, schemas, crud
from app.chatbot_service import ENV_PATH, get_chatbot_reply
from app.database import engine, get_db

models.Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="URLPredictor API",
    description="Machine Learning based Phishing Website Detection and Classification System",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)


def _get_cors_origins() -> List[str]:
    configured = (os.getenv("CORS_ORIGINS") or "").strip()
    if configured:
        return [origin.strip() for origin in configured.split(",") if origin.strip()]

    return [
        "https://ml-based-phishing-url-predictor.vercel.app",
        "http://localhost:5500",
        "http://127.0.0.1:5500",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://localhost:8001",
        "http://127.0.0.1:8001",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["*"],
    expose_headers=["*"],
    max_age=600,
)

_model = None
_url_features = None
_model_loaded = False
BASE_DIR = Path(__file__).resolve().parents[1]

def load_model():
    global _model, _url_features, _model_loaded
    
    if _model_loaded:
        return _model, _url_features
    
    model_candidates = [
        BASE_DIR / "ml_model.pkl",
        BASE_DIR.parent.parent / "Milestone-1" / "url_phishing_model.pkl",
    ]
    feature_candidates = [
        BASE_DIR / "url_features.pkl",
        BASE_DIR.parent.parent / "Milestone-1" / "url_features.pkl",
    ]

    model_path = next((path for path in model_candidates if path.exists()), None)
    feature_path = next((path for path in feature_candidates if path.exists()), None)

    if model_path and feature_path:
        _model = joblib.load(model_path)
        _url_features = joblib.load(feature_path)
    else:
        print("Warning: ML model files not found. Please ensure ml_model.pkl and url_features.pkl are available.")
        _model = None
        _url_features = None
    
    _model_loaded = True
    return _model, _url_features

def get_model():
    global _model
    if not _model_loaded:
        load_model()
    return _model

def get_url_features():
    global _url_features
    if not _model_loaded:
        load_model()
    return _url_features


def _resolve_prediction_user_id(db: Session, user_id: Optional[int], user_email: Optional[str] = None) -> int:
    """Return a valid user id for storing predictions.

    If user_id/email are not provided or not found, fallback to a persistent guest user.
    """
    if user_id is not None:
        user = crud.get_user(db, user_id=user_id)
        if user is not None:
            return user.id

    if user_email:
        user_by_email = crud.get_user_by_email(db, user_email)
        if user_by_email is not None:
            return user_by_email.id

    guest_email = os.getenv("PREDICTION_GUEST_EMAIL", "guest@phisguard.local")
    guest_name = os.getenv("PREDICTION_GUEST_NAME", "Guest User")

    guest_user = crud.get_user_by_email(db, guest_email)
    if guest_user is None:
        guest_user = models.User(
            email=guest_email,
            full_name=guest_name,
            hashed_password=crud.get_password_hash(secrets.token_urlsafe(32)),
            is_active=True,
        )
        db.add(guest_user)
        db.commit()
        db.refresh(guest_user)

    return guest_user.id


def extract_url_features(url: str) -> dict:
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
    features['shortening_service'] = 1 if any(short in url for short in ['bit.ly', 'tinyurl', 'goo.gl']) else 0
    features['path_extension'] = 1 if parsed.path.endswith(('.exe', '.zip', '.rar')) else 0

    return features


def build_feature_signals(url: str) -> list:
    features = extract_url_features(url)
    signals = []

    if features['ip'] == 1:
        signals.append(
            schemas.FeatureSignal(
                feature="IP Address in Domain",
                value="Detected",
                impact="High",
                explanation="Legitimate domains usually use names, while raw IP addresses are common in phishing links.",
            )
        )

    if features['shortening_service'] == 1:
        signals.append(
            schemas.FeatureSignal(
                feature="URL Shortener",
                value="Detected",
                impact="High",
                explanation="Shortened links can hide the destination and are frequently used to trick users.",
            )
        )

    if features['punycode'] == 1:
        signals.append(
            schemas.FeatureSignal(
                feature="Punycode Characters",
                value="Detected",
                impact="High",
                explanation="Punycode can imitate trusted domain names by using visually similar characters.",
            )
        )

    if features['https_token'] == 1:
        signals.append(
            schemas.FeatureSignal(
                feature="Misleading HTTPS Token",
                value="Present in hostname",
                impact="High",
                explanation="Using 'https' inside the hostname itself is often a deceptive pattern in phishing URLs.",
            )
        )

    if features['nb_at'] > 0:
        signals.append(
            schemas.FeatureSignal(
                feature="@ Symbol Usage",
                value=str(features['nb_at']),
                impact="High",
                explanation="The '@' symbol can hide the real destination by ignoring everything before it.",
            )
        )

    if features['length_url'] > 75:
        signals.append(
            schemas.FeatureSignal(
                feature="Long URL Length",
                value=str(features['length_url']),
                impact="Medium",
                explanation="Excessively long URLs are often used to obscure suspicious segments.",
            )
        )

    if features['nb_subdomains'] >= 3:
        signals.append(
            schemas.FeatureSignal(
                feature="Too Many Subdomains",
                value=str(features['nb_subdomains']),
                impact="Medium",
                explanation="Unusually deep subdomain chains are common in fake login or redirect pages.",
            )
        )

    if features['prefix_suffix'] == 1:
        signals.append(
            schemas.FeatureSignal(
                feature="Hyphenated Domain",
                value="Detected",
                impact="Medium",
                explanation="Attackers often add hyphens to mimic legitimate brand domains.",
            )
        )

    if features['tld_in_path'] == 1:
        signals.append(
            schemas.FeatureSignal(
                feature="TLD in URL Path",
                value="Detected",
                impact="Medium",
                explanation="Including top-level domain text in the path can be a visual deception tactic.",
            )
        )

    if features['path_extension'] == 1:
        signals.append(
            schemas.FeatureSignal(
                feature="Risky File Extension",
                value="Executable/Archive path",
                impact="Medium",
                explanation="Executable or archive file paths are frequently linked with malware delivery.",
            )
        )

    if features['ratio_digits_url'] > 0.3:
        signals.append(
            schemas.FeatureSignal(
                feature="High Digit Ratio",
                value=f"{features['ratio_digits_url']:.2f}",
                impact="Low",
                explanation="A high number of digits in URLs can indicate auto-generated or suspicious links.",
            )
        )

    if features['nb_dots'] >= 4:
        signals.append(
            schemas.FeatureSignal(
                feature="Many Dots in URL",
                value=str(features['nb_dots']),
                impact="Low",
                explanation="Too many dot-separated segments can be used to imitate trusted domains.",
            )
        )

    if features['nb_dslash'] > 1:
        signals.append(
            schemas.FeatureSignal(
                feature="Multiple Double Slashes",
                value=str(features['nb_dslash']),
                impact="Low",
                explanation="Extra '//' sections can be used to confuse URL structure and hide destination.",
            )
        )

    if not signals:
        signals.append(
            schemas.FeatureSignal(
                feature="No Strong Suspicious Pattern",
                value="Not detected",
                impact="Low",
                explanation="No major phishing-oriented URL feature was detected by rule-based checks.",
            )
        )

    return signals


def get_risk_level(result: str, confidence: float, signals: list) -> str:
    high_count = sum(1 for signal in signals if signal.impact == "High")
    medium_count = sum(1 for signal in signals if signal.impact == "Medium")

    if "Phishing" in result and (confidence >= 0.85 or high_count >= 2):
        return "High"
    if "Phishing" in result and (confidence >= 0.65 or high_count >= 1 or medium_count >= 2):
        return "Medium"
    return "Low"


@app.get("/", tags=["Root"])
def read_root():
    index_path = Path(__file__).parent.parent / "index.html"
    if index_path.exists():
        return FileResponse(index_path)
    return {
        "message": "PhisGuard API is running successfully",
        "version": "1.0.0",
        "status": "active"
    }


@app.get("/api/status", tags=["Root"])
def api_status():
    return {
        "message": "PhisGuard API is running successfully",
        "version": "1.0.0",
        "status": "active"
    }


@app.post("/predict", response_model=schemas.PredictionResponse, tags=["Prediction"])
def predict_phishing(
    request: schemas.URLRequest,
    db: Session = Depends(get_db)
):
    model = get_model()
    url_features = get_url_features()
    
    if model is None or url_features is None:
        raise HTTPException(
            status_code=500,
            detail="ML model not loaded. Please ensure ml_model.pkl and url_features.pkl are available."
        )
    
    try:
        features = extract_url_features(request.url)

        ordered_values = [features.get(col, 0) for col in url_features]
        input_array = np.array([ordered_values], dtype=float)

        prediction = model.predict(input_array)[0]
        probs = model.predict_proba(input_array)[0]
        
        if prediction == 1:
            result = "Phishing Website"
            confidence = float(probs[1])
        else:
            result = "Legitimate Website"
            confidence = float(probs[0])
        
        resolved_user_id = _resolve_prediction_user_id(
            db=db,
            user_id=request.user_id,
            user_email=request.user_email,
        )

        prediction_data = schemas.PredictionCreate(
            user_id=resolved_user_id,
            url=request.url,
            result=result,
            confidence=confidence
        )
        
        db_prediction = crud.create_prediction(db=db, prediction=prediction_data)
        
        return db_prediction
        
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Prediction failed: {str(e)}"
        )


@app.get("/data", tags=["History"])
def get_data(db: Session = Depends(get_db)):
    """Compatibility endpoint equivalent to the previous Flask /data route."""
    predictions = crud.get_predictions(db=db, skip=0, limit=1000)
    return [
        {
            "id": item.id,
            "url": item.url,
            "result": item.result,
            "confidence": item.confidence,
            "created_at": item.created_at.isoformat() if item.created_at else None,
        }
        for item in predictions
    ]


@app.get("/predictions/", response_model=List[schemas.PredictionResponse], tags=["History"])
def get_all_predictions(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    predictions = crud.get_predictions(db=db, skip=skip, limit=limit)
    return predictions


@app.get("/predictions/{prediction_id}", response_model=schemas.PredictionResponse, tags=["History"])
def get_prediction_by_id(
    prediction_id: int,
    db: Session = Depends(get_db)
):
    prediction = crud.get_prediction(db=db, prediction_id=prediction_id)
    if prediction is None:
        raise HTTPException(status_code=404, detail="Prediction not found")
    return prediction


@app.get("/predictions/{prediction_id}/explanation", response_model=schemas.PredictionExplanationResponse, tags=["History"])
def get_prediction_explanation(
    prediction_id: int,
    db: Session = Depends(get_db)
):
    prediction = crud.get_prediction(db=db, prediction_id=prediction_id)
    if prediction is None:
        raise HTTPException(status_code=404, detail="Prediction not found")

    signals = build_feature_signals(prediction.url)
    risk_level = get_risk_level(prediction.result, prediction.confidence, signals)

    return {
        "prediction_id": prediction.id,
        "url": prediction.url,
        "result": prediction.result,
        "confidence": prediction.confidence,
        "risk_level": risk_level,
        "signals": signals,
    }


@app.get("/predictions/user/{user_id}", response_model=List[schemas.PredictionResponse], tags=["History"])
def get_predictions_by_user(
    user_id: int,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    return crud.get_predictions_by_user(db=db, user_id=user_id, skip=skip, limit=limit)


@app.get("/history/predictions", response_model=List[schemas.PredictionResponse], tags=["History"])
def get_predictions_history(
    user_id: Optional[int] = None,
    email: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """Fetch history by user_id or email so frontend sessions remain resilient."""
    user = None

    if user_id is not None:
        user = crud.get_user(db, user_id=user_id)

    if user is None and email:
        user = crud.get_user_by_email(db, email=email)

    if user is None:
        return []

    return crud.get_predictions_by_user(db=db, user_id=user.id, skip=skip, limit=limit)


@app.delete("/predictions/{prediction_id}", tags=["History"])
def delete_prediction(
    prediction_id: int,
    db: Session = Depends(get_db)
):
    deleted = crud.delete_prediction(db=db, prediction_id=prediction_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Prediction not found")
    return {"status": "deleted"}


@app.get("/health", tags=["Health"])
def health_check():
    return {
        "status": "healthy",
        "model_loaded": models is not None,
        "database": "connected"
    }


@app.get("/db/status", tags=["Database"])
def database_status(db: Session = Depends(get_db)):
    """Check database connection and data count"""
    try:
        from app.database import SQLALCHEMY_DATABASE_URL
        
        user_count = db.query(models.User).count()
        prediction_count = db.query(models.Prediction).count()
        
        recent_users = db.query(models.User).order_by(models.User.created_at.desc()).limit(5).all()
        recent_predictions = db.query(models.Prediction).order_by(models.Prediction.created_at.desc()).limit(5).all()
        
        db_type = "PostgreSQL" if "postgresql" in SQLALCHEMY_DATABASE_URL.lower() else "SQLite"
        
        return {
            "status": "connected",
            "database_type": db_type,
            "total_users": user_count,
            "total_predictions": prediction_count,
            "recent_users": [
                {
                    "id": u.id,
                    "email": u.email,
                    "full_name": u.full_name,
                    "created_at": u.created_at.isoformat() if u.created_at else None
                }
                for u in recent_users
            ],
            "recent_predictions": [
                {
                    "id": p.id,
                    "user_id": p.user_id,
                    "url": p.url,
                    "result": p.result,
                    "confidence": p.confidence,
                    "created_at": p.created_at.isoformat() if p.created_at else None
                }
                for p in recent_predictions
            ]
        }
    except Exception as e:
        return {
            "status": "error",
            "message": str(e),
            "type": type(e).__name__
        }


@app.get("/chatbot/diagnostics", tags=["Chatbot"])
def chatbot_diagnostics():
    """List available Gemini models and API key status for debugging."""
    gemini_key = os.getenv("GEMINI_API_KEY")
    google_key = os.getenv("GOOGLE_API_KEY")
    dotenv_key = ""
    try:
        dotenv_key = (dotenv_values(ENV_PATH).get("GEMINI_API_KEY") or "").strip()
    except Exception:
        dotenv_key = ""

    api_key = dotenv_key or gemini_key or google_key
    gemini_key_fingerprint = f"...{gemini_key[-6:]}" if gemini_key and len(gemini_key) >= 6 else "short_or_missing"
    google_key_fingerprint = f"...{google_key[-6:]}" if google_key and len(google_key) >= 6 else "short_or_missing"
    dotenv_key_fingerprint = f"...{dotenv_key[-6:]}" if dotenv_key and len(dotenv_key) >= 6 else "short_or_missing"
    key_fingerprint = f"...{api_key[-6:]}" if api_key and len(api_key) >= 6 else "short_or_missing"

    try:
        if not api_key:
            return {"status": "error", "message": "No API key configured", "api_key_fingerprint": key_fingerprint}

        genai.configure(api_key=api_key)
        all_models = []
        available_models = []
        
        for model in genai.list_models():
            name = getattr(model, "name", "unknown")
            supported = getattr(model, "supported_generation_methods", []) or []
            all_models.append({"name": name, "supports_generateContent": "generateContent" in supported})
            if "generateContent" in supported:
                available_models.append(name)

        return {
            "api_key_present": bool(api_key),
            "api_key_fingerprint": key_fingerprint,
            "effective_key_source": "dotenv" if dotenv_key else ("gemini_env" if gemini_key else ("google_env" if google_key else "none")),
            "dotenv_path": str(ENV_PATH),
            "dotenv_exists": ENV_PATH.exists(),
            "dotenv_key_fingerprint": dotenv_key_fingerprint,
            "gemini_key_fingerprint": gemini_key_fingerprint,
            "google_key_fingerprint": google_key_fingerprint,
            "available_models": available_models,
            "all_models": all_models,
            "total_models": len(all_models),
            "total_available": len(available_models)
        }
    except Exception as e:
        return {
            "status": "error",
            "message": str(e),
            "type": type(e).__name__,
            "api_key_fingerprint": key_fingerprint,
            "effective_key_source": "dotenv" if dotenv_key else ("gemini_env" if gemini_key else ("google_env" if google_key else "none")),
            "dotenv_path": str(ENV_PATH),
            "dotenv_exists": ENV_PATH.exists(),
            "dotenv_key_fingerprint": dotenv_key_fingerprint,
            "gemini_key_fingerprint": gemini_key_fingerprint,
            "google_key_fingerprint": google_key_fingerprint,
            "api_key_present": bool(api_key),
        }


@app.post("/chatbot/query", response_model=schemas.ChatbotResponse, tags=["Chatbot"])
def chatbot_query(request: schemas.ChatbotRequest):
    try:
        reply, source = get_chatbot_reply(
            message=request.message,
            context=request.context,
            user_id=request.user_id,
        )
        return {"reply": reply, "source": source}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Chatbot service error: {str(e)}")


@app.post("/auth/register", response_model=schemas.UserResponse, tags=["Authentication"])
def register_user(
    user: schemas.UserCreate,
    db: Session = Depends(get_db)
):
    try:
        db_user = crud.get_user_by_email(db, email=user.email)
        if db_user:
            raise HTTPException(status_code=400, detail="Email already registered")
        
        new_user = crud.create_user(db=db, user=user)
        return new_user
    except HTTPException:
        raise
    except Exception as e:
        print(f"Error during registration: {type(e).__name__}: {e}")
        import traceback
        traceback.print_exc()
        raise HTTPException(
            status_code=500,
            detail="Registration failed. Please try again with valid details."
        )


@app.post("/auth/login", response_model=schemas.LoginResponse, tags=["Authentication"])
def login_user(
    user_login: schemas.UserLogin,
    db: Session = Depends(get_db)
):
    try:
        user = crud.authenticate_user(db, email=user_login.email, password=user_login.password)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid email or password")
        
        if not user.is_active:
            raise HTTPException(status_code=400, detail="User account is inactive")
        
        token = secrets.token_urlsafe(32)
        
        return {
            "user": user,
            "token": token,
            "message": "Login successful"
        }
    except HTTPException:
        raise
    except Exception as e:
        print(f"Error during login: {type(e).__name__}: {e}")
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Login failed. Please try again.")


@app.get("/auth/users/{user_id}", response_model=schemas.UserResponse, tags=["Authentication"])
def get_user_by_id(
    user_id: int,
    db: Session = Depends(get_db)
):
    user = crud.get_user(db, user_id=user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@app.get("/users", response_model=List[schemas.UserResponse], tags=["Users"])
def list_users(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    return crud.get_users(db=db, skip=skip, limit=limit)


@app.put("/users/{user_id}", response_model=schemas.UserResponse, tags=["Users"])
def update_user(
    user_id: int,
    user_update: schemas.UserUpdate,
    db: Session = Depends(get_db)
):
    updated = crud.update_user(db=db, user_id=user_id, user_update=user_update)
    if not updated:
        raise HTTPException(status_code=404, detail="User not found")
    return updated


@app.delete("/users/{user_id}", tags=["Users"])
def delete_user(
    user_id: int,
    db: Session = Depends(get_db)
):
    deleted = crud.delete_user(db=db, user_id=user_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="User not found")
    return {"status": "deleted"}

