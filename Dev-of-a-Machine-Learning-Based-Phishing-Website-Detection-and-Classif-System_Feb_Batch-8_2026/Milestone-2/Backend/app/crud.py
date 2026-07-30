from sqlalchemy.orm import Session
from app import models, schemas
from typing import List, Optional
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def create_user(db: Session, user: schemas.UserCreate) -> models.User:
    hashed_password = get_password_hash(user.password)
    db_user = models.User(
        email=user.email,
        full_name=user.full_name,
        hashed_password=hashed_password
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user


def get_user_by_email(db: Session, email: str) -> Optional[models.User]:
    return db.query(models.User).filter(models.User.email == email).first()


def get_user(db: Session, user_id: int) -> Optional[models.User]:
    return db.query(models.User).filter(models.User.id == user_id).first()


def get_users(db: Session, skip: int = 0, limit: int = 100) -> List[models.User]:
    return db.query(models.User).offset(skip).limit(limit).all()


def update_user(db: Session, user_id: int, user_update: schemas.UserUpdate) -> Optional[models.User]:
    db_user = db.query(models.User).filter(models.User.id == user_id).first()
    if not db_user:
        return None

    update_data = user_update.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(db_user, field, value)

    db.commit()
    db.refresh(db_user)
    return db_user


def delete_user(db: Session, user_id: int) -> bool:
    db_user = db.query(models.User).filter(models.User.id == user_id).first()
    if db_user:
        db.delete(db_user)
        db.commit()
        return True
    return False


def authenticate_user(db: Session, email: str, password: str) -> Optional[models.User]:
    user = get_user_by_email(db, email)
    if not user:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


def create_prediction(db: Session, prediction: schemas.PredictionCreate) -> models.Prediction:
    db_prediction = models.Prediction(
        user_id=prediction.user_id,
        url=prediction.url,
        result=prediction.result,
        confidence=prediction.confidence
    )
    db.add(db_prediction)
    db.commit()
    db.refresh(db_prediction)
    return db_prediction


def get_prediction(db: Session, prediction_id: int) -> Optional[models.Prediction]:
    return db.query(models.Prediction).filter(models.Prediction.id == prediction_id).first()


def get_predictions(db: Session, skip: int = 0, limit: int = 100) -> List[models.Prediction]:
    return (
        db.query(models.Prediction)
        .order_by(models.Prediction.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


def get_predictions_by_user(db: Session, user_id: int, skip: int = 0, limit: int = 100) -> List[models.Prediction]:
    return (
        db.query(models.Prediction)
        .filter(models.Prediction.user_id == user_id)
        .order_by(models.Prediction.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


def get_user_analytics(db: Session, user_id: int) -> schemas.UserAnalyticsResponse:
    total_predictions = db.query(models.Prediction).filter(
        models.Prediction.user_id == user_id
    ).count()
    
    phishing_count = db.query(models.Prediction).filter(
        models.Prediction.user_id == user_id,
        models.Prediction.result == "Phishing Website"
    ).count()
    
    safe_count = db.query(models.Prediction).filter(
        models.Prediction.user_id == user_id,
        models.Prediction.result == "Legitimate Website"
    ).count()
    
    return schemas.UserAnalyticsResponse(
        total_urls_checked=total_predictions,
        total_phishing_urls=phishing_count,
        total_safe_urls=safe_count,
        prediction_count=total_predictions
    )


def delete_prediction(db: Session, prediction_id: int) -> bool:
    db_prediction = db.query(models.Prediction).filter(models.Prediction.id == prediction_id).first()
    if db_prediction:
        db.delete(db_prediction)
        db.commit()
        return True
    return False
