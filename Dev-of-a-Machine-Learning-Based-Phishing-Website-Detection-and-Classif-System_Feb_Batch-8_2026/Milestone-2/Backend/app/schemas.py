from pydantic import BaseModel, Field, HttpUrl, EmailStr
from datetime import datetime
from typing import Optional, List


class URLRequest(BaseModel):
    url: str = Field(..., description="URL to analyze for phishing detection", min_length=1)
    user_id: Optional[int] = Field(None, description="Logged-in user ID for tracking predictions")
    user_email: Optional[str] = Field(None, description="Logged-in user email for fallback identity resolution")
    
    class Config:
        json_schema_extra = {
            "example": {
                "url": "https://example.com",
                "user_id": 1,
                "user_email": "user@example.com"
            }
        }


class PredictionResponse(BaseModel):
    id: int
    user_id: int
    url: str
    result: str
    confidence: float
    created_at: datetime
    
    class Config:
        from_attributes = True
        json_schema_extra = {
            "example": {
                "id": 1,
                "user_id": 1,
                "url": "https://example.com",
                "result": "Legitimate Website",
                "confidence": 0.95,
                "created_at": "2026-02-20T10:30:00"
            }
        }


class FeatureSignal(BaseModel):
    feature: str
    value: str
    impact: str
    explanation: str


class PredictionExplanationResponse(BaseModel):
    prediction_id: int
    url: str
    result: str
    confidence: float
    risk_level: str
    signals: List[FeatureSignal]


class PredictionBase(BaseModel):
    url: str
    result: str
    confidence: float


class PredictionCreate(BaseModel):
    user_id: int
    url: str
    result: str
    confidence: float


class UserAnalyticsResponse(BaseModel):
    total_urls_checked: int
    total_phishing_urls: int
    total_safe_urls: int
    prediction_count: int
    
    class Config:
        json_schema_extra = {
            "example": {
                "total_urls_checked": 15,
                "total_phishing_urls": 3,
                "total_safe_urls": 12,
                "prediction_count": 15
            }
        }


class UserBase(BaseModel):
    email: EmailStr
    full_name: str


class UserCreate(UserBase):
    password: str = Field(
        ...,
        description="User password",
        min_length=6,
        max_length=128
    )
    
    class Config:
        json_schema_extra = {
            "example": {
                "email": "user@example.com",
                "full_name": "John Doe",
                "password": "securepassword123"
            }
        }


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    
    class Config:
        json_schema_extra = {
            "example": {
                "email": "user@example.com",
                "password": "securepassword123"
            }
        }


class UserResponse(UserBase):
    id: int
    is_active: bool
    created_at: datetime
    
    class Config:
        from_attributes = True
        json_schema_extra = {
            "example": {
                "id": 1,
                "email": "user@example.com",
                "full_name": "John Doe",
                "is_active": True,
                "created_at": "2026-02-20T10:30:00"
            }
        }


class LoginResponse(BaseModel):
    user: UserResponse
    token: str
    message: str = "Login successful"
    
    class Config:
        json_schema_extra = {
            "example": {
                "user": {
                    "id": 1,
                    "email": "user@example.com",
                    "full_name": "John Doe",
                    "is_active": True,
                    "created_at": "2026-02-20T10:30:00"
                },
                "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
                "message": "Login successful"
            }
        }


class UserUpdate(BaseModel):
    full_name: Optional[str] = None
    is_active: Optional[bool] = None


class ChatbotRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    user_id: Optional[int] = None
    context: Optional[str] = None


class ChatbotResponse(BaseModel):
    reply: str
    source: str

