# URLPredictor - Phishing Website Detection System

## Project Overview

URLPredictor is a complete web application that uses machine learning to detect phishing websites in real-time. Users register, create an account, and check URLs to determine if they are phishing attempts or legitimate websites with high accuracy.

The project consists of two main milestones:
- **Milestone 1**: Machine Learning model training and testing
- **Milestone 2**: Full-stack web application with user authentication and dashboard

---

## Features

**Smart ML Model** - Trained on real phishing and legitimate website data
**User Authentication** - Secure registration and login with encrypted passwords
**Real-time Prediction** - Instantly checks URLs for phishing attempts
**Interactive Dashboard** - View all your past predictions and analytics
**Prediction History** - Complete record of every URL you've checked
**Visual Analytics** - Charts showing phishing vs legitimate website breakdown
**Responsive Design** - Works perfectly on desktop and mobile devices
**Fast & Accurate** - High accuracy phishing detection

---

## Project Structure

```
Project-Root/
│
├── Milestone-1/                    
│   ├── dataset_phishing.csv       
│   ├── main.py                    
│   ├── website_detection.py       
│   ├── index.html                 
│   └── README.md
│
└── Milestone-2/                    
    │
    ├── Backend/                    
    │   ├── app/
    │   │   ├── main.py            
    │   │   ├── models.py          
    │   │   ├── schemas.py         
    │   │   ├── crud.py            
    │   │   ├── database.py      
    │   │   └── __init__.py
    │   │
    │   ├── alembic/               
    │   ├── ml_model.pkl           
    │   ├── url_features.pkl      
    │   ├── urlpredictor.db       
    │   ├── requirements.txt       
    │   └── README.md
    │
    └── Frontend/                  
        ├── index.html             
        ├── login.html             
        ├── registration.html      
        ├── dashboard.html         
        ├── index.css              
        ├── login.css              
        ├── registration.css       
        └── dashboard.css          
```

---

## Technology Stack

### Backend
- **FastAPI** - Modern Python web framework for building APIs
- **SQLAlchemy** - Database ORM for Python
- **SQLite** - Lightweight embedded database
- **Pydantic** - Data validation using Python type hints
- **Passlib** - Secure password hashing and verification

### Frontend
- **HTML5** - Semantic markup
- **CSS3** - Modern styling with animations
- **Tailwind CSS** - Utility-first CSS framework
- **JavaScript (Vanilla)** - No frameworks, pure JavaScript
- **Chart.js** - Beautiful charts and visualizations

### Machine Learning
- **scikit-learn** - ML algorithms and utilities
- **XGBoost** - Gradient boosting for classification
- **Pandas** - Data manipulation
- **NumPy** - Numerical computing
- **Joblib** - Model serialization

---

## Database Schema

### Users Table
| Column | Type | Description |
|--------|------|-------------|
| id | Integer | Auto-incrementing user ID (Primary Key) |
| full_name | String | User's full name |
| email | String | Email address (unique, required) |
| hashed_password | String | Encrypted password |
| is_active | Boolean | Account status (default: true) |
| created_at | DateTime | Account creation timestamp |
| updated_at | DateTime | Last profile update timestamp |

### Predictions Table
| Column | Type | Description |
|--------|------|-------------|
| id | Integer | Auto-incrementing prediction ID (Primary Key) |
| user_id | Integer | Reference to user (Foreign Key) |
| url | String | The URL that was analyzed |
| result | String | "Phishing Website" or "Legitimate Website" |
| confidence | Float | Confidence score (0.0 to 1.0, 0.95 = 95%) |
| created_at | DateTime | When prediction was made |

---

## Getting Started

### Prerequisites
- **Python 3.8 or higher** - Programming language
- **pip** - Python package manager (comes with Python)
- **Modern web browser** - Chrome, Firefox, Safari, or Edge
- **8 GB RAM minimum** - For running both servers

### Step-by-Step Setup

#### 1. Clone or Download the Project
```bash
cd ~

```

#### 2. Setup Backend

**Navigate to backend:**
```bash
cd "Milestone-2/Backend"
```

**Create virtual environment:**
```bash
python -m venv venv
```

**Activate virtual environment:**
```bash
.\venv\Scripts\Activate

source venv/bin/activate
```

**Install dependencies:**
```bash
pip install -r requirements.txt
```

**Start backend server:**
```bash
uvicorn app.main:app --reload
```

Backend will be available at: `http://localhost:8000`

#### 3. Setup Frontend

**In a new terminal, navigate to frontend:**
```bash
cd "Milestone-2/Frontend"
```

**Start frontend server:**
```bash
python -m http.server 5500
```

Frontend will be available at: `http://localhost:5500`

---

## How to Use the Application

### 1. Create Your Account
- Navigate to http://localhost:5500
- Click **"Sign Up"** button
- Enter your full name, email, and password
- Click **"Create Account"**
- You'll be automatically logged in and redirected to dashboard

### 2. Login
- Under **"Sign In"** link
- Enter your email and password
- Click **"Sign in"** button
- You'll see your dashboard

### 3. Check a URL for Phishing
- Enter any URL in the **"Enter URL to Check"** input box
  - Example: `https://www.google.com` or `https://suspicious-site.xyz`
- Click **"Check URL"** button or press Enter
- Wait for the analysis (takes 1-2 seconds)
- See the result:
  - **Green** = Legitimate Website (safe to visit)
  - **Red** = Phishing Website (do not click)
- Confidence percentage shows how sure the AI is

### 4. View Your History & Analytics
- **Search History Table** - All URLs you've checked with dates
- **Analytics Chart** - Visual breakdown of phishing vs legitimate websites
- **Statistics** - Total checked, phishing count, legitimate count

---

## API Endpoints

### Authentication

**Register New User**
```
POST /auth/register
Body: {
  "full_name": "John Doe",
  "email": "john@example.com",
  "password": "MySecurePassword123"
}
Response: User details + auth token
```

**Login User**
```
POST /auth/login
Body: {
  "email": "john@example.com",
  "password": "MySecurePassword123"
}
Response: User details + auth token
```

### Predictions

**Check URL for Phishing**
```
POST /predict
Body: {
  "url": "https://example.com",
  "user_id": 1
}
Response: {
  "id": 42,
  "url": "https://example.com",
  "result": "Legitimate Website",
  "confidence": 0.95,
  "created_at": "2026-03-02T10:30:00"
}
```

**Get All User Predictions**
```
GET /predictions/user/1
Response: [
  { prediction_1 },
  { prediction_2 },
  ...
]
```

---

## Machine Learning Details

### How It Works

1. **URL Feature Extraction**
   - Analyzes URL structure
   - Checks domain characteristics
   - Examines special characters and patterns
   - Extracts ~50 different features

2. **Model Prediction**
   - Pre-trained XGBoost model processes features
   - Outputs probability score (0.0 to 1.0)
   - Converts to classification (Phishing vs Legitimate)

3. **Confidence Score**
   - 0.90-1.00 = Very confident in prediction
   - 0.70-0.89 = Confident
   - 0.50-0.69 = Moderate confidence
   - Below 0.50 = Low confidence

### Model Accuracy
- **Training Accuracy**: ~98%
- **Validation Accuracy**: ~96%
- **Test Accuracy**: ~95%

---

## Troubleshooting

### Backend Won't Start

**Problem**: "IndentationError" or "ModuleNotFoundError"
```bash
Remove-Item -Recurse -Force venv
python -m venv venv
.\venv\Scripts\Activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

### Connection Error Messages

**Problem**: "Error: Could not connect to API server"
```
Solution:
1. Make sure backend is running (http://localhost:8000)
2. Check that frontend is running (http://localhost:5500)
3. Verify both terminals show no error messages
4. Refresh the browser page
```

### Database Issues

**Problem**: "Database locked" or old data appearing
```bash

Remove-Item urlpredictor.db

```

### Frontend Shows Old Content

**Problem**: Seeing outdated pages or styles
```
Solution:
1. Press Ctrl+Shift+Delete to open cache settings
2. Clear all cache and cookies
3. Or use hard refresh: Ctrl+F5
4. Close and reopen browser completely
```

### Python Not Found

**Problem**: "'python' is not recognized"
```bash
python3 -m venv venv
python3 -m pip install -r requirements.txt
```

---

## File Descriptions

### Backend Files

**main.py**
- Contains all API routes
- User registration, login, logout
- URL prediction endpoint
- User analytics endpoint

**models.py**
- SQLAlchemy database models
- User table definition
- Prediction table definition
- Table relationships

**schemas.py**
- Pydantic validation schemas
- Request validation
- Response formatting
- Data type checking

**crud.py**
- Database Create, Read, Update, Delete operations
- User creation and retrieval
- Prediction storage and retrieval
- Password hashing functions

**database.py**
- SQLite database connection setup
- Session management
- Engine configuration

### Frontend Files

**dashboard.html**
- Main application interface
- URL input form
- Result display
- History table
- Analytics chart

**login.html**
- User login page
- Email and password input
- Form validation
- Authentication handling

**registration.html**
- User signup page
- Full name, email, password input
- Password confirmation
- Account creation

**index.html**
- Home/landing page
- Project information
- Links to login and signup

### CSS Files
- **dashboard.css** - Dashboard styling
- **login.css** - Login page styling
- **registration.css** - Registration page styling
- **index.css** - Home page styling

---

## Development Tips

### Testing URLs

**Safe Test URLs (Legitimate)**
- https://www.google.com
- https://www.github.com
- https://www.python.org

**Known Phishing Patterns**
- URLs with multiple subdomains
- Extra dashes or numbers in domain
- Misspelled popular sites
- Non-HTTPS connections
