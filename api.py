from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware  # NEW
from pydantic import BaseModel
# We import the logic you already wrote!
from analyzer import assess_strength, generate_secure_password, load_breach_database

# Initialize the web app and load the database into memory once
app = FastAPI(title="Enterprise Password Security API")

# --- NEW: CORS CONFIGURATION ---
# This tells FastAPI to allow requests from your React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # In production, this would be your exact website URL
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

breach_db = load_breach_database()

# Define the exact JSON structure we expect from the user
class PasswordRequest(BaseModel):
    password: str

# --- ENDPOINT 1: The Auditor ---
@app.post("/api/audit")
def audit_password(request: PasswordRequest):
    """Takes a password and returns a security score and vulnerability list."""
    score, feedback = assess_strength(request.password, breach_db)
    
    # We return standard JSON that any frontend (like React) can easily read
    return {
        "password_tested": request.password,
        "score": score,
        "max_score": 5,
        "is_compliant": score == 5 and len(feedback) == 0,
        "vulnerabilities": feedback
    }

# --- ENDPOINT 2: The Generator ---
@app.get("/api/generate")
def generate_password():
    """Generates a mathematically secure 16-character credential."""
    secure_pass = generate_secure_password()
    return {
        "generated_credential": secure_pass,
        "length": 16,
        "entropy_status": "High"
    }