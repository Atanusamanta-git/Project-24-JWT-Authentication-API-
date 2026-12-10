"""
Small JWT authentication demo (FastAPI + PyJWT)

Run:
    pip install fastapi uvicorn pyjwt
    uvicorn main:app --reload

Then open http://127.0.0.1:8000/docs to test it in the browser.
"""
from datetime import datetime, timedelta, timezone

import jwt  # PyJWT
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

# --- Settings -------------------------------------------------------------
SECRET_KEY = "change-this-to-a-long-random-secret"  # keep secret in real apps!
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 30

app = FastAPI(title="JWT Demo")
bearer_scheme = HTTPBearer()

# --- Fake database (a dict, so we can focus on JWT) -----------------------
# Real apps store HASHED passwords (e.g. bcrypt). Plain text is for learning only.
USERS = {
    "alice": {"password": "alice123", "role": "admin"},
    "bob": {"password": "bob123", "role": "user"},
}


class LoginRequest(BaseModel):
    username: str
    password: str


# --- JWT helpers ----------------------------------------------------------
def create_access_token(username: str, role: str) -> str:
    """Build a token containing who the user is and when it expires."""
    payload = {
        "sub": username,  # "subject" = the user
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> dict:
    """Read the token from the 'Authorization: Bearer <token>' header and verify it."""
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")
    return {"username": payload["sub"], "role": payload["role"]}


# --- Routes ---------------------------------------------------------------
@app.get("/")
def public():
    """Anyone can call this: no token needed."""
    return {"message": "Public route. No login required."}


@app.post("/login")
def login(data: LoginRequest):
    """Check username/password and return a JWT."""
    user = USERS.get(data.username)
    if not user or user["password"] != data.password:
        raise HTTPException(status_code=401, detail="Wrong username or password")
    token = create_access_token(data.username, user["role"])
    return {"access_token": token, "token_type": "bearer"}


@app.get("/profile")
def profile(current_user: dict = Depends(get_current_user)):
    """Needs a valid token."""
    return {"message": f"Hello {current_user['username']}!", "role": current_user["role"]}


@app.get("/admin")
def admin_only(current_user: dict = Depends(get_current_user)):
    """Needs a valid token AND the 'admin' role."""
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    return {"message": "Welcome to the admin area."}