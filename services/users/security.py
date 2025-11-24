from datetime import datetime, timedelta
from pathlib import Path
import hashlib
import os
import jwt
from passlib.context import CryptContext
from cryptography.fernet import Fernet
from dotenv import load_dotenv

from fastapi import HTTPException, status

# -----------------------------------------
# LOAD ENV VARIABLES
# -----------------------------------------
env_path = Path(__file__).resolve().parent / ".env"
load_dotenv(env_path)

# Do NOT change these
JWT_SECRET = os.getenv("JWT_SECRET")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM")
AES_SECRET_KEY = os.getenv("AES_SECRET_KEY")

if not AES_SECRET_KEY:
    raise Exception("AES_SECRET_KEY missing in .env")

# -----------------------------------------
# CRYPTO OBJECTS
# -----------------------------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
fernet = Fernet(AES_SECRET_KEY)

# =============================================================
#  OAuth2PasswordBearer REMOVED — Gateway-style Bearer tokens
# =============================================================


# -----------------------------------------
# PASSWORD HASHING
# -----------------------------------------
def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


# -----------------------------------------
# EMAIL ENCRYPTION + HASHING
# -----------------------------------------
def encrypt_data(data: str) -> str:
    return fernet.encrypt(data.encode()).decode()


def decrypt_data(data: str) -> str:
    return fernet.decrypt(data.encode()).decode()


def hash_email(email: str) -> str:
    return hashlib.sha256(email.encode()).hexdigest()


# -----------------------------------------
# JWT CREATION  (UPDATED FOR ROLES)
# -----------------------------------------
def create_access_token(data: dict, expires_minutes: int = 15):
    """
    'data' MUST contain:
        - "sub": email
        - "role": "user" | "admin"
    """
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})

    token = jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token


# -----------------------------------------
# JWT VERIFICATION  (UPDATED FOR ROLES)
# -----------------------------------------
def verify_access_token(token: str):
    """
    Returns:
        { "email": email, "role": role }
    or:
        None (if token invalid)
    """
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])

        email = payload.get("sub")
        role = payload.get("role")

        if not email:
            return None

        return {"email": email, "role": role}

    except Exception:
        return None
