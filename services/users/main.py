from fastapi import FastAPI, HTTPException, Depends, status, Request
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from . import models, schemas, security, database

app = FastAPI(title="User Service", version="1.0")

# ==============================
# SECURITY — Same as Gateway
# ==============================
bearer_scheme = HTTPBearer()

def get_token_from_header(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)):
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    return credentials.credentials  # return raw token string


# ==============================
# Database Dependency
# ==============================
def get_db():
    db = database.SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ==============================
# GET CURRENT USER (RBAC Updated)
# ==============================
def get_current_user(
    token: str = Depends(get_token_from_header),
    db: Session = Depends(get_db)
):
    token_data = security.verify_access_token(token)

    if not token_data:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    email = token_data["email"]
    token_role = token_data.get("role")

    # Lookup user by hashed email
    user = db.query(models.User).filter(
        models.User.email_hash == security.hash_email(email)
    ).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Enforce DB role as source of truth
    if token_role is not None and token_role != user.role:
        raise HTTPException(status_code=403, detail="Role mismatch or revoked")

    return user


# ==============================
# REQUIRE ADMIN
# ==============================
def require_admin(current_user: models.User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return current_user


# ==============================
# BRUTE FORCE PROTECTION
# ==============================
FAILED_ATTEMPTS = {}
MAX_ATTEMPTS = 5
LOCK_DURATION_MINUTES = 15


# ==============================
# REGISTER
# ==============================
@app.post("/register", response_model=schemas.UserResponse, status_code=201)
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):

    email_hash = security.hash_email(user.email)
    existing = db.query(models.User).filter(models.User.email_hash == email_hash).first()

    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    hashed_pw = security.hash_password(user.password)

    new_user = models.User(
        email=user.email,
        hashed_password=hashed_pw,
        role="user"  # default role
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return new_user


# ==============================
# LOGIN  (UPDATED: add role to JWT)
# ==============================
@app.post("/login", response_model=schemas.Token)
def login(user: schemas.UserLogin, db: Session = Depends(get_db)):

    email_hash = security.hash_email(user.email)
    now = datetime.utcnow()

    info = FAILED_ATTEMPTS.get(user.email)
    if info and "lock_until" in info and info["lock_until"] > now:
        minutes_left = int((info["lock_until"] - now).total_seconds() // 60)
        raise HTTPException(
            status_code=403,
            detail=f"Too many failed attempts. Try again in {minutes_left} minutes."
        )

    db_user = db.query(models.User).filter(models.User.email_hash == email_hash).first()

    if not db_user or not security.verify_password(user.password, db_user.hashed_password):

        info = FAILED_ATTEMPTS.get(user.email, {"count": 0})
        info["count"] += 1

        if info["count"] >= MAX_ATTEMPTS:
            info["lock_until"] = now + timedelta(minutes=LOCK_DURATION_MINUTES)
            info["count"] = 0
            FAILED_ATTEMPTS[user.email] = info

            raise HTTPException(
                status_code=403,
                detail=f"Account locked for {LOCK_DURATION_MINUTES} minutes."
            )

        FAILED_ATTEMPTS[user.email] = info
        remaining = MAX_ATTEMPTS - info["count"]

        raise HTTPException(
            status_code=401,
            detail=f"Invalid credentials. {remaining} attempts left."
        )

    FAILED_ATTEMPTS.pop(user.email, None)

    # 👇 Include role in JWT now
    token = security.create_access_token({
        "sub": db_user.email,
        "role": db_user.role
    })

    return {"access_token": token, "token_type": "bearer"}


# ==============================
# GET MY PROFILE
# ==============================
@app.get("/me", response_model=schemas.UserResponse)
def get_me(current_user: models.User = Depends(get_current_user)):
    return current_user


# ==============================
# UPDATE MY PROFILE
# ==============================
@app.put("/me", response_model=schemas.UserResponse)
def update_me(
    update: schemas.UserUpdate,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    if update.email:
        current_user.email = update.email

    if update.password:
        current_user.hashed_password = security.hash_password(update.password)

    db.commit()
    db.refresh(current_user)

    return current_user


# ==============================
# DELETE MY ACCOUNT
# ==============================
@app.delete("/me", status_code=204)
def delete_me(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    db.delete(current_user)
    db.commit()
    return {"message": "Account deleted"}


# ==============================
# ADMIN — LIST ALL USERS
# ==============================
@app.get("/users", response_model=list[schemas.UserResponse])
def admin_list_users(
    current_user: models.User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    return db.query(models.User).all()


# ==============================
# ADMIN — GET USER BY ID
# ==============================
@app.get("/users/{user_id}", response_model=schemas.UserResponse)
def admin_get_user(
    user_id: int,
    current_user: models.User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return user


# ==============================
# ADMIN — DELETE USER BY ID
# ==============================
@app.delete("/users/{user_id}", status_code=204)
def admin_delete_user(
    user_id: int,
    current_user: models.User = Depends(require_admin),
    db: Session = Depends(get_db)
):

    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    db.delete(user)
    db.commit()
    return {"message": "User deleted"}


# ==============================
# ADMIN — PROMOTE USER TO ADMIN
# ==============================
@app.post("/admin/promote/{user_id}", response_model=schemas.UserResponse)
def admin_promote_user(
    user_id: int,
    current_user: models.User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    user = db.query(models.User).filter(models.User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.role = "admin"
    db.commit()
    db.refresh(user)

    return user


# ==============================
# ADMIN — DEMOTE USER TO NORMAL
# ==============================
@app.post("/admin/demote/{user_id}", response_model=schemas.UserResponse)
def admin_demote_user(
    user_id: int,
    current_user: models.User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    user = db.query(models.User).filter(models.User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Prevent removing your own admin role accidentally
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="You cannot demote yourself")

    user.role = "user"
    db.commit()
    db.refresh(user)

    return user

# ==============================
# ADMIN — RESET USER PASSWORD
# ==============================
@app.post("/admin/reset-password/{user_id}", response_model=schemas.UserResponse)
def admin_reset_password(
    user_id: int,
    payload: schemas.AdminResetPassword,
    current_user: models.User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    user = db.query(models.User).filter(models.User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Optional security: admin cannot reset their own password from here
    if user.id == current_user.id:
        raise HTTPException(
            status_code=400,
            detail="Admins cannot reset their own password using admin endpoint"
        )

    # Hash new password
    hashed_pw = security.hash_password(payload.new_password)
    user.hashed_password = hashed_pw

    db.commit()
    db.refresh(user)

    return user

