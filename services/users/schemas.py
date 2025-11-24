from pydantic import BaseModel, EmailStr, validator
import re

# -----------------------
# UserCreate (register)
# -----------------------
class UserCreate(BaseModel):
    email: EmailStr
    password: str

    @validator("password")
    def validate_password_strength(cls, v):
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        if not re.search(r"[a-z]", v):
            raise ValueError("Password must contain at least one lowercase letter.")
        if not re.search(r"[A-Z]", v):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not re.search(r"[0-9]", v):
            raise ValueError("Password must contain at least one digit.")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", v):
            raise ValueError("Password must contain at least one special character.")
        return v


# -----------------------
# UserResponse
# -----------------------
class UserResponse(BaseModel):
    id: int
    email: EmailStr
    role: str  # 👈 RBAC: expose role in responses

    class Config:
        from_attributes = True   # Pydantic v2 replacement for orm_mode


# -----------------------
# UserLogin
# -----------------------
class UserLogin(BaseModel):
    email: EmailStr
    password: str


# -----------------------
# Token (JWT Response)
# -----------------------
class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


# =====================================================
#  CRUD SCHEMAS
# =====================================================

# -------- READ ----------
class UserRead(BaseModel):
    id: int
    email: EmailStr
    role: str  # 👈 include role here too if used in admin/list endpoints

    class Config:
        from_attributes = True


# -------- UPDATE ----------
class UserUpdate(BaseModel):
    email: EmailStr | None = None
    password: str | None = None

    @validator("password")
    def validate_password_strength(cls, v):
        if v is None:
            return v
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        if not re.search(r"[a-z]", v):
            raise ValueError("Password must contain at least one lowercase letter.")
        if not re.search(r"[A-Z]", v):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not re.search(r"[0-9]", v):
            raise ValueError("Password must contain at least one digit.")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", v):
            raise ValueError("Password must contain at least one special character.")
        return v


# -------- DELETE ----------
class UserDeleteResponse(BaseModel):
    message: str



class AdminResetPassword(BaseModel):
    new_password: str

    @validator("new_password")
    def validate_password_strength(cls, v):
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        if not re.search(r"[a-z]", v):
            raise ValueError("Password must contain at least one lowercase letter.")
        if not re.search(r"[A-Z]", v):
            raise ValueError("Password must contain at least one uppercase letter.")
        if not re.search(r"[0-9]", v):
            raise ValueError("Password must contain at least one digit.")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", v):
            raise ValueError("Password must contain at least one special character.")
        return v
