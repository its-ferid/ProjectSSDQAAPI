import os
print("RUNNING FILE:", os.path.abspath(__file__))

from fastapi import FastAPI, Request, HTTPException
from fastapi.openapi.utils import get_openapi
from fastapi.security import HTTPBearer
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
import httpx
import os
import jwt  # ✔ PyJWT (correct one)
from dotenv import load_dotenv
import logging
from pydantic import BaseModel, EmailStr


# -----------------------------------------
# Load environment
# -----------------------------------------
load_dotenv()

JWT_SECRET = os.getenv("JWT_SECRET")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM")
USER_SERVICE_URL = os.getenv("USER_SERVICE_URL")
RATE_LIMIT = os.getenv("RATE_LIMIT", "5/minute")


# -----------------------------------------
# Logging
# -----------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)


# -----------------------------------------
# Middleware
# -----------------------------------------
middleware = [
    Middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    ),
    Middleware(
        TrustedHostMiddleware,
        allowed_hosts=["localhost", "127.0.0.1", "gateway"],
    ),
]


# -----------------------------------------
# App init
# -----------------------------------------
app = FastAPI(
    title="Secure API Gateway",
    version="1.1",
    swagger_ui_parameters={"persistAuthorization": True},
)


# -----------------------------------------
# Rate limiter
# -----------------------------------------
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter


@app.middleware("http")
async def log_requests(request: Request, call_next):
    logging.info(f"{request.client.host} - {request.method} {request.url.path}")
    return await call_next(request)


# -----------------------------------------
# Swagger Auth (HTTP Bearer)
# -----------------------------------------
security = HTTPBearer()


# -----------------------------------------
# Schemas
# -----------------------------------------
class RegisterSchema(BaseModel):
    email: EmailStr
    password: str


class LoginSchema(BaseModel):
    email: EmailStr
    password: str


# -----------------------------------------
# Manual JWT verification (cannot be bypassed)
# -----------------------------------------
def validate_jwt_from_request(request: Request):
    auth_header = request.headers.get("Authorization")

    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")

    token = auth_header.split(" ")[1]

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        sub = payload.get("sub")
        if not sub:
            raise HTTPException(status_code=401, detail="Invalid token payload")
        return sub
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


# -----------------------------------------
# Routes
# -----------------------------------------
@app.get("/")
@limiter.limit(RATE_LIMIT)
async def root(request: Request):
    return {"message": "Secure Gateway is running"}


@app.post("/register")
@limiter.limit(RATE_LIMIT)
async def register_user(request: Request, payload: RegisterSchema):
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(f"{USER_SERVICE_URL}/register", json=payload.dict())
        except httpx.HTTPError:
            raise HTTPException(status_code=503, detail="User service unavailable")

    return JSONResponse(status_code=resp.status_code, content=resp.json())


@app.post("/login")
@limiter.limit(RATE_LIMIT)
async def login_user(request: Request, payload: LoginSchema):
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(f"{USER_SERVICE_URL}/login", json=payload.dict())
        except httpx.HTTPError:
            raise HTTPException(status_code=503, detail="User service unavailable")

    return JSONResponse(status_code=resp.status_code, content=resp.json())


# -----------------------------------------
# Protected Route — cannot be bypassed
# -----------------------------------------
@app.get("/protected")
@limiter.limit(RATE_LIMIT)
async def protected_route(request: Request):
    email = validate_jwt_from_request(request)
    return {"message": f"Access granted for {email}"}


# -----------------------------------------
# Custom OpenAPI to restore Swagger lock
# -----------------------------------------
def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema

    openapi_schema = get_openapi(
        title=app.title,
        version=app.version,
        routes=app.routes,
    )

    # Ensure the security scheme exists
    openapi_schema.setdefault("components", {}).setdefault("securitySchemes", {})

    openapi_schema["components"]["securitySchemes"]["BearerAuth"] = {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "JWT",
    }

    # Add lock only to /protected
    for path, path_item in openapi_schema.get("paths", {}).items():
        if path == "/protected":
            for method_name, method_def in path_item.items():
                if method_name.lower() in ["get"]:
                    method_def["security"] = [{"BearerAuth": []}]

    app.openapi_schema = openapi_schema
    return app.openapi_schema


app.openapi = custom_openapi
