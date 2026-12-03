"""
Security utilities: password hashing and JWT token management.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
from hashlib import sha256
from uuid import uuid4

from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from backend.db.session import get_db
from backend.db.models import User, AuthSession
from backend.config.settings import get_settings

# ---- Password hashing (bcrypt) ----
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against its hash."""
    return pwd_context.verify(plain_password, hashed_password)


# ---- JWT ----
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)
COOKIE_NAME = "intrusence_session"

# These are set at startup from Settings
_secret_key: str = ""
_algorithm: str = "HS256"
_expire_minutes: int = 60


def configure_jwt(secret_key: str, algorithm: str, expire_minutes: int) -> None:
    """Called once at startup to inject settings without circular imports."""
    global _secret_key, _algorithm, _expire_minutes
    _secret_key = secret_key
    _algorithm = algorithm
    _expire_minutes = expire_minutes


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a signed JWT with an expiry."""
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=_expire_minutes))
    to_encode.update({"exp": expire, "jti": uuid4().hex})
    return jwt.encode(to_encode, _secret_key, algorithm=_algorithm)


def decode_access_token(token: str) -> dict:
    """Decode and validate a JWT. Raises HTTPException on failure."""
    try:
        payload = jwt.decode(token, _secret_key, algorithms=[_algorithm], options={"require_exp": True, "require_sub": True})
        return payload
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def token_digest(token: str) -> str:
    return sha256(token.encode("utf-8")).hexdigest()


def issue_session(db: Session, user: User) -> str:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=_expire_minutes)
    token = create_access_token({"sub": user.username, "role": user.role})
    db.query(AuthSession).filter(AuthSession.expires_at <= now.replace(tzinfo=None)).delete()
    db.add(AuthSession(token_digest=token_digest(token), user_id=user.id,
                       expires_at=expires.replace(tzinfo=None)))
    db.commit()
    return token


def require_browser_origin(request: Request) -> None:
    """Protect browser writes, including login, with an exact origin and custom header."""
    origin = request.headers.get("origin")
    if origin not in get_settings().allowed_origins_list or request.headers.get("x-intrusence-csrf") != "1":
        raise HTTPException(status_code=403, detail="Browser request origin or CSRF header invalid")


def session_token(request: Request, bearer: Optional[str] = Depends(oauth2_scheme)) -> str:
    if bearer:
        return bearer
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required",
                            headers={"WWW-Authenticate": "Bearer"})
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        require_browser_origin(request)
    return token


def get_current_user(token: str = Depends(session_token), db: Session = Depends(get_db)) -> User:
    payload = decode_access_token(token)
    record = db.get(AuthSession, token_digest(token))
    if record is None or record.expires_at <= datetime.now(timezone.utc).replace(tzinfo=None):
        raise HTTPException(status_code=401, detail="Session expired or revoked")
    user = db.get(User, record.user_id)
    if user is None or user.username != payload.get("sub"):
        raise HTTPException(status_code=401, detail="User not found")
    if user.role not in {"admin", "analyst", "viewer"}:
        raise HTTPException(status_code=403, detail="Unsupported user role")
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """FastAPI dependency: require the user to be an admin."""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required",
        )
    return current_user


def require_analyst_or_admin(current_user: User = Depends(get_current_user)) -> User:
    """Allow only authenticated users with a write-capable role."""
    if current_user.role not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin access required")
    return current_user
