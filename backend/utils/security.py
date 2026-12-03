"""
Security utilities: password hashing and JWT token management.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional

from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from backend.db.session import get_db
from backend.db.models import User

# ---- Password hashing (bcrypt) ----
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against its hash."""
    return pwd_context.verify(plain_password, hashed_password)


# ---- JWT ----
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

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
    to_encode.update({"exp": expire})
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


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    """FastAPI dependency: extract user from JWT, look up in DB."""
    payload = decode_access_token(token)
    username: Optional[str] = payload.get("sub")
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing subject claim",
        )
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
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
