"""Browser cookie sessions and compatible revocable API bearer tokens."""
import time
from collections import OrderedDict
from threading import Lock
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session
from backend.db.session import get_db
from backend.db.models import User, AuthSession
from backend.schemas.auth import LoginRequest, TokenResponse, UserResponse
from backend.config.settings import get_settings
from backend.utils.security import (
    verify_password, issue_session, get_current_user, session_token,
    token_digest, require_browser_origin, COOKIE_NAME,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
_attempts = OrderedDict()
_lock = Lock()
WINDOW = 60
MAX_KEYS = 10000


def _reserve_attempt(ip: str, username: str) -> None:
    """Bounded, synchronized per-process limiter; count before password verification."""
    now = time.monotonic()
    keys = [(("ip", ip), 20), (("account", ip, username.casefold()), 5)]
    with _lock:
        while _attempts:
            first = next(iter(_attempts))
            if _attempts[first][-1] > now - WINDOW:
                break
            _attempts.popitem(last=False)
        for key, maximum in keys:
            recent = [t for t in _attempts.get(key, []) if t > now - WINDOW]
            if len(recent) >= maximum:
                raise HTTPException(status_code=429, detail={"error": {"code": "RATE_LIMITED", "message": "Too many login attempts. Try again in 60 seconds."}}, headers={"Retry-After": "60"})
        new_keys = sum(key not in _attempts for key, _ in keys)
        if len(_attempts) + new_keys > MAX_KEYS:
            raise HTTPException(status_code=429, detail="Login temporarily rate limited", headers={"Retry-After": "60"})
        for key, _ in keys:
            _attempts[key] = [t for t in _attempts.get(key, []) if t > now - WINDOW] + [now]
            _attempts.move_to_end(key)


def authenticate(body: LoginRequest, request: Request, db: Session) -> User:
    ip = request.client.host if request.client else "unknown"
    _reserve_attempt(ip, body.username)
    user = db.query(User).filter(User.username == body.username).first()
    try:
        valid = user is not None and verify_password(body.password, user.password_hash)
    except ValueError:
        valid = False
    if not valid or user.role not in {"admin", "analyst", "viewer"}:
        raise HTTPException(status_code=401, detail={"error": {"code": "AUTH_FAILED", "message": "Invalid username or password"}})
    with _lock:
        _attempts.pop(("account", ip, body.username.casefold()), None)
    return user


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    """API clients retain the documented JSON bearer-token contract."""
    user = authenticate(body, request, db)
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(access_token=issue_session(db, user), user=UserResponse.model_validate(user))


@router.post("/session", response_model=UserResponse)
def browser_login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    require_browser_origin(request)
    settings = get_settings()
    user = authenticate(body, request, db)
    previous = request.cookies.get(COOKIE_NAME)
    if previous:
        db.query(AuthSession).filter_by(token_digest=token_digest(previous)).delete()
    token = issue_session(db, user)
    # Existing localhost installations can opt into HTTP cookies. HTTPS must use Secure.
    response.set_cookie(COOKIE_NAME, token, httponly=True, secure=settings.COOKIE_SECURE,
                        samesite="strict", path="/api", max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)
    response.headers["Cache-Control"] = "no-store"
    return UserResponse.model_validate(user)


@router.post("/logout", status_code=204)
def logout(response: Response, token: str = Depends(session_token), db: Session = Depends(get_db)):
    db.query(AuthSession).filter_by(token_digest=token_digest(token)).delete()
    db.commit()
    response.delete_cookie(COOKIE_NAME, path="/api", secure=get_settings().COOKIE_SECURE,
                           httponly=True, samesite="strict")
    response.headers["Cache-Control"] = "no-store"


@router.get("/me", response_model=UserResponse)
def get_me(response: Response, current_user: User = Depends(get_current_user)):
    response.headers["Cache-Control"] = "no-store"
    return UserResponse.model_validate(current_user)
