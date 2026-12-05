import smtplib
from email.message import EmailMessage
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from .config import get_settings
from .database import Base, engine, get_db
from .models import User, Vault, AuthToken, UserSession
from .schemas import RegisterIn, LoginIn, TokenIn, ForgotPasswordIn, ResetPasswordIn, VaultPutIn
from .security import hash_password, verify_password, random_token, token_digest, expiry, validate_account_password
from .dependencies import current_session, require_csrf

settings = get_settings()
app = FastAPI(title=settings.app_name, version="0.1.0", docs_url="/api/docs" if not settings.is_production else None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=[settings.app_origin], allow_credentials=True, allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Content-Type", "X-CSRF-Token"])

@app.on_event("startup")
def startup():
    if not settings.is_production:
        Base.metadata.create_all(bind=engine)

@app.middleware("http")
async def request_size_limit(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > settings.max_vault_bytes + 100_000:
        return Response("Request too large", status_code=413)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api/v1/auth") or request.url.path.startswith("/api/v1/vault"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    if settings.is_production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

def send_action_email(to_email: str, subject: str, body: str):
    if not settings.smtp_host or not settings.smtp_from:
        if settings.is_production:
            raise RuntimeError("Email delivery is not configured.")
        print(f"[DEV EMAIL] to={to_email} subject={subject}\\n{body}")
        return
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = settings.smtp_from, to_email, subject
    message.set_content(body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
        if settings.smtp_starttls:
            smtp.starttls()
        if settings.smtp_username:
            smtp.login(settings.smtp_username, settings.smtp_password or "")
        smtp.send_message(message)

def issue_token(db: Session, user: User, purpose: str, ttl_hours: int = 1):
    raw = random_token()
    db.add(AuthToken(user_id=user.id, token_hash=token_digest(raw), purpose=purpose, expires_at=expiry(ttl_hours)))
    return raw

def consume_token(db: Session, raw: str, purpose: str):
    now = datetime.now(timezone.utc)
    digest = token_digest(raw)
    # A conditional UPDATE makes token consumption atomic under concurrent requests.
    updated = db.query(AuthToken).filter(
        AuthToken.token_hash == digest,
        AuthToken.purpose == purpose,
        AuthToken.consumed_at.is_(None),
        AuthToken.expires_at > now,
    ).update({AuthToken.consumed_at: now}, synchronize_session=False)
    if updated != 1:
        raise HTTPException(status_code=400, detail="Token is invalid or expired.")
    user_id = db.query(AuthToken.user_id).filter(
        AuthToken.token_hash == digest,
        AuthToken.purpose == purpose,
    ).scalar()
    return db.query(User).filter(User.id == user_id).first()

def create_session(response: Response, db: Session, user: User):
    session_token, csrf_token = random_token(), random_token()
    db.add(UserSession(user_id=user.id, token_hash=token_digest(session_token), csrf_hash=token_digest(csrf_token), expires_at=expiry(settings.session_ttl_hours)))
    db.commit()
    response.set_cookie(settings.session_cookie_name, session_token, httponly=True, secure=settings.cookie_secure, samesite="strict", max_age=settings.session_ttl_hours * 3600, path="/")
    response.set_cookie(settings.csrf_cookie_name, csrf_token, httponly=False, secure=settings.cookie_secure, samesite="strict", max_age=settings.session_ttl_hours * 3600, path="/")
    return csrf_token

@app.get("/api/v1/health")
def health():
    return {"status": "ok", "service": "vaultly-api"}

@app.post("/api/v1/auth/register", status_code=202)
def register(payload: RegisterIn, db: Session = Depends(get_db)):
    try:
        validate_account_password(payload.account_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    email = str(payload.email).lower()
    if db.query(User).filter(User.email == email).first():
        return {"message": "If the address can be registered, a verification email will be sent."}
    user = User(email=email, password_hash=hash_password(payload.account_password))
    db.add(user)
    db.flush()
    token = issue_token(db, user, "verify_email", 24)
    db.commit()
    link = f"{settings.public_base_url}/verify-email?token={token}"
    send_action_email(email, "Verify your Vaultly account", f"Verify your email: {link}\\nExpires in 24 hours.")
    return {"message": "If the address can be registered, a verification email will be sent."}

@app.post("/api/v1/auth/verify-email")
def verify_email(payload: TokenIn, db: Session = Depends(get_db)):
    user = consume_token(db, payload.token, "verify_email")
    if not user:
        raise HTTPException(status_code=400, detail="Invalid verification token.")
    user.email_verified = True
    db.commit()
    return {"message": "Email verified. You can sign in."}

@app.post("/api/v1/auth/login")
def login(payload: LoginIn, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == str(payload.email).lower()).first()
    if not user or not verify_password(user.password_hash, payload.account_password):
        raise HTTPException(status_code=401, detail="Invalid email or account password.")
    if not user.email_verified:
        raise HTTPException(status_code=403, detail="Verify your email address before signing in.")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account unavailable.")
    csrf = create_session(response, db, user)
    return {"user": {"id": user.id, "email": user.email}, "csrf_token": csrf}

@app.get("/api/v1/auth/me")
def me(session_data=Depends(current_session)):
    user, _ = session_data
    return {"user": {"id": user.id, "email": user.email}}

@app.post("/api/v1/auth/logout")
def logout(response: Response, session_data=Depends(require_csrf), db: Session = Depends(get_db)):
    _, session = session_data
    session.revoked_at = datetime.now(timezone.utc)
    db.commit()
    response.delete_cookie(settings.session_cookie_name, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")
    response.delete_cookie(settings.csrf_cookie_name, path="/", secure=settings.cookie_secure, httponly=False, samesite="strict")
    return {"message": "Signed out."}

@app.post("/api/v1/auth/forgot-password", status_code=202)
def forgot_password(payload: ForgotPasswordIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == str(payload.email).lower()).first()
    if user and user.is_active:
        token = issue_token(db, user, "reset_account_password", 1)
        db.commit()
        link = f"{settings.public_base_url}/reset-password?token={token}"
        send_action_email(user.email, "Reset your Vaultly account password", f"Reset account password: {link}\\nThis does not recover your Master Password or decrypt your vault.")
    return {"message": "If the account exists, password reset instructions will be sent."}

@app.post("/api/v1/auth/reset-password")
def reset_password(payload: ResetPasswordIn, db: Session = Depends(get_db)):
    try:
        validate_account_password(payload.new_account_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    user = consume_token(db, payload.token, "reset_account_password")
    if not user:
        raise HTTPException(status_code=400, detail="Invalid reset token.")
    user.password_hash = hash_password(payload.new_account_password)
    for session in db.query(UserSession).filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None)).all():
        session.revoked_at = datetime.now(timezone.utc)
    db.commit()
    return {"message": "Account password updated. Your vault still requires its Master Password or Recovery Key."}

@app.get("/api/v1/vault")
def get_vault(session_data=Depends(current_session), db: Session = Depends(get_db)):
    user, _ = session_data
    vault = db.query(Vault).filter(Vault.user_id == user.id).first()
    if not vault:
        return {"revision": 0, "crypto_version": None, "encrypted_payload": None, "updated_at": None}
    return {"revision": vault.revision, "crypto_version": vault.crypto_version, "encrypted_payload": bytes(vault.encrypted_payload).decode("utf-8"), "updated_at": vault.updated_at.isoformat()}

@app.put("/api/v1/vault")
def put_vault(payload: VaultPutIn, session_data=Depends(require_csrf), db: Session = Depends(get_db)):
    user, _ = session_data
    if len(payload.encrypted_payload.encode("utf-8")) > settings.max_vault_bytes:
        raise HTTPException(status_code=413, detail="Encrypted vault exceeds configured size limit.")
    vault = db.query(Vault).filter(Vault.user_id == user.id).with_for_update().first()
    if vault is None:
        if payload.expected_revision != 0:
            raise HTTPException(status_code=409, detail="Vault revision conflict.", headers={"X-Vault-Revision": "0"})
        vault = Vault(user_id=user.id, encrypted_payload=payload.encrypted_payload.encode("utf-8"), revision=1, crypto_version=payload.crypto_version)
        db.add(vault)
    else:
        if vault.revision != payload.expected_revision:
            raise HTTPException(status_code=409, detail="Vault revision conflict.", headers={"X-Vault-Revision": str(vault.revision)})
        vault.encrypted_payload = payload.encrypted_payload.encode("utf-8")
        vault.crypto_version = payload.crypto_version
        vault.revision += 1
        vault.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(vault)
    return {"revision": vault.revision, "updated_at": vault.updated_at.isoformat()}

@app.delete("/api/v1/vault")
def delete_vault(session_data=Depends(require_csrf), db: Session = Depends(get_db)):
    user, _ = session_data
    vault = db.query(Vault).filter(Vault.user_id == user.id).first()
    if vault:
        db.delete(vault)
        db.commit()
    return {"message": "Encrypted vault deleted."}
