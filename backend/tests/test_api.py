from fastapi.testclient import TestClient
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.database import Base
from app.main import app, consume_token
from app.models import AuthToken, User
from app.security import expiry, random_token, token_digest
import pytest

client = TestClient(app)

def test_health_endpoint():
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_vault_requires_authenticated_session():
    response = client.get("/api/v1/vault")
    assert response.status_code == 401

def test_me_requires_authenticated_session():
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401

def test_auth_token_cannot_be_consumed_twice():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    try:
        with Session() as db:
            user = User(email="single-use@example.com", password_hash="test-hash")
            db.add(user)
            db.flush()
            raw = random_token()
            db.add(AuthToken(user_id=user.id, token_hash=token_digest(raw), purpose="verify_email", expires_at=expiry(1)))
            db.commit()
            assert consume_token(db, raw, "verify_email").id == user.id
            with pytest.raises(HTTPException) as error:
                consume_token(db, raw, "verify_email")
            assert error.value.status_code == 400
    finally:
        engine.dispose()
