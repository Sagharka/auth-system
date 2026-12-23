from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import create_access_token, hash_password, verify_password
from app.database import Base, get_db
from app.main import app

SAGHI = {
    "username": "saghi",
    "email": "saghi@example.com",
    "password": "test-password-1",
}
PROTECTED = ["/me", "/dashboard"]


@pytest.fixture
def client():
    """Each test gets a fresh in-memory database; auth.db is not touched."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestSession = sessionmaker(bind=engine, autoflush=False)

    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()
    engine.dispose()


def log_in(client, username=SAGHI["username"], password=SAGHI["password"]):
    # The login endpoint takes form data, not JSON
    return client.post(
        "/auth/token", data={"username": username, "password": password}
    )


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_password_is_hashed():
    hashed = hash_password("test-password-1")
    assert hashed != "test-password-1"
    assert verify_password("test-password-1", hashed)
    assert not verify_password("wrong-password", hashed)


def test_full_flow(client):
    registered = client.post("/auth/register", json=SAGHI)
    assert registered.status_code == 201
    profile = {"id": 1, "username": "saghi", "email": "saghi@example.com"}
    assert registered.json() == profile  # no password or hash in the response

    login = log_in(client)
    assert login.status_code == 200
    assert login.json()["token_type"] == "bearer"

    headers = bearer(login.json()["access_token"])
    assert client.get("/me", headers=headers).json() == profile
    dashboard = client.get("/dashboard", headers=headers)
    assert dashboard.status_code == 200
    assert "saghi" in dashboard.json()["message"]


def test_duplicate_username_or_email_is_409(client):
    client.post("/auth/register", json=SAGHI)
    same_username = {**SAGHI, "email": "other@example.com"}
    same_email = {**SAGHI, "username": "other"}
    assert client.post("/auth/register", json=same_username).status_code == 409
    assert client.post("/auth/register", json=same_email).status_code == 409


def test_invalid_registration_is_422(client):
    for change in (
        {"password": "short"},
        {"password": "x" * 73},
        {"email": "not-an-email"},
        {"username": "ab"},
    ):
        assert client.post("/auth/register", json={**SAGHI, **change}).status_code == 422


def test_wrong_login_is_401(client):
    client.post("/auth/register", json=SAGHI)
    assert log_in(client, password="wrong-password").status_code == 401
    assert log_in(client, username="nobody").status_code == 401


@pytest.mark.parametrize("path", PROTECTED)
def test_no_token_is_401(client, path):
    assert client.get(path).status_code == 401


@pytest.mark.parametrize("path", PROTECTED)
def test_bad_tokens_are_401(client, path):
    client.post("/auth/register", json=SAGHI)
    expired = create_access_token("saghi", expires_delta=timedelta(minutes=-1))
    unknown_user = create_access_token("nobody")
    for token in ("not-a-token", expired, unknown_user):
        assert client.get(path, headers=bearer(token)).status_code == 401


def test_swagger_shows_the_lock(client):
    schema = client.get("/openapi.json").json()
    for path in PROTECTED:
        assert schema["paths"][path]["get"]["security"]
    assert "security" not in schema["paths"]["/auth/register"]["post"]
