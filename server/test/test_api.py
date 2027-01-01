import io

import pytest
import server as server_module

from itsdangerous import URLSafeTimedSerializer
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool

app = server_module.app


def test_healthz_route():
    client = app.test_client()
    resp = client.get("/healthz")

    assert resp.status_code == 200
    assert resp.is_json


@pytest.fixture
def test_db(monkeypatch):
    """Create a temporary SQLite database for endpoint tests."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE Documents (
                id INTEGER PRIMARY KEY,
                ownerid INTEGER NOT NULL
            )
        """))

        conn.execute(text("""
            CREATE TABLE Versions (
                id INTEGER PRIMARY KEY,
                documentid INTEGER NOT NULL,
                intended_for TEXT,
                secret TEXT NOT NULL,
                method TEXT NOT NULL
            )
        """))

    monkeypatch.setitem(app.config, "_ENGINE", engine)

    yield engine

    engine.dispose()


def auth_headers(user_id=1):
    """Create a valid test authentication token."""
    serializer = URLSafeTimedSerializer(
        app.config["SECRET_KEY"],
        salt="tatou-auth",
    )

    token = serializer.dumps({
        "uid": user_id,
        "login": "testuser",
        "email": "test@example.com",
    })

    return {"Authorization": f"Bearer {token}"}


def pdf_upload(content=b"%PDF-1.4\n%%EOF\n"):
    return {
        "file": (io.BytesIO(content), "test.pdf"),
        "method": "toy-eof",
        "key": "test-key",
    }


def add_document(engine, owner_id=1):
    with engine.begin() as conn:
        conn.execute(
            text("""
                INSERT INTO Documents (id, ownerid)
                VALUES (1, :owner_id)
            """),
            {"owner_id": owner_id},
        )


def test_identify_document_finds_matching_version(test_db, monkeypatch):
    add_document(test_db)

    with test_db.begin() as conn:
        conn.execute(text("""
            INSERT INTO Versions
                (id, documentid, intended_for, secret, method)
            VALUES
                (10, 1, 'Alice', 'secret-123', 'toy-eof'),
                (11, 1, 'Bob', 'different-secret', 'toy-eof'),
                (12, 1, 'Charlie', 'secret-123', 'other-method')
        """))

    monkeypatch.setattr(
        server_module.WMUtils,
        "read_watermark",
        lambda **kwargs: "secret-123",
    )

    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=pdf_upload(),
        headers=auth_headers(),
    )

    assert response.status_code == 200
    assert response.json["documentid"] == 1
    assert response.json["method"] == "toy-eof"
    assert response.json["secret"] == "secret-123"
    assert response.json["matches"] == [
        {"versionid": 10, "intended_for": "Alice"}
    ]


def test_identify_document_returns_empty_matches(test_db, monkeypatch):
    add_document(test_db)

    monkeypatch.setattr(
        server_module.WMUtils,
        "read_watermark",
        lambda **kwargs: "secret-with-no-match",
    )

    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=pdf_upload(),
        headers=auth_headers(),
    )

    assert response.status_code == 200
    assert response.json["matches"] == []


def test_identify_document_requires_authentication(test_db):
    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=pdf_upload(),
    )

    assert response.status_code == 401
    assert "error" in response.json


def test_identify_document_checks_document_ownership(test_db):
    add_document(test_db, owner_id=2)

    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=pdf_upload(),
        headers=auth_headers(user_id=1),
    )

    assert response.status_code == 404
    assert "error" in response.json


def test_identify_document_rejects_invalid_pdf(test_db):
    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=pdf_upload(b"this is not a PDF"),
        headers=auth_headers(),
    )

    assert response.status_code == 400
    assert "error" in response.json


def test_identify_document_rejects_empty_pdf(test_db):
    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=pdf_upload(b""),
        headers=auth_headers(),
    )

    assert response.status_code == 400
    assert "error" in response.json


def test_identify_document_rejects_unknown_method(test_db):
    data = pdf_upload()
    data["method"] = "unknown-method"

    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=data,
        headers=auth_headers(),
    )

    assert response.status_code == 405
    assert "error" in response.json


def test_identify_document_rejects_missing_key(test_db):
    data = pdf_upload()
    data.pop("key")

    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=data,
        headers=auth_headers(),
    )

    assert response.status_code == 400
    assert "error" in response.json


def test_identify_document_does_not_expose_database_errors(
    monkeypatch,
):
    broken_engine = create_engine("sqlite://")
    monkeypatch.setitem(app.config, "_ENGINE", broken_engine)

    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=pdf_upload(),
        headers=auth_headers(),
    )

    assert response.status_code == 400
    assert "error" in response.json
    assert "sqlite" not in response.json["error"].lower()

    broken_engine.dispose()


def test_identify_document_rejects_oversized_pdf(test_db):
    oversized_content = b"%PDF-1.4\n" + (
        b"A" * (10 * 1024 * 1024)
    )

    client = app.test_client()
    response = client.post(
        "/api/identify-document/1",
        data=pdf_upload(oversized_content),
        headers=auth_headers(),
    )

    assert response.status_code == 400
    assert "error" in response.json
