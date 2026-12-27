"""Tests for the related security problems fixed with identify-document."""

import io
import uuid
from pathlib import Path

import pytest
from itsdangerous import URLSafeTimedSerializer
from server import app, create_app
from sqlalchemy import text
from test_remaining_routes import doc, minimal_pdf, new_user  # noqa: F401


def db_value(sql, **params):
    with app.config["_ENGINE"].connect() as conn:
        return conn.execute(text(sql), params).scalar()


def user_with_login(client, login):
    """Create a user with this exact login (logins are not unique)."""
    email = f"{uuid.uuid4().hex}@example.com"
    r = client.post(
        "/api/create-user", json={"login": login, "password": "pw", "email": email}
    )
    assert r.status_code == 201
    r = client.post("/api/login", json={"email": email, "password": "pw"})
    return {"Authorization": f"Bearer {r.get_json()['token']}"}


def test_only_the_owner_can_create_a_watermark(doc):
    client, _, document_id = doc
    r = client.post(
        f"/api/create-watermark/{document_id}",
        headers=new_user(client),
        json={
            "method": "hidden-comment",
            "key": "k",
            "secret": "s",
            "intended_for": "x",
        },
    )
    assert r.status_code == 404


def test_only_the_owner_can_read_a_watermark(doc):
    client, _, document_id = doc
    r = client.post(
        f"/api/read-watermark/{document_id}",
        headers=new_user(client),
        json={"method": "hidden-comment", "key": "route-key"},
    )
    assert r.status_code == 404


def test_same_login_does_not_give_access_to_versions(doc):
    client, headers, document_id = doc
    login = db_value(
        "SELECT u.login FROM Users u JOIN Documents d ON d.ownerid = u.id"
        " WHERE d.id = :id",
        id=document_id,
    )
    same_login = user_with_login(client, login)
    for url in (f"/api/list-versions/{document_id}", "/api/list-all-versions"):
        assert len(client.get(url, headers=headers).get_json()["versions"]) == 1
        assert client.get(url, headers=same_login).get_json()["versions"] == []


def test_upload_stays_inside_the_storage_folder():
    client = app.test_client()
    headers = user_with_login(client, f"../../escaped_{uuid.uuid4().hex[:8]}")
    r = client.post(
        "/api/upload-document",
        headers=headers,
        data={"file": (io.BytesIO(minimal_pdf()), "a.pdf")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 201
    path = db_value("SELECT path FROM Documents WHERE id = :id", id=r.get_json()["id"])
    storage = Path(app.config["STORAGE_DIR"]).resolve()
    assert Path(path).resolve().is_relative_to(storage)


def test_token_signed_with_the_old_public_key_is_rejected(doc):
    client, _, document_id = doc
    owner = db_value("SELECT ownerid FROM Documents WHERE id = :id", id=document_id)
    forged = URLSafeTimedSerializer("dev-secret-change-me", salt="tatou-auth").dumps(
        {"uid": owner, "login": "x"}
    )
    r = client.get(
        f"/api/get-document/{document_id}",
        headers={"Authorization": f"Bearer {forged}"},
    )
    assert r.status_code == 401


def test_server_does_not_start_without_a_secret_key(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app()


def test_load_plugin_route_is_gone(doc):
    client, headers, _ = doc
    r = client.post("/api/load-plugin", headers=headers, json={"filename": "x.pkl"})
    assert r.status_code in (404, 405)


def test_database_errors_are_not_shown_to_the_user(monkeypatch):
    class BrokenEngine:
        def connect(self):
            raise RuntimeError("internal detail")

    monkeypatch.setitem(app.config, "_ENGINE", BrokenEngine())
    r = app.test_client().post("/api/login", json={"email": "a", "password": "b"})
    assert r.status_code == 503
    assert r.get_json() == {"error": "database error"}

def test_too_large_requests_are_rejected(monkeypatch):
    client = app.test_client()
    headers = new_user(client)
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 100)
    r = client.post(
        "/api/upload-document",
        headers=headers,
        data={"file": (io.BytesIO(minimal_pdf()), "a.pdf")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 413
    assert r.get_json() == {"error": "request too large"}