"""Tests for POST /api/identify-document/<document_id>.

Requirement numbers refer to the identify-document section in API.md.
"""

import io

import pytest
import watermarking_utils as WMUtils
from server import app
from test_remaining_routes import doc, minimal_pdf, new_user  # noqa: F401

METHOD = "hidden-comment"
KEY = "route-key"


def marked_pdf(secret="route-secret"):
    return WMUtils.apply_watermark(METHOD, minimal_pdf(), secret, KEY)


def identify(client, headers, document_id, pdf, method=METHOD, key=KEY):
    data = {"file": (io.BytesIO(pdf), "leaked.pdf")} if pdf is not None else {}
    if method is not None:
        data["method"] = method
    if key is not None:
        data["key"] = key
    return client.post(
        f"/api/identify-document/{document_id}",
        headers=headers,
        data=data,
        content_type="multipart/form-data",
    )


# Functionality


def test_finds_who_the_leaked_version_was_for(doc):
    client, headers, document_id = doc
    version = client.get(
        f"/api/list-versions/{document_id}", headers=headers
    ).get_json()["versions"][0]
    leaked = client.get(f"/api/get-version/{version['link']}").data

    r = identify(client, headers, document_id, leaked)

    assert r.status_code == 200
    assert r.get_json() == {
        "documentid": document_id,
        "method": METHOD,
        "secret": "route-secret",
        "matches": [
            {"versionid": version["id"], "intended_for": "route-recipient"}
        ],
    }


# Requirement 1


def test_req1_login_is_required(doc):
    client, _, document_id = doc
    r = identify(client, {}, document_id, marked_pdf())
    assert r.status_code == 401
    assert "error" in r.get_json()


# Requirement 2


def test_req2_foreign_and_missing_documents_look_the_same(doc):
    client, _, document_id = doc
    other_user = new_user(client)
    foreign = identify(client, other_user, document_id, marked_pdf())
    missing = identify(client, other_user, 999999999, marked_pdf())
    assert foreign.status_code == missing.status_code == 404
    assert foreign.get_json() == missing.get_json()


# Requirement 3


def test_req3_unknown_method_is_rejected(doc):
    r = identify(*doc, marked_pdf(), method="no-such-method")
    assert r.status_code == 405
    assert "error" in r.get_json()


# Requirement 4


@pytest.mark.parametrize(
    "pdf, method, key",
    [
        (None, METHOD, KEY),
        (minimal_pdf(), None, KEY),
        (minimal_pdf(), METHOD, None),
        (b"this is not a PDF", METHOD, KEY),
    ],
    ids=["no file", "no method", "no key", "not a PDF"],
)
def test_req4_bad_input_is_rejected(doc, pdf, method, key):
    r = identify(*doc, pdf, method=method, key=key)
    assert r.status_code == 400
    assert "error" in r.get_json()


# Requirement 5


def test_req5_too_large_file_is_rejected(doc, monkeypatch):
    pdf = marked_pdf()
    monkeypatch.setitem(app.config, "IDENTIFY_MAX_BYTES", len(pdf))
    assert identify(*doc, pdf).status_code == 200
    monkeypatch.setitem(app.config, "IDENTIFY_MAX_BYTES", len(pdf) - 1)
    assert identify(*doc, pdf).status_code == 413


# Requirement 6


@pytest.mark.parametrize("secret", ["other", "ROUTE-SECRET", "route-secret "])
def test_req6_only_the_exact_secret_matches(doc, secret):
    r = identify(*doc, marked_pdf(secret))
    assert r.status_code == 200
    assert r.get_json()["secret"] == secret
    assert r.get_json()["matches"] == []


def test_req6_other_documents_and_methods_do_not_match(doc):
    client, headers, document_id = doc
    before = identify(client, headers, document_id, marked_pdf()).get_json()

    # Same secret in another document of the same user
    r = client.post(
        "/api/upload-document",
        headers=headers,
        data={"file": (io.BytesIO(minimal_pdf()), "other.pdf")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 201
    other_document = r.get_json()["id"]

    # Same secret, first in the other document, then with another method
    for target, method in [(other_document, METHOD), (document_id, "toy-eof")]:
        r = client.post(
            f"/api/create-watermark/{target}",
            headers=headers,
            json={
                "method": method,
                "key": KEY,
                "secret": "route-secret",
                "intended_for": "someone-else",
            },
        )
        assert r.status_code == 201, r.get_data(as_text=True)

    after = identify(client, headers, document_id, marked_pdf()).get_json()
    assert len(after["matches"]) == 1
    assert after == before


# Requirement 7


def test_req7_wrong_key_and_no_watermark_look_the_same(doc):
    wrong_key = identify(*doc, marked_pdf(), key="wrong-key")
    no_watermark = identify(*doc, minimal_pdf())
    assert wrong_key.status_code == no_watermark.status_code == 422
    assert wrong_key.get_json() == no_watermark.get_json()
    assert wrong_key.get_json() == {"error": "could not read a watermark"}