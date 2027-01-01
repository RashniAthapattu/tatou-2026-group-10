import io
import uuid

import pytest

import watermarking_utils as WMUtils
from server import app
from test_remaining_routes import minimal_pdf, new_user

KEY = "my-key"

# ---------- Helpers ----------

def upload(client, headers):
    """Upload a document and return its number."""
    data = {"file": (io.BytesIO(minimal_pdf()), "a.pdf"), "name": uuid.uuid4().hex}
    r = client.post("/api/upload-document", data=data, headers=headers)
    return r.get_json()["id"]


@pytest.fixture
def owner():
    """Before each test: make a user with one document."""
    client = app.test_client()
    headers = new_user(client)
    return client, headers, upload(client, headers)


def make_copy(client, headers, doc_id, secret, person):
    """Make a watermarked copy for one person and download it."""
    body = {"method": "toy-eof", "key": KEY, "secret": secret, "intended_for": person}
    r = client.post(f"/api/create-watermark/{doc_id}", json=body, headers=headers)
    return client.get(f"/api/get-version/{r.get_json()['link']}").data


def marked_pdf(secret, method="toy-eof"):
    """A PDF with a mark that Tatou has not stored."""
    return WMUtils.apply_watermark(method, minimal_pdf(), secret, KEY)


def identify(client, headers, doc_id, pdf, method="toy-eof", key=KEY):
    """Send a PDF to our route."""
    data = {"file": (io.BytesIO(pdf), "leaked.pdf"), "method": method, "key": key}
    return client.post(f"/api/identify-document/{doc_id}", data=data, headers=headers)


# ---------- The route works ----------

def test_finds_the_right_person(owner):
    client, headers, doc_id = owner
    make_copy(client, headers, doc_id, "A123", "Alice")
    bob_pdf = make_copy(client, headers, doc_id, "B456", "Bob")
    r = identify(client, headers, doc_id, bob_pdf)
    assert r.status_code == 200
    assert r.get_json()["secret"] == "B456"
    assert [m["intended_for"] for m in r.get_json()["matches"]] == ["Bob"]


def test_no_match_gives_empty_list(owner):
    client, headers, doc_id = owner
    r = identify(client, headers, doc_id, marked_pdf("unknown"))
    assert r.status_code == 200
    assert r.get_json()["matches"] == []


# ---------- One test per security requirement ----------

def test_r1_login_is_required(owner):
    client, headers, doc_id = owner
    r = identify(client, {}, doc_id, marked_pdf("A123"))
    assert r.status_code == 401


def test_r2_stranger_gets_the_same_404(owner):
    client, headers, doc_id = owner
    stranger = new_user(client)
    not_mine = identify(client, stranger, doc_id, marked_pdf("A123"))
    not_there = identify(client, stranger, 999999999, marked_pdf("A123"))
    assert not_mine.status_code == 404
    assert not_there.status_code == 404
    assert not_mine.data == not_there.data


def test_r3_unknown_method(owner):
    client, headers, doc_id = owner
    r = identify(client, headers, doc_id, marked_pdf("A123"), method="nope")
    assert r.status_code == 405


@pytest.mark.parametrize("method", ["toy-eof", "metadata-watermark", "invisible-text"])
@pytest.mark.parametrize("bad_file", [b"not a pdf", b"%PDF-1.4 broken"])
def test_r4_invalid_pdf(owner, bad_file, method):
    client, headers, doc_id = owner
    r = identify(client, headers, doc_id, bad_file, method=method)
    assert r.status_code == 400


def test_r5_errors_do_not_leak_details(owner, monkeypatch):
    client, headers, doc_id = owner

    def broken(**kwargs):
        raise RuntimeError("SELECT secret /app/storage " + KEY)

    monkeypatch.setattr(WMUtils, "read_watermark", broken)
    r = identify(client, headers, doc_id, marked_pdf("A123"))
    assert r.status_code == 400
    assert r.get_json() == {"error": "could not read a watermark"}


@pytest.mark.parametrize("missing", ["file", "method", "key"])
def test_r6_missing_input(owner, missing):
    client, headers, doc_id = owner
    data = {"file": (io.BytesIO(marked_pdf("A123")), "a.pdf"), "method": "toy-eof", "key": KEY}
    del data[missing]
    r = client.post(f"/api/identify-document/{doc_id}", data=data, headers=headers)
    assert r.status_code == 400


def test_r7_upper_and_lower_case_are_different(owner):
    client, headers, doc_id = owner
    make_copy(client, headers, doc_id, "secret", "Alice")
    r = identify(client, headers, doc_id, marked_pdf("SECRET"))
    assert r.status_code == 200
    assert r.get_json()["matches"] == []


def test_r8_other_document_does_not_match(owner):
    client, headers, doc_id = owner
    other_doc = upload(client, headers)
    pdf = make_copy(client, headers, other_doc, "A123", "Alice")
    r = identify(client, headers, doc_id, pdf)
    assert r.status_code == 200
    assert r.get_json()["matches"] == []


def test_r8_other_method_does_not_match(owner):
    client, headers, doc_id = owner
    make_copy(client, headers, doc_id, "A123", "Alice")
    r = identify(client, headers, doc_id, marked_pdf("A123", "hidden-comment"), method="hidden-comment")
    assert r.status_code == 200
    assert r.get_json()["matches"] == []



# ---------- Related problems----------

def test_stranger_cannot_add_a_fake_version(owner):
    client, headers, doc_id = owner
    stranger = new_user(client)
    body = {"method": "toy-eof", "key": KEY, "secret": "B456", "intended_for": "Charlie"}
    r = client.post(f"/api/create-watermark/{doc_id}", json=body, headers=stranger)
    assert r.status_code == 404


def test_stranger_cannot_read_a_watermark(owner):
    client, headers, doc_id = owner
    stranger = new_user(client)
    body = {"method": "toy-eof", "key": KEY}
    r = client.post(f"/api/read-watermark/{doc_id}", json=body, headers=stranger)
    assert r.status_code == 404

def test_too_large_file_is_rejected(owner, monkeypatch):
    client, headers, doc_id = owner
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 100)
    r = identify(client, headers, doc_id, marked_pdf("A123"))
    assert r.status_code == 413

def test_bash_method_does_not_run_commands(owner):
    client, headers, doc_id = owner
    evil = '"; echo HACKED; echo "'
    pdf = marked_pdf(evil, "bash-bridge-eof")
    r = identify(client, headers, doc_id, pdf, method="bash-bridge-eof")
    assert r.status_code == 200
    assert r.get_json()["secret"] == evil