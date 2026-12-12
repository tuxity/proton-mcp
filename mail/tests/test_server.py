import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import anyio
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from conftest import S

MAIL = Path(__file__).resolve().parent.parent
READ_AND_DRAFT = ["create_draft", "get_attachment", "get_draft", "get_thread", "list_accounts", "list_folders",
                  "read_email", "search_emails", "update_draft"]


def tools_with(**flags):
    env = {**os.environ, "ENABLE_ORGANIZE": "0", "ENABLE_TRASH": "0", "ENABLE_SEND": "0",
           "ENABLE_ATTACHMENT_LINKS": "0", **flags}
    code = "import server, anyio; print(sorted(t.name for t in anyio.run(server.server.list_tools)))"
    out = subprocess.run([sys.executable, "-c", code], cwd=MAIL, env=env, capture_output=True, text=True, check=True)
    return eval(out.stdout.strip().splitlines()[-1])  # noqa: S307 - our own subprocess output


def test_write_tools_are_off_by_default():
    assert tools_with() == READ_AND_DRAFT


def test_each_flag_adds_its_tools():
    assert set(tools_with(ENABLE_TRASH="1")) - set(READ_AND_DRAFT) == {"move_to_trash"}
    assert set(tools_with(ENABLE_SEND="1")) - set(READ_AND_DRAFT) == {"send_draft"}
    assert set(tools_with(ENABLE_ATTACHMENT_LINKS="1")) - set(READ_AND_DRAFT) == {"get_attachment_link", "get_upload_link"}
    assert set(tools_with(ENABLE_ORGANIZE="1")) - set(READ_AND_DRAFT) == {
        "label_email", "unlabel_email", "move_email", "mark_email", "create_label", "rename_label", "delete_label"}


def test_annotations_and_output_schemas():
    tools = {t.name: t for t in anyio.run(S.server.list_tools)}
    destructive = {n for n, t in tools.items() if t.annotations.destructive_hint}
    assert destructive == {"move_to_trash", "send_draft", "delete_label"}
    assert {n for n, t in tools.items() if t.annotations.read_only_hint} == {
        "list_accounts", "list_folders", "search_emails", "read_email", "get_thread", "get_attachment",
        "get_attachment_link", "get_upload_link", "get_draft"}
    assert [n for n, t in tools.items() if not t.output_schema] == ["get_attachment"]  # may return an image


# ---------------------------------------------------------------- auth
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(**overrides):
    now = int(time.time())
    claims = {"aud": "test-aud", "iss": "https://idp.example.com", "iat": now, "exp": now + 300,
              "email": "user@example.com", **overrides}
    return jwt.encode(claims, KEY, algorithm="RS256")


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(S, "AUTH_JWT_HEADER", "x-auth-jwt")
    monkeypatch.setattr(S, "AUTH_AUDIENCE", "test-aud")
    monkeypatch.setattr(S, "AUTH_ISSUER", "https://idp.example.com")
    monkeypatch.setattr(S, "AUTH_ALGORITHMS", ["RS256"])
    monkeypatch.setattr(S, "ALLOWED_EMAILS", {"user@example.com"})
    monkeypatch.setattr(S, "PyJWKClient", lambda *a, **k: None)
    reached = []

    async def inner(scope, receive, send):
        reached.append(scope["state"]["auth_claims"]["email"])
        await S.JWTAuthMiddleware._respond(send, 200, b"app")

    mw = S.JWTAuthMiddleware(inner)
    mw.jwks = SimpleNamespace(get_signing_key_from_jwt=lambda t: SimpleNamespace(key=KEY.public_key()))

    def request(path="/mcp", jwt_value=None, method="POST"):
        headers = [(b"x-auth-jwt", jwt_value.encode())] if jwt_value else []
        sent = []

        async def send(message):
            sent.append(message)

        async def receive():
            return {"type": "http.request", "body": request.body, "more_body": False}

        anyio.run(mw, {"type": "http", "path": path, "method": method, "headers": headers + request.extra}, receive, send)
        request.sent = sent
        return sent[0]["status"]

    request.reached = reached
    request.body, request.extra = b"", []
    return request


def test_healthz_needs_no_token(app):
    assert app("/healthz") == 200


def test_valid_token_passes(app):
    assert app(jwt_value=token()) == 200 and app.reached == ["user@example.com"]


@pytest.mark.parametrize("bad", [
    None,
    "not-a-jwt",
    {"aud": "other"},
    {"iss": "https://evil.example.com"},
    {"exp": 1},
    {"email": "intruder@example.com"},
])
def test_bad_tokens_are_refused(app, bad):
    value = token(**bad) if isinstance(bad, dict) else bad
    assert app(jwt_value=value) == 403 and app.reached == []


def test_download_links_skip_login_but_need_a_valid_token(app, monkeypatch):
    monkeypatch.setitem(S._LINKS, "tok", (time.time() + 60, "test", "INBOX", 1, 0))
    monkeypatch.setattr(S, "_attachment", lambda *a: (None, "application/pdf", "a b.pdf"))
    monkeypatch.setattr(S, "_file_bytes", lambda part, ctype: b"%PDF-1.4 x")
    assert app("/files/tok", method="GET") == 200 and app.reached == []
    headers = dict(app.sent[0]["headers"])
    assert headers[b"content-disposition"] == b"attachment; filename*=UTF-8''a%20b.pdf"
    assert app.sent[1]["body"] == b"%PDF-1.4 x"
    assert app("/files/tok", method="GET") == 404  # single use
    assert app("/files/other", method="GET") == 404
    assert app("/files/tok", method="DELETE") == 403  # other methods still need the JWT


def test_upload_link_takes_one_file(app):
    token = S.op_upload_link()["upload_id"]
    app.body, app.extra = b"%PDF-1.4 y", [(b"content-type", b"application/pdf")]
    assert app(f"/files/{token}", method="PUT") == 200 and app.reached == []
    assert S._UPLOADS[token]["data"] == b"%PDF-1.4 y" and S._UPLOADS[token]["ctype"] == "application/pdf"
    assert app(f"/files/{token}", method="PUT") == 404  # single use
    assert app("/files/unknown", method="PUT") == 404
    empty = S.op_upload_link()["upload_id"]
    app.body = b""
    assert app(f"/files/{empty}", method="POST") == 400
    big = S.op_upload_link()["upload_id"]
    app.body = b"x" * (S.MAX_DRAFT_ATTACHMENTS_BYTES + 1)
    assert app(f"/files/{big}", method="PUT") == 413


def test_draft_card_is_wired():
    tools = {t.name: t for t in anyio.run(S.server.list_tools)}
    for name in ("create_draft", "update_draft", "send_draft"):
        assert tools[name].meta["ui"]["resourceUri"] == S.CARD_URI
    assert tools["get_draft"].meta["ui"]["visibility"] == ["app"]  # hidden from the model
    res = {str(r.uri): r for r in anyio.run(S.server.list_resources)}
    assert res[S.CARD_URI].mime_type == "text/html;profile=mcp-app"
    html = list(anyio.run(S.server.read_resource, S.CARD_URI))[0].content
    assert html.lstrip().lower().startswith("<!doctype html") and "ui/initialize" in html
    assert "http://" not in html and "https://" not in html.replace("https://www.w3.org", "")  # nothing external
