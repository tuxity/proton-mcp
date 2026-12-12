import base64
import email
import email.policy

import pytest

from conftest import ALIAS, ME, PNG_1PX, S, make_email


def stored(store, uid, box="Drafts"):
    return email.message_from_bytes(store.boxes[box].msgs[uid][1], policy=email.policy.default)


def test_create_draft(store, call):
    out = call("create_draft", account="test", to=["bob@example.com"], subject="Hi", body="Hello")
    assert out["status"] == "draft_created" and out["from"] == ME and out["uid"] in store.boxes["Drafts"].msgs
    assert {"\\Draft", "\\Seen"} <= store.boxes["Drafts"].msgs[out["uid"]][0]
    with pytest.raises(ValueError):
        call("create_draft", account="test", to=[], body="x")


def test_sender_addresses(store, call):
    out = call("create_draft", account="test", to=["bob@example.com"], body="x", from_address="Alias@Example.com")
    assert out["from"] == ALIAS and "warning" not in out or out["warning"] is None
    out = call("create_draft", account="test", to=["bob@example.com"], body="x", from_address="other@example.net")
    assert "not one of the known addresses" in out["warning"]
    store.add("Sent", make_email("sent before", sender="sales@example.com", to="c@example.org"))
    S._ADDR_CACHE.clear()
    accounts = call("list_accounts")["accounts"]
    assert accounts == [{"account": "test", "address": ME, "send_addresses": [ALIAS, ME, "sales@example.com"]}]


def test_reply_threads_and_uses_the_address_it_was_sent_to(store, call):
    orig = store.add("INBOX", make_email("Question", to=ALIAS, msgid="<q@example.org>"))
    out = call("create_draft", account="test", to=["alice@example.org"], body="Answer", reply_to_uid=orig)
    d = stored(store, out["uid"])
    assert d["In-Reply-To"] == "<q@example.org>" and d["References"] == "<q@example.org>"
    assert out["subject"] == "Re: Question" and out["from"] == ALIAS


def test_forward_quotes_and_carries_attachments(store, call):
    m = make_email("Report")
    m.add_attachment(b"pdfbytes", maintype="application", subtype="pdf", filename="r.pdf")
    orig = store.add("INBOX", m)
    out = call("create_draft", account="test", to=["carol@example.com"], body="FYI", forward_uid=orig)
    body = stored(store, out["uid"]).get_body(("plain",)).get_content()
    assert out["subject"] == "Fwd: Report" and out["attachments"] == ["r.pdf"]
    assert body.startswith("FYI") and "Forwarded message" in body and "From: alice@example.org" in body
    with pytest.raises(ValueError):
        call("create_draft", account="test", to=["c@example.com"], body="x", forward_uid=orig, reply_to_uid=orig)


def test_draft_attachments(store, call):
    m = make_email("Has file")
    m.add_attachment(b"original", maintype="application", subtype="octet-stream", filename="o.bin")
    m.add_attachment(make_email("Inner"))
    src = store.add("INBOX", m)
    out = call(
        "create_draft", account="test", to=["bob@example.com"], body="x",
        attachments=[{"filename": "n.txt", "text": "note"},
                     {"filename": "i.png", "content_base64": base64.b64encode(PNG_1PX).decode()}],
        attach_from=[{"uid": src, "index": 0}, {"uid": src, "index": 1}],
    )
    assert out["attachments"] == ["n.txt", "i.png", "o.bin", "Inner.eml"]
    parts = {p.get_filename() or p.get_content_type(): p for p in stored(store, out["uid"]).iter_attachments()}
    assert parts["n.txt"].get_payload(decode=True) == b"note"
    assert parts["i.png"].get_content_type() == "image/png" and parts["i.png"].get_payload(decode=True) == PNG_1PX
    assert parts["o.bin"].get_payload(decode=True) == b"original"
    for bad in ([{"filename": "a"}], [{"filename": "a/b", "text": "x"}], [{"filename": "a", "content_base64": "%%%"}],
                [{"filename": "a", "text": "x", "content_base64": "eA=="}]):
        with pytest.raises(ValueError):
            call("create_draft", account="test", to=["b@example.com"], body="x", attachments=bad)
    with pytest.raises(ValueError):
        call("create_draft", account="test", to=["b@example.com"], body="x", attach_from=[{"uid": src, "index": 5}])


def test_update_draft(store, call):
    first = call("create_draft", account="test", to=["bob@example.com"], cc=["cc@example.com"], subject="v1",
                 body="one", attachments=[{"filename": "a.txt", "text": "A"}, {"filename": "b.txt", "text": "B"}])
    out = call("update_draft", account="test", uid=first["uid"], subject="v2", body="two",
               remove_attachments=[0], attachments=[{"filename": "c.txt", "text": "C"}])
    assert out["status"] == "draft_updated" and out["old_uid"] == first["uid"]
    assert out["cc"] == ["cc@example.com"] and out["attachments"] == ["b.txt", "c.txt"]
    d = stored(store, out["uid"])
    assert d["Subject"] == "v2" and d.get_body(("plain",)).get_content().strip() == "two"
    assert first["uid"] not in store.boxes["Drafts"].msgs and len(store.boxes["Trash"].msgs) == 1
    with pytest.raises(ValueError):
        call("update_draft", account="test", uid=out["uid"], remove_attachments=[7])


def test_attach_an_uploaded_file(store, call):
    link = call("get_upload_link")
    assert link["url"] == f"https://mcp.example.com/files/{link['upload_id']}"
    assert S.store_upload(link["upload_id"], PNG_1PX, "image/png")
    out = call("create_draft", account="test", to=["bob@example.com"], body="x",
               attachments=[{"filename": "photo.png", "upload_id": link["upload_id"]}])
    part = next(stored(store, out["uid"]).iter_attachments())
    assert part.get_filename() == "photo.png" and part.get_payload(decode=True) == PNG_1PX
    assert part.get_content_type() == "image/png"
    for bad in ("nope", S.op_upload_link()["upload_id"]):  # unknown / never uploaded
        with pytest.raises(ValueError, match="upload_id"):
            call("create_draft", account="test", to=["b@example.com"], body="x",
                 attachments=[{"filename": "a.pdf", "upload_id": bad}])


def test_get_draft_for_the_card(store, call):
    orig = store.add("INBOX", make_email("Question", msgid="<q9@example.org>"))
    d = call("create_draft", account="test", to=["Bob <bob@example.com>"], cc=["c@example.com"], body="Line 1\nLine 2",
             reply_to_uid=orig, attachments=[{"filename": "n.txt", "text": "note"}])
    out = call("get_draft", account="test", uid=d["uid"])
    assert out["to"] == ["Bob <bob@example.com>"] and out["cc"] == ["c@example.com"] and out["bcc"] == []
    assert out["body"].strip() == "Line 1\nLine 2" and out["reply"] is True and out["from"] == ME
    assert out["attachments"] == [{"index": 0, "filename": "n.txt", "content_type": "text/plain", "size_bytes": 4}]
    assert ME in out["send_addresses"]
