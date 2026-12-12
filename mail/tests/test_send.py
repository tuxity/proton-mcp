import email
import email.policy
import time

import pytest

from conftest import ME, S, FakeSMTP, make_email


@pytest.fixture
def draft(store):
    return store.add("Drafts", make_email("To send", sender=ME, to="bob@example.com", Bcc="hidden@example.com"),
                     flags=["\\Draft"])


def test_preview_sends_nothing(draft, call):
    p = call("send_draft", account="test", uid=draft)
    assert p["status"] == "preview_not_sent" and p["bcc"] == ["hidden@example.com"] and p["confirm_token"]
    assert FakeSMTP.sent == []


def test_confirmed_send_is_single_use(store, draft, call):
    token = call("send_draft", account="test", uid=draft)["confirm_token"]
    out = call("send_draft", account="test", uid=draft, confirm_token=token)
    assert out["status"] == "sent" and out["bcc"] == ["hidden@example.com"] and len(FakeSMTP.sent) == 1
    assert draft not in store.boxes["Drafts"].msgs  # moved away so it can't be sent twice
    with pytest.raises(ValueError):
        call("send_draft", account="test", uid=draft, confirm_token=token)


def test_token_is_bound_to_account_content_and_time(store, draft, call):
    token = call("send_draft", account="test", uid=draft)["confirm_token"]
    exp, mac = token.split(".")
    for bad in ("garbage", "1.abc", f"{int(time.time()) - 1}.{mac}"):
        with pytest.raises(ValueError):
            call("send_draft", account="test", uid=draft, confirm_token=bad)
    flags, raw = store.boxes["Drafts"].msgs[draft]
    store.boxes["Drafts"].msgs[draft] = (flags, raw.replace(b"Hi there", b"Changed"))
    with pytest.raises(ValueError):
        call("send_draft", account="test", uid=draft, confirm_token=token)
    assert FakeSMTP.sent == []


def test_draft_consumed_by_proton_is_not_an_error(store, draft, call, monkeypatch):
    token = call("send_draft", account="test", uid=draft)["confirm_token"]

    def gone(*a):
        raise RuntimeError("MOVE to 'Trash' failed: [b'Message does not exist']")

    monkeypatch.setattr(S, "_move", gone)
    out = call("send_draft", account="test", uid=draft, confirm_token=token)
    assert out["status"] == "sent" and out["warning"] is None


def test_draft_without_recipients(store, call):
    m = make_email("No one", sender=ME)
    del m["To"]
    uid = store.add("Drafts", m)
    with pytest.raises(ValueError, match="recipients"):
        call("send_draft", account="test", uid=uid)


def test_reply_thread_restored_when_bridge_dropped_the_headers(store, call):
    """Bridge stores IMAP drafts without In-Reply-To/References; the parent rides in the Message-ID."""
    orig = store.add("INBOX", make_email("Question", msgid="<q1@example.org>"))
    draft = call("create_draft", account="test", to=["alice@example.org"], body="Answer", reply_to_uid=orig)
    flags, raw = store.boxes["Drafts"].msgs[draft["uid"]]
    stored = email.message_from_bytes(raw, policy=email.policy.default)
    assert S._reply_parent(stored["Message-ID"]) == "<q1@example.org>"
    del stored["In-Reply-To"], stored["References"]  # what Bridge keeps
    stored["References"] = "<abc==@protonmail.internalid>"
    store.boxes["Drafts"].msgs[draft["uid"]] = (flags, stored.as_bytes())

    token = call("send_draft", account="test", uid=draft["uid"])["confirm_token"]
    call("send_draft", account="test", uid=draft["uid"], confirm_token=token)
    sent = FakeSMTP.sent[-1]
    assert sent["In-Reply-To"] == "<q1@example.org>" and sent["References"] == "<q1@example.org>"


def test_update_draft_keeps_the_reply_link(store, call):
    orig = store.add("INBOX", make_email("Question", msgid="<q2@example.org>"))
    draft = call("create_draft", account="test", to=["alice@example.org"], body="v1", reply_to_uid=orig)
    flags, raw = store.boxes["Drafts"].msgs[draft["uid"]]
    stored = email.message_from_bytes(raw, policy=email.policy.default)
    del stored["In-Reply-To"], stored["References"]
    store.boxes["Drafts"].msgs[draft["uid"]] = (flags, stored.as_bytes())
    new = call("update_draft", account="test", uid=draft["uid"], body="v2")
    msgid = email.message_from_bytes(store.boxes["Drafts"].msgs[new["uid"]][1])["Message-ID"]
    assert S._reply_parent(msgid) == "<q2@example.org>"


def test_plain_drafts_and_foreign_ids_carry_no_parent():
    assert S._reply_parent(S._draft_msgid("me@example.com", None)) is None
    for other in (None, "<x@example.com>", "<mcp-reply.!!!.00@example.com>", "<mcp-reply.mfrgg.00@example.com>"):
        assert S._reply_parent(other) is None  # last one decodes to "abc": not a Message-ID


def test_reply_ids_fit_protons_limit():
    gmail = "<CAKz" + "x" * 90 + "=Q@mail.gmail.com>"
    msgid = S._draft_msgid("me@example.com", gmail)
    assert len(msgid) <= S.MAX_MSGID and S._reply_parent(msgid) == gmail
    old = "<mcp-reply.hrytcqdfpbqw24dmmuxg64thhy.00ff@example.com>"  # base32 drafts made before
    assert S._reply_parent(old) == "<q1@example.org>"
    huge = "<" + "y" * 200 + "@example.org>"
    assert S._reply_parent(S._draft_msgid("me@example.com", huge)) is None  # plain id rather than a refused one


def test_reply_to_a_huge_message_id_warns(store, call):
    orig = store.add("INBOX", make_email("Q", msgid="<" + "z" * 200 + "@example.org>"))
    out = call("create_draft", account="test", to=["alice@example.org"], body="A", reply_to_uid=orig)
    assert "new conversation" in out["warning"]
