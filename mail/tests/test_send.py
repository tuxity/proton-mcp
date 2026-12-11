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
