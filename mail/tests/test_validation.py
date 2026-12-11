import pytest

from conftest import S


def test_label_names_are_flat():
    assert S._mailbox("Receipts", "label") == "Labels/Receipts"
    assert S._mailbox("Labels/Receipts", "label") == "Labels/Receipts"
    for bad in ("a/b", "", " ", "x" * 101):
        with pytest.raises(ValueError):
            S._mailbox(bad, "label")


def test_folders_can_nest():
    assert S._mailbox("Work/Clients", "folder") == "Folders/Work/Clients"
    for bad in ("a//b", "a/", "/a"):
        with pytest.raises(ValueError):
            S._mailbox(bad, "folder")
    with pytest.raises(ValueError):
        S._mailbox("x", "bogus")


def test_uid_sets():
    assert S._uid_set([7, 3, 7]) == "3,7"
    for bad in ([], [0], [-1], list(range(1, S.MAX_BATCH + 2))):
        with pytest.raises(ValueError):
            S._uid_set(bad)


def test_recipients():
    assert S._parse_recipients(["Bob <bob@example.com>", "c@example.com"], "to") == ["Bob <bob@example.com>", "c@example.com"]
    for bad in (["not an address"], ["a@b"], ["x@example.com\r\nBcc: evil@example.com"]):
        with pytest.raises(ValueError):
            S._parse_recipients(bad, "to")


def test_control_characters_never_reach_imap():
    with pytest.raises(ValueError):
        S._quote("INBOX\r\nA1 DELETE INBOX")
    assert S._quote('a "b" \\c') == '"a \\"b\\" \\\\c"'
