"""Test fixtures: an in-memory IMAP server that answers like Proton Bridge, and a fake SMTP.

All data is synthetic (example.com addresses, made-up subjects). Nothing talks to a real
Bridge or to the network.
"""

from __future__ import annotations

import contextlib
import email
import email.policy
import os
import re
import sys
from email.message import EmailMessage
from pathlib import Path

import pytest

os.environ.update(ENABLE_ORGANIZE="1", ENABLE_TRASH="1", ENABLE_SEND="1", ENABLE_ATTACHMENT_LINKS="1",
                  PUBLIC_HOSTNAME="mcp.example.com", LOG_LEVEL="WARNING")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import server as S  # noqa: E402

ME = "me@example.com"
ALIAS = "alias@example.com"
SYSTEM = ["INBOX", "Drafts", "Sent", "Trash", "Spam", "Archive", "All Mail", "Starred"]


def make_email(subject="Hello", sender="alice@example.org", to=ME, body="Hi there", msgid=None, **headers):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, to, subject
    m["Date"] = "Mon, 07 Dec 2026 10:00:00 +0000"
    m["Message-ID"] = msgid or email.utils.make_msgid(domain="example.org")
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(body)
    return m


class Mailbox:
    def __init__(self):
        self.msgs: dict[int, tuple[set[str], bytes]] = {}
        self.next_uid = 1

    def add(self, raw: bytes, flags=()) -> int:
        uid = self.next_uid
        self.next_uid += 1
        self.msgs[uid] = (set(flags), raw)
        return uid


class Store:
    """Mailboxes shared by every session of one test. Bridge semantics that matter here:
    Labels/* hold copies, MOVE removes from the source, All Mail sees INBOX/Sent/Archive/Folders."""

    def __init__(self):
        self.boxes: dict[str, Mailbox] = {name: Mailbox() for name in SYSTEM}

    def add(self, box: str, msg: EmailMessage | bytes, flags=()) -> int:
        raw = msg if isinstance(msg, bytes) else msg.as_bytes()
        return self.boxes[box].add(raw, flags)

    def all_mail(self) -> Mailbox:
        mb = Mailbox()
        for name, box in self.boxes.items():
            if name in ("INBOX", "Sent", "Archive") or name.startswith("Folders/"):
                for flags, raw in box.msgs.values():
                    mb.add(raw, flags)
        return mb


def _unquote(v: str) -> str:
    return v[1:-1].replace('\\"', '"').replace("\\\\", "\\") if v.startswith('"') else v


def _uids(spec: str) -> list[int]:
    return [int(u) for u in spec.split(",")]


class FakeIMAP:
    def __init__(self, store: Store):
        self.store, self.box, self.name, self.literal = store, None, None, None
        self.readonly = True

    # -- mailbox commands
    def select(self, name, readonly=False):
        name = _unquote(name)
        self.box = self.store.all_mail() if name == "All Mail" else self.store.boxes.get(name)
        self.name, self.readonly = name, readonly
        return ("OK", [str(len(self.box.msgs)).encode()]) if self.box else ("NO", [b"no such mailbox"])

    def list(self):
        return "OK", [f'(\\HasNoChildren) "/" "{n}"'.encode() for n in self.store.boxes]

    def status(self, name, what):
        box = self.store.boxes[_unquote(name)]
        unseen = sum("\\Seen" not in f for f, _ in box.msgs.values())
        return "OK", [f'"{_unquote(name)}" (MESSAGES {len(box.msgs)} UNSEEN {unseen})'.encode()]

    def create(self, name):
        name = _unquote(name)
        if name in self.store.boxes or name.split("/", 1)[-1] in {n.split("/", 1)[-1] for n in self.store.boxes}:
            return "NO", [b"409 Label or folder with this name already exists"]
        if name.startswith("Folders/") and name.count("/") > 1 and name.rsplit("/", 1)[0] not in self.store.boxes:
            return "NO", [b"parent folder does not exist"]
        self.store.boxes[name] = Mailbox()
        return "OK", [b"created"]

    def rename(self, old, new):
        old, new = _unquote(old), _unquote(new)
        if old not in self.store.boxes:
            return "NO", [b"no such mailbox"]
        self.store.boxes[new] = self.store.boxes.pop(old)
        return "OK", [b"renamed"]

    def delete(self, name):
        return ("OK", [b""]) if self.store.boxes.pop(_unquote(name), None) else ("NO", [b"no such mailbox"])

    def append(self, name, flags, date, raw):
        name = _unquote(name)
        if name not in self.store.boxes:
            return "NO", [b"no such mailbox"]
        uid = self.store.boxes[name].add(raw, re.findall(r"\\\w+", flags or ""))
        return "OK", [f"[APPENDUID 1 {uid}] APPEND completed".encode()]

    def noop(self):
        return "OK", [b""]

    def logout(self):
        return "BYE", [b""]

    # -- UID commands
    def uid(self, cmd, *args):
        cmd = cmd.upper()
        if cmd == "SEARCH":
            return self._search(list(args))
        uids = [u for u in _uids(args[0]) if u in self.box.msgs]
        if cmd == "FETCH":
            return self._fetch(uids, args[1])
        if self.readonly:
            return "NO", [b"the mailbox is read-only"]
        if cmd in ("COPY", "MOVE"):
            dest = self.store.boxes.get(_unquote(args[1]))
            if dest is None:
                return "NO", [b"no such mailbox"]
            if not uids:
                return "NO", [b"Message does not exist"]
            for u in uids:
                dest.add(self.box.msgs[u][1], self.box.msgs[u][0])
                if cmd == "MOVE":
                    del self.box.msgs[u]
            return "OK", [b""]
        if cmd == "STORE":
            add = args[1].startswith("+")
            flags = set(re.findall(r"\\\w+", args[2]))
            for u in uids:
                f = self.box.msgs[u][0]
                f |= flags if add else set()
                f -= set() if add else flags
            return "OK", [b""]
        if cmd == "EXPUNGE":
            for u in uids:
                if "\\Deleted" in self.box.msgs[u][0]:
                    del self.box.msgs[u]
            return "OK", [b""]
        raise AssertionError(f"unexpected UID {cmd}")

    def _fetch(self, uids, what):
        out = []
        for seq, u in enumerate(uids, 1):
            flags, raw = self.box.msgs[u]
            m = re.search(r"HEADER\.FIELDS \(([^)]*)\)", what)
            if m:
                wanted = {h.lower() for h in m.group(1).split()}
                msg = email.message_from_bytes(raw, policy=email.policy.compat32)
                payload = "".join(f"{k}: {v}\r\n" for k, v in msg.items() if k.lower() in wanted).encode() + b"\r\n"
            else:
                payload = raw
            meta = f"{seq} (UID {u} FLAGS ({' '.join(sorted(flags))}) RFC822.SIZE {len(raw)} BODY[] {{{len(payload)}}}"
            out += [(meta.encode(), payload), b")"]
        return "OK", out

    def _search(self, args):
        literal, self.literal = self.literal, None
        if args[:2] == ["CHARSET", "UTF-8"]:
            args = args[2:]
        tokens = [_unquote(a) for a in args]
        if literal is not None:  # imaplib sends the last TEXT value as a literal
            tokens.append(literal.decode())
        hits = [u for u, (f, raw) in self.box.msgs.items() if self._match(list(tokens), f, raw)]
        return "OK", [" ".join(map(str, hits)).encode()]

    def _match(self, tokens, flags, raw):
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        ok = True
        while tokens:
            ok = ok and self._key(tokens, flags, raw, msg)
        return ok

    def _key(self, t, flags, raw, msg):
        k = t.pop(0).upper()
        if k == "OR":
            a = self._key(t, flags, raw, msg)
            b = self._key(t, flags, raw, msg)
            return a or b
        if k == "ALL":
            return True
        if k == "UNSEEN":
            return "\\Seen" not in flags
        if k == "FLAGGED":
            return "\\Flagged" in flags
        if k in ("SINCE", "BEFORE"):
            t.pop(0)
            return True
        if k == "LARGER":
            return len(raw) > int(t.pop(0))
        if k in ("FROM", "TO", "SUBJECT"):
            return t.pop(0).lower() in str(msg.get(k, "")).lower()
        if k == "TEXT":
            return t.pop(0).lower() in raw.decode(errors="replace").lower()
        if k == "HEADER":
            field, value = t.pop(0), t.pop(0)
            return value.lower() in str(msg.get(field, "")).lower()
        raise AssertionError(f"unexpected SEARCH key {k}")


class FakeSMTP:
    sent: list[EmailMessage] = []

    def __init__(self, *a, **k):
        self.sock = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context):
        pass

    def login(self, user, password):
        pass

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)


@pytest.fixture
def store(monkeypatch):
    st = Store()

    @contextlib.contextmanager
    def session(acct):
        yield FakeIMAP(st)

    monkeypatch.setattr(S, "imap_session", session)
    monkeypatch.setattr(S, "ACCOUNTS", {"test": S.Account("test", "user", "pw", ME, None, (ALIAS,))})
    monkeypatch.setattr(S.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(S, "_check_pin", lambda sock: None)
    S._ADDR_CACHE.clear()
    S._USED_TOKENS.clear()
    S._LINKS.clear()
    S._UPLOADS.clear()
    FakeSMTP.sent = []
    return st


@pytest.fixture
def call():
    """Call a tool through the MCP layer and return its structured content (raises on tool errors)."""
    import anyio

    def _call(_tool, **args):
        try:
            result = anyio.run(lambda: S.server.call_tool(_tool, args))
        except S.ToolError as exc:  # what the client sees as an error result
            raise ValueError(str(exc)) from exc
        if result.is_error:
            raise ValueError(result.content[0].text)
        return result.structured_content if result.structured_content is not None else result.content

    return _call


def make_pdf(text: str) -> bytes:
    """A minimal one-page PDF showing `text` (valid xref, readable by pypdf)."""
    stream = f"BT /F1 18 Tf 20 100 Td ({text}) Tj ET".encode()
    objs = [
        b"<</Type/Catalog/Pages 2 0 R>>",
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 144]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
        b"<</Length %d>>stream\n" % len(stream) + stream + b"\nendstream",
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
    ]
    out, offsets = b"%PDF-1.4\n", []
    for i, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj" % i + obj + b"endobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    return out + b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % (len(objs) + 1, xref)


PNG_1PX = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c63f8cfc0f01f0005000201e5270ade0000000049454e44ae426082"
)
