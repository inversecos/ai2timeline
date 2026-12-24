#!/usr/bin/env python3
"""ai2timeline - reconstruct AI-chat activity (Claude, ChatGPT) from Chromium profiles.

Reads a Chrome / Edge / Brave / Chromium profile (or an Electron app data folder
with the same layout) and writes one CSV timeline of:

  * sent prompts and AI replies, including ones whose conversation was deleted
  * prompt drafts: every recoverable typing state, cleared drafts, unsent prompts
  * ChatGPT Temporary Chat prompts leaked into the History database
  * deletion evidence (Claude deletion ledger, IndexedDB tombstones)
  * chat URL visits and conversation titles

No search terms are needed: values are decoded structurally (LevelDB log + tables,
Snappy, the V8/Blink structured-clone format, Chromium Simple Cache, SQLite) and
then recognised by shape.

Read-only. It opens artifact files for reading only, copies SQLite databases to a
temp folder before querying them, and never opens Cookies, Login Data or Web Data.

Standard library only. Optional: `brotli` (or `brotlicffi`) and, on Python < 3.14,
`zstandard`, to decode compressed HTTP-cache bodies.
"""
import argparse
import csv
import datetime as dt
import glob
import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import struct
import sys
import tempfile
import zlib

__version__ = "0.1.0"
sys.setrecursionlimit(20000)

ORIGINS = {"claude.ai": "claude", "chatgpt.com": "openai", "chat.openai.com": "openai"}
NEVER_OPEN = re.compile(r"^(Cookies|Login Data|Web Data|Account Web Data|Trust Tokens|Safe Browsing Cookies)", re.I)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ANCHOR_KEY = re.compile(r"(updated|created|written|fetched|opened|saved|cached|dehydrated|emptied|sent|modified|deleted|selection)[_A-Za-z]*(at|time)$|^(at|timestamp|lastAccess|dataUpdatedAt|create_time|update_time)$", re.I)
GENERIC_TITLES = {"", "chatgpt", "claude", "new chat", "temporary chat"}

COLUMNS = [
    "timestamp_utc", "command", "state", "chat_type", "platform", "role", "event_type", "timestamp_local",
    "timestamp_basis", "conversation_id", "conversation_title", "conversation_deleted",
    "turn_index", "message_id", "parent_message_id", "recovery_state", "copies",
    "profile", "source_file", "source_detail", "notes",
]

# --------------------------------------------------------------------------- low level


def read_bytes(path):
    """Open an artifact read-only. Refuses credential stores by name."""
    if NEVER_OPEN.match(os.path.basename(path)):
        raise PermissionError("refusing to open credential store: " + path)
    with open(path, "rb") as f:
        return f.read()


def varint(b, p):
    r = s = 0
    while True:
        c = b[p]
        p += 1
        r |= (c & 0x7F) << s
        if c < 0x80:
            return r, p
        s += 7


def unsnappy(d):
    n, p = varint(d, 0)
    out = bytearray()
    L = len(d)
    while p < L:
        t = d[p]
        p += 1
        k = t & 3
        if k == 0:
            ln = (t >> 2) + 1
            if ln > 60:
                nb = ln - 60
                ln = int.from_bytes(d[p:p + nb], "little") + 1
                p += nb
            out += d[p:p + ln]
            p += ln
            continue
        if k == 1:
            ln = ((t >> 2) & 7) + 4
            off = ((t >> 5) << 8) | d[p]
            p += 1
        elif k == 2:
            ln = (t >> 2) + 1
            off = d[p] | (d[p + 1] << 8)
            p += 2
        else:
            ln = (t >> 2) + 1
            off = int.from_bytes(d[p:p + 4], "little")
            p += 4
        if off == 0 or off > len(out):
            raise ValueError("bad snappy copy")
        st = len(out) - off
        if off >= ln:
            out += out[st:st + ln]
        else:
            for i in range(ln):
                out.append(out[st + i])
    return bytes(out)


# --------------------------------------------------------------------------- LevelDB


def leveldb_log(data):
    """Yield (seq, is_put, key, value, record_offset) from a LevelDB write-ahead log."""
    recs, cur, cur_off, p = [], b"", 0, 0
    while p + 7 <= len(data):
        left = 32768 - (p % 32768)
        if left < 7:
            p += left
            continue
        ln, typ = struct.unpack("<HB", data[p + 4:p + 7])
        if typ == 0 and ln == 0:
            p += left
            continue
        frag = data[p + 7:p + 7 + ln]
        if typ == 1:
            recs.append((p, frag))
        elif typ == 2:
            cur, cur_off = frag, p
        elif typ == 3:
            cur += frag
        elif typ == 4:
            recs.append((cur_off, cur + frag))
            cur = b""
        p += 7 + ln
    for off, r in recs:
        if len(r) < 12:
            continue
        seq, cnt = struct.unpack("<QI", r[:12])
        q = 12
        try:
            for i in range(cnt):
                t = r[q]
                q += 1
                kl, q = varint(r, q)
                k = r[q:q + kl]
                q += kl
                v = b""
                if t == 1:
                    vl, q = varint(r, q)
                    v = r[q:q + vl]
                    q += vl
                yield seq + i, t == 1, k, v, off
        except IndexError:
            continue


def _block(data, off, size):
    raw = data[off:off + size]
    if data[off + size] == 1:
        raw = unsnappy(raw)
    nrest = struct.unpack("<I", raw[-4:])[0]
    end = len(raw) - 4 - 4 * nrest
    p, key = 0, b""
    while p < end:
        sh, p = varint(raw, p)
        ns, p = varint(raw, p)
        vl, p = varint(raw, p)
        key = key[:sh] + raw[p:p + ns]
        p += ns
        yield key, raw[p:p + vl]
        p += vl


def leveldb_table(data):
    """Yield (seq, is_put, key, value, block_offset) from a LevelDB .ldb / .sst table."""
    if len(data) < 48:
        return
    foot = data[-48:]
    _, p = varint(foot, 0)
    _, p = varint(foot, p)
    io, p = varint(foot, p)
    isz, p = varint(foot, p)
    for _, h in _block(data, io, isz):
        bo, q = varint(h, 0)
        bs, q = varint(h, q)
        try:
            for ik, v in _block(data, bo, bs):
                if len(ik) < 8:
                    continue
                tr = int.from_bytes(ik[-8:], "little")
                yield tr >> 8, (tr & 0xFF) == 1, ik[:-8], v, bo
        except Exception:
            continue


def read_leveldb(folder):
    """Every record version in a LevelDB folder, oldest first, with liveness."""
    recs = []
    for path in sorted(glob.glob(os.path.join(glob.escape(folder), "*"))):
        name = os.path.basename(path)
        try:
            if name.endswith((".ldb", ".sst")):
                it = leveldb_table(read_bytes(path))
            elif name.endswith(".log"):
                it = leveldb_log(read_bytes(path))
            else:
                continue
            for seq, put, k, v, off in it:
                recs.append({"file": name, "seq": seq, "put": put, "key": k, "val": v, "off": off})
        except Exception as e:  # locked or damaged file
            warn("cannot read %s: %s" % (path, e))
    recs.sort(key=lambda r: r["seq"])
    newest = {}
    for r in recs:
        newest[r["key"]] = r
    for r in recs:
        top = newest[r["key"]]
        if not r["put"]:
            r["state"] = "delete-marker"
        elif top is r:
            r["state"] = "current"
        elif top["put"]:
            r["state"] = "superseded"
        else:
            r["state"] = "deleted"
    return recs


# --------------------------------------------------------------------------- V8 / Blink structured clone


class JSDate(float):
    """A JS Date (milliseconds since the Unix epoch)."""


class V8Reader:
    def __init__(self, b):
        self.b, self.p, self.objs, self.root, self.ok = b, 0, [], None, True

    def header(self):
        b = self.b
        while self.p < len(b) and b[self.p] == 0xFF:
            _, self.p = varint(b, self.p + 1)
            if self.p < len(b) and b[self.p] == 0xFE:  # Blink trailer offset + size
                self.p += 13

    def _peek(self):
        b = self.b
        while b[self.p] == 0:
            self.p += 1
        return b[self.p]

    def _new(self, o):
        self.objs.append(o)
        if self.root is None:
            self.root = o
        return o

    def read(self):
        b = self.b
        t = self._peek()
        self.p += 1
        if t == 0x22:  # '"' one-byte string
            n, self.p = varint(b, self.p)
            s = b[self.p:self.p + n].decode("latin-1")
            self.p += n
            return s
        if t == 0x63:  # 'c' two-byte string
            n, self.p = varint(b, self.p)
            s = b[self.p:self.p + n].decode("utf-16-le", "replace")
            self.p += n
            return s
        if t == 0x53:  # 'S' utf-8 string
            n, self.p = varint(b, self.p)
            s = b[self.p:self.p + n].decode("utf-8", "replace")
            self.p += n
            return s
        if t == 0x49:  # 'I' int32
            n, self.p = varint(b, self.p)
            return (n >> 1) ^ -(n & 1)
        if t == 0x55:  # 'U' uint32
            n, self.p = varint(b, self.p)
            return n
        if t == 0x4E:  # 'N' double
            v = struct.unpack_from("<d", b, self.p)[0]
            self.p += 8
            return v
        if t == 0x54:
            return True
        if t == 0x46:
            return False
        if t in (0x5F, 0x30, 0x2D):  # undefined, null, hole
            return None
        if t == 0x6F:  # 'o' object
            o = self._new({})
            while self._peek() != 0x7B:
                k = self.read()
                o[k if isinstance(k, str) else str(k)] = self.read()
            self.p += 1
            _, self.p = varint(b, self.p)
            return o
        if t == 0x41:  # 'A' dense array
            n, self.p = varint(b, self.p)
            a = self._new([])
            for _ in range(n):
                a.append(self.read())
            while self._peek() != 0x24:
                self.read()
                self.read()
            self.p += 1
            _, self.p = varint(b, self.p)
            _, self.p = varint(b, self.p)
            return a
        if t == 0x61:  # 'a' sparse array
            _, self.p = varint(b, self.p)
            a = self._new([])
            while self._peek() != 0x40:
                self.read()
                a.append(self.read())
            self.p += 1
            _, self.p = varint(b, self.p)
            _, self.p = varint(b, self.p)
            return a
        if t == 0x44:  # 'D' date
            v = struct.unpack_from("<d", b, self.p)[0]
            self.p += 8
            return self._new(JSDate(v))
        if t == 0x5E:  # '^' back reference
            n, self.p = varint(b, self.p)
            return self.objs[n] if n < len(self.objs) else None
        if t == 0x3B:  # ';' Map
            o = self._new({})
            while self._peek() != 0x3A:
                k = self.read()
                o[k if isinstance(k, str) else json.dumps(k, default=str)] = self.read()
            self.p += 1
            _, self.p = varint(b, self.p)
            return o
        if t == 0x27:  # "'" Set
            a = self._new([])
            while self._peek() != 0x2C:
                a.append(self.read())
            self.p += 1
            _, self.p = varint(b, self.p)
            return a
        if t == 0x5A:  # 'Z' bigint
            n, self.p = varint(b, self.p)
            ln = n >> 1
            v = int.from_bytes(b[self.p:self.p + ln], "little")
            self.p += ln
            return -v if n & 1 else v
        if t in (0x79, 0x78):  # boolean objects
            return self._new([t == 0x79])[0]
        if t == 0x6E:  # number object
            v = struct.unpack_from("<d", b, self.p)[0]
            self.p += 8
            self._new([v])
            return v
        if t == 0x73:  # string object
            s = self.read()
            self._new([s])
            return s
        if t == 0x52:  # regexp
            s = self.read()
            _, self.p = varint(b, self.p)
            self._new([s])
            return s
        if t in (0x42, 0x7E):  # ArrayBuffer / resizable ArrayBuffer
            n, self.p = varint(b, self.p)
            if t == 0x7E:
                _, self.p = varint(b, self.p)
            self.p += n
            self._new([None])
            if self.p < len(b) and b[self.p] == 0x56:  # 'V' view
                self.p += 2
                _, self.p = varint(b, self.p)
                _, self.p = varint(b, self.p)
                _, self.p = varint(b, self.p)
                self._new([None])
            return None
        raise ValueError("unsupported V8 tag 0x%02x at %d" % (t, self.p - 1))


def decode_clone(payload):
    """Decode a structured-clone payload. Returns (object, complete?)."""
    r = V8Reader(payload)
    try:
        r.header()
        v = r.read()
        return v, True
    except Exception:
        return r.root, False


def unwrap_idb_value(v):
    """IndexedDB value -> structured-clone bytes (handles the Snappy wrapper)."""
    if not v:
        return None
    d = v
    if d[0] != 0xFF:
        try:
            _, p = varint(d, 0)
        except IndexError:
            return None
        d = d[p:]
    if d[:3] == b"\xff\x11\x02":
        try:
            return unsnappy(d[3:])
        except Exception:
            return None
    if d[:3] == b"\xff\x11\x01":  # stored in an external blob file
        return None
    return d if d[:1] == b"\xff" else None


def idb_prefix(k):
    if not k:
        return 0, 0, 0, k
    b = k[0]
    a, s, i = ((b >> 5) & 7) + 1, ((b >> 2) & 7) + 1, (b & 3) + 1
    if len(k) < 1 + a + s + i:
        return 0, 0, 0, k
    p = 1
    db = int.from_bytes(k[p:p + a], "little")
    p += a
    st = int.from_bytes(k[p:p + s], "little")
    p += s
    ix = int.from_bytes(k[p:p + i], "little")
    p += i
    return db, st, ix, k[p:]


def idb_string(b, p=0):
    n, p = varint(b, p)
    return b[p:p + 2 * n].decode("utf-16-be", "replace"), p + 2 * n


def idb_user_key(rest):
    """Decode an encoded IDBKey to a printable string."""
    try:
        t = rest[0]
        if t == 1:
            return idb_string(rest, 1)[0]
        if t == 3:
            return repr(struct.unpack_from("<d", rest, 1)[0])
        if t == 4:
            n, p = varint(rest, 1)
            parts = []
            for _ in range(n):
                if rest[p] == 1:
                    s, p = idb_string(rest, p + 1)
                    parts.append(s)
                else:
                    break
            return "[" + ", ".join(parts) + "]"
    except Exception:
        pass
    return re.sub(r"[^ -~]", "", rest.replace(b"\x00", b"").decode("latin-1"))


# --------------------------------------------------------------------------- time


def to_dt(x):
    """Normalise ISO-8601, Unix s / ms / us, WebKit us and JS Dates to aware UTC."""
    try:
        if isinstance(x, bool) or x is None:
            return None
        if isinstance(x, dt.datetime):
            return x
        if isinstance(x, str):
            if not re.match(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d", x):
                return None
            d = dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
        v = float(x)
        if v != v:
            return None
        if v > 1e16:  # WebKit: microseconds since 1601
            v = v / 1e6 - 11644473600
        elif v > 1e14:
            v /= 1e6
        elif v > 1e11:
            v /= 1e3
        elif v < 1e9:
            return None
        if not 1262304000 <= v <= 4102444800:  # 2010..2100
            return None
        return dt.datetime.fromtimestamp(v, dt.timezone.utc)
    except Exception:
        return None


def iso(d, tz=None):
    if d is None:
        return ""
    d = d.astimezone(tz) if tz else d.astimezone(dt.timezone.utc)
    s = d.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    return s + (" UTC" if tz is None else d.strftime(" %z"))


# --------------------------------------------------------------------------- collector

WARNINGS = []


def warn(msg):
    WARNINGS.append(msg)


class Collector:
    def __init__(self):
        self.events = []
        self.drafts = {}      # (platform, profile, store, key) -> [state dict]
        self.titles = {}      # (platform, conversation) -> title
        self.deleted = {}     # (platform, conversation) -> datetime or True
        self.anchors = {}     # store id -> [(seq, datetime)]
        self.stats = {}

    def count(self, k, n=1):
        self.stats[k] = self.stats.get(k, 0) + n

    def add(self, ctx, event_type, text="", role="", ts=None, conv="", msg_id="", parent="", turn="", notes="", title="", basis=None):
        d = to_dt(ts)
        if d is None and ctx.mtime is not None and ctx.seq is None:
            d, basis = ctx.mtime, "not after: file modified time"
        self.events.append({
            "dt": d, "basis": (basis or "embedded") if d else "none", "text": text or "", "platform": ctx.platform,
            "role": role, "event_type": event_type, "conv": conv or "", "title": title or "",
            "turn": turn, "msg_id": msg_id or "", "parent": parent or "", "state": ctx.state,
            "profile": ctx.profile, "file": ctx.file, "detail": ctx.detail, "notes": notes,
            "store": ctx.store, "seq": ctx.seq, "copies": 1, "group": "",
        })
        self.count(event_type)

    def anchor(self, store, seq, d):
        self.anchors.setdefault(store, []).append((seq, d))


class Ctx:
    """Where a value came from."""

    def __init__(self, platform, profile, file, detail="", state="n/a", store="", seq=None, key="", cap=None):
        self.platform, self.profile, self.file, self.detail = platform, profile, file, detail
        self.state, self.store, self.seq, self.key, self.cap = state, store, seq, key, cap
        self.best_anchor = None
        self.mtime = None  # set for whole-file artifacts (blob files) as an upper bound


# --------------------------------------------------------------------------- recognisers


def tiptap_text(node, depth=0):
    """Plain text of a TipTap / ProseMirror document."""
    if depth > 200:
        return ""
    if isinstance(node, list):
        return "".join(tiptap_text(n, depth + 1) for n in node)
    if not isinstance(node, dict):
        return ""
    t = node.get("type")
    if t == "text":
        return node.get("text") if isinstance(node.get("text"), str) else ""
    if t in ("hardBreak", "hard_break"):
        return "\n"
    inner = tiptap_text(node.get("content"), depth + 1) if "content" in node else ""
    if t in ("paragraph", "heading", "listItem", "codeBlock", "blockquote"):
        return inner + "\n"
    return inner


def find_doc(o, depth=0):
    """First TipTap-like document inside a value."""
    if depth > 12:
        return None
    if isinstance(o, dict):
        if o.get("type") == "doc" and "content" in o:
            return o
        for v in o.values():
            r = find_doc(v, depth + 1)
            if r is not None:
                return r
    elif isinstance(o, list):
        for v in o[:50]:
            r = find_doc(v, depth + 1)
            if r is not None:
                return r
    return None


def claude_text(d):
    parts, other = [], []
    c = d.get("content")
    if isinstance(c, list):
        for it in c:
            if isinstance(it, dict):
                if it.get("type") == "text" and isinstance(it.get("text"), str):
                    parts.append(it["text"])
                elif it.get("type"):
                    other.append(str(it.get("type")))
    text = "\n".join(p for p in parts if p)
    if not text and isinstance(d.get("text"), str):
        text = d["text"]
    return text, sorted(set(other))


def openai_text(content):
    if not isinstance(content, dict):
        return ""
    parts = content.get("parts")
    if isinstance(parts, list):
        return "\n".join(p for p in parts if isinstance(p, str) and p)
    for k in ("text", "result"):
        if isinstance(content.get(k), str):
            return content[k]
    return ""


def walk(o, ctx, col, conv="", title="", seen=None, depth=0):
    """Recognise chat structures anywhere inside a decoded value."""
    if seen is None:
        seen = set()
    if depth > 400 or id(o) in seen:
        return
    if isinstance(o, list):
        seen.add(id(o))
        for v in o:
            if isinstance(v, (dict, list)):
                walk(v, ctx, col, conv, title, seen, depth + 1)
        return
    if not isinstance(o, dict):
        return
    seen.add(id(o))

    # write-time anchors (used only to bracket records that carry no time of their own)
    for k, v in o.items():
        if isinstance(k, str) and isinstance(v, (int, float, str)) and ANCHOR_KEY.search(k):
            d = to_dt(v)
            if d and (ctx.cap is None or d <= ctx.cap) and (ctx.best_anchor is None or d > ctx.best_anchor):
                ctx.best_anchor = d

    # ---- conversation scope
    for k in ("conversationUuid", "conversation_uuid", "conversation_id", "conversationId"):
        if isinstance(o.get(k), str) and o[k]:
            conv = o[k]
            break
    else:
        if isinstance(o.get("uuid"), str) and ("chat_messages" in o or "messages" in o):
            conv = o["uuid"]
        elif isinstance(o.get("id"), str) and ("mapping" in o or "conversationMessages" in o):
            conv = o["id"]
    for k in ("name", "title"):
        if isinstance(o.get(k), str) and conv and (o.get("uuid") == conv or o.get("id") == conv or o.get("conversation_id") == conv or "conversationMessages" in o):
            title = o[k]
            if title:
                col.titles[(ctx.platform, conv)] = title

    # ---- Claude message
    sender = o.get("sender")
    if sender in ("human", "assistant") and ("uuid" in o or "content" in o or "text" in o):
        text, other = claude_text(o)
        note = ("also has non-text content: " + ", ".join(other)) if other else ""
        if text or other:
            idx = o.get("index")
            col.add(ctx, "message_user" if sender == "human" else "message_assistant", text,
                    "user" if sender == "human" else "assistant", o.get("created_at") or o.get("createdAt"),
                    conv or (UUID_RE.search(ctx.key).group(0) if UUID_RE.search(ctx.key or "") else ""),
                    o.get("uuid"), o.get("parent_message_uuid"), idx if isinstance(idx, int) else "", note)
        return

    # ---- ChatGPT message (API shape)
    author = o.get("author")
    if isinstance(author, dict) and isinstance(author.get("role"), str) and "content" in o:
        text = openai_text(o.get("content"))
        role = author["role"]
        if text and role != "system":
            md = o.get("metadata") if isinstance(o.get("metadata"), dict) else {}
            col.add(ctx, "message_user" if role == "user" else "message_assistant" if role == "assistant" else "message_" + role,
                    text, role, o.get("create_time"), conv, o.get("id"), md.get("parent_id"))
        return

    # ---- ChatGPT search cache: conversationMessages[] = [{id, text}, ...] alternating user / assistant
    cm = o.get("conversationMessages")
    if isinstance(cm, list):
        item = o.get("item") if isinstance(o.get("item"), dict) else {}
        payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        if isinstance(payload.get("conversation_id"), str):
            conv = payload["conversation_id"]
        elif isinstance(item.get("id"), str) and UUID_RE.search(item["id"]):
            conv = UUID_RE.search(item["id"]).group(0)
        if isinstance(item.get("title"), str) and item["title"]:
            title = item["title"]
            if conv:
                col.titles[(ctx.platform, conv)] = title
        upd = item.get("update_time")
        if conv and to_dt(upd):
            col.add(ctx, "conversation_listed", title, "", upd, conv, title=title,
                    notes="search-cache entry; cached at %s" % iso(to_dt(o.get("cachedAt"))) if to_dt(o.get("cachedAt")) else "search-cache entry")
        ids = [m.get("id") if isinstance(m, dict) and isinstance(m.get("id"), str) else "" for m in cm]
        by_version = any(len(i) == 36 and i[14] == "5" for i in ids)
        n = 0
        for m in cm:
            if isinstance(m, dict) and isinstance(m.get("text"), str) and m["text"]:
                role = m.get("role")
                mid = m.get("id") if isinstance(m.get("id"), str) else ""
                inferred = ""
                if role not in ("user", "assistant"):
                    if by_version and len(mid) == 36 and mid[14] in "45":
                        role = "user" if mid[14] == "4" else "assistant"
                        inferred = "role inferred from message-ID version (v4 = user, v5 = assistant)"
                    else:
                        # nothing in the entry says who wrote this; it can be page content such as suggested prompts
                        role = "unknown"
                        inferred = "search-cache text with no author or sent status; not established as a prompt the user sent"
                mts = m.get("create_time") or m.get("createTime")
                basis = None
                if not to_dt(mts) and to_dt(upd):
                    mts, basis = upd, "not after: conversation last-updated time"
                    inferred += "; no per-message time in the search cache"
                col.add(ctx, {"user": "message_user", "assistant": "message_assistant"}.get(role, "cached_text"), m["text"], role,
                        mts, conv, mid, "", n, inferred, title, basis=basis)
                n += 1

    # ---- conversation list entry (title + times)
    if ctx.platform == "claude" and isinstance(o.get("uuid"), str) and isinstance(o.get("name"), str) and ("updated_at" in o or "created_at" in o) and "sender" not in o:
        extra = []
        if o.get("is_temporary") is True:
            extra.append("is_temporary=true")
        if isinstance(o.get("model"), str):
            extra.append("model=" + o["model"])
        if o["name"]:
            col.titles[(ctx.platform, o["uuid"])] = o["name"]
        col.add(ctx, "conversation_listed", o["name"], "", o.get("updated_at") or o.get("created_at"), o["uuid"], notes="; ".join(extra), title=o["name"])
    elif ctx.platform == "openai" and isinstance(o.get("id"), str) and isinstance(o.get("title"), str) and ("update_time" in o or "create_time" in o) and "author" not in o and UUID_RE.fullmatch(o["id"] or ""):
        if o["title"]:
            col.titles[(ctx.platform, o["id"])] = o["title"]
        col.add(ctx, "conversation_listed", o["title"], "", o.get("update_time") or o.get("create_time"), o["id"], title=o["title"])

    # ---- Claude IndexedDB tombstone and local-cache metadata
    if conv and ("deletedAt" in o or "tombstone" in o):
        d = to_dt(o.get("deletedAt"))
        col.add(ctx, "chat_deleted_tombstone", "", "", d, conv, notes="IndexedDB tombstone; cross-check against the deletion ledger time")
        col.deleted.setdefault((ctx.platform, conv), d or True)
    elif conv and "lastOpenedAt" in o and to_dt(o.get("lastOpenedAt")):
        mc = o.get("messageCount")
        col.add(ctx, "conversation_opened", "", "", o["lastOpenedAt"], conv,
                notes="local cache metadata" + ("; messageCount=%s" % mc if isinstance(mc, int) else ""))

    for v in o.values():
        if isinstance(v, (dict, list)):
            walk(v, ctx, col, conv, title, seen, depth + 1)


def collect_drafts(o, ctx, col, path="", depth=0, seen=None):
    """ChatGPT persisted composer state: any '...prompt-drafts...' subtree."""
    if seen is None:
        seen = set()
    if depth > 60 or id(o) in seen or not isinstance(o, (dict, list)):
        return
    seen.add(id(o))
    if isinstance(o, list):
        for v in o:
            collect_drafts(v, ctx, col, path, depth + 1, seen)
        return
    in_drafts = "draft" in path.lower()
    if in_drafts and "prompt" in o:
        p = o["prompt"]
        text = None
        if isinstance(p, str):
            text = html.unescape(p)
        elif isinstance(p, dict):
            doc = find_doc(p)
            text = tiptap_text(doc).rstrip("\n") if doc is not None else None
        if text is not None:
            add_draft(col, ctx, path, text, None)
    for k, v in o.items():
        if isinstance(v, (dict, list)):
            collect_drafts(v, ctx, col, (path + "/" + str(k))[-300:] if (in_drafts or "draft" in str(k).lower()) else str(k), depth + 1, seen)


HINT_RE = re.compile(r"\[[^\]]*\]\(chatgpt-system-hint://[^)]*\)")


def add_draft(col, ctx, draft_key, text, ts):
    text = HINT_RE.sub("", text)  # composer tool chips ("Create image"), not typed text
    if not text.strip():
        text = ""
    col.drafts.setdefault((ctx.platform, ctx.profile, ctx.store, draft_key), []).append({
        "seq": ctx.seq if ctx.seq is not None else 0, "text": text, "dt": to_dt(ts), "file": ctx.file,
        "detail": ctx.detail, "state": ctx.state, "cleared": False, "blob": ctx.seq is None, "mtime": ctx.mtime})


# --------------------------------------------------------------------------- artifact processors


def newest_mtime(folder):
    m = 0
    for p in glob.glob(os.path.join(glob.escape(folder), "*")):
        try:
            m = max(m, os.path.getmtime(p))
        except OSError:
            pass
    return dt.datetime.fromtimestamp(m + 60, dt.timezone.utc) if m else None


def process_value(obj, ctx, col):
    key = ctx.key or ""
    if "chat-draft" in key or "composer-draft" in key:
        doc = find_doc(obj)
        if doc is not None or isinstance(obj, dict):
            text = tiptap_text(doc).rstrip("\n") if doc is not None else ""
            ts = obj.get("updatedAt") if isinstance(obj, dict) else None
            if ts is None and isinstance(obj, dict):
                for v in obj.values():
                    if isinstance(v, dict) and "updatedAt" in v:
                        ts = v["updatedAt"]
            add_draft(col, ctx, key, text, ts)
            d = to_dt(ts)
            if d:
                ctx.best_anchor = d
        return
    if "persistedAtomState" in key or ctx.platform == "openai":
        collect_drafts(obj, ctx, col)
    walk(obj, ctx, col)


def process_indexeddb(ldb_dir, platform, profile, rel, col):
    recs = read_leveldb(ldb_dir)
    if not recs:
        return
    store = "idb:" + ldb_dir
    cap = newest_mtime(ldb_dir)
    dbnames, storenames = {}, {}
    for r in recs:
        if not r["put"]:
            continue
        db, st, ix, rest = idb_prefix(r["key"])
        try:
            if db == 0 and st == 0 and ix == 0 and rest[:1] == b"\xc9":
                _, p = idb_string(rest, 1)
                name, _ = idb_string(rest, p)
                dbnames[varint(r["val"], 0)[0]] = name
            elif db and st == 0 and ix == 0 and rest[:1] == b"\x32" and rest[-1:] == b"\x00":
                sid, _ = varint(rest, 1)
                storenames[(db, sid)] = r["val"].decode("utf-16-be", "replace")
        except Exception:
            pass
    for r in recs:
        db, st, ix, rest = idb_prefix(r["key"])
        is_data = db != 0 and st != 0 and ix == 1
        key = idb_user_key(rest) if is_data else ""
        where = "%s/%s" % (dbnames.get(db, "db%d" % db), storenames.get((db, st), "store%d" % st)) if is_data else "internal"
        ctx = Ctx(platform, profile, rel + "/" + r["file"], "seq=%d off=%d %s key=%s" % (r["seq"], r["off"], where, key[:120]),
                  r["state"], store, r["seq"], key, cap)
        if not r["put"]:
            if is_data and ("chat-draft" in key or "composer-draft" in key):
                col.drafts.setdefault((platform, profile, store, key), []).append({
                    "seq": r["seq"], "text": "", "dt": None, "file": ctx.file, "detail": ctx.detail, "state": "delete-marker", "cleared": True})
            continue
        payload = unwrap_idb_value(r["val"]) if is_data else None
        if payload is None and not is_data and len(r["val"]) > 40:
            # internal copies of values (blob journal etc.) keep earlier states too
            m = re.search(rb"\xff[\x0d-\x20](\xfe.{12})?\xff[\x0d-\x14]", r["val"], re.S)
            j = r["val"].find(b"\xff\x11\x02")
            if j >= 0:
                try:
                    payload = unsnappy(r["val"][j + 3:])
                except Exception:
                    payload = None
            elif m:
                payload = r["val"][m.start():]
            ctx.state = "internal-copy"
        if payload is None:
            continue
        obj, complete = decode_clone(payload)
        col.count("idb_values_decoded" if complete else "idb_values_partial")
        if obj is None:
            continue
        process_value(obj, ctx, col)
        if ctx.best_anchor:
            col.anchor(store, r["seq"], ctx.best_anchor)
    blob_dir = ldb_dir[:-len(".leveldb")] + ".blob"
    if os.path.isdir(blob_dir):
        for root, _, files in os.walk(blob_dir):
            for fn in files:
                path = os.path.join(root, fn)
                try:
                    payload = unwrap_idb_value(read_bytes(path))
                except Exception as e:
                    warn("cannot read %s: %s" % (path, e))
                    continue
                if payload is None:
                    continue
                obj, complete = decode_clone(payload)
                col.count("idb_blobs_decoded" if complete else "idb_blobs_partial")
                if obj is None:
                    continue
                ctx = Ctx(platform, profile, rel[:-len(".leveldb")] + ".blob/" + os.path.relpath(path, blob_dir).replace("\\", "/"),
                          "external IndexedDB blob", "blob-file", store, None, "", cap)
                try:
                    ctx.mtime = dt.datetime.fromtimestamp(os.path.getmtime(path), dt.timezone.utc)
                except OSError:
                    pass
                process_value(obj, ctx, col)


def ls_text(v):
    if not v:
        return ""
    if v[0] == 0:
        return v[1:].decode("utf-16-le", "replace")
    if v[0] == 1:
        return v[1:].decode("latin-1")
    return v.decode("utf-8", "replace")


def process_local_storage(folder, profile, rel, col):
    store = "ls:" + folder
    for r in read_leveldb(folder):
        k = r["key"]
        if not k.startswith(b"_") or b"\x00" not in k:
            continue
        origin, _, rawkey = k[1:].partition(b"\x00")
        host = origin.decode("latin-1").split("//")[-1].split(":")[0]
        platform = next((p for h, p in ORIGINS.items() if host == h or host.endswith("." + h)), None)
        if not platform or not r["put"]:
            continue
        key, val = ls_text(rawkey), ls_text(r["val"])
        ctx = Ctx(platform, profile, rel + "/" + r["file"], "seq=%d off=%d key=%s" % (r["seq"], r["off"], key[:120]), r["state"], store, r["seq"], key)
        if "conversation-ledger" in key:
            try:
                for e in json.loads(val):
                    if isinstance(e, dict) and e.get("u") and e.get("d"):
                        col.add(ctx, "chat_deleted_ledger", "", "", e.get("at"), e["u"], notes="Local Storage deletion ledger entry " + json.dumps(e))
                        col.deleted[(platform, e["u"])] = to_dt(e.get("at")) or True
            except Exception:
                pass
            continue
        if "draft-last-emptied" in key:
            d = to_dt(val.strip('"')) or to_dt(re.sub(r"[^0-9.]", "", val) or None)
            if d:
                col.add(ctx, "draft_cleared", "", "user", d, notes="composer emptied (Local Storage %s)" % key)
            continue
        if val[:1] in "[{":
            try:
                walk(json.loads(val), ctx, col)
            except Exception:
                pass


def process_session_storage(folder, profile, rel, col):
    recs = read_leveldb(folder)
    maps = {}
    for r in recs:
        if r["put"] and r["key"].startswith(b"namespace-"):
            origin = r["key"].decode("latin-1").split("-", 6)[-1]
            maps[r["val"].decode("latin-1")] = origin
    for r in recs:
        if not r["put"] or not r["key"].startswith(b"map-"):
            continue
        parts = r["key"].split(b"-", 2)
        origin = maps.get(parts[1].decode("latin-1"), "")
        platform = next((p for h, p in ORIGINS.items() if h in origin), None)
        if not platform or len(parts) < 3:
            continue
        val = r["val"].decode("utf-16-le", "replace")
        if val[:1] not in "[{":
            continue
        key = parts[2].decode("utf-16-le", "replace") if b"\x00" in parts[2] else parts[2].decode("latin-1")
        ctx = Ctx(platform, profile, rel + "/" + r["file"], "seq=%d key=%s" % (r["seq"], key[:120]), r["state"], "ss:" + folder, r["seq"], key)
        try:
            walk(json.loads(val), ctx, col)
        except Exception:
            pass


def process_history(path, profile, rel, col):
    tmp = tempfile.mkdtemp(prefix="ai2timeline_")
    try:
        cp = os.path.join(tmp, "History")
        shutil.copy2(path, cp)
        for ext in ("-wal", "-journal"):
            if os.path.exists(path + ext) and os.path.getsize(path + ext):
                shutil.copy2(path + ext, cp + ext)
        con = sqlite3.connect("file:%s?mode=ro" % cp.replace("\\", "/"), uri=True)
        rows = con.execute(
            "select u.id, u.url, u.title, v.visit_time from urls u join visits v on v.url = u.id "
            "where u.url like '%chatgpt.com%' or u.url like '%claude.ai%' or u.url like '%chat.openai.com%' order by v.visit_time").fetchall()
        con.close()
    except Exception as e:
        warn("History not readable (%s): %s" % (path, e))
        return
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for uid, url, title, vt in rows:
        ctx = Ctx("", profile, rel, "urls.id=%s %s" % (uid, (url or "")[:200]), "current", "history")
        add_navigation(col, ctx, url, title, vt)


def add_navigation(col, ctx, url, title, when, extra=""):
    """Turn one (URL, page title, time) record into a timeline event. Sets ctx.platform."""
    m = re.match(r"https?://([^/]+)", url or "")
    host = m.group(1).lower() if m else ""
    platform = next((p for h, p in ORIGINS.items() if host == h or host.endswith("." + h)), None)
    if not platform:
        return False
    ctx.platform = platform
    title = title or ""
    um = UUID_RE.search(url)
    conv = um.group(0) if um else ""
    generic = title.strip().lower() in GENERIC_TITLES or title.strip().lower().startswith(("chatgpt:", "claude:")) or title.strip() == url
    tail = ("; " + extra) if extra else ""
    if platform == "openai" and "temporary-chat=true" in url and not generic:
        note = "ChatGPT Temporary Chat: page title holds the prompt text (prompt only, no reply)"
        if len(title) >= 4096:
            note += "; truncated at Chromium's 4,096-character title limit"
        col.add(ctx, "temp_chat_prompt_leak", title, "user", when, conv, notes=note + tail)
    elif platform == "openai" and "/c/local-chatgpt" in url and not generic:
        col.add(ctx, "prompt_title_leak", title, "user", when, conv, notes="first prompt of a new chat stored as the page title" + tail)
    else:
        note = ""
        if platform == "claude" and "incognito" in url:
            note = "Claude incognito chat opened (content is not written to disk)"
        elif "temporary-chat=true" in url:
            note = "ChatGPT Temporary Chat opened"
        clean = re.sub(r" - Claude$", "", title)
        if conv and not generic:
            col.titles.setdefault((platform, conv), clean)
        col.add(ctx, "url_visit", title, "", when, conv, notes=(note + tail).lstrip("; "), title="" if generic else clean)
    return True


# --------------------------------------------------------------------------- session restore (SNSS)

TRANSITIONS = {0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe", 4: "manual_subframe", 5: "generated",
               6: "auto_toplevel", 7: "form_submit", 8: "reload", 9: "keyword", 10: "keyword_generated"}


def snss_commands(data):
    """Yield (command_id, payload, offset) from a Chromium SNSS file (Session_*, Tabs_*)."""
    if data[:4] != b"SNSS" or len(data) < 8:
        return
    version = struct.unpack_from("<i", data, 4)[0]
    if version not in (1, 3):  # 2 and 4 are the encrypted variants
        raise ValueError("SNSS version %d is not supported" % version)
    pos = 8
    while pos + 3 <= len(data):
        size = struct.unpack_from("<H", data, pos)[0]
        if size == 0 or pos + 2 + size > len(data):
            break
        yield data[pos + 2], data[pos + 3:pos + 2 + size], pos
        pos += 2 + size


class Pickle:
    """Reader for a Chromium base::Pickle (little-endian, 4-byte aligned fields)."""

    def __init__(self, payload):
        n = struct.unpack_from("<I", payload, 0)[0]
        if n > len(payload) - 4:
            raise ValueError("pickle length")
        self.b, self.p, self.end = payload, 4, 4 + n

    def _take(self, n):
        if n < 0 or self.p + n > self.end:
            raise ValueError("pickle overrun")
        v = self.b[self.p:self.p + n]
        self.p += (n + 3) & ~3
        return v

    def int32(self):
        return struct.unpack("<i", self._take(4))[0]

    def int64(self):
        return struct.unpack("<q", self._take(8))[0]

    def string(self):
        return self._take(self.int32()).decode("utf-8", "replace")

    def string16(self):
        return self._take(2 * self.int32()).decode("utf-16-le", "replace")


def snss_navigation(payload):
    """Decode an UpdateTabNavigation command: tab id + SerializedNavigationEntry. None if it is not one."""
    try:
        pk = Pickle(payload)
        nav = {"tab_id": pk.int32(), "index": pk.int32(), "url": pk.string(), "title": pk.string16()}
    except Exception:
        return None
    if not re.match(r"^[a-z][a-z0-9+.-]{1,20}:", nav["url"]) or not 0 <= nav["index"] < 100000:
        return None
    try:  # later fields are absent in entries Chromium truncated for size
        pk.string()                                   # encoded page state
        nav["transition"] = pk.int32() & 0xFFFFFFFF
        pk.int32()                                    # type mask
        nav["referrer"] = pk.string()
        pk.int32()                                    # obsolete referrer policy
        nav["original_request_url"] = pk.string()
        pk.int32()                                    # is_overriding_user_agent
        nav["timestamp"] = pk.int64()                 # microseconds since 1601-01-01 UTC
        pk.string16()                                 # obsolete search terms
        nav["http_status"] = pk.int32()
    except Exception:
        pass
    return nav


def process_sessions(profile, label, col):
    files = sorted(glob.glob(os.path.join(glob.escape(profile), "Sessions", "*")))
    files += [os.path.join(profile, n) for n in ("Current Session", "Current Tabs", "Last Session", "Last Tabs") if os.path.isfile(os.path.join(profile, n))]
    for path in files:
        rel = os.path.relpath(path, profile).replace("\\", "/")
        try:
            data = read_bytes(path)
        except Exception as e:
            warn("session file not readable (in use by a running browser?): %s: %s" % (rel, e))
            continue
        try:
            mtime = dt.datetime.fromtimestamp(os.path.getmtime(path), dt.timezone.utc)
        except OSError:
            mtime = None
        seen = set()
        try:
            for cmd, payload, off in snss_commands(data):
                nav = snss_navigation(payload)
                if nav is None:
                    continue
                key = (nav["tab_id"], nav["index"], nav["url"], nav["title"], nav.get("timestamp"))
                if key in seen:
                    continue
                seen.add(key)
                col.count("snss_navigations")
                tr = nav.get("transition")
                bits = ["tab %d, navigation index %d" % (nav["tab_id"], nav["index"])]
                if tr is not None:
                    bits.append("transition=%s" % TRANSITIONS.get(tr & 0xFF, tr & 0xFF))
                if nav.get("http_status"):
                    bits.append("http %d" % nav["http_status"])
                if nav.get("referrer"):
                    bits.append("referrer " + nav["referrer"][:120])
                ctx = Ctx("", label, rel, "SNSS command %d at offset %d; %s; %s" % (cmd, off, "; ".join(bits), nav["url"][:200]),
                          "session-file", "snss")
                when = nav.get("timestamp") or None
                if not to_dt(when):
                    ctx.mtime = mtime  # no usable time in the record: bound by the file's last write
                add_navigation(col, ctx, nav["url"], nav["title"], when, "from the session-restore file")
        except Exception as e:
            warn("%s: %s" % (rel, e))


def decompressors():
    out = {"gzip": lambda b: zlib.decompress(b, 47), "deflate": lambda b: zlib.decompress(b, -15)}
    for mod in ("brotli", "brotlicffi"):
        try:
            out["br"] = __import__(mod).decompress
            break
        except ImportError:
            pass
    try:
        from compression import zstd  # Python 3.14+
        out["zstd"] = zstd.decompress
    except ImportError:
        try:
            import zstandard
            out["zstd"] = lambda b: zstandard.ZstdDecompressor().decompressobj().decompress(b)
        except ImportError:
            pass
    return out


CACHE_URL = re.compile(rb"https://(?:chatgpt\.com|chat\.openai\.com)/backend-api/conversation[^\s\x00]*|https://claude\.ai/api/[^\s\x00]*chat_conversations[^\s\x00]*")
SIMPLE_MAGIC = b"\x30\x5c\x72\xa7\x1b\x6d\xfb\xfc"
SIMPLE_EOF = b"\xd8\x41\x0d\x97\x45\x6f\xfa\xf4"


def json_from_body(body, encoding, dec):
    tries = [encoding] if encoding else []
    tries += [e for e in ("br", "zstd", "gzip") if e not in tries]
    for e in tries + [None]:
        try:
            raw = dec[e](body) if e else body
            txt = raw.decode("utf-8")
            if txt[:1] in "[{":
                return json.loads(txt), e or "identity"
        except Exception:
            continue
    return None, None


def process_cache(folder, profile, rel, col, dec):
    names = os.listdir(folder)
    if any(n.startswith("sqldb") for n in names):
        warn("%s uses Chromium's SQL-backed cache, which this version does not parse" % rel)
    missing = set()
    for name in names:
        path = os.path.join(folder, name)
        try:
            if name.endswith("_0") and len(name) == 18:  # Simple Cache entry
                with open(path, "rb") as f:
                    head = f.read(4096)
                if head[:8] != SIMPLE_MAGIC:
                    continue
                klen = struct.unpack_from("<I", head, 12)[0]
                m = CACHE_URL.search(head[24:24 + klen])
                if not m:
                    continue
                data = read_bytes(path)
                url = m.group(0).decode("latin-1")
                eof0 = len(data) - 24
                if data[eof0:eof0 + 8] != SIMPLE_EOF:
                    continue
                flags, _, s0 = struct.unpack_from("<III", data, eof0 + 8)
                h0 = eof0 - (32 if flags & 2 else 0) - s0
                headers = data[h0:h0 + s0]
                eof1 = h0 - 24
                body = data[24 + klen:eof1] if data[eof1:eof1 + 8] == SIMPLE_EOF else data[24 + klen:h0]
                em = re.search(rb"content-encoding:\s*([a-z]+)", headers, re.I)
                enc = em.group(1).decode().lower() if em else None
                if enc and enc not in dec:
                    missing.add(enc)
                obj, used = json_from_body(body, enc, dec)
                col.count("cache_entries_matched")
                if obj is None:
                    col.count("cache_entries_undecoded")
                    continue
                platform = "claude" if "claude.ai" in url else "openai"
                um = UUID_RE.search(url.split("chat_conversations")[-1] if platform == "claude" else url)
                ctx = Ctx(platform, profile, rel + "/" + name, "HTTP cache %s (%s)" % (url[:160], used), "cached-response", "cache")
                walk(obj, ctx, col, um.group(0) if um else "")
            elif name.startswith("f_"):  # blockfile cache: large bodies as separate files, URL not parsed
                data = read_bytes(path)
                if len(data) > 32 * 1024 * 1024:
                    continue
                obj, used = json_from_body(data, None, dec)
                if not isinstance(obj, dict):
                    continue
                if "chat_messages" in obj:
                    platform = "claude"
                elif "mapping" in obj or ("messages" in obj and "conversation_id" in obj):
                    platform = "openai"
                else:
                    continue
                ctx = Ctx(platform, profile, rel + "/" + name, "HTTP cache body (%s), URL not resolved" % used, "cached-response", "cache")
                walk(obj, ctx, col)
        except Exception as e:
            warn("cache entry %s: %s" % (name, e))
    for enc in sorted(missing):
        warn("%s: some cached responses use '%s' but no decoder is installed (pip install %s)" % (rel, enc, "brotli" if enc == "br" else "zstandard"))


# --------------------------------------------------------------------------- profiles


def looks_like_profile(p):
    return os.path.isdir(os.path.join(p, "IndexedDB")) or os.path.isfile(os.path.join(p, "History"))


def find_profiles(path):
    path = os.path.abspath(path)
    if looks_like_profile(path):
        return [path]
    out = []
    for root, dirs, _ in os.walk(path):
        depth = root[len(path):].count(os.sep)
        if depth >= 3:
            dirs[:] = []
            continue
        for d in list(dirs):
            full = os.path.join(root, d)
            if looks_like_profile(full):
                out.append(full)
                dirs.remove(d)
    return sorted(out)


def chrome_roots():
    """Google Chrome's own data folder for this OS (the default when no path is given)."""
    home = os.path.expanduser("~")
    cands = [os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "User Data"),
             os.path.join(home, "Library", "Application Support", "Google", "Chrome"),
             os.path.join(home, ".config", "google-chrome")]
    return [c for c in cands if os.path.isdir(c)]


def default_roots():
    home = os.path.expanduser("~")
    la, ra = os.environ.get("LOCALAPPDATA", ""), os.environ.get("APPDATA", "")
    cands = []
    if la:
        cands += [os.path.join(la, x, "User Data") for x in ("Google/Chrome", "Google/Chrome Beta", "Microsoft/Edge", "BraveSoftware/Brave-Browser", "Chromium", "Vivaldi")]
    if ra:
        cands += [os.path.join(ra, x) for x in ("Claude", "ChatGPT", "Opera Software/Opera Stable")]
    cands += [os.path.join(home, "Library/Application Support", x) for x in ("Google/Chrome", "Microsoft Edge", "BraveSoftware/Brave-Browser", "Chromium", "Claude", "ChatGPT")]
    cands += [os.path.join(home, ".config", x) for x in ("google-chrome", "microsoft-edge", "BraveSoftware/Brave-Browser", "chromium", "Claude")]
    return [c for c in cands if os.path.isdir(c)]


def process_profile(profile, col, dec, use_cache=True):
    label = profile
    idb = os.path.join(profile, "IndexedDB")
    if os.path.isdir(idb):
        for name in sorted(os.listdir(idb)):
            m = re.match(r"https_(.+?)_0\.indexeddb\.leveldb$", name)
            if not m:
                continue
            platform = next((p for h, p in ORIGINS.items() if m.group(1) == h or m.group(1).endswith("." + h)), None)
            if platform:
                process_indexeddb(os.path.join(idb, name), platform, label, "IndexedDB/" + name, col)
    ls = os.path.join(profile, "Local Storage", "leveldb")
    if os.path.isdir(ls):
        process_local_storage(ls, label, "Local Storage/leveldb", col)
    ss = os.path.join(profile, "Session Storage")
    if os.path.isdir(ss):
        process_session_storage(ss, label, "Session Storage", col)
    hist = os.path.join(profile, "History")
    if os.path.isfile(hist):
        process_history(hist, label, "History", col)
    process_sessions(profile, label, col)
    if use_cache:
        for sub in ("Cache/Cache_Data", "Network/Cache/Cache_Data"):
            cd = os.path.join(profile, *sub.split("/"))
            if os.path.isdir(cd):
                process_cache(cd, label, sub, col, dec)


# --------------------------------------------------------------------------- post-processing

STATE_RANK = {"current": 0, "session-file": 1, "cached-response": 1, "blob-file": 2, "deleted": 3, "superseded": 4, "internal-copy": 5, "delete-marker": 6, "n/a": 7}
STATE_TEXT = {
    "current": "present in current data", "session-file": "session-restore file", "cached-response": "HTTP cache copy", "blob-file": "IndexedDB blob file",
    "internal-copy": "recovered: internal copy of an earlier value", "superseded": "recovered: overwritten record version",
    "deleted": "recovered: record of a deleted key", "delete-marker": "delete marker", "n/a": "",
}


def finalise(col, typing_history=False):
    # 1. drafts -> events. One row per draft by default; every typing state with typing_history.
    sent = {(e["platform"], e["text"].strip()) for e in col.events if e["event_type"] == "message_user" and e["text"].strip()}
    first_visit = {}  # (platform, profile, conversation) -> first time its URL was opened
    for e in col.events:
        if e["event_type"] == "url_visit" and e["conv"] and e["dt"]:
            k = (e["platform"], e["profile"], e["conv"])
            if k not in first_visit or e["dt"] < first_visit[k]:
                first_visit[k] = e["dt"]
    one_per_draft = []
    for (platform, profile, store, key), states in col.drafts.items():
        states.sort(key=lambda s: s["seq"])
        seq_states, last, seen_text = [], None, set()
        for s in states:
            if s["text"] == last and not s["cleared"]:
                continue
            if s["cleared"] and last in (None, ""):
                continue
            if s["cleared"] or s["text"] == "":
                seen_text = set()
            elif s["state"] == "internal-copy" and s["text"] in seen_text:
                continue  # lagging internal copy of a state already recorded
            else:
                seen_text.add(s["text"])
            seq_states.append(s)
            last = "" if s["cleared"] else s["text"]
        bursts, cur = [], []
        for i, s in enumerate(seq_states):
            nxt = seq_states[i + 1] if i + 1 < len(seq_states) else None
            empty = s["cleared"] or s["text"] == ""
            is_final = (not empty) and (nxt is None or nxt["cleared"] or nxt["text"] == "" or not nxt["text"].startswith(s["text"][:max(1, len(s["text"]) // 2)]))
            cur.append((s, empty, is_final))
            if typing_history:
                split = empty or (is_final and nxt is not None and not (nxt["cleared"] or nxt["text"] == ""))
            else:
                # one row per draft: a draft runs until the composer is empty again, or the text is
                # replaced by something unrelated. Backspacing must not start a new draft.
                unrelated = (not empty and nxt is not None and not nxt["cleared"] and nxt["text"] != ""
                             and nxt["text"].lstrip()[:1].lower() != s["text"].lstrip()[:1].lower())
                split = empty or unrelated
            if split:
                bursts.append(cur)
                cur = []
        if cur:
            bursts.append(cur)
        for n, burst in enumerate(bursts):
            group = hashlib.sha1(("%s|%s|%s|%s|%d" % (platform, profile, store, key, n)).encode()).hexdigest()[:12]
            typed = [s for s, empty, _ in burst if not empty]
            cleared = [s for s, empty, _ in burst if empty]
            was_sent = bool(typed) and (platform, typed[-1]["text"].strip()) in sent
            started = None
            if typed and typed[-1]["dt"] and not was_sent:
                # a conversation URL first opened right after the last keystroke means the draft was submitted
                gaps = [(t - typed[-1]["dt"]).total_seconds() for (pl, pr, _), t in first_visit.items() if pl == platform and pr == profile]
                gaps = [g for g in gaps if -1 <= g <= 30]
                started = min(gaps) if gaps else None
            if was_sent:
                outcome = "matches a recovered sent prompt"
            elif started is not None:
                was_sent = True
                outcome = "a new conversation opened %.0f s after the last keystroke, so this was probably sent; the sent message itself was not recovered" % max(started, 0)
            elif cleared:
                outcome = "composer cleared afterwards; no matching sent prompt recovered, which does not show it was never submitted"
            else:
                outcome = "last recovered state of the composer; no matching sent prompt recovered, which does not show it was never submitted"

            def emit(s, etype, note):
                ctx = Ctx(platform, profile, s["file"], s["detail"], s["state"], store, None if s.get("blob") else s["seq"])
                ctx.mtime = s.get("mtime")
                when, basis = s["dt"], None
                if when is None:  # e.g. a key-delete record: bound it by the state before it
                    prev = next((x["dt"] for x in reversed(seq_states[:seq_states.index(s)]) if x["dt"]), None)
                    if prev:
                        when, basis = prev, "not before: previous draft state"
                in_conv = UUID_RE.search(key) if platform == "claude" and "chat-draft:" in key else None
                col.add(ctx, etype, s["text"], "user", when, in_conv.group(0) if in_conv else "",
                        notes=note + "; draft key " + key[-80:], basis=basis)
                col.events[-1]["group"] = group

            if typing_history:
                for s, empty, is_final in burst:
                    if empty:
                        emit(s, "draft_cleared", "draft key deleted" if s["cleared"] else "draft emptied")
                    elif is_final:
                        emit(s, "draft_final" if was_sent else "draft_typed", "last draft state; " + outcome)
                    else:
                        emit(s, "draft_typing", "intermediate typing state")
            elif typed:
                # report the fullest text that was ever in the box, not what was left after backspacing
                peak = max(typed, key=lambda x: (len(x["text"].strip()), x["seq"]))
                if not was_sent and (platform, peak["text"].strip()) in sent:
                    was_sent, outcome = True, "matches a recovered sent prompt"
                edited = ""
                if typed[-1]["text"].strip() != peak["text"].strip():
                    edited = "; afterwards cut back to %d characters before the last recovered state" % len(typed[-1]["text"].strip())
                emit(peak, "draft_final" if was_sent else "draft_typed",
                     "longest recovered text of a draft%s; %d typing state%s recovered (--typing-history lists them); %s" % (
                         edited, len(typed), "" if len(typed) == 1 else "s", outcome))
                col.events[-1]["_n"] = len(typed)
                one_per_draft.append(col.events[-1])
    # the same prompt is saved under several composer keys, and a lagging key can hold only its beginning:
    # keep the fullest copy (most typing states) and drop copies whose text is a prefix of it
    drop = set()
    for a_ in one_per_draft:
        ta = a_["text"].strip()
        for b_ in one_per_draft:
            if a_ is b_ or id(b_) in drop or (a_["platform"], a_["profile"], a_["store"]) != (b_["platform"], b_["profile"], b_["store"]):
                continue
            tb = b_["text"].strip()
            if a_["seq"] is not None and b_["seq"] is not None and abs(a_["seq"] - b_["seq"]) > 3000:
                continue
            if tb.startswith(ta) and (len(tb) > len(ta) or (b_["_n"], -(b_["seq"] or 0)) > (a_["_n"], -(a_["seq"] or 0)) or (b_["_n"] == a_["_n"] and b_["seq"] == a_["seq"] and id(b_) < id(a_))):
                drop.add(id(a_))
                b_["copies"] += 1
                break
    if drop:
        col.events = [e for e in col.events if id(e) not in drop]

    # 2. de-duplicate identical items seen in many record versions
    merged = {}
    for e in col.events:
        h = hashlib.sha1(e["text"].encode("utf-8", "replace")).hexdigest()
        if e["event_type"].startswith("message_") and e["msg_id"]:
            k = (e["platform"], e["event_type"], e["msg_id"], h)  # same message, with or without conversation context
        elif e["event_type"].startswith(("message_", "conversation_listed")):
            k = (e["platform"], e["event_type"], e["conv"], e["msg_id"], h, e["dt"] if e["event_type"] == "conversation_listed" else None)
        elif e["event_type"].startswith("draft_"):
            k = (e["platform"], e["event_type"], e["store"], e["seq"], h, e["notes"])
        else:
            k = (e["platform"], e["event_type"], e["conv"], h, e["dt"], e["file"] if e["event_type"] == "url_visit" else "")
        m = merged.get(k)
        if m is None:
            merged[k] = e
            e["states"] = {e["state"]}
            continue
        m["copies"] += 1
        m["states"].add(e["state"])
        if m["dt"] is None and e["dt"] is not None:
            m["dt"], m["basis"] = e["dt"], e["basis"]
        if STATE_RANK.get(e["state"], 9) < STATE_RANK.get(m["state"], 9):
            m["state"] = e["state"]
        for f in ("conv", "msg_id", "parent", "title", "turn"):
            if m[f] in ("", None) and e[f] not in ("", None):
                m[f] = e[f]
    events = list(merged.values())

    # 3. bracket undated LevelDB records by the latest time embedded at or before their sequence number
    for store, anchors in col.anchors.items():
        anchors.sort(key=lambda a: a[0])
        run, best = [], None
        for seq, d in anchors:
            if best is None or d > best:
                best = d
            run.append((seq, best))
        col.anchors[store] = run
    for e in events:
        if e["dt"] is None and e["seq"] is not None and e["store"] in col.anchors:
            run = col.anchors[e["store"]]
            lo, hi = 0, len(run)
            while lo < hi:
                mid = (lo + hi) // 2
                if run[mid][0] <= e["seq"]:
                    lo = mid + 1
                else:
                    hi = mid
            if lo:
                e["dt"], e["basis"] = run[lo - 1][1], "inferred (not before; from LevelDB write order)"

    # 3b. still undated (no earlier record in that database carries a time): bound by the source file's last write
    for e in events:
        if e["dt"] is None and e["file"]:
            try:
                m = os.path.getmtime(os.path.join(e["profile"], *e["file"].split("/")))
                e["dt"], e["basis"] = dt.datetime.fromtimestamp(m, dt.timezone.utc), "not after: file modified time"
            except OSError:
                pass

    # 4. conversation titles and deletion flags
    for e in events:
        if e["conv"]:
            if not e["title"]:
                e["title"] = col.titles.get((e["platform"], e["conv"]), "")
            dl = col.deleted.get((e["platform"], e["conv"]))
            e["deleted"] = ("yes (%s)" % iso(dl)) if isinstance(dl, dt.datetime) else ("yes" if dl else "")
        else:
            e["deleted"] = ""
    far = dt.datetime.max.replace(tzinfo=dt.timezone.utc)
    events.sort(key=lambda e: (e["dt"] or far, e["store"] or "", e["seq"] if e["seq"] is not None else 0, e["turn"] if isinstance(e["turn"], int) else 0))
    out, last_leak = [], {}
    for e in events:
        if e["event_type"] == "temp_chat_prompt_leak" and e["dt"]:
            k = (e["platform"], e["profile"], e["text"])
            prev = last_leak.get(k)
            if prev is not None and (e["dt"] - prev["dt"]).total_seconds() <= 5:
                prev["copies"] += 1
                prev.setdefault("_also", set()).add(e["file"])
                prev["notes"] = prev["notes"].split("; also recorded ")[0] + "; also recorded %d more time%s within 5 s (%s)" % (
                    prev["copies"] - 1, "" if prev["copies"] == 2 else "s", ", ".join(sorted(prev["_also"])))
                if not prev["conv"]:
                    prev["conv"] = e["conv"]
                continue
            last_leak[k] = e
        out.append(e)
    return out


STATE_WORD = {
    "draft_typed": "typed", "draft_final": "typed", "cached_text": "unverified", "draft_typing": "typing", "draft_cleared": "cleared",
    "temp_chat_prompt_leak": "sent", "prompt_title_leak": "sent", "chat_deleted_ledger": "deleted",
    "chat_deleted_tombstone": "deleted", "url_visit": "visited", "conversation_listed": "listed", "conversation_opened": "opened",
}


def classify(e):
    """(state, chat_type) in plain words for the first columns of the output."""
    et = e["event_type"]
    if et.startswith("message_"):
        state = "deleted" if e["deleted"] else "sent"
        if e["role"] != "user":
            state = "ai reply, deleted" if e["deleted"] else "ai reply"
    else:
        state = STATE_WORD.get(et, et)
    if et == "temp_chat_prompt_leak" or "temporary-chat=true" in e["detail"] or "incognito" in e["notes"].lower():
        chat = "temporary chat"
    elif e["deleted"] or et.startswith("chat_deleted"):
        chat = "deleted chat"
    else:
        chat = "normal chat"
    return state, chat


def command_text(e):
    if e["event_type"].startswith("chat_deleted"):
        return "[conversation deleted%s]" % (': "%s"' % e["title"] if e["title"] else "")
    return e["text"]


def write_csv(events, path, tz):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(COLUMNS)
        for e in events:
            st = STATE_TEXT.get(e["state"], e["state"])
            state, chat = classify(e)
            w.writerow([
                iso(e["dt"]), command_text(e), state, chat, e["platform"], e["role"], e["event_type"], iso(e["dt"], tz) if e["dt"] else "",
                e["basis"], e["conv"], e["title"], e["deleted"], e["turn"], e["msg_id"], e["parent"], st, e["copies"],
                e["profile"], e["file"], e["detail"], e["notes"],
            ])


BACKGROUND = ("url_visit", "conversation_listed", "conversation_opened")
TERMINAL_COLUMNS = ["timestamp_utc", "command", "state", "chat_type", "platform"]


def print_rows(events, show_all=False, width=110, sep=" | "):
    """Five columns on stdout: timestamp UTC | command | state | chat type | platform."""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    w = csv.writer(sys.stdout, lineterminator="\n") if sep == "," else None
    out = (lambda row: w.writerow(row)) if w else (lambda row: print(sep.join(str(c) for c in row)))
    out(TERMINAL_COLUMNS)
    ledgers = {(e["platform"], e["conv"]) for e in events if e["event_type"] == "chat_deleted_ledger"}
    hidden = 0
    for e in events:
        et = e["event_type"]
        if not show_all and (et in BACKGROUND or et == "draft_final" or
                             (et == "chat_deleted_tombstone" and (e["platform"], e["conv"]) in ledgers)):
            hidden += 1  # background, or a second record of something already shown
            continue
        text = re.sub(r"\s+", " ", command_text(e)).strip()
        if width and len(text) > width:
            text = text[:width - 3] + "..."
        when = e["dt"].astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if e["dt"] else ""
        state, chat = classify(e)
        out([when, text, state, chat, e["platform"]])
    sys.stdout.flush()
    return hidden


def parse_when(s, tz):
    """--since value: 'YYYY-MM-DD HH:MM[:SS]' in the chosen zone, or an ISO time with offset."""
    d = dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=tz)


def parse_span(s):
    m = re.fullmatch(r"(\d+)\s*([smhd])", s.strip().lower())
    if not m:
        raise argparse.ArgumentTypeError("use a number and a unit, e.g. 45s, 20m, 2h, 1d")
    return dt.timedelta(seconds=int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)])


def in_window(events, since):
    """Keep events at or after `since`; a conversation active in the window keeps all its messages."""
    hit = [e for e in events if e["dt"] and e["dt"] >= since]
    convs = {(e["platform"], e["conv"]) for e in hit if e["conv"]}
    return [e for e in events if (e["dt"] and e["dt"] >= since) or
            (e["conv"] and (e["platform"], e["conv"]) in convs and e["event_type"].startswith("message_"))]


def parse_tz(s):
    if s.lower() == "utc":
        return dt.timezone.utc
    if s.lower() == "local":
        return dt.datetime.now().astimezone().tzinfo
    m = re.fullmatch(r"([+-])(\d\d):?(\d\d)", s)
    if not m:
        raise argparse.ArgumentTypeError("use 'local', 'UTC' or an offset such as +11:00")
    off = dt.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return dt.timezone(off if m.group(1) == "+" else -off)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ai2timeline", description="Reconstruct Claude and ChatGPT activity from Chromium profiles into a CSV timeline.")
    ap.add_argument("paths", nargs="*", help="profile folder, 'User Data' folder, or any folder containing profiles (default: Google Chrome on this computer)")
    ap.add_argument("--all-browsers", action="store_true", help="with no path: scan every browser found (Chrome, Edge, Brave, ...) and the Claude / ChatGPT desktop apps")
    ap.add_argument("-o", "--output", default="ai_timeline.csv", help="CSV file to write (default: ai_timeline.csv)")
    ap.add_argument("--jsonl", help="also write the events as JSON Lines")
    ap.add_argument("--tz", type=parse_tz, default="local", help="time zone for timestamp_local: local, UTC or +HH:MM (default: local)")
    ap.add_argument("--typing-history", action="store_true", help="list every recovered typing state of each draft (default: one row per draft)")
    ap.add_argument("--no-cache", action="store_true", help="skip the HTTP cache")
    ap.add_argument("--recovered-only", action="store_true", help="omit items that are still present in current data")
    ap.add_argument("--last", type=parse_span, metavar="SPAN", help="only activity from the last SPAN, e.g. 20m, 2h, 1d")
    ap.add_argument("--since", metavar="TIME", help="only activity at or after TIME, e.g. \"2026-12-22 14:30\" (in the --tz zone)")
    ap.add_argument("--print-all", action="store_true", help="also print URL visits and conversation-list rows in the terminal")
    ap.add_argument("--sep", default=" | ", help="column separator for the terminal rows (default \" | \"; use , for CSV)")
    ap.add_argument("--summary", action="store_true", help="after the rows, print totals, the output path and any warnings")
    ap.add_argument("--quiet", action="store_true", help="do not print rows in the terminal; only write the file")
    ap.add_argument("--width", type=int, default=110, help="shorten text in the terminal to this many characters, 0 = no limit (default 110)")
    ap.add_argument("--version", action="version", version="ai2timeline " + __version__)
    a = ap.parse_args(argv)
    tz = a.tz if not isinstance(a.tz, str) else parse_tz(a.tz)

    roots = a.paths or (default_roots() if a.all_browsers else chrome_roots())
    if not roots:
        print("Google Chrome's data folder was not found; give a profile path or use --all-browsers", file=sys.stderr)
        return 2
    profiles = []
    for r in roots:
        if not os.path.isdir(r):
            print("not a folder: " + r, file=sys.stderr)
            continue
        profiles += find_profiles(r)
    if not profiles:
        print("no Chromium profiles found", file=sys.stderr)
        return 2
    col, dec = Collector(), decompressors()
    for p in profiles:
        before = len(col.events)
        process_profile(p, col, dec, not a.no_cache)
        if a.summary:
            print("scanned %s (%d raw items)" % (p, len(col.events) - before), file=sys.stderr)
    events = finalise(col, a.typing_history)
    if a.recovered_only:
        events = [e for e in events if e["state"] != "current" or e["event_type"].startswith(("chat_deleted", "temp_chat", "draft_"))]
    since = None
    if a.since:
        since = parse_when(a.since, tz)
    elif a.last:
        since = dt.datetime.now(dt.timezone.utc) - a.last
    if since:
        events = in_window(events, since)
    write_csv(events, a.output, tz)
    hidden = 0 if a.quiet else print_rows(events, a.print_all, a.width, a.sep)
    if a.jsonl:
        with open(a.jsonl, "w", encoding="utf-8") as f:
            for e in events:
                row = {k: v for k, v in e.items() if k not in ("dt", "states", "store", "_also", "_n")}
                row["timestamp_utc"] = iso(e["dt"])
                f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    if a.summary:
        by = {}
        for e in events:
            by[(e["platform"], e["event_type"])] = by.get((e["platform"], e["event_type"]), 0) + 1
        print("\n%d timeline rows -> %s" % (len(events), os.path.abspath(a.output)), file=sys.stderr)
        if since:
            print("window: from %s" % iso(since, tz), file=sys.stderr)
        if hidden:
            print("(%d more rows - URL visits, conversation lists, duplicate records - are in the file only; --print-all shows them)" % hidden, file=sys.stderr)
        for (pl, et), n in sorted(by.items()):
            print("  %-7s %-24s %d" % (pl, et, n), file=sys.stderr)
        for w_ in sorted(set(WARNINGS))[:25]:
            print("warning: " + w_, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
