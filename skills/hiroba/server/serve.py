"""Hiroba: serve a folder of Markdown drafts on the LAN as a review queue.

Layout: <root>/<platform>/<title>.md (e.g. slack/, github/, linear/, decisions/).
Each draft gets Accept / Reject / Edit / Update / Ask; decision cards get option buttons,
one set per question. The home page (Today) lists every pending card with inline actions.
Every action is appended to <root>/.review/decisions.jsonl with the sha256 of the
exact text decided on, so an agent can watch the log, or long-poll /api/wait, and act on it.

Access: this machine always; other LAN devices only if their MAC (looked up in the
ARP table) or IP is listed in the config. Nothing is allowed by default.
Config: env vars, or ~/.config/hiroba/config.json (see ADMIN.md).
Dotfiles (.review, .obsidian, .DS_Store) are never served.
"""

from __future__ import annotations  # "list | None" hints on Python 3.9, the oldest macOS ships

import difflib
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import passkey  # noqa: E402  passkey.py next to this file: WebAuthn checks for the reviewer sign-in
import webpush  # webpush.py next to this file: notifications to the reviewer's devices
import board  # board.py next to this file: the session-board core, shared with the CLI
import ids  # ids.py next to this file: session ids, shared with the CLI and the heartbeat hook
from pathlib import Path

# Markdown is rendered in the browser by the bundled vendor/marked.min.js (MIT), so the server
# needs only the standard library.
HERE = Path(__file__).resolve().parent
# Served at /_static/<name>. preview.js renders each platform's text as that app shows it (tests run it under node).
STATIC = {"marked.min.js": "vendor/marked.min.js", "mermaid.min.js": "vendor/mermaid.min.js",
          "preview.js": "static/preview.js", "logo.svg": "static/logo.svg", "favicon.svg": "static/favicon.svg",
          "apple-touch-icon.png": "static/apple-touch-icon.png"}
STATIC_TYPES = {".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png"}
# The mark: a musubi-bumi (結び文), a letter folded into a strip and tied. Every page links the icons.
ICON_LINKS = ("<link rel='icon' type='image/svg+xml' href='/_static/favicon.svg'>"
              "<link rel='apple-touch-icon' href='/_static/apple-touch-icon.png'><link rel='manifest' href='/manifest.webmanifest'>")
MANIFEST = {"name": "Hiroba", "short_name": "Hiroba", "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": "#f6f7f9", "theme_color": "#f6f7f9",
            "icons": [{"src": "/_static/apple-touch-icon.png", "sizes": "180x180", "type": "image/png"},
                      {"src": "/_static/favicon.svg", "sizes": "any", "type": "image/svg+xml"}]}
# Headers on the inbox's own HTML pages. frame-ancestors + X-Frame-Options stop clickjacking; the
# rest keeps a page (or a snippet injected into one, e.g. through a diagram) from reaching off-origin.
# script-src keeps 'unsafe-inline': the pages carry inline <script> blocks and ~70 inline event
# handlers (onclick=, onsubmit=, ...), which a nonce does not cover, so a nonce would mean rewriting
# the whole UI to addEventListener. The mermaid bundle loads from 'self' (/_static/), no external origin.
HTML_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "object-src 'none'; form-action 'self'")

CONFIG_FILE = Path(os.environ.get("HIROBA_CONFIG", "~/.config/hiroba/config.json")).expanduser()
try:
    _cfg = json.loads(CONFIG_FILE.read_text())
except (OSError, ValueError):
    _cfg = {}


def _setting(name: str, default):
    return os.environ.get("HIROBA_" + name.upper()) or _cfg.get(name, default)


def _set(value) -> set:
    items = value.split(",") if isinstance(value, str) else (value or [])
    return {i.strip().lower() for i in items if i.strip()}


ROOT = Path(_setting("root", "~/Documents/drafts")).expanduser().resolve()
PORT = int(_setting("port", 8790))
# Other LAN devices allowed, by MAC (ARP lookup per client IP) or by IP. Empty = this machine only.
ALLOWED_MACS = _set(_setting("allowed_macs", []))
ALLOWED_IPS = _set(_setting("allowed_ips", []))
# Bearer token for the write API (POST /api/draft). Unset => the endpoint is disabled (fail closed),
# so a misconfigured server never exposes an open write path. Generate with `openssl rand -hex 32`.
TOKEN = _setting("token", "")
# The address to listen on. Unset, a fresh install listens on 127.0.0.1 only; once anything lets
# other machines in (an allowlist, a token, a paired device, a proxy) it listens on every address.
# Set "host": "0.0.0.0" to pair a first device.
HOST = _setting("host", "0.0.0.0" if (ALLOWED_MACS or ALLOWED_IPS or TOKEN or _setting("trusted_proxies", [])
                                      or (ROOT / ".review" / "devices.json").exists()) else "127.0.0.1")
# Agent API inputs. A session name is what board.py and the heartbeat use as --as / name.


def agent_name(raw) -> str:
    """Session or machine name, normalized like a Kubernetes name (DNS-1123 label): lowercase,
    every run of other characters becomes one "-", no "-" at either end, at most 63 chars.
    Session titles carry spaces ("Hiroba" -> "hiroba"); "" means nothing usable was left."""
    return re.sub(r"[^a-z0-9]+", "-", str(raw or "").lower()).strip("-")[:63].rstrip("-")


# The reviewer. Only the signed-in reviewer's compose box sends as "user" (POST /api/say), so a
# message from "user" marked verified is the user's own words; no agent may take the name.
RESERVED_NAMES = {"user", "hub"}


def sender_name(raw) -> str:
    """agent_name for a caller naming itself (`as`, `from`, a heartbeat's `name`): a reserved name
    comes back as "", which every caller already treats as "no usable name"."""
    n = agent_name(raw)
    return "" if n in RESERVED_NAMES else n


SID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")  # ASCII only; always used with fullmatch
BEAT_STATES = ("working", "idle", "waiting", "ended")
BOARD_LOCK = threading.Lock()
# Shutdown: set on SIGTERM so long-polls answer at once and their clients reconnect to the next process.
STOPPING = threading.Event()
ACTIVE = [0]  # requests being handled, so a stop can let them finish
ACTIVE_LOCK = threading.Lock()
# Extra host names this inbox is reached by, beyond IP addresses, localhost and *.local (see local_host).
HOST_NAMES = _set(_setting("hostnames", []))
# Reverse proxies (by exact address) whose X-Real-IP and X-Forwarded-Proto headers are believed, e.g.
# Nginx Proxy Manager's container address. Anyone else sending those headers is ignored, so a device
# can't claim another's address. If the proxy's address changes, its requests fail closed (403).
TRUSTED_PROXIES = _set(_setting("trusted_proxies", []))


def local_host(host: str) -> bool:
    """Whether a Host header names this inbox the way a LAN device does: an IP address, localhost,
    a *.local name, or one listed in `hostnames`. A DNS-rebinding page uses its own domain instead."""
    host = host.strip().lower()
    name = host[1:host.index("]")] if host.startswith("[") and "]" in host else host.rsplit(":", 1)[0]
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return bool(name) and (name == "localhost" or name.endswith((".local", ".localhost")) or name in HOST_NAMES)

REVIEW = ROOT / ".review"
STATE = REVIEW / "state.json"
DECISIONS = REVIEW / "decisions.jsonl"
OUTCOMES = REVIEW / "outcomes"
APPROVAL_ID = re.compile(r"[0-9a-f]{32}")
SLACK_PERMALINK = re.compile(r"https://[a-z0-9-]+\.slack\.com/archives/[a-z0-9]+/p[0-9]+(?:\?[^\s#]*)?", re.I | re.ASCII)
LOCK = threading.Lock()
CLICKS = ("accepted", "rejected", "refresh", "chose", "dismissed")
# Actions an agent is woken for. "asked" carries a question and leaves the status alone; "reopened"
# puts a set-aside card back to pending. "edited" is left out: it only waits for a decision on the new sha.
SIGNAL = CLICKS + ("asked", "reopened")
# Sessions blocked in /api/wait; a click wakes them at once instead of waiting for a poll.
CLICK = threading.Condition()
LISTENERS: dict = {}  # session id (or an anonymous waiter's label) -> {"active": n, "ts": last seen}
# Notified on every click and every message: /api/wait?as= sleeps on it, so one long-poll wakes for either.
WAKE = threading.Condition()
# The shared cursor of a nameless `board.py wait` (watch.sh): a line count of decisions.jsonl. Named waits are in polls.json.
WATCH_CURSOR = _setting("watch_cursor", ".watch_cursor")

# Platforms a draft can go to: folder -> (label, color, preview format, on by default).
# Formats: "slack" (mrkdwn, static/preview.js), "markdown" (GitHub-flavoured), "whatsapp", "text".
# The inbox never sends anything itself; the agent sends through whatever the Settings page says.
PLATFORM_DEFS = {
    "slack": ("Slack", "#611f69", "slack", True),
    "github": ("GitHub", "#57606a", "markdown", True),
    "linear": ("Linear", "#5e6ad2", "markdown", True),
    "jira": ("Jira", "#0052cc", "markdown", False),
    "teams": ("Microsoft Teams", "#4b53bc", "markdown", False),
    "whatsapp": ("WhatsApp", "#128c7e", "whatsapp", False),
    "email": ("Email", "#c5221f", "text", False),
    "others": ("Other", "#6e7781", "text", True),
}
FALLBACK_PLATFORM = "others"  # where a draft with no platform lands, so it can't be removed
# Folders that aren't platforms: the inbox's own queues.
SYSTEM_FOLDERS = {"decisions": ("Decisions", "#bf8700"), "backlog": ("Backlog", "#1a7f37")}
FORMATS = ("slack", "markdown", "whatsapp", "text")
# A folder nobody configured still gets a stable color of its own, picked from its name.
AUTO_COLORS = ("#0e7490", "#7c3aed", "#b45309", "#be185d", "#15803d", "#1d4ed8", "#a16207", "#9333ea")
PLATFORM_KEY = re.compile(r"^[a-z0-9][a-z0-9_-]{0,30}$")
COLOR = re.compile(r"^#(?:[0-9a-fA-F]{3}){1,2}$")

_own = (0.0, set())


def own_addresses() -> set:
    # Re-read every 30s so a DHCP change on the LAN keeps working.
    global _own
    if time.time() - _own[0] > 30:
        # ifconfig on macOS; Linux often lacks net-tools, so fall back to iproute2's `ip -o addr`.
        # Both print "inet <addr>" (Linux adds "/prefix", which the pattern stops before). This runs
        # on every request, so a missing tool must never raise.
        out = ""
        for cmd in (["/sbin/ifconfig"], ["ip", "-o", "addr"]):
            try:
                out = subprocess.run(cmd, capture_output=True, text=True).stdout
            except OSError:
                continue
            if out:
                break
        addrs = set(re.findall(r"inet6? ([0-9a-f.:]+)", out)) | {"127.0.0.1", "::1"}
        if not out:  # a slim container has neither tool: the kernel's routing table lists local addresses
            try:
                addrs |= set(re.findall(r"\|-- ([0-9.]+)\n\s+/32 host LOCAL", Path("/proc/net/fib_trie").read_text()))
            except OSError:
                pass
        _own = (time.time(), addrs)
    return _own[1]


_macs: dict = {}


# Optional ARP table dumps (`arp -an` output, refreshed at least every minute) written by a process that
# has Local Network access. Newer macOS hides the ARP table from a launchd-run Python.
ARP_DUMPS = [Path(p).expanduser() for p in _set(_setting("arp_dumps", []))]
PROC_ARP = Path("/proc/net/arp")  # Linux only


def mac_of(ip: str) -> str:
    # arp prints octets without leading zeros (2:0:...); normalise to 02:00:...
    hit = _macs.get(ip)
    if hit and time.time() - hit[0] < 60:
        return hit[1]
    # One outgoing UDP packet makes macOS ask for Local Network access (needed to read ARP)
    # and refreshes the neighbour entry; the discard port ignores it.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"", (ip, 9))
    except OSError:
        pass
    out = ""
    for dump in ARP_DUMPS:
        try:
            if time.time() - dump.stat().st_mtime < 60:
                out = next((l for l in dump.read_text().splitlines() if f"({ip}) at " in l), "")
        except OSError:
            continue
        if out:
            break
    mac = ""
    if not out and PROC_ARP.exists():
        # Linux: the kernel's table, no tools needed. Columns: IP, HW type, flags, MAC, mask, device.
        try:
            for line in PROC_ARP.read_text().splitlines()[1:]:
                f = line.split()
                if len(f) >= 4 and f[0] == ip and f[3].replace("0", "").replace(":", ""):  # all zeros: incomplete
                    mac = f[3].lower()
                    break
        except OSError:
            pass
    elif not out:
        try:
            out = subprocess.run(["/usr/sbin/arp", "-n", ip], capture_output=True, text=True).stdout
        except OSError:
            out = ""
    m = re.search(r" at ([0-9a-f:]+) ", out)
    if m:
        mac = ":".join(f"{int(o, 16):02x}" for o in m.group(1).split(":"))
    _macs[ip] = (time.time(), mac)
    return mac


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sanitize_seg(s: str) -> str:
    # Collapse one path segment to something safe: no separators or colons (the title convention),
    # and no leading/trailing dot so it can't become a dotfile, "." or ".." traversal.
    return re.sub(r"[/:\\]", "-", s).strip().strip(".").strip()


# A clean segment after sanitizing: starts alphanumeric, no "..". Anything else is rejected (400)
# rather than mangled into a junk folder like "-..-etc".
SAFE_SEG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+#&()-]*$")
# A card title may also start with the kind tag SKILL.md names cards by: [go], [done] or [decision].
TITLE_SEG = re.compile(r"^(?:\[(?:go|done|decision)\] ?)?[A-Za-z0-9][A-Za-z0-9 ._+#&()-]*$", re.I)


def visible(p: Path) -> bool:
    return not any(part.startswith(".") for part in p.relative_to(ROOT).parts)


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def status_of(state: dict, rel: str, data: bytes) -> str:
    # A decision only counts for the text it was made on; any edit makes it pending again.
    s = state.get(rel)
    if not s or s.get("sha") != sha(data):
        return "pending"
    return s["status"]


# ---------- card owners: the session a card belongs to ----------
# Kept beside the cards, never in them: writing the owner into a card would change its sha, and
# a click is only valid for the exact text the reviewer saw.

OWNERS = REVIEW / "owners.json"  # {rel: {"owner": name, "owner_id": hub id or "", "sid": session id or "", "ts": iso}}
OWNERS_LOCK = threading.Lock()


def load_owners() -> dict:
    try:
        d = json.loads(OWNERS.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def set_owner(rel: str, name: str, sid: str = "", owner_id: str = "") -> None:
    """Record `name` (and its hub id) as the session that posted the card, and drop entries whose card is gone."""
    with OWNERS_LOCK:
        REVIEW.mkdir(exist_ok=True)
        d = {k: v for k, v in load_owners().items() if (ROOT / k).is_file()}
        d[rel] = {"owner": name, "owner_id": owner_id, "sid": sid, "ts": datetime.now().isoformat(timespec="seconds")}
        tmp = OWNERS.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(d, indent=1, ensure_ascii=False))
        os.replace(tmp, OWNERS)


def stats_of(bd: dict) -> list:
    """The status dicts of a board_data() answer."""
    return [s["stat"] for s in bd["sessions"].values() if s.get("stat")]


def card_owners(claims: list | None = None, stats=None) -> dict:
    """{rel: (label, how, id)} for every card with a known owner. how is "posted" (the session that
    posted it over /api/draft), else "claimed" (a live claim), else "working" (the newest status
    whose --card is this card). id is the owner's hub id, "" when the entry never resolved to a
    session. The label is the session's current name when its id is still known. Pass a
    board_data()'s claims and stats_of() to skip reading them again."""
    if claims is None or stats is None:
        bd = board_data()
        claims, stats = bd["claims"], stats_of(bd)
    out = {}
    for s in sorted(stats.values() if isinstance(stats, dict) else stats, key=lambda s: s.get("ts", 0)):
        if s.get("card") and s.get("name"):
            out[s["card"]] = (s["name"], "working", str(s.get("id") or ""))
    for c in claims:
        if c.get("card") and c.get("owner"):
            out[c["card"]] = (c["owner"], "claimed", str(c.get("owner_id") or ""))
    for rel, o in load_owners().items():
        if isinstance(o, dict) and o.get("owner"):
            out[rel] = (str(o["owner"]), "posted", str(o.get("owner_id") or ""))
    for rel, (label, how, oid) in list(out.items()):
        rec = ids.get(ROOT, oid) if oid else None
        if rec is not None:
            out[rel] = (rec.get("name") or rec["id"], how, rec["id"])
    return out


VERSIONS = REVIEW / "versions"
VERSION_LOG = REVIEW / "versions.jsonl"


def jsonl_lines(p: Path) -> list:
    """A JSONL log's complete lines, split on "\\n" only, so line numbers match wc -l and sed in
    watch.sh. Not str.splitlines(): it also splits on U+2028, U+2029, U+0085 and others, which
    json.dumps(ensure_ascii=False) leaves raw inside a note, cutting a record in two (both halves
    invalid JSON, so the click was dropped) and shifting every line number after it. A last line
    without its "\\n" is still being written; wc -l doesn't count it, and neither does this."""
    return p.read_bytes().decode("utf-8", errors="replace").split("\n")[:-1]
_last_version: dict = {}


def _load_versions() -> None:
    try:
        for line in jsonl_lines(VERSION_LOG):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            _last_version[e["path"]] = e["sha"]
    except OSError:
        pass


def snapshot(rel: str, data: bytes) -> None:
    """Keep every distinct version of a draft, so the page can show what changed between them."""
    h = sha(data)
    if _last_version.get(rel) == h:
        return
    with LOCK:
        if _last_version.get(rel) == h:
            return
        VERSIONS.mkdir(parents=True, exist_ok=True)
        snap = VERSIONS / f"{h}.md"
        if not snap.exists():
            snap.write_bytes(data)
        with VERSION_LOG.open("a") as f:
            f.write(json.dumps({"ts": datetime.now().isoformat(timespec="seconds"), "path": rel, "sha": h}) + "\n")
        _last_version[rel] = h


def versions(rel: str) -> list:
    try:
        lines = jsonl_lines(VERSION_LOG)
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("path") == rel and (not out or out[-1]["sha"] != e["sha"]):
            out.append(e)
    return out


def version_text(h: str) -> str:
    try:
        return (VERSIONS / f"{h}.md").read_text()
    except OSError:
        return ""


def history(rel: str) -> list:
    try:
        lines = jsonl_lines(DECISIONS)
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("path") == rel:
            out.append(e)
    return out


def record(rel: str, action: str, note: str, data: bytes) -> None:
    snapshot(rel, data)
    label, _how, oid = card_owners().get(rel, ("", "", ""))  # read before taking LOCK: it only reads other files
    owner_rec = ids.get(ROOT, oid) if oid else None
    owner_live = owner_rec is not None and ids.is_live(ROOT, owner_rec, forget_days=forget_days())
    with LOCK:
        REVIEW.mkdir(exist_ok=True)
        state = load_state()
        entry = {"ts": datetime.now().isoformat(timespec="seconds"), "path": rel, "action": action, "note": note, "sha": sha(data)}
        if oid and owner_live:  # the session the click is for, by id: a rename doesn't lose it
            entry["owner"], entry["owner_id"] = owner_rec.get("name") or owner_rec["id"], owner_rec["id"]
            if action == "accepted" and rel.startswith("slack/"):
                entry["id"] = secrets.token_hex(16)
        elif oid and label:  # its owner is gone: the click goes to every listener instead of to nobody
            entry["owner_was"] = label
        elif label:  # an owner that never resolved to a session (written before ids): by name, as before
            entry["owner"] = label
        if action in ("accepted", "rejected", "refresh", "chose", "dismissed"):
            status = {"refresh": "updating", "chose": "decided"}.get(action, action)
            state[rel] = {"status": status, "note": note, "sha": entry["sha"], "ts": entry["ts"]}
        elif action == "reopened":
            state.pop(rel, None)
        tmp = STATE.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(state, indent=1, ensure_ascii=False))
        os.replace(tmp, STATE)
        with DECISIONS.open("a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    if action in SIGNAL:
        with CLICK:
            CLICK.notify_all()
        with WAKE:
            WAKE.notify_all()
    if action == "rejected" and rel.startswith("decisions/"):
        with LOCK:
            props = _load_props()
            if props.get(rel, {}).get("status") == "pending":
                props[rel]["status"] = "dropped"
                _save_props(props)
    if ref_on() and action in ("accepted", "chose") and rel.startswith("decisions/"):
        if REF_ASYNC:
            threading.Thread(target=ref_on_click, args=(rel, action, note, data), daemon=True).start()
        else:
            ref_on_click(rel, action, note, data)


def find_approval(approval_id: str) -> dict | None:
    try:
        lines = jsonl_lines(DECISIONS)
    except FileNotFoundError:
        return None
    for line in reversed(lines):
        if approval_id not in line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if (isinstance(entry, dict) and entry.get("id") == approval_id and entry.get("owner_id")
                and entry.get("action") == "accepted" and str(entry.get("path", "")).startswith("slack/")):
            return entry
    return None


def new_clicks(after: int) -> tuple:
    try:
        lines = jsonl_lines(DECISIONS)
    except OSError:
        return after, []
    out = []
    for line in lines[after:]:
        try:
            if json.loads(line).get("action") in SIGNAL:
                out.append(line)
        except ValueError:
            pass
    return len(lines), out


def _from_end(after: int) -> int:
    """A cursor below 0 (a first run) or past the end of the log (it was truncated) means "from now"."""
    try:
        n = len(jsonl_lines(DECISIONS))
    except OSError:
        n = 0
    return n if after < 0 or after > n else after


def _rec(who) -> dict:
    """A session record. Given an id, the registry's record for it; given anything else, a stand-in
    for a bare name (the id is the name itself), which matches a line from before ids by name."""
    if isinstance(who, dict):
        return who
    return ids.get(ROOT, str(who)) or {"id": str(who), "name": str(who)}


def _scope(who) -> tuple:
    """(record, ids it answers to, names it answers to, first message line, first click line)."""
    rec = _rec(who)
    mine = ids.ids_of(ROOT, rec)
    sessions = ids.load(ROOT)["sessions"]
    pool = [sessions[i] for i in mine if i in sessions] or [rec]  # a folded-in session may have seen more of the logs
    return (rec, mine, ids.names_of(rec),
            min(r.get("m0", 0) for r in pool), min(r.get("c0", 0) for r in pool))


def click_is_for(e: dict, mine: set, names: set) -> bool:
    """A click is for a session when it names the session as the owner (by id, else by name for a
    line from before ids), or names no owner: those go to every listener, as they always did."""
    if e.get("owner_id"):
        return e["owner_id"] in mine
    return not e.get("owner") or e["owner"] in names


def clicks_for(who, after: int) -> tuple:
    """(log line count, click lines past line `after` that are for the session): clicks on a card it
    owns, and clicks on a card nobody owns. A session never gets a click from before it existed."""
    try:
        lines = jsonl_lines(DECISIONS)
    except OSError:
        return 0, []
    _rec_, mine, names, _m0, c0 = _scope(who)
    if c0 > len(lines):  # the click log was cleared: this session's start is "from the top" again
        c0 = 0
    out = []
    for line in lines[max(after, c0):]:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("action") in SIGNAL and click_is_for(e, mine, names):
            out.append(line)
    return len(lines), out


def wait_clicks(who: str, after: int, timeout: float) -> dict:  # `who` is an anonymous waiter's label, not a session
    """Block until a click lands past line `after`, or timeout. Returns the new line count and clicks."""
    after = _from_end(after)
    end = time.time() + timeout
    with CLICK:
        LISTENERS.setdefault(who, {"active": 0, "ts": 0})["active"] += 1
    try:
        while True:
            LISTENERS[who]["ts"] = time.time()
            n, out = new_clicks(after)
            left = end - time.time()
            if out or left <= 0 or STOPPING.is_set():
                return {"lines": n, "clicks": out}
            with CLICK:
                CLICK.wait(min(left, 20))
    finally:
        with CLICK:
            LISTENERS[who]["active"] -= 1
            LISTENERS[who]["ts"] = time.time()


# ---------- agent messages ----------
# One append-only log; a message's id is its line number (counted by jsonl_lines, like the click log).
# A line carries both the names and the ids of its two ends: routing uses the ids, and a line from
# before ids (no to_id) is matched by name against every name a session has had.

MSGLOG = ROOT / ".messages" / "log.jsonl"
MSG = threading.Condition()  # held while appending; wakes agents blocked in /api/inbox
MSG_LISTENERS: dict = {}  # session id -> {"active": n, "ts": last seen}: sessions polling for their messages
LISTEN_LOCK = threading.Lock()


def _listen(key: str, delta: int) -> None:
    """Count the session `key` (its id) into (+1) or out of (-1) a message poll, or mark it seen now (0)."""
    with LISTEN_LOCK:
        l = MSG_LISTENERS.setdefault(key, {"active": 0, "ts": 0})
        l["active"] += delta
        l["ts"] = time.time()


def _end(who) -> dict:
    """One end of a message as {"id", "name"}; a bare string is a session id when the registry knows
    it, else a name with no id (a line like 0.13's)."""
    if isinstance(who, dict):
        return who
    rec = ids.get(ROOT, str(who))
    return {"id": rec["id"], "name": rec.get("name", "")} if rec else {"id": "", "name": str(who)}


def post_message(frm, to, body: str, re_: int | None = None, verified: bool = False,
                 urgent: bool = False) -> int:
    """Append a message. `frm` and `to` are {"id", "name"} ({"id": "user", ...} for the reviewer,
    {"id": "*", ...} for everyone). A bare name is stored as a line with no id, as before 0.14."""
    frm, to = _end(frm), _end(to)
    with MSG:
        MSGLOG.parent.mkdir(parents=True, exist_ok=True)
        try:
            n = len(jsonl_lines(MSGLOG))
        except OSError:
            n = 0
        m = {"id": n + 1, "ts": datetime.now().isoformat(timespec="seconds"),
             "from": frm["name"] or frm["id"], "to": to["name"] or to["id"], "body": body}
        if frm["id"]:
            m["from_id"] = frm["id"]
        if to["id"]:
            m["to_id"] = to["id"]
        if re_:
            m["re"] = re_
        if verified:  # set only by POST /api/say, behind the reviewer sign-in
            m["verified"] = True
        # Urgent asks for a running turn to be interrupted, so an agent may only ask it of one named
        # session: an agent's urgent broadcast would wake and interrupt every session at once. The
        # verified reviewer may still mark a message to everyone urgent.
        if urgent and (m["to"] != "*" or verified):
            m["urgent"] = True
        with MSGLOG.open("a") as f:
            f.write(json.dumps(m, ensure_ascii=False) + "\n")
        MSG.notify_all()
    with WAKE:
        WAKE.notify_all()
    return n + 1


def msg_to(m: dict, mine: set, names: set) -> bool:
    """Whether a message is addressed to this session itself: by id, or by name for a line with no id."""
    if m.get("to_id"):
        return m["to_id"] in mine
    return m.get("to") in names


def msg_from(m: dict, mine: set, names: set) -> bool:
    if m.get("from_id"):
        return m["from_id"] in mine
    return m.get("from") in names


def messages_for(who, after: int) -> tuple:
    """(log line count, messages for the session past line `after`): direct ones, and broadcasts from
    others. A session never gets a message from before it existed."""
    try:
        lines = jsonl_lines(MSGLOG)
    except OSError:
        return 0, []
    if after > len(lines):  # the log was cleared or rotated: everything in it is new
        after = 0
    _rec_, mine, names, m0, _c0 = _scope(who)
    if m0 > len(lines):  # the log was cleared: this session's start is "from the top" again
        m0 = 0
    out = []
    for raw in lines[max(after, m0):]:
        try:
            m = json.loads(raw)
        except ValueError:
            continue
        if m.get("to") == "*":
            if not msg_from(m, mine, names):
                out.append(m)
        elif msg_to(m, mine, names):
            out.append(m)
    return len(lines), out


def recent_messages(n: int = 30) -> list:
    """The last n messages, newest first, for the Sessions page."""
    try:
        lines = jsonl_lines(MSGLOG)[-n:]
    except OSError:
        return []
    out = []
    for raw in reversed(lines):
        try:
            out.append(json.loads(raw))
        except ValueError:
            pass
    return out


def heal_starts(who) -> None:
    """Persist the reset of a session's start lines after log.jsonl or decisions.jsonl was cleared, so a
    log that grows past the old start does not hide its first lines again. Only keyed long polls call
    this: reading counts (/api/signal) writes nothing."""
    try:
        rec = _rec(who)
        if ids.get(ROOT, rec["id"]) is not None:
            ids.reset_starts(ROOT, ids.ids_of(ROOT, rec), len(jsonl_lines(MSGLOG)) if MSGLOG.exists() else 0,
                             len(jsonl_lines(DECISIONS)) if DECISIONS.exists() else 0)
    except (OSError, ids.IdError):
        pass


def wait_messages(who, after: int, timeout: float) -> dict:
    rec = _rec(who)
    heal_starts(rec)
    end = time.time() + timeout
    note_poll(rec["id"], "msg", after)  # the cursor it sends is how far it has read
    _listen(rec["id"], 1)
    try:
        # Check and wait under the lock post_message holds, so a message can't land in between.
        with MSG:
            while True:
                _listen(rec["id"], 0)
                n, out = messages_for(rec, after)
                left = end - time.time()
                if out or left <= 0 or STOPPING.is_set():
                    return {"lines": n, "messages": out}
                MSG.wait(min(left, 20))
    finally:
        _listen(rec["id"], -1)


def _iso_ts(s) -> float:
    try:
        return datetime.fromisoformat(str(s)).timestamp()
    except ValueError:
        return 0.0


def msg_state(who) -> dict:
    """How a session stands with its messages. listening: blocked in a poll now, or polled within the
    last minute (a waiter re-arms between polls). last: when it last polled, 0 for never. unread:
    messages past the cursor it last sent. waiting_since: when the oldest unread message addressed
    to it was sent, 0 for none; broadcasts don't count, or one "*" would flag every session."""
    rec = _rec(who)
    _r, mine, names, _m0, _c0 = _scope(rec)
    p = polls().get(rec["id"], {})
    l = MSG_LISTENERS.get(rec["id"])
    unread = messages_for(rec, p.get("msg", 0))[1]
    direct = [_iso_ts(m.get("ts")) for m in unread if m.get("to") != "*" and msg_to(m, mine, names)]
    return {"listening": bool(l and (l["active"] > 0 or time.time() - l["ts"] < 60)),
            "last": max(l["ts"] if l else 0, p.get("msg_ts", 0)),
            "unread": len(unread), "waiting_since": min(direct) if direct else 0}


# ---------- how far each session has read ----------
# The cursor a session sends with a poll is the last line it has safely handled. Remembering it
# lets the pages say whether a click or a message has been picked up, per session.

POLLS = REVIEW / "polls.json"  # {session id: {"click": line, "click_ts": ts, "msg": line, "msg_ts": ts}}
POLLS_LOCK = threading.Lock()


def polls() -> dict:
    try:
        d = json.loads(POLLS.read_text())
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in d.items() if isinstance(v, dict)} if isinstance(d, dict) else {}


def _save_polls(d: dict) -> None:
    REVIEW.mkdir(exist_ok=True)
    tmp = POLLS.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(d, ensure_ascii=False))
    os.replace(tmp, POLLS)


def note_poll(key: str, kind: str, after: int) -> None:
    """Remember that session `key` (its id) has read its clicks (kind "click") or messages ("msg") up to line `after`."""
    if after < 0:
        return
    with POLLS_LOCK:
        d = polls()
        d.setdefault(key, {}).update({kind: after, kind + "_ts": int(time.time())})
        _save_polls(d)


def _higher(a: dict, b: dict) -> dict:
    """Two poll entries for one session: the further cursor of each kind, with its time."""
    out = dict(a)
    for kind in ("click", "msg"):
        if kind in b and b[kind] >= out.get(kind, -1):
            out[kind] = b[kind]
            ts = max(b.get(kind + "_ts", 0), out.get(kind + "_ts", 0))
            if ts:
                out[kind + "_ts"] = ts
    return out


def merge_cursors(into_id: str, from_id: str) -> None:
    """A named session was folded into a host session: it keeps the higher read cursors of the two."""
    with POLLS_LOCK:
        d = polls()
        if from_id not in d:
            return
        gone = d.pop(from_id)
        d[into_id] = _higher(d.get(into_id, {}), gone)
        _save_polls(d)


_FOLDED: set = set()  # merged ids whose cursors are already carried over (per process; merging is idempotent)


def fold_merged() -> None:
    """Carry the read cursors of every session folded into another over to the survivor."""
    pending = [(i, r["merged"]) for i, r in ids.load(ROOT)["sessions"].items()
               if r.get("merged") and i not in _FOLDED]
    for i, into in pending:
        rec = ids.get(ROOT, into)
        if rec is not None and rec["id"] != i:
            merge_cursors(rec["id"], i)
        _FOLDED.add(i)


def msg_wakes(m: dict, who) -> bool:
    """Whether a message is worth starting a turn for: one addressed to the session itself, or the
    reviewer's own words. A broadcast from another agent waits for the session's next notice, even
    if an older log marked it urgent (post_message no longer lets an agent do that)."""
    _r, mine, names, _m0, _c0 = _scope(who)
    return (m.get("to") != "*" and msg_to(m, mine, names)) or (m.get("from") == "user" and m.get("verified") is True)


def click_wakes(line: str, who) -> bool:
    """Whether a click is worth starting a turn for: one on a card the session owns. A click on a
    card nobody owns reaches every listener, so it waits for the session's next notice."""
    _r, mine, names, _m0, _c0 = _scope(who)
    try:
        e = json.loads(line)
    except ValueError:
        return False
    if e.get("owner_id"):
        return e["owner_id"] in mine
    return bool(e.get("owner")) and e["owner"] in names


def wake_counts(who, clicks: list, got: list) -> tuple:
    """(waking, urgent) among these clicks and messages for the session."""
    rec = _rec(who)
    return (sum(1 for c in clicks if click_wakes(c, rec)) + sum(1 for m in got if msg_wakes(m, rec)),
            sum(1 for m in got if m.get("urgent") is True and msg_wakes(m, rec)))


def signal_counts(who, after: int | None = None, mafter: int | None = None) -> dict:
    """Counts only, never content, and nothing is written: what waits for the session past its cursors
    (the ones given, else the ones its last poll sent). Cheap enough for a hook to ask on every tool call."""
    rec = _rec(who)
    p = polls().get(rec["id"], {})
    after = _from_end(p.get("click", -1) if after is None else after)
    mafter = max(0, p.get("msg", 0) if mafter is None else mafter)
    n, clicks = clicks_for(rec, after)
    m, got = messages_for(rec, mafter)
    waking, urgent = wake_counts(rec, clicks, got)
    return {"pending": len(clicks) + len(got), "urgent": urgent, "waking": waking,
            "cursor": {"click": n, "msg": m}}


def wait_both(who, after: int, mafter: int, timeout: float, msgs: bool, wake: bool = False) -> dict:
    """Block until a click for the session or (with msgs) a message for it lands, or timeout. With
    `wake`, only something worth a turn (msg_wakes, click_wakes) ends the wait early; whatever else
    has landed by then comes back with it, or at the timeout."""
    rec = _rec(who)
    key = rec["id"]
    if msgs:
        heal_starts(rec)
    end = time.time() + timeout
    after = _from_end(after)
    note_poll(key, "click", after)
    if msgs:
        note_poll(key, "msg", mafter)
        _listen(key, 1)
    with CLICK:
        LISTENERS.setdefault(key, {"active": 0, "ts": 0})["active"] += 1
    try:
        # Checked and slept on under WAKE, which every click and message takes to notify,
        # so neither can land between the check and the sleep.
        with WAKE:
            while True:
                LISTENERS[key]["ts"] = time.time()
                if msgs:
                    _listen(key, 0)
                n, clicks = clicks_for(rec, after)
                m, got = messages_for(rec, mafter) if msgs else (mafter, [])
                left = end - time.time()
                waking, urgent = wake_counts(rec, clicks, got)
                if (waking if wake else (clicks or got)) or left <= 0 or STOPPING.is_set():
                    return {"lines": n, "clicks": clicks, "msg_lines": m, "messages": got, "msgs": msgs,
                            "waking": waking, "urgent": urgent}
                WAKE.wait(min(left, 20))
    finally:
        with CLICK:
            LISTENERS[key]["active"] -= 1
            LISTENERS[key]["ts"] = time.time()
        if msgs:
            _listen(key, -1)


# ---------- pairing: a key per machine, approved with a PIN on /settings ----------
# A new machine asks with POST /api/pair/start and shows the PIN it gets back; the reviewer types
# that PIN on /settings. Typing it, rather than clicking a request, proves the request approved is
# the one on the screen in front of them, not one some other device on the LAN sent. Approval
# stores only a hash of the machine's new key and adds the machine's IP to the allowlist.

DEVICES = REVIEW / "devices.json"
PAIR = threading.Condition()  # guards PAIRS and devices.json; wakes /api/pair/poll
PAIRS: dict = {}  # request id -> {name, ip, pin, ts, status, token}
PAIR_TTL = 600
PAIR_MAX = 5  # pending at once: anyone on the LAN can start one
# Endpoints a paired machine's key opens even from an IP that isn't allowlisted (its DHCP lease
# changed, say). The review pages and approvals stay allowlist-only: an agent can't approve anything.
AGENT_PATHS = {"/api/draft", "/api/status", "/api/claim", "/api/release", "/api/beat",
               "/api/message", "/api/inbox", "/api/board", "/api/wait", "/api/signal", "/api/session", "/api/outcome"}
_dev_cache: tuple = (None, [])


def is_agent_path(path: str) -> bool:
    return path in AGENT_PATHS or path == "/api/ref" or path.startswith("/api/ref/")


def _dev_stamp() -> tuple:
    # Not mtime alone: on a coarse-clock filesystem two saves in one tick share it, and a revoked
    # key would stay cached as valid. Saves here update the cache directly; this catches hand edits.
    st = DEVICES.stat()
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def load_devices() -> list:
    global _dev_cache
    try:
        stamp = _dev_stamp()
    except OSError:
        return []
    if _dev_cache[0] != stamp:
        _dev_cache = (stamp, _read_json(DEVICES).get("devices", []))
    return _dev_cache[1]


def save_devices(devs: list) -> None:
    global _dev_cache
    REVIEW.mkdir(exist_ok=True)
    tmp = DEVICES.with_suffix(f".{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps({"devices": devs}, indent=1, ensure_ascii=False))
    tmp.replace(DEVICES)
    _dev_cache = (_dev_stamp(), [dict(d) for d in devs])


def device_ips() -> set:
    return {d["ip"] for d in load_devices() if d.get("ip")}


def device_for_token(token: str) -> dict | None:
    if not token:
        return None
    h = sha(token.encode())
    return next((d for d in load_devices() if hmac.compare_digest(d.get("token_sha", ""), h)), None)


def touch_device(dev: dict, ip: str) -> None:
    """Last seen (written at most every 5 minutes) and the address the key last came from."""
    now = int(time.time())
    if now - dev.get("last_seen", 0) < 300 and dev.get("seen_ip") == ip:
        return
    with PAIR:
        devs = [dict(d) for d in load_devices()]
        for d in devs:
            if d["id"] == dev["id"]:
                d["last_seen"], d["seen_ip"] = now, ip
        save_devices(devs)


def _prune_pairs(now: float) -> None:
    for k, p in list(PAIRS.items()):
        if p["status"] == "pending" and now - p["ts"] > PAIR_TTL:
            p["status"] = "expired"
        if now - p["ts"] > PAIR_TTL + 300:  # never collected: forget it, and any key it carried
            PAIRS.pop(k)


def pair_start(name: str, ip: str) -> dict | None:
    with PAIR:
        now = time.time()
        _prune_pairs(now)
        for k, p in list(PAIRS.items()):
            if p["ip"] == ip and p["status"] == "pending":  # one pending request per machine
                PAIRS.pop(k)
        if sum(p["status"] == "pending" for p in PAIRS.values()) >= PAIR_MAX:
            return None
        taken = {p["pin"] for p in PAIRS.values() if p["status"] == "pending"}
        pin = f"{secrets.randbelow(10 ** 6):06d}"
        while pin in taken:
            pin = f"{secrets.randbelow(10 ** 6):06d}"
        rid = secrets.token_hex(16)
        PAIRS[rid] = {"name": name, "ip": ip, "pin": pin, "ts": now, "status": "pending", "token": ""}
        return {"id": rid, "pin": f"{pin[:3]}-{pin[3:]}", "expires": int(now + PAIR_TTL)}


def pending_pairs() -> list:
    with PAIR:
        _prune_pairs(time.time())
        return [{"id": k, "name": p["name"], "ip": p["ip"], "ts": p["ts"]} for k, p in PAIRS.items() if p["status"] == "pending"]


def pair_approve(pin: str) -> dict | None:
    pin = re.sub(r"\D", "", pin)
    with PAIR:
        _prune_pairs(time.time())
        hit = next((p for p in PAIRS.values() if p["status"] == "pending" and hmac.compare_digest(p["pin"], pin)), None)
        if not hit:
            return None
        token = secrets.token_hex(32)
        # Re-pairing the same machine (same name and address) replaces its old key.
        devs = [dict(d) for d in load_devices() if not (d.get("name") == hit["name"] and d.get("ip") == hit["ip"])]
        dev = {"id": secrets.token_hex(4), "name": hit["name"], "ip": hit["ip"], "token_sha": sha(token.encode()),
               "created": int(time.time()), "last_seen": 0}
        save_devices(devs + [dev])
        hit["status"], hit["token"] = "approved", token
        PAIR.notify_all()
        return dev


def pair_deny(rid: str) -> bool:
    with PAIR:
        p = PAIRS.get(rid)
        if not p or p["status"] != "pending":
            return False
        p["status"] = "denied"
        PAIR.notify_all()
        return True


def pair_poll(rid: str, ip: str, timeout: float) -> dict | None:
    """The request's status; the new key comes back exactly once, to the machine that asked."""
    end = time.time() + timeout
    with PAIR:
        while True:
            _prune_pairs(time.time())
            p = PAIRS.get(rid)
            if not p or p["ip"] != ip:
                return None
            if p["status"] != "pending" or time.time() >= end or STOPPING.is_set():
                out = {"status": p["status"]}
                if p["status"] == "approved":
                    out.update(token=p["token"], name=p["name"])
                if p["status"] != "pending":
                    PAIRS.pop(rid)
                return out
            PAIR.wait(min(end - time.time(), 20))


def revoke_device(dev_id: str) -> bool:
    with PAIR:
        devs = [dict(d) for d in load_devices()]
        keep = [d for d in devs if d.get("id") != dev_id]
        if len(keep) == len(devs):
            return False
        save_devices(keep)
        return True


def single_machine() -> bool:
    """A hub with no shared token and no paired machine: one computer, nothing to tell apart."""
    return not TOKEN and not load_devices()


def listening(who: str | None = None) -> bool:
    # Waiting now, or seen in the last minute (board.py wait re-arms between long-polls).
    if who is None:
        return any(listening(k) for k in list(LISTENERS))
    l = LISTENERS.get(who)
    return bool(l and (l["active"] > 0 or time.time() - l["ts"] < 60))


# ---------- reviewer login: approvals need the reviewer, not just an allowed address ----------
# Agents run on the same machines as the reviewer's browser, so an allowed address alone would let
# an agent POST its own Accept, or save a rule on the Reference page. Once a passcode is set
# (`serve.py set-passcode`, typed on the server), every reviewer action needs a session cookie
# that only a browser that typed the passcode holds: HttpOnly, so no page script reads it, and
# SameSite=Lax. Not Strict: Strict holds the cookie back when the inbox is opened from a link in
# another app (a notification, Slack), so the page said "sign in" to a signed-in reviewer. Lax still
# keeps it off cross-site POSTs, and same_site() refuses those anyway; no GET changes anything.
# Reading stays open to allowed devices. With no passcode, nothing changes.

REVIEWER = REVIEW / "reviewer.json"  # {"passcode": "scrypt$...", "sessions": [{id, sha, label, ip, ts, seen}]}
REVIEWER_COOKIE = "di_review"
REVIEWER_TTL = 400 * 86400  # the longest a browser keeps a cookie
REVIEWER_PATHS = {"/api/decision", "/api/save", "/api/settings", "/api/say", "/api/pair/approve", "/api/pair/deny",
                  "/api/pair/revoke", "/api/reviewer/logout", "/api/reviewer/revoke",
                  "/api/passkey/register/options", "/api/passkey/register", "/api/passkey/remove",
                  "/api/update/check", "/api/update/apply", "/api/update/rollback",
                  "/api/push/subscribe", "/api/push/remove", "/api/push/test"}
_rev_lock = threading.Lock()
_login_fails: dict = {}  # address -> (wrong tries in a row, ts of the last one)
_login_seen = {"n": 0, "ts": 0, "ip": ""}  # every wrong try since start, for Settings: noticed, not just slowed
LOGIN_FREE, LOGIN_MAX_WAIT = 3, 900
PASSCODE_MIN = 12
_req = threading.local()  # per request: whether the reviewer is signed in, for page()


def is_reviewer_path(path: str) -> bool:
    return path in REVIEWER_PATHS or path.startswith("/api/refui/")


def _hash_pass(pw: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    # macOS's /usr/bin/python3 is built on LibreSSL without scrypt: PBKDF2-SHA256 there.
    if not hasattr(hashlib, "scrypt"):
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000, 32)
        return f"pbkdf2$600000${salt.hex()}${h.hex()}"
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${h.hex()}"


def _check_pass(pw: str, stored: str) -> bool:
    try:
        if stored.startswith("pbkdf2$"):
            _, it, salt, want = stored.split("$")
            got = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it), len(want) // 2)
        else:
            _, n, r, p, salt, want = stored.split("$")
            if not hasattr(hashlib, "scrypt"):
                return False  # set with a scrypt-capable Python; this one can't check it
            got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=len(want) // 2)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got.hex(), want)


def _rev_load() -> dict:
    try:
        d = json.loads(REVIEWER.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _rev_save(d: dict) -> None:
    REVIEW.mkdir(exist_ok=True)
    tmp = REVIEWER.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(d, indent=1))
    os.chmod(tmp, 0o600)
    os.replace(tmp, REVIEWER)


def reviewer_required() -> bool:
    """Whether a reviewer passcode is set. Only a genuinely missing file means "no passcode" (first
    run); any other problem reading it (unreadable, truncated, corrupt, not an object) fails CLOSED,
    so a damaged reviewer.json can't silently drop the gate and let approvals through unauthenticated."""
    try:
        d = json.loads(REVIEWER.read_text())
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True
    return True if not isinstance(d, dict) else bool(d.get("passcode"))


def set_passcode(pw: str) -> None:
    """New passcode; every signed-in browser has to sign in again. Passkeys stay."""
    with _rev_lock:
        d = _rev_load()
        _rev_save({"passcode": _hash_pass(pw), "sessions": [], "passkeys": d.get("passkeys", []),
                   **({"user_id": d["user_id"]} if d.get("user_id") else {})})


def _cookie_token(header: str) -> str:
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == REVIEWER_COOKIE:
            return v
    return ""


def reviewer_session(cookie_header: str, ip: str = "") -> dict | None:
    tok = _cookie_token(cookie_header)
    if not tok:
        return None
    want = sha(tok.encode())
    with _rev_lock:
        d = _rev_load()
        for s in d.get("sessions", []):
            if hmac.compare_digest(s.get("sha", ""), want) and time.time() - s.get("ts", 0) < REVIEWER_TTL:
                if time.time() - s.get("seen", 0) > 3600:  # last seen, without a write on every click
                    s["seen"], s["ip"] = int(time.time()), ip or s.get("ip", "")
                    _rev_save(d)
                return dict(s)
    return None


def _login_key(ip: str) -> str:
    # The server's own addresses are one sender: whatever runs on this machine.
    return "this machine" if ip in own_addresses() else ip


def login_wait(ip: str) -> int:
    """Seconds this address must wait before its next try: none for the first few wrong ones, then
    doubling up to 15 minutes, so guessing gets about 100 tries a day per address. Per address, never
    global, so nobody can lock the reviewer out from elsewhere; a try made while waiting isn't
    checked and doesn't extend the wait."""
    n, last = _login_fails.get(_login_key(ip), (0, 0.0))
    if n < LOGIN_FREE:
        return 0
    return max(0, int(last + min(2 ** (n - LOGIN_FREE), LOGIN_MAX_WAIT) - time.time() + 0.999))


def _wrong_try(ip: str, what: str = "passcode") -> None:
    k = _login_key(ip)
    _login_fails[k] = (_login_fails.get(k, (0, 0.0))[0] + 1, time.time())
    _login_seen.update(n=_login_seen["n"] + 1, ts=int(time.time()), ip=ip)
    print(f"reviewer sign-in: wrong {what} from {ip}", flush=True)


def _check_passcode(d: dict, pw: str, ip: str) -> tuple:
    """Under _rev_lock: ("ok", ""), ("wrong", ""), ("wait", seconds) or ("unset", "")."""
    wait = login_wait(ip)
    if wait:
        return "wait", wait
    if not d.get("passcode"):
        return "unset", ""
    if not _check_pass(pw, d["passcode"]):
        _wrong_try(ip)
        return "wrong", ""
    _login_fails.pop(_login_key(ip), None)
    return "ok", ""


def _new_session(d: dict, ip: str, label: str, how: str) -> str:
    tok = secrets.token_urlsafe(32)
    now = int(time.time())
    d.setdefault("sessions", []).append({"id": secrets.token_hex(4), "sha": sha(tok.encode()), "label": label[:80],
                                         "ip": ip, "ts": now, "seen": now, "how": how})
    _rev_save(d)
    return tok


def reviewer_login(pw: str, ip: str, label: str) -> tuple:
    """(status, token or seconds to wait): "ok", "wrong", "wait" or "unset"."""
    with _rev_lock:
        d = _rev_load()
        st, extra = _check_passcode(d, pw, ip)
        return (st, extra) if st != "ok" else ("ok", _new_session(d, ip, label, "passcode"))


# ---------- passkeys: sign in with Face ID or a fingerprint instead of typing the passcode ----------
# A passkey belongs to a host name served over HTTPS (browsers refuse them on plain http or a bare IP),
# so they work only on names listed in `hostnames`, reached through a trusted proxy that says https.
# Adding one needs a signed-in browser and the passcode again, so a stolen session can't plant its own
# passkey. The passcode stays as the way back in if every device with a passkey is lost.

_challenges: dict = {}  # challenge -> (ts, purpose, host)
CHALLENGE_TTL, CHALLENGE_MAX = 300, 200


def _new_challenge(purpose: str, host: str) -> str:
    now = time.time()
    with _rev_lock:
        for k in [k for k, v in _challenges.items() if now - v[0] > CHALLENGE_TTL]:
            del _challenges[k]
        if len(_challenges) >= CHALLENGE_MAX:  # a flood of requests can't grow memory
            del _challenges[min(_challenges, key=lambda k: _challenges[k][0])]
        ch = passkey.b64u(secrets.token_bytes(32))
        _challenges[ch] = (now, purpose, host)
        return ch


def _take_challenge(client_data: bytes, purpose: str, host: str) -> str:
    """The challenge the browser signed, if this server issued it for this purpose and host; used once."""
    try:
        ch = str(json.loads(client_data).get("challenge", ""))
    except (ValueError, AttributeError):
        return ""
    with _rev_lock:
        hit = _challenges.pop(ch, None)
    if not hit or time.time() - hit[0] > CHALLENGE_TTL or hit[1] != purpose or hit[2] != host:
        return ""
    return ch


def passkey_host(host: str) -> str:
    """The host name a passkey can belong to here, or "" (an IP, an unlisted name)."""
    name = host.strip().lower().rsplit(":", 1)[0] if not host.strip().startswith("[") else ""
    return name if name in HOST_NAMES else ""


def passkeys(rp_id: str = "") -> list:
    return [k for k in _rev_load().get("passkeys", []) if not rp_id or k.get("rp") == rp_id]


def passkey_register_options(host: str) -> dict:
    rp = passkey_host(host)
    with _rev_lock:
        d = _rev_load()
        if not d.get("user_id"):
            d["user_id"] = passkey.b64u(secrets.token_bytes(16))
            _rev_save(d)
    return {"challenge": _new_challenge("create", rp), "rp": {"id": rp, "name": "Hiroba"},
            "user": {"id": d["user_id"], "name": "reviewer", "displayName": f"Reviewer ({rp})"},
            "pubKeyCredParams": [{"type": "public-key", "alg": passkey.ES256}, {"type": "public-key", "alg": passkey.RS256}],
            "authenticatorSelection": {"residentKey": "required", "userVerification": "required"},
            "excludeCredentials": [{"type": "public-key", "id": k["id"]} for k in passkeys(rp)],
            "attestation": "none", "timeout": CHALLENGE_TTL * 1000}


def passkey_add(host: str, body: dict, label: str) -> dict:
    rp = passkey_host(host)
    cd = passkey.unb64u(body.get("clientDataJSON", ""))
    ch = _take_challenge(cd, "create", rp)
    if not ch:
        raise passkey.PasskeyError("this request expired; try again")
    k = passkey.register(cd, passkey.unb64u(body.get("attestationObject", "")), ch, f"https://{host.strip().lower()}", rp)
    with _rev_lock:
        d = _rev_load()
        if any(x.get("id") == k["id"] for x in d.get("passkeys", [])):
            raise passkey.PasskeyError("this passkey is already added")
        k.update(rp=rp, label=label[:80], ts=int(time.time()), used=0)
        d.setdefault("passkeys", []).append(k)
        _rev_save(d)
    return k


def passkey_login_options(host: str) -> dict:
    rp = passkey_host(host)
    return {"challenge": _new_challenge("get", rp), "rpId": rp, "userVerification": "required",
            "allowCredentials": [], "timeout": CHALLENGE_TTL * 1000}


def passkey_login(host: str, body: dict, ip: str, label: str) -> tuple:
    """Like reviewer_login: (status, token or seconds or reason)."""
    st, extra = passkey_assert(host, body, ip)
    if st != "ok":
        return st, extra
    with _rev_lock:
        d = _rev_load()
        _login_fails.pop(_login_key(ip), None)
        return "ok", _new_session(d, ip, f"{label} (passkey)", "passkey")


def passkey_assert(host: str, body: dict, ip: str) -> tuple:
    """Check a passkey assertion (sign-in, or confirming an action): ("ok", key id) or a failure
    like reviewer_login's. Counts as a wrong try when it fails, and records the key's use."""
    wait = login_wait(ip)
    if wait:
        return "wait", wait
    if not reviewer_required():
        return "unset", ""
    rp = passkey_host(host)
    try:
        cd = passkey.unb64u(body.get("clientDataJSON", ""))
        ch = _take_challenge(cd, "get", rp)
        if not ch:
            return "expired", "this request expired; try again"
        cred = str(body.get("id") or "")
        stored = next((k for k in passkeys(rp) if hmac.compare_digest(k.get("id", ""), cred)), None)
        if stored is None:
            _wrong_try(ip, "passkey")
            return "wrong", "This passkey isn't registered here (it may have been removed)."
        count = passkey.verify(stored, cd, passkey.unb64u(body.get("authenticatorData", "")),
                               passkey.unb64u(body.get("signature", "")), ch, f"https://{host.strip().lower()}", rp)
    except passkey.PasskeyError as e:
        _wrong_try(ip, "passkey")
        return "wrong", f"Passkey refused: {e}."
    with _rev_lock:
        d = _rev_load()
        for k in d.get("passkeys", []):
            if k.get("id") == stored["id"]:
                k["count"], k["used"] = count, int(time.time())
        _rev_save(d)
        _login_fails.pop(_login_key(ip), None)
    return "ok", stored["id"]


def passkey_remove(key_id: str) -> bool:
    with _rev_lock:
        d = _rev_load()
        keep = [k for k in d.get("passkeys", []) if k.get("id") != key_id]
        if len(keep) == len(d.get("passkeys", [])):
            return False
        d["passkeys"] = keep
        _rev_save(d)
        return True


def reviewer_drop(session_id: str) -> bool:
    with _rev_lock:
        d = _rev_load()
        keep = [s for s in d.get("sessions", []) if s.get("id") != session_id]
        if len(keep) == len(d.get("sessions", [])):
            return False
        d["sessions"] = keep
        _rev_save(d)
        return True


def reviewer_sessions() -> list:
    return [{k: s.get(k) for k in ("id", "label", "ip", "ts", "seen")} for s in _rev_load().get("sessions", [])]


def device_label(ua: str) -> str:
    ua = ua or ""
    os_ = next((n for k, n in (("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Mac OS X", "Mac"),
                               ("Windows", "Windows"), ("Linux", "Linux")) if k in ua), "a device")
    br = next((n for k, n in (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("CriOS", "Chrome"), ("Chrome/", "Chrome"),
                              ("Safari/", "Safari")) if k in ua), "a browser")
    return f"{br} on {os_}"


# Browser side of the passkey ceremonies: base64url <-> bytes, then navigator.credentials.
PK_JS = (
    "const pkB=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));"
    "const pkS=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');"
    "async function pkPost(u,b){return fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})})}"
    "async function pkLogin(msg){try{const r=await pkPost('/api/passkey/login/options');if(!r.ok)throw new Error(await r.text());"
    "const o=await r.json();o.challenge=pkB(o.challenge);"
    "const c=await navigator.credentials.get({publicKey:o});const q=c.response;"
    "const v=await pkPost('/api/passkey/login',{id:c.id,clientDataJSON:pkS(q.clientDataJSON),"
    "authenticatorData:pkS(q.authenticatorData),signature:pkS(q.signature)});"
    "if(v.ok){location.href='/'}else{msg.textContent=await v.text()}}catch(e){msg.textContent=e.message||String(e)}}"
    "async function pkAdd(pc,msg){try{const r=await pkPost('/api/passkey/register/options',{passcode:pc});"
    "if(!r.ok)throw new Error(await r.text());const o=await r.json();o.challenge=pkB(o.challenge);o.user.id=pkB(o.user.id);"
    "o.excludeCredentials=o.excludeCredentials.map(x=>({...x,id:pkB(x.id)}));"
    "const c=await navigator.credentials.create({publicKey:o});"
    "const v=await pkPost('/api/passkey/register',{clientDataJSON:pkS(c.response.clientDataJSON),"
    "attestationObject:pkS(c.response.attestationObject)});"
    "if(v.ok){location.reload()}else{msg.textContent=await v.text()}}catch(e){msg.textContent=e.message||String(e)}}"
)


def login_page(signed_in: bool, required: bool, pk_host: str = "", https: bool = False) -> bytes:
    """pk_host: the passkey host name this request came in on (if any); https: whether it came over HTTPS."""
    if not required:
        body = ("<h1>Sign in</h1><div class='empty'>No reviewer passcode is set, so approvals only check the device's "
                "address. Set one on the server: <code>python3 serve.py set-passcode</code> (in the container: "
                "<code>docker exec -it hiroba python3 /app/serve.py set-passcode</code>).</div>")
    elif signed_in:
        body = "<h1>Sign in</h1><div class='empty'>This browser is signed in. <a href='/'>Back to Today</a></div>"
    else:
        pk = ""
        if pk_host and https and passkeys(pk_host):
            pk = ("<button id='pkb' style='margin:14px 0 4px'>Sign in with a passkey</button>"
                  "<div class='meta'>Or use the passcode:</div>")
        elif HOST_NAMES and any(passkeys(h) for h in HOST_NAMES):
            pk = "".join(f"<div class='meta'>Passkeys work at <a href='https://{esc(h)}/login'>https://{esc(h)}</a>.</div>"
                         for h in sorted(HOST_NAMES) if passkeys(h))
        body = (
            "<h1>Sign in</h1><div class='meta'>Approvals need the reviewer's passcode, once per browser.</div>" + pk +
            "<form id='lf' style='display:flex;gap:8px;margin:14px 0;max-width:420px'>"
            "<input id='pc' type='password' autocomplete='current-password' placeholder='Passcode' "
            "style='flex:1;font:inherit;padding:8px 10px;border:1px solid var(--line);border-radius:8px'>"
            "<button>Sign in</button></form><div id='lm' class='meta'></div>"
            f"<script>{PK_JS}const lm=document.getElementById('lm'),pkb=document.getElementById('pkb');"
            "if(pkb)pkb.onclick=()=>pkLogin(lm);else document.getElementById('pc').focus();"
            "document.getElementById('lf').onsubmit=async e=>{e.preventDefault();"
            "const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},"
            "body:JSON.stringify({passcode:document.getElementById('pc').value})});"
            "if(r.ok){location.href='/'}else{lm.textContent=await r.text();"
            "document.getElementById('pc').value=''}}</script>"
        )
    return page("Sign in", body, active="", banner=False)


def cli_set_passcode() -> None:
    import getpass
    if sys.stdin.isatty():
        a, b = getpass.getpass("New reviewer passcode: "), getpass.getpass("Again: ")
    else:  # piped: two lines
        a, b = (sys.stdin.readline().rstrip("\n"), sys.stdin.readline().rstrip("\n"))
    if a != b:
        sys.exit("The two entries differ; nothing changed.")
    if len(a) < PASSCODE_MIN:
        sys.exit(f"Use at least {PASSCODE_MIN} characters (a few words works well); nothing changed.")
    set_passcode(a)
    print(f"Reviewer passcode set in {REVIEWER}. Every browser must sign in again at /login.")


# ---------- self-update: Settings asks, an updater on the host does the work ----------
# The hub never touches Docker (that would make any hub bug root on the host). It writes
# <root>/.review/update/request.json; updater/updater.py, started on the host by a systemd path
# unit, fetches main, runs the tests in a throwaway container, switches the hub, checks it answers,
# rolls back if not, and writes status.json for this page. The updater only ever deploys the tip of
# main it fetched itself, so a request can't name arbitrary code.

UPDATE_DIR = REVIEW / "update"
UPDATE_ACTIONS = ("check", "apply", "rollback")


UPDATE_BUSY_STATES = ("queued", "checking", "testing", "switching", "health", "rolling-back")
# A busy status older than this means the updater was killed mid-run and won't finish: don't wedge the
# buttons at "testing"/"switching" forever. Longer than the health wait, so a real run isn't cut off.
UPDATE_BUSY_TTL = 3600


def update_status() -> dict:
    try:
        d = json.loads((UPDATE_DIR / "status.json").read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def update_busy(st: dict) -> bool:
    """Whether an update is actively running. A busy state whose status hasn't been touched within the
    TTL is treated as stale (a killed updater left it behind), so the buttons unwedge. A busy status
    with no timestamp to age it by is treated as live (the updater stamps one on every step)."""
    if st.get("state") not in UPDATE_BUSY_STATES:
        return False
    updated = st.get("updated")
    return not updated or time.time() - updated < UPDATE_BUSY_TTL


def update_request(action: str, sha_: str = "", by: str = "") -> dict:
    if action not in UPDATE_ACTIONS:
        raise ValueError("unknown update action")
    req = {"id": secrets.token_hex(4), "action": action, "sha": sha_[:40], "ts": int(time.time()), "by": by[:80]}
    UPDATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = UPDATE_DIR / f".request.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(req))
    os.replace(tmp, UPDATE_DIR / "request.json")
    return req


def reauth(body: dict, host: str, ip: str) -> tuple:
    """The passcode again, or a fresh passkey assertion, for actions that run new code."""
    if not reviewer_required():
        return "unset", "Set a reviewer passcode first: updates need it."
    if isinstance(body.get("assertion"), dict):
        if not passkey_host(host):
            return "wrong", "Passkeys work only on the inbox's HTTPS name."
        st, extra = passkey_assert(host, body["assertion"], ip)
        return st, extra if st != "ok" else ""
    with _rev_lock:
        st, wait = _check_passcode(_rev_load(), str(body.get("passcode") or ""), ip)
    return ("wait", wait) if st == "wait" else (st, "Wrong passcode." if st == "wrong" else "")


_UPDATE_VER_RE = re.compile(r"hiroba\s+(\d+\.\d+\.\d+)\b")


def _ver_of(subject: str) -> str:
    """The plugin version in a commit subject like "hiroba 0.11.1: ...", or "" when none parses."""
    m = _UPDATE_VER_RE.search(str(subject or ""))
    return m.group(1) if m else ""


def _ver_badge(obj: dict) -> str:
    """vX.Y.Z big and bold with the short sha muted beside it, or the short sha alone when no version
    parses from the subject. obj is a status.json running/latest/previous dict."""
    sha7 = esc((obj.get("sha") or "")[:7])
    ver = _ver_of(obj.get("subject") or "")
    return f"<b class='uv'>v{esc(ver)}</b> <span class='us'>({sha7})</span>" if ver else f"<span class='us'>{sha7}</span>"


def _ver_label(obj: dict) -> str:
    """Plain (no-markup) "vX.Y.Z" or short sha, for button text and overlay titles."""
    ver = _ver_of(obj.get("subject") or "")
    return f"v{ver}" if ver else (obj.get("sha") or "")[:7]


def update_write_queued(label: str) -> None:
    """Mark the update busy the instant a request is written, before the host updater wakes: this makes
    update_busy() true at once (so a second tab can't double-submit) and gives the poller something to
    show. A full-dict atomic write that preserves running/latest/previous; the host updater overwrites
    "queued" within seconds. Any failure here is logged and swallowed so it never breaks the 202."""
    try:
        st = update_status()
        st.update(state="queued", message=f"update requested by {label}"[:200], updated=int(time.time()))
        UPDATE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = UPDATE_DIR / f".status.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(st))
        os.replace(tmp, UPDATE_DIR / "status.json")
    except Exception as e:
        print(f"update: couldn't write queued status: {e}", flush=True)


def update_html() -> str:
    """Settings → Hub version."""
    st = update_status()
    if not st:
        return ("<h2 id='sec-update'>Hub version</h2><div class='card'><div class='row2 none'><div class='t'><b>Self-update isn't set up here</b>"
                "<span>Install the updater on the server (ADMIN.md, \"Self-update\") to update the hub from this page.</span>"
                "</div></div></div>")
    run, lat, prev = st.get("running") or {}, st.get("latest") or {}, st.get("previous") or {}
    busy = update_busy(st)
    rows = (f"<div class='row2'><div class='t'><div class='uhead'>Running {_ver_badge(run)}</div>"
            f"<span>{esc(run.get('subject') or '')}</span></div></div>")
    newer = bool(lat.get("sha")) and lat.get("sha") != run.get("sha")
    if lat:
        cs = ""
        for c in (lat.get("commits") or [])[:15]:
            csha = esc((c.get("sha") or "")[:7])
            cver = _ver_of(c.get("subject") or "")
            head = f"<b>v{esc(cver)}</b> <span class='us'>({csha})</span>" if cver else f"<span class='us'>({csha})</span>"
            cs += f"<div class='uc'>{head} — {esc(c.get('subject') or '')}</div>"
        rel = st.get("track") == "releases"
        if newer:
            head = ("Newer release: " if rel else "Newer on main: ") + _ver_badge(lat)
        elif lat.get("ahead"):
            head = f"Ahead of the latest release ({esc(lat.get('tag') or '')})"
        elif rel and not lat.get("tag"):
            head = "No release tagged yet"
        else:
            head = "Up to date with the latest release" if rel else "Up to date with main"
        rows += (f"<div class='row2'><div class='t'><div class='uhead'>{head}</div>"
                 f"<span>checked {esc(ago(lat.get('checked') or 0))}"
                 + ("" if lat.get("fast_forward", True) else " · <b style='color:var(--no)'>not a fast-forward of what runs: deploy by hand</b>")
                 + "</span>" + (f"<div class='ucommits'>{cs}</div>" if newer and cs else "") + "</div></div>")
    # Last outcome, at rest. While an update runs, the live progress view below shows this instead.
    if st.get("state") and not busy:
        color = "var(--no)" if st["state"] in ("failed", "rolled-back") else "var(--muted)"
        rows += (f"<div class='row2'><div class='t'><b style='color:{color}'>{esc(st['state'])}</b><span>{esc(st.get('message') or '')} · "
                 f"{esc(ago(st.get('updated') or 0))}</span>"
                 + (f"<details><summary class='meta'>Log</summary><pre>{esc(chr(10).join((st.get('log') or [])[-40:]))}</pre></details>" if st.get("log") else "")
                 + "</div></div>")
    pk = bool(getattr(_req, "pk_host", "")) and bool(passkeys(_req.pk_host))
    # Action row: "Check" needs no auth (plain inline button); apply/rollback open the confirm overlay.
    # The update itself leads when there is one; checking again is the fallback.
    btns = ""
    if newer and lat.get("fast_forward", True):
        lbl = esc(_ver_label(lat))
        btns += f"<button class='sm pri' onclick=\"updShow('apply','{esc(lat['sha'])}','Update to {lbl}')\">Update to {lbl}</button>"
    btns += "<button class='sm' onclick=\"updAct('check')\">Check for updates</button>"
    if prev.get("sha"):
        lbl = esc(_ver_label(prev))
        btns += f"<button class='sm' onclick=\"updShow('rollback','','Roll back to {lbl}')\">Roll back to {lbl}</button>"
    acts_hidden = " style='display:none'" if busy else ""
    rows += (f"<div class='row2' id='upacts'{acts_hidden}><div class='t'>"
             f"<div class='inl' style='margin-top:0'>{btns}</div>"
             f"<span class='hint'>Updating or rolling back asks for the passcode{' or a passkey' if pk else ''} again.</span>"
             "<div id='upm' class='meta'></div></div></div>")
    # Live progress, seeded server-side so a reload mid-update (or a second tab) shows real state at once.
    seed = esc(st.get("state") or "") + ((" — " + esc(st.get("message"))) if st.get("message") else "")
    rows += (f"<div class='row2 uprog{' open' if busy else ''}' id='upprog'><div class='t' style='width:100%'>"
             "<div class='uprog-track'><div class='uprog-bar' id='upbar'></div></div>"
             f"<b id='upstate'>{seed}</b>"
             f"<pre class='ulog' id='uplog'>{esc(chr(10).join((st.get('log') or [])[-12:]))}</pre>"
             "<div id='updone' class='meta'></div></div></div>")
    pk_opt = "<label class='meta'><input type='checkbox' id='uppk'> use my passkey</label>" if pk else ""
    overlay = ("<div class='ovl' id='upov'><div class='ovl-box'>"
               "<h3 id='uptitle'>Confirm</h3>"
               f"<div class='meta'>Enter the reviewer passcode{' or tick your passkey' if pk else ''} to continue.</div>"
               "<input id='upp' type='password' autocomplete='current-password' placeholder='Passcode'>"
               f"{pk_opt}<div id='upovm' class='meta'></div>"
               "<div class='ovl-row'><button class='sm' onclick='updHide()'>Cancel</button>"
               "<button class='sm ok' onclick='updConfirm()'>Confirm</button></div></div></div>")
    js = "<script>" + PK_JS + _UPDATE_JS + ("upT0=Date.now();upPoll();" if busy else "") + "</script>"
    return f"<h2 id='sec-update'>Hub version</h2><div class='card{' attn' if newer else ''}'>{rows}{overlay}</div>{js}"


_UPDATE_JS = r"""
let upAction='',upSha='',upT0=0;
function updShow(a,sha,title){upAction=a;upSha=sha||'';document.getElementById('uptitle').textContent=title||'Confirm';document.getElementById('upovm').textContent='';var i=document.getElementById('upp');i.value='';document.getElementById('upov').classList.add('open');setTimeout(function(){i.focus();},30);}
function updHide(){document.getElementById('upov').classList.remove('open');}
async function updConfirm(){var m=document.getElementById('upovm');var b={action:upAction,sha:upSha};try{var k=document.getElementById('uppk');if(k&&k.checked){var r=await pkPost('/api/passkey/login/options');if(!r.ok)throw new Error(await r.text());var o=await r.json();o.challenge=pkB(o.challenge);var c=await navigator.credentials.get({publicKey:o});var q=c.response;b.assertion={id:c.id,clientDataJSON:pkS(q.clientDataJSON),authenticatorData:pkS(q.authenticatorData),signature:pkS(q.signature)};}else{b.passcode=document.getElementById('upp').value;}var r2=await pkPost('/api/update/'+upAction,b);if(r2.ok){updHide();upStart('starting…');}else{m.textContent=await r2.text();}}catch(e){m.textContent=e.message||String(e);}}
async function updAct(a){var m=document.getElementById('upm');try{var r=await pkPost('/api/update/'+a,{action:a});if(r.ok){upStart('checking…');}else{m.textContent=await r.text();}}catch(e){m.textContent=e.message||String(e);}}
var UPPCT={queued:10,checking:25,testing:45,switching:70,health:88,'rolling-back':50,done:100,idle:100};
function upSet(st){var bar=document.getElementById('upbar'),lab=document.getElementById('upstate'),lg=document.getElementById('uplog');var s=(st&&st.state)||'';var bad=(s==='failed'||s==='rolled-back');var p=UPPCT[s];if(p==null)p=bad?100:5;bar.style.width=p+'%';bar.className='uprog-bar'+(bad?' bad':'');lab.textContent=s+((st&&st.message)?' — '+st.message:'');var log=((st&&st.log)||[]).slice(-12).join('\n');if(log){lg.textContent=log;lg.scrollTop=lg.scrollHeight;}}
function upStart(label){var acts=document.getElementById('upacts');if(acts)acts.style.display='none';document.getElementById('upprog').classList.add('open');upSet({state:'starting',message:label||'starting…'});upT0=Date.now();upPoll();}
function upFinal(st,bad){var d=document.getElementById('updone');d.textContent='';if(bad){var s=document.createElement('span');s.style.color='var(--no)';s.textContent=(st&&st.message)||'Update failed.';d.appendChild(s);d.appendChild(document.createTextNode(' '));}var b=document.createElement('button');b.className='sm';b.textContent='Reload';b.onclick=function(){location.reload();};d.appendChild(b);}
async function upPoll(){try{var r=await fetch('/api/update',{headers:{'Accept':'application/json'}});if(r.ok){var st=await r.json();upSet(st);var s=st.state||'';if(s==='done'||s==='idle'){setTimeout(function(){location.reload();},1500);return;}if(s==='failed'||s==='rolled-back'){upFinal(st,true);return;}}}catch(e){}if(Date.now()-upT0<90000){setTimeout(upPoll,1500);}else{upFinal(null,false);}}
"""


# ---------- notifications: tell the reviewer's phone a card is waiting ----------
# Web Push (webpush.py): a browser that signed in turns it on in Settings -> Notifications, which
# registers /sw.js and hands the hub a push subscription. A watcher notices new cards and sends one
# encrypted message per batch; the push service sees only ciphertext. Needs `cryptography` and a
# secure origin (the HTTPS name, or localhost): what passkeys need too.

PUSH = REVIEW / "push.json"  # {"subs": [{id, endpoint, p256dh, auth, label, ts, sent, fails}], "seen": [rel, ...]}
VAPID = REVIEW / "vapid.json"  # the hub's own push key pair, made on first use, mode 600
PUSH_HOSTS = tuple(_set(_setting("push_hosts", [])))  # push services beyond webpush.PUSH_HOSTS
PUSH_SUBJECT = _setting("push_subject", "https://github.com/Iito/Hiroba")  # who to contact about our pushes
PUSH_EVERY = 5.0
PUSH_SKIP = ("backlog/",)  # task notes, not something waiting on the reviewer
_push_lock = threading.Lock()


def _json_load(path: Path, default):
    try:
        d = json.loads(path.read_text())
        return d if isinstance(d, type(default)) else default
    except (OSError, ValueError):
        return default


def _json_save_private(path: Path, d) -> None:
    REVIEW.mkdir(exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(d, indent=1))
    os.replace(tmp, path)


def push_keys() -> dict:
    with _push_lock:
        k = _json_load(VAPID, {})
        if not (k.get("private") and k.get("public")):
            k = webpush.new_keys()
            _json_save_private(VAPID, k)
        return k


def push_subs() -> list:
    return _json_load(PUSH, {}).get("subs", [])


def push_subscribe(sub: dict, label: str) -> dict:
    clean = webpush.check_subscription(sub, PUSH_HOSTS)
    with _push_lock:
        d = _json_load(PUSH, {})
        subs = [x for x in d.get("subs", []) if x.get("endpoint") != clean["endpoint"]][-19:]  # at most 20 devices
        rec = {"id": secrets.token_hex(4), **clean, "label": label[:80], "ts": int(time.time()), "sent": 0, "fails": 0}
        d["subs"] = subs + [rec]
        if "seen" not in d:  # the first device: what's waiting now isn't news
            d["seen"] = sorted(_card_paths())
        _json_save_private(PUSH, d)
        return rec


def push_remove(sub_id: str) -> bool:
    with _push_lock:
        d = _json_load(PUSH, {})
        keep = [x for x in d.get("subs", []) if x.get("id") != sub_id]
        if len(keep) == len(d.get("subs", [])):
            return False
        d["subs"] = keep
        _json_save_private(PUSH, d)
        return True


def push_send(message: dict, only: str = "") -> dict:
    """Send to every subscribed device (or one): {"sent": n, "gone": n, "failed": n}. A device the push
    service says is gone (404/410) is dropped; one that fails 10 times in a row too."""
    keys, out = push_keys(), {"sent": 0, "gone": 0, "failed": 0}
    results = {}
    for sub in push_subs():
        if only and sub.get("id") != only:
            continue
        try:
            results[sub["id"]] = webpush.send(sub, message, keys, PUSH_SUBJECT, extra_hosts=PUSH_HOSTS)
        except (webpush.PushError, KeyError, ValueError) as e:
            print(f"push: not sent to {sub.get('label')}: {e}", flush=True)
            results[sub.get("id")] = -1
    with _push_lock:
        d = _json_load(PUSH, {})
        keep = []
        for sub in d.get("subs", []):
            code = results.get(sub.get("id"))
            if code is None:
                keep.append(sub)
            elif 200 <= code < 300:
                sub.update(sent=int(time.time()), fails=0)
                out["sent"] += 1
                keep.append(sub)
            elif code in (404, 410):
                out["gone"] += 1
                print(f"push: {sub.get('label')} unsubscribed (push service said {code}); dropped", flush=True)
            else:
                sub["fails"] = sub.get("fails", 0) + 1
                out["failed"] += 1
                print(f"push: {sub.get('label')} failed ({code or 'unreachable'})", flush=True)
                if sub["fails"] < 10:
                    keep.append(sub)
        d["subs"] = keep
        _json_save_private(PUSH, d)
    return out


def _card_paths() -> set:
    return {f.relative_to(ROOT).as_posix() for f in ROOT.rglob("*.md")
            if visible(f) and not f.relative_to(ROOT).as_posix().startswith(PUSH_SKIP)}


def card_notice(new: list) -> dict:
    """What the notification says: the card's title for one, a count and the first few for several."""
    names = [Path(r).stem for r in sorted(new)]
    if len(new) == 1:
        plat = Path(new[0]).parts[0] if len(Path(new[0]).parts) > 1 else ""
        label = "Decision" if plat == "decisions" else (load_settings()["platforms"].get(plat, {}).get("label") or plat or "Draft")
        return {"title": f"Hiroba · {label}", "body": names[0][:180], "url": "/" + urllib.parse.quote(new[0]), "tag": "hiroba-card"}
    return {"title": f"Hiroba · {len(new)} new cards", "body": ", ".join(names[:4])[:180] + ("…" if len(names) > 4 else ""),
            "url": "/", "tag": "hiroba-card"}


def push_watch_once() -> list:
    """One pass of the watcher: the new cards it announced (and now counts as seen)."""
    if not push_subs():
        return []
    now = _card_paths()
    with _push_lock:
        d = _json_load(PUSH, {})
        seen = set(d.get("seen", []))
        new = sorted(now - seen)
        d["seen"] = sorted(now)  # deleted cards drop out, so the list never grows past what exists
        _json_save_private(PUSH, d)
    if new:
        push_send(card_notice(new))
    return new


def push_watcher() -> None:
    while not STOPPING.is_set():
        try:
            push_watch_once()
        except Exception as e:  # a full disk or an odd file must not stop the watcher
            print(f"push watcher: {type(e).__name__}: {e}", flush=True)
        STOPPING.wait(PUSH_EVERY)


# ---------- reference store: facts agents look up before asking ----------
# On by default: the hub keeps a typed, searchable reference (ref.py) in one SQLite file,
# <root>/.review/reference.sqlite3, stdlib only. "database_url" in the config (or HIROBA_DATABASE_URL)
# picks Postgres instead (a postgres:// url, needs psycopg: the container has it), another SQLite file
# ("sqlite:/path"), or "off". Agents write facts; rules and decisions come only from the user: a
# decision when they accept a card, a rule when they accept a proposal card or save one on the
# Reference page. Off, every /api/ref route answers 503 and the rest of the hub runs as before.

DATABASE_URL = _setting("database_url", "sqlite")
_ref = {"store": None, "err": "", "tried": 0.0}
_ref_lock = threading.Lock()
REF_PROPOSALS = REVIEW / "ref_proposals.json"
REL_RE = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
REF_ASYNC = True  # tests switch it off to see the write before the click returns


def ref_on() -> bool:
    return bool(DATABASE_URL) and DATABASE_URL != "off"


def ref_store():
    """The store, opened on first use and retried every 30 s while it fails, so the hub serves
    everything else even when Postgres is down or still starting."""
    if not ref_on():
        return None
    with _ref_lock:
        if _ref["store"] is None and time.time() - _ref["tried"] > 30:
            _ref["tried"] = time.time()
            try:
                import ref as refmod
                _ref["store"], _ref["err"] = refmod.open_store(DATABASE_URL, ROOT), ""
            except Exception as e:  # missing driver, refused connection, bad url: all mean "not now"
                _ref["err"] = f"{type(e).__name__}: {e}"[:300]
                print(f"reference store unavailable: {_ref['err']}", flush=True)
        return _ref["store"]


def ref_parse(raw: str) -> tuple:
    """"kind/id" -> (kind, normalized id), or ("", "") when it can't be one."""
    import ref as refmod
    kind, _, id_ = str(raw or "").strip().partition("/")
    id_ = agent_name(id_)
    return (kind, id_) if kind in refmod.KINDS and id_ else ("", "")


def _load_props() -> dict:
    try:
        return json.loads(REF_PROPOSALS.read_text())
    except (OSError, ValueError):
        return {}


def _save_props(p: dict) -> None:
    REVIEW.mkdir(exist_ok=True)
    tmp = REF_PROPOSALS.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(p, indent=1, ensure_ascii=False))
    os.replace(tmp, REF_PROPOSALS)


def ref_propose(who: str, ip: str, kind: str, id_: str, title: str, body: str, frm: str = "") -> str:
    """An agent's proposed rule or decision, as a go card. The exact entry is kept server-side with
    the card's sha: accepting that card, unchanged, is what writes it."""
    rel = f"decisions/GO - {kind} {id_}.md"
    what = "a rule every session follows" if kind == "rule" else "a decision"
    src = f" It comes from `{frm}`." if frm else ""
    text = (f"Destination: reference store, {kind}/{id_}\n\n"
            f"**Go = the hub saves `{kind}/{id_}` below as {what}.** Nothing else happens.\n\n"
            f"## Decision\n\n{who} proposes this {kind}.{src} Save keeps it as written, Drop discards the proposal. "
            "If you want other wording, edit it on the Reference page instead: editing this card cancels the proposal.\n\n"
            f"### {title}\n\n{body}\n\n## Context\n\nProposed by {who} from {ip} at {datetime.now().strftime('%Y-%m-%d %H:%M')}.\n")
    data = text.encode()
    target = ROOT / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    with LOCK:
        props = _load_props()
        props[rel] = {"kind": kind, "id": id_, "title": title, "body": body, "from": frm, "as": who,
                      "sha": sha(data), "ts": int(time.time()), "status": "pending"}
        _save_props(props)
    return rel


def is_proposal(rel: str) -> bool:
    """A card the hub wrote for an agent's rule or decision proposal, still waiting."""
    return _load_props().get(rel, {}).get("status") == "pending"


# Cards that only report something ("[done] ...", "FYI - ..."), as opposed to asking for a choice.
RECORD_CARD = re.compile(r"^\s*(?:\[(?:done|fyi)\]|(?:done|fyi)\b)", re.I)


def ref_on_click(rel: str, action: str, note: str, data: bytes) -> None:
    """After the user accepts a card in decisions/: write the proposal it carries, or record the
    card itself as a decision. Runs off the request thread; a failure is logged, never raised."""
    if action not in ("accepted", "chose") or not rel.startswith("decisions/"):
        return
    st = ref_store()
    if st is None:
        return
    import ref as refmod
    card_sha = sha(data)
    try:
        with LOCK:
            props = _load_props()
            p = props.get(rel)
        if p:
            if p["sha"] != card_sha:
                p["status"] = "stale: the card changed after it was proposed"
            else:
                st.put(p["kind"], p["id"], p["title"], p["body"], {},
                       source={"by": "user", "via": "card", "card": rel, "sha": card_sha, "proposed_by": p["as"]}, force=True)
                if p.get("from"):
                    try:
                        st.link(f"{p['kind']}/{p['id']}", "derived-from", p["from"], {"by": "user", "card": rel})
                    except refmod.RefError:
                        pass
                p["status"] = "applied"
            with LOCK:
                props = _load_props()
                props[rel] = p
                _save_props(props)
            return
        text = data.decode("utf-8", errors="replace")
        stem = Path(rel).stem
        if RECORD_CARD.match(stem) or resolved_line(text):
            return  # a heads-up or a done record: acknowledging it decides nothing
        title = re.sub(r"^(?:\[(?:go|decision)\]\s*|GO\s*-\s*)", "", stem, flags=re.I).strip() or stem
        dest = next((l.split(":", 1)[1].strip() for l in text.splitlines()[:5] if l.lower().startswith("destination:")), "")
        picked = f"Picked: {note}" if action == "chose" else "Accepted" + (f": {note}" if note else "")
        body = f"{picked} ({datetime.now().strftime('%Y-%m-%d %H:%M')}).\n\n{text}"[:refmod.MAX_BODY]
        # agent_name() drops a non-ASCII (e.g. Japanese) title to "", so fall back to the card's sha,
        # and never force-overwrite a different card already parked at this id: append the sha instead.
        cid = agent_name(title) or ("decision-" + card_sha[:8])
        existing = st.get("decision", cid)
        if existing and (existing.get("fields") or {}).get("card") not in (rel, None):
            cid = f"{cid}-{card_sha[:8]}"
        st.put("decision", cid, title[:refmod.MAX_TITLE], body,
               {"card": rel, "sha": card_sha, "action": action, "picks": note[:500], "destination": dest[:300]},
               source={"by": "user", "via": "card", "card": rel, "sha": card_sha}, force=True)
    except Exception as e:
        print(f"reference store: couldn't record {rel}: {e}", flush=True)


def ref_index_text(limit: int = 15) -> str:
    """The compact index the session-start hook shows: what exists, so agents look before asking."""
    st = ref_store()
    if st is None:
        return ""
    ix = st.index()
    if not ix["counts"]:
        return "The reference store is empty so far."
    counts = ", ".join(f"{n} {k}{'s' if n != 1 else ''}" for k, n in sorted(ix["counts"].items()))
    # Ids only: this text lands in every session's context, and titles are free text any key holder
    # can write. An id is lowercase-with-dashes, too narrow to carry instructions; ref get shows the rest.
    recent = ", ".join(e["ref"] for e in ix["entries"][:limit])
    return f"Reference store: {counts}. Recently updated: {recent}."


# ---------- draft parsing ----------

SECTION = re.compile(r"^## (.+)$", re.M)
# "Slack (mrkdwn)", "GitHub (GFM)", "WhatsApp (text)": a section holding the exact text to send.
PLATFORM_TITLE = re.compile(r"^[\w .-]+\s+\([\w .-]+\)$")


def parse(text: str) -> dict:
    """Split a draft into header, the markdown draft and the platform-format copy.

    Layout written by the agent: header lines (Destination: ...), "## Draft (markdown)",
    then "## Slack (mrkdwn)" / "## GitHub (GFM)" / ... whose body may be one ``` fence.
    """
    heads = list(SECTION.finditer(text))
    header = text[: heads[0].start()] if heads else text
    sections = []
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        sections.append({"title": m.group(1).strip(), "start": m.start(), "body_start": m.end(), "end": end})
    draft = next((s for s in sections if s["title"].lower().startswith("draft")), None)
    plat = next((s for s in sections if draft and s["start"] > draft["start"]), None)
    # No Draft section: the first "## <Platform> (<format>)" section is still the text that gets sent.
    if not draft:
        plat = next((s for s in sections if PLATFORM_TITLE.match(s["title"])), None)
    urls = re.findall(r"https?://[^\s)>\]]+", header)
    dest_line = next((l for l in header.splitlines() if l.lower().startswith("destination:")), "")
    info = {
        "header": header.strip(),
        "dest_url": urls[0] if urls else "",
        "dest_line": dest_line.split(":", 1)[1].strip() if dest_line else (header.strip().splitlines()[0] if header.strip() and urls and header.strip().splitlines()[0].startswith("http") else ""),
        "dest_label": re.sub(r"https?://\S+", "", dest_line.split(":", 1)[1]).strip(" ,") if dest_line else "",
        "structured": bool(draft and plat),
        "platform_only": bool(plat and not draft),
        "draft": "",
        "platform_title": "",
        "platform": "",
        "fenced": False,
        "mirror": False,
    }
    if draft:
        dbody = text[draft["body_start"] : draft["end"]].strip("\n")
        dfence = FENCE.fullmatch(dbody.strip())
        info["draft_fenced"] = dfence.group(1) if dfence else ""
        info["draft"] = dfence.group(2) if dfence else dbody
    if plat:
        body = text[plat["body_start"] : plat["end"]].strip("\n")
        fence = FENCE.fullmatch(body.strip())
        info["platform_title"] = plat["title"]
        info["fenced"] = fence.group(1) if fence else ""
        info["platform"] = fence.group(2) if fence else body.strip()
        info["mirror"] = info["platform"].strip().lower().startswith("same text as above")
    return info


# A fenced section body: ``` or ~~~ (optionally with a language), closed by the same marker.
FENCE = re.compile(r"(```|~~~)[a-z]*\n(.*?)\n\1", re.S)


def rebuild(text: str, draft: str, platform: str) -> str:
    """Write edited draft/platform bodies back into the file, keeping everything else."""
    heads = list(SECTION.finditer(text))
    info = parse(text)
    if not info["structured"]:
        raise ValueError("not a structured draft")
    out, last = [], 0
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        title = m.group(1).strip()
        out.append(text[last : m.end()])
        if title.lower().startswith("draft"):
            body = draft.strip("\n")
            f = FENCE.fullmatch(body)
            body = f.group(2) if f else body
            if info.get("draft_fenced"):
                body = info["draft_fenced"] + "\n" + body + "\n" + info["draft_fenced"]
            out.append("\n\n" + body + "\n\n")
        elif title == info["platform_title"]:
            body = platform.strip("\n")
            if info["mirror"]:
                body = text[m.end() : end].strip("\n")
            elif info["fenced"]:
                body = info["fenced"] + "\n" + body + "\n" + info["fenced"]
            out.append("\n\n" + body + "\n" + ("\n" if i + 1 < len(heads) else ""))
        else:
            out.append(text[m.end() : end])
        last = end
    return "".join(out)


def mention_map(draft: str, platform: str) -> dict:
    # Pair "@Name" in the markdown draft with "<@U...>" in the Slack copy, in order of appearance.
    names = re.findall(r"(?<![\w<])@([A-Za-z][\w.-]*)", draft)
    ids = re.findall(r"<@(U[A-Z0-9]+)(?:\|[^>]*)?>", platform)
    return {n: i for n, i in zip(names, ids)}


OPTION = re.compile(r"^\s*[-*] \*\*\(([a-z])\)\s*([^*]+?)\.?\*\*", re.M)
RECO = re.compile(r"\*\*Recommendation:\s*([^*]+)\*\*")
QUESTION = re.compile(r"^\s*(?:#{2,4}\s*|\*\*)(\d+)\.\s*([^*\n]+?)\.?(?:\*\*.*)?$")
COMBINE = re.compile(r"\b(choose any|pick any|select any|any that apply|combinable)\b", re.I)


def parse_decision(text: str) -> dict:
    """Options are bullets like `- **(a) Title.** ...`; the recommendation line names letters.

    A card can hold several questions, each opened by `**1. Title.**` or `### 1. Title`, with its
    own options and recommendation. Option ids are then "1a", "2b"... so answers stay per question.
    """
    groups, cur = [], {"q": "", "title": "", "options": [], "recommended": [], "rec_text": ""}
    for line in text.splitlines():
        q = QUESTION.match(line)
        if q and not OPTION.match(line):
            if cur["options"] or cur["q"]:
                groups.append(cur)
            cur = {"q": q.group(1), "title": q.group(2).strip(), "options": [], "recommended": [], "rec_text": ""}
            continue
        o = OPTION.match(line)
        if o:
            cur["options"].append((o.group(1), o.group(2).strip().rstrip(".")))
            continue
        r = RECO.search(line)
        if r and not cur["rec_text"]:
            cur["rec_text"] = r.group(1).strip().rstrip(".")
            head = re.split(r",|\b(?:changed|then|from|was|instead|rather|not|so|but|unless|after|before)\b", r.group(1), 1)[0]
            cur["recommended"] = re.findall(r"\(([a-z])\)", head)
    groups.append(cur)
    groups = [g for g in groups if g["options"]]
    multi = len(groups) > 1
    first_opt = OPTION.search(text)
    lead = text[: first_opt.start()] if first_opt else text
    for g in groups:
        letters = {l for l, _ in g["options"]}
        g["recommended"] = [l for l in g["recommended"] if l in letters]
        pre = g["q"] if multi else ""
        g["ids"] = [(pre + l, l, t) for l, t in g["options"]]
        g["rec_ids"] = [pre + l for l in g["recommended"]]
        # Options are mutually exclusive (pick one) unless the question says so, or the
        # recommendation itself names more than one option (e.g. "(c), with (d)").
        scope = g["title"] if multi else lead
        g["combinable"] = bool(COMBINE.search(scope or ""))
    return {
        "groups": groups,
        "multi": multi,
        "options": [(i, t) for g in groups for i, _, t in g["ids"]],
        "recommended": [i for g in groups for i in g["rec_ids"]],
        "rec_text": " / ".join(g["rec_text"] for g in groups if g["rec_text"]),
    }


def fmt_choice(ids: list, multi: bool) -> str:
    """Single question: "a+c". Several: "1:a 2:b+c"."""
    if not multi:
        return "+".join(sorted(ids))
    per = {}
    for i in ids:
        per.setdefault(re.match(r"\d+", i).group(0), []).append(i.lstrip("0123456789"))
    return " ".join(f"{q}:{'+'.join(sorted(v))}" for q, v in sorted(per.items(), key=lambda kv: int(kv[0])))


def drafts() -> list:
    state = load_state()
    items = []
    for f in ROOT.rglob("*.md"):
        if not visible(f):
            continue
        rel = f.relative_to(ROOT).as_posix()
        data = f.read_bytes()
        snapshot(rel, data)
        info = parse(data.decode("utf-8", errors="replace"))
        items.append(
            {
                "rel": rel,
                "name": f.stem,
                "platform": f.relative_to(ROOT).parts[0] if len(f.relative_to(ROOT).parts) > 1 else "",
                "mtime": f.stat().st_mtime,
                "status": status_of(state, rel, data),
                "revised": bool(state.get(rel)) and state[rel].get("sha") != sha(data),
                "dest": info["dest_line"] or info["dest_label"] or info["dest_url"],
                "preview": re.sub(r"\s+", " ", info["draft"] or info["header"])[:220],
            }
        )
    items.sort(key=lambda d: -d["mtime"])
    return items


# ---------- rendering ----------

CSS = r"""
:root{--bg:#f6f7f9;--card:#fff;--fg:#1f2328;--muted:#656d76;--line:#e1e4e8;--code:#f3f4f6;--link:#0969da;
--ok:#1a7f37;--okbg:#dafbe1;--no:#cf222e;--nobg:#ffebe9;--warn:#9a6700;--warnbg:#fff8c5;--acc:#0969da;--shadow:0 1px 2px rgba(0,0,0,.06),0 1px 8px rgba(0,0,0,.04)}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--fg:#e6edf3;--muted:#8d96a0;--line:#30363d;--code:#1f242c;--link:#4493f8;
--ok:#3fb950;--okbg:#12261e;--no:#f85149;--nobg:#2d1214;--warn:#d29922;--warnbg:#2b2111;--acc:#4493f8;--shadow:none}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{background:var(--bg);color:var(--fg);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;margin:0}
a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}
code,pre,textarea{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
code{background:var(--code);border-radius:5px;padding:1px 5px}
pre{background:var(--code);border-radius:8px;padding:12px;overflow-x:auto;white-space:pre-wrap;word-break:break-word}pre code{padding:0;background:none}
blockquote{border-left:3px solid var(--line);color:var(--muted);margin:0;padding:0 12px}
/* GitHub's look for what githubize() adds (static/preview.js): alerts, suggested changes, footnotes, mentions */
blockquote.gh-alert{color:var(--fg);border-left:4px solid var(--c)}
.gh-alert-t{font-weight:600;color:var(--c);margin:0 0 4px}
.gh-note{--c:#0969da}.gh-tip{--c:#1a7f37}.gh-important{--c:#8250df}.gh-warning{--c:#9a6700}.gh-caution{--c:#cf222e}
@media (prefers-color-scheme:dark){.gh-note{--c:#4493f8}.gh-tip{--c:#3fb950}.gh-important{--c:#ab7df8}.gh-warning{--c:#d29922}.gh-caution{--c:#f85149}}
.gh-sugg-t{font-size:12px;font-weight:600;color:var(--muted);border:1px solid var(--line);border-bottom:0;border-radius:6px 6px 0 0;padding:4px 10px;margin-top:12px}
pre.gh-sugg{margin-top:0;border-radius:0 0 6px 6px;border:1px solid var(--line);background:var(--okbg)}
.gh-mention,.gh-ref{font-weight:600;color:var(--link)}
.gh-fn{font-size:13px;color:var(--muted)}.gh-fn-hr{border:0;border-top:1px solid var(--line);margin:16px 0 8px}
kbd{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;padding:1px 5px;border:1px solid var(--line);border-bottom-width:2px;border-radius:5px;background:var(--code)}
details{margin:8px 0}summary{cursor:pointer;font-weight:600}
table{border-collapse:collapse;display:block;overflow-x:auto}th,td{border:1px solid var(--line);padding:6px 10px}

.side{position:fixed;inset:0 auto 0 0;width:250px;overflow-y:auto;background:var(--card);border-right:1px solid var(--line);padding:18px 12px;font-size:14px}
.brand{display:flex;align-items:center;gap:8px;font-weight:700;font-size:15px;padding:0 8px 14px;color:var(--fg)}
.brand .logo{width:24px;height:24px;flex:none;display:block}
.side a.it{display:flex;align-items:center;gap:8px;padding:6px 8px;border-radius:7px;color:var(--fg)}
.side a.it:hover{background:var(--code);text-decoration:none}.side a.it.on{background:var(--code);font-weight:600}
.side .lbl{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.side .sub{margin:2px 0 8px 18px;border-left:1px solid var(--line);padding-left:6px}.side .sub a.it{font-size:13px;padding:4px 8px}
.side h6{margin:14px 8px 4px;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.pill{font-size:11px;font-weight:700;border-radius:999px;padding:0 7px;line-height:18px}
.n{background:var(--warnbg);color:var(--warn)}
.sw{width:9px;height:9px;border-radius:3px;flex:none}
.dot{width:8px;height:8px;border-radius:50%;flex:none}
.dot.pending{background:var(--warn)}.dot.decided{background:var(--ok)}.dot.dismissed{background:var(--muted)}.dot.updating{background:var(--acc)}.dot.accepted{background:var(--ok)}.dot.rejected{background:var(--no)}
.keys{margin:18px 8px 0;color:var(--muted);font-size:12px;line-height:1.9}
kbd{font:11px ui-monospace,Menlo,monospace;border:1px solid var(--line);border-bottom-width:2px;border-radius:4px;padding:0 4px;background:var(--code)}

main{margin-left:250px;padding:24px 28px 120px;max-width:1150px}
.crumbs{color:var(--muted);font-size:13px;margin-bottom:10px;word-break:break-all}
h1{font-size:22px;line-height:1.3;margin:0 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);padding:16px 18px;margin-bottom:14px}
.card h3{margin:0 0 8px;font-size:12px;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);display:flex;align-items:center;gap:8px}
.card h3 .sp{flex:1}
.meta{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:16px;font-size:13px;color:var(--muted)}
.chip{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:2px 10px;font-weight:600;font-size:12px;color:#fff}
.status{border-radius:999px;padding:2px 10px;font-weight:700;font-size:12px}
.status.pending{background:var(--warnbg);color:var(--warn)}.status.decided{background:var(--okbg);color:var(--ok)}.status.dismissed{background:var(--code);color:var(--muted)}.status.updating{background:rgba(9,105,218,.12);color:var(--acc)}.status.accepted{background:var(--okbg);color:var(--ok)}.status.rejected{background:var(--nobg);color:var(--no)}
.upd{background:rgba(9,105,218,.12);color:var(--acc);border-radius:8px;padding:8px 12px;margin-bottom:14px;font-size:14px}
.opts{display:flex;flex-wrap:wrap;gap:6px}
.qgrp{margin-bottom:12px}.qgrp .qt{font-weight:600;margin-bottom:6px}
button.opt{font-weight:500;text-align:left;max-width:100%}
button.opt b{font-family:ui-monospace,Menlo,monospace;margin-right:6px}
button.opt.sel{background:var(--okbg);border-color:var(--ok);color:var(--ok)}
button.opt.rec:not(.sel){border-color:var(--ok)}
.rectag{font-size:11px;font-weight:700;color:var(--ok);margin-left:6px}
.dest{word-break:break-word}
#dnote{margin-top:4px}
.reason{background:var(--nobg);color:var(--no);border-radius:8px;padding:8px 12px;margin-bottom:14px;font-size:14px}
/* Slack message look (static/preview.js): Lato-like type, 15px/1.46668, Slack's light and dark colors */
.slackprev{--sl-fg:#1d1c1d;--sl-mut:#616061;--sl-link:#1264a3;--sl-mbg:rgba(29,155,208,.1);--sl-mfg:#1264a3;--sl-hibg:rgba(242,199,68,.4);--sl-hifg:#1d1c1d;--sl-cbg:rgba(29,28,29,.04);--sl-cbd:rgba(29,28,29,.13);--sl-cfg:#e01e5a;--sl-q:#dddddd;--sl-bg:#fff;
 background:var(--sl-bg);color:var(--sl-fg);border-radius:8px;padding:4px 0;font:15px/1.46668 Lato,"Slack-Lato",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;word-break:break-word}
@media (prefers-color-scheme:dark){.slackprev{--sl-fg:#d1d2d3;--sl-mut:#ababad;--sl-link:#1d9bd1;--sl-mbg:rgba(29,155,209,.1);--sl-mfg:#1d9bd1;--sl-hibg:rgba(242,199,68,.25);--sl-hifg:#e8e8e8;--sl-cbg:rgba(232,232,232,.04);--sl-cbd:rgba(232,232,232,.13);--sl-cfg:#e8912d;--sl-q:#565856;--sl-bg:#1a1d21}}
.sl-msg{display:grid;grid-template-columns:36px 1fr;gap:0 8px;padding:8px 16px}
.sl-msg.sl-reply{margin-left:28px;border-left:2px solid var(--sl-q);padding-left:14px}
.sl-lbl{grid-column:1/-1;font-size:12px;color:var(--sl-mut);margin-bottom:2px}
.sl-av{width:36px;height:36px;border-radius:6px;background:#4a154b;color:#fff;font:700 13px/36px Lato,sans-serif;text-align:center}
.sl-hd{display:flex;gap:8px;align-items:baseline}.sl-hd b{font-weight:900;color:var(--sl-fg)}.sl-hd span{font-size:12px;color:var(--sl-mut)}
.sl-body a{color:var(--sl-link)}.sl-body b{font-weight:700}
.sl-m{background:var(--sl-mbg);color:var(--sl-mfg);border-radius:3px;padding:0 2px}.sl-m.sl-hi{background:var(--sl-hibg);color:var(--sl-hifg)}
.sl-c{background:var(--sl-cbg);border:1px solid var(--sl-cbd);color:var(--sl-cfg);border-radius:3px;padding:2px 3px;font:12px/1.5 Monaco,Menlo,Consolas,monospace}
.sl-pre{background:var(--sl-cbg);border:1px solid var(--sl-cbd);border-radius:4px;padding:8px;margin:4px 0;white-space:pre-wrap;font:12px/1.5 Monaco,Menlo,Consolas,monospace;color:var(--sl-fg)}
.sl-q{border-left:4px solid var(--sl-q);margin:4px 0;padding:0 0 0 12px}
.sl-e{font-size:1.15em;line-height:1}.sl-ec{color:var(--sl-mut)}
.pv-lbl{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--sl-mut);padding:10px 16px 0}
.platprev .md{padding:8px 16px}.platprev pre.txt{margin:0;padding:8px 16px;white-space:pre-wrap;background:none;border:0;font:14px/1.5 -apple-system,sans-serif}
.wa-msg{background:#d9fdd3;color:#111b21;border-radius:8px;padding:6px 9px 8px;margin:8px 16px;max-width:85%;font:14.2px/1.45 -apple-system,"Segoe UI",Helvetica,sans-serif;position:relative}
.wa-t{float:right;font-size:11px;color:#667781;margin:6px 0 -4px 10px}.wa-mono,.wa-c{font-family:Menlo,Consolas,monospace;font-size:13px}.wa-q{display:block;border-left:3px solid #06cf9c;padding-left:6px;color:#54656f}
@media (prefers-color-scheme:dark){.wa-msg{background:#005c4b;color:#e9edef}.wa-t{color:#8696a0}}
.empty{color:var(--muted);text-align:center;padding:48px 0}

.inbox{display:grid;gap:12px}
.row{display:block;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;box-shadow:var(--shadow)}
.row:hover{border-color:var(--acc);text-decoration:none}
.row .top{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:4px}
.row .ttl{font-weight:600;flex:1;min-width:200px}
.row .pv{color:var(--muted);font-size:14px;overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}
.tabs{display:flex;gap:6px;margin:0 0 14px;flex-wrap:wrap}
.tabs a{border:1px solid var(--line);border-radius:999px;padding:3px 12px;font-size:13px;color:var(--fg);background:var(--card)}
.tabs a.on{background:var(--fg);color:var(--bg);border-color:var(--fg);text-decoration:none}

.bar{position:fixed;left:250px;right:0;bottom:0;background:color-mix(in srgb,var(--card) 88%,transparent);backdrop-filter:blur(8px);border-top:1px solid var(--line)}
.bar .in{max-width:1150px;padding:10px 28px;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.bar .sp{flex:1}
button{font:inherit;font-weight:600;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--fg);padding:8px 14px;cursor:pointer}
button:hover{border-color:var(--muted)}button.sm{padding:3px 10px;font-size:12px}
button.ok{background:var(--ok);border-color:var(--ok);color:#fff}button.no{background:var(--no);border-color:var(--no);color:#fff}
button.pri{background:var(--acc);border-color:var(--acc);color:#fff}
#reasonbox{display:none;flex-basis:100%}
textarea{width:100%;background:var(--code);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:10px;resize:vertical}
textarea:focus{outline:2px solid var(--acc);outline-offset:-1px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
#edit{display:none}body.editing #edit{display:block}body.editing #view{display:none}
.diff{font:12.5px/1.5 ui-monospace,Menlo,monospace;overflow-x:auto;white-space:pre-wrap;word-break:break-word}.diff .add{background:var(--okbg);color:var(--ok)}.diff .del{background:var(--nobg);color:var(--no);text-decoration:line-through}.diff .hunk{color:var(--muted)}.diff .ctx{color:var(--muted)}
.hist{font-size:13px;color:var(--muted)}.hist div{padding:3px 0;border-bottom:1px dashed var(--line)}
.banner{display:none;background:var(--warnbg);color:var(--warn);border-radius:8px;padding:8px 12px;margin-bottom:14px;font-weight:600}
#toast{position:fixed;top:16px;right:16px;background:var(--fg);color:var(--bg);padding:8px 14px;border-radius:8px;font-weight:600;opacity:0;transition:opacity .2s;z-index:9;pointer-events:none}
#toast.show{opacity:.95}
.card{overflow-x:auto}
.card table{display:block;overflow-x:auto;max-width:100%}
td,th{vertical-align:top}
#decide .opts{flex-direction:column}
#decide button.opt{width:100%;padding:12px 14px}
@media (max-width:900px){
 .bar .in{flex-wrap:nowrap;overflow-x:auto;gap:6px;padding:8px 12px;-webkit-overflow-scrolling:touch}
 .bar .in > button{flex:none;padding:8px 11px;font-size:14px}
 .bar .lbl{display:none}
 .bar .sp{display:none}
 #reasonbox{flex:none;min-width:min(80vw,420px)}
 .bar .in:has(#reasonbox[style*="block"]){flex-wrap:wrap}
 h1{font-size:19px}
 .card{padding:14px}
 td,th{padding:6px 8px;font-size:14px}
 .side{position:sticky;inset:auto;top:0;width:auto;height:auto;display:flex;gap:4px;overflow-x:auto;padding:8px 10px;border-right:0;border-bottom:1px solid var(--line);z-index:5}
 .side .sub,.side h6,.side .keys,.brand .txt{display:none}.brand{padding:0 6px 0 0}.side a.it{flex:none}
 main{margin-left:0;padding:16px 16px 140px}.bar{left:0}.bar .in{padding:10px 16px}.grid2{grid-template-columns:1fr}
}

#signin{background:#6639ba;color:#fff;font-size:13px;padding:8px 14px;border-radius:8px;margin:0 0 12px}#signin a{color:#fff;font-weight:600}
#deaf{background:#bc4c00;color:#fff;font-size:13px;padding:7px 16px;text-align:left}
.goconfirm{display:none;align-items:center;gap:8px;flex-wrap:wrap;background:#7a2e00;color:#fff;padding:10px 14px;border-radius:9px;margin:10px 0;font-size:14px}
.goconfirm code,.confirmgo code{background:rgba(255,255,255,.18);padding:2px 7px;border-radius:5px;color:#fff}
.goconfirm .ok{background:#1f8f3a;color:#fff;border-color:#1f8f3a}
.confirmgo{display:flex;align-items:center;gap:8px;flex-wrap:wrap;background:#7a2e00;color:#fff;padding:9px 12px;border-radius:8px;margin-top:8px;font-size:14px}
.confirmgo .pri{background:#1f8f3a;color:#fff;border-color:#1f8f3a}
.mermaid-diagram{overflow-x:auto;margin:12px 0}
.mermaid-diagram svg{max-width:100%;height:auto}
.mermaid-diagram[data-processed]{cursor:zoom-in}
.mz{position:fixed;inset:0;z-index:100;background:var(--bg,#fff);display:flex;flex-direction:column;padding:env(safe-area-inset-top,0px) env(safe-area-inset-right,0px) env(safe-area-inset-bottom,0px) env(safe-area-inset-left,0px)}
.mz-bar{display:flex;gap:8px;align-items:center;justify-content:flex-end;padding:8px 12px;border-bottom:1px solid rgba(127,127,127,.3)}
.mz-bar button{min-width:40px;height:36px;font-size:18px;border-radius:8px;border:1px solid rgba(127,127,127,.4);background:transparent;color:inherit}
.mz-pct{min-width:48px;text-align:center;font-variant-numeric:tabular-nums}
.mz-in{flex:1;overflow:auto;padding:8px;touch-action:pan-x pan-y}
.mz-in svg{display:block;height:auto;max-width:none}
.resolved-tag{color:#1a7f37;font-weight:600;font-size:14px}
.parked-tag{color:#9a6700;font-weight:600;font-size:14px}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]) .resolved-tag{color:#4ac26b}}
.qhint,.qhint2{font-size:11px;font-weight:600;color:#7a5200;background:#fff3d6;border:1px solid #f0d58a;padding:1px 6px;border-radius:999px;margin-left:8px;vertical-align:middle}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]) .qhint,:root:not([data-theme=light]) .qhint2{color:#f0d58a;background:#3a2e00;border-color:#6b5500}}
.stab{display:flex;gap:2px;border-bottom:1px solid var(--line);margin:4px 0 18px;overflow-x:auto;scrollbar-width:none}
.stab::-webkit-scrollbar{display:none}
.stab a{flex:none;padding:9px 14px;font-size:14px;color:var(--muted);border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap;text-decoration:none}
.stab a:hover{color:var(--fg);text-decoration:none}.stab a.on{color:var(--fg);border-bottom-color:var(--fg);font-weight:600}
.stab a .n{margin-left:6px;font-size:12px;color:var(--muted);font-weight:500;font-variant-numeric:tabular-nums}
.stab a.flag:after{content:'';display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--warn);margin-left:6px;vertical-align:middle}
.tp[hidden]{display:none}
/* Menu: hide button in the sidebar header; a slim top bar with the opener when the sidebar is hidden or on a phone */
#topbar{position:sticky;top:0;z-index:20;margin-left:250px;transition:margin-left .2s ease}
#mtop{display:none;align-items:center;gap:10px;padding:8px 14px;background:var(--card);border-bottom:1px solid var(--line)}
#mtop .brand{padding:0}#mtop .brand .txt{display:inline}
.shead{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:0 0 14px}.shead .brand{padding:0 8px}
.navb{width:32px;height:32px;padding:0;display:flex;align-items:center;justify-content:center;flex:none;border-radius:8px;border:1px solid transparent;background:none;color:var(--muted);cursor:pointer}
.navb:hover{background:var(--code);color:var(--fg);border-color:transparent}#mtop .navb{border-color:var(--line);color:var(--fg)}
.side{z-index:30;transition:transform .2s ease}
main,.tw{transition:margin-left .2s ease}
body.nav-closed .side{transform:translateX(-100%)}
body.nav-closed main,body.nav-closed .tw{margin-left:0!important}
body.nav-closed #topbar{margin-left:0}body.nav-closed #mtop{display:flex}
#scrim{display:none}
@media (max-width:900px){
.side{display:block!important;position:fixed!important;top:0!important;bottom:0!important;left:0!important;right:auto!important;width:270px!important;height:100vh!important;overflow-y:auto!important;padding:14px 12px!important;transform:translateX(-100%);box-shadow:0 0 24px rgba(0,0,0,.25)}.side .brand .txt{display:inline!important}
#topbar{margin-left:0}#mtop{display:flex}
body.nav-open .side{transform:none}
body.nav-open #scrim{display:block;position:fixed;inset:0;background:rgba(0,0,0,.35);z-index:25}
main,.tw{margin-left:0!important}
}

/* Settings → Hub version */
.uhead{font-weight:700;display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}
.uv{font-size:19px;font-weight:700}
.us{color:var(--muted);font-weight:500}
.ucommits{display:flex;flex-direction:column;gap:3px;margin-top:8px}
.uc{font-size:13px;color:var(--muted);word-break:break-word}
.uc b{color:var(--fg)}
.ovl{display:none;position:fixed;inset:0;z-index:120;background:rgba(0,0,0,.45);align-items:center;justify-content:center;padding:16px}
.ovl.open{display:flex}
.ovl-box{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:12px;box-shadow:0 8px 40px rgba(0,0,0,.35);padding:18px;width:min(380px,100%)}
.ovl-box h3{margin:0 0 4px;font-size:15px}
.ovl-box input[type=password]{width:100%;box-sizing:border-box;font:inherit;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);margin:10px 0 4px}
.ovl-row{display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;margin-top:12px}
.uprog{display:none}
.uprog.open{display:block}
.uprog-track{height:8px;border-radius:999px;background:var(--code);overflow:hidden;margin:2px 0 8px}
.uprog-bar{height:100%;width:5%;background:var(--acc);border-radius:999px;transition:width .4s ease}
.uprog-bar.bad{background:var(--no)}
.ulog{font:12px/1.5 ui-monospace,Menlo,monospace;background:var(--code);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:8px;max-height:180px;overflow:auto;white-space:pre-wrap;word-break:break-word;margin:8px 0 0}
.ulog:empty{display:none}
"""

JS = r"""
const B = document.body.dataset;
const $ = id => document.getElementById(id);
function toast(t){const e=$('toast');e.textContent=t;e.classList.add('show');setTimeout(()=>e.classList.remove('show'),1800)}
async function post(url, body){
  const r = await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(!r.ok){toast(await r.text());return false} return true;
}
function go(url){location.href = url || location.href}
async function reopen(){if(await post('/api/decision',{path:B.path,action:'reopened',note:'',sha:B.sha})){toast('Reopened');setTimeout(()=>go(),400)}}
async function ack(){if(await post('/api/decision',{path:B.path,action:'dismissed',note:'',sha:B.sha})){toast('Done');setTimeout(()=>go(B.next||'/'),400)}}
let asked = '';
const HINT = {rejected:'Why? (optional) Then press it again', refresh:'What should be re-checked? (optional) Then press Update again', dismissed:'Why not now? (optional) Then press Not now again', asked:'Your question or instruction, then press Ask again'};
const picked = new Set(JSON.parse(B.rec||'[]'));
function fmtChoice(ids){if(B.multi!=='1')return ids.slice().sort().join('+');const per={};
  ids.forEach(i=>{const q=i.match(/^\d+/)[0];(per[q]=per[q]||[]).push(i.slice(q.length))});
  return Object.keys(per).sort((a,b)=>a-b).map(q=>q+':'+per[q].sort().join('+')).join(' ')}
function missingQ(ids){if(B.multi!=='1')return null;const qs=JSON.parse(B.qs||'[]');return qs.find(q=>!ids.some(i=>i.match(/^\d+/)[0]===q))||null}
function paint(){document.querySelectorAll('button.opt').forEach(b=>b.classList.toggle('sel',picked.has(b.dataset.l)));
  const g=$('gosel'); if(g){const l=[...picked]; g.textContent=l.length?(B.isgo==='1'?'✓ Authorize ':'✓ Go ')+fmtChoice(l):'Pick options ↓'; g.disabled=!l.length}}
function padBars(){const bars=[...document.querySelectorAll('.bar')].filter(b=>getComputedStyle(b).display!=='none');
  const h=Math.max(0,...bars.map(b=>b.offsetHeight)); const m=document.querySelector('main'); if(m) m.style.paddingBottom=(h+24)+'px'}
function toggleOpt(l){
  if(picked.has(l)){picked.delete(l);paint();return}
  const btn=[...document.querySelectorAll('button.opt')].find(b=>b.dataset.l===l);
  if(btn&&btn.dataset.combine!=='1'&&btn.dataset.q){document.querySelectorAll('button.opt[data-q="'+btn.dataset.q+'"]').forEach(b=>picked.delete(b.dataset.l))}
  picked.add(l);paint();}
let pendingGo=null;
function armGo(action,note){pendingGo={action,note};const p=$('goconfirm');p.querySelector('.gl').textContent=B.goline||'the change on this card';p.style.display='flex';setTimeout(padBars,0);p.scrollIntoView({block:'center'})}
function cancelGo(){pendingGo=null;$('goconfirm').style.display='none'}
async function confirmGo(){if(!pendingGo)return;const g=pendingGo;pendingGo=null;$('goconfirm').style.display='none';
  if(await post('/api/decision',{path:B.path,action:g.action,note:g.note,sha:B.sha,confirmed:true})){toast('Prod go confirmed');setTimeout(()=>go(B.next||'/'),500)}}
async function choose(letters){
  const l=(letters||[...picked]).slice().sort(); if(!l.length && B.hasopts==='1'){toast('Pick an option first');return}
  const miss=missingQ(l); if(miss){toast('Answer question '+miss+' too');return}
  const extra=[($('dnote')&&$('dnote').value.trim())||'', $('note').value.trim()].filter(Boolean).join(' / ');
  const note=(l.length?fmtChoice(l):'go')+(extra?' | '+extra:'');
  if(B.isgo==='1'){armGo('chose',note);return}
  if(await post('/api/decision',{path:B.path,action:'chose',note,sha:B.sha})){toast(l.length?'Decided: '+fmtChoice(l):'Go');setTimeout(()=>go(B.next||'/'),400)}
}
async function decide(action){
  if(action!=='accepted' && asked!==action){
    asked=action; $('reasonbox').style.display='block'; setTimeout(padBars,0); $('note').placeholder=HINT[action]; $('note').focus(); return}
  const q=$('note').value.trim();
  if(action==='accepted'&&B.isgo==='1'){armGo('accepted',q||'go');return}
  if(action==='asked'){
    if(!q){toast('Type your question first');return}
    const picks=(B.hasopts==='1'&&picked.size)?'About '+fmtChoice([...picked])+': ':'';
    const dn=($('dnote')&&$('dnote').value.trim())||'';
    if(await post('/api/decision',{path:B.path,action:'asked',note:picks+q+(dn?' / '+dn:''),sha:B.sha})){
      toast('Question sent');setTimeout(()=>go(B.next||'/'),500)}
    return}
  if(await post('/api/decision',{path:B.path,action,note:[q, ($('dnote')&&$('dnote').value.trim())||''].filter(Boolean).join(' / '),sha:B.sha})){
    toast({accepted:'Accepted',rejected:'Rejected',refresh:'Update requested',dismissed:'Set aside'}[action]); setTimeout(()=>go(B.next||'/'),400)}
}
function edit(on){document.body.classList.toggle('editing',on!==false);setTimeout(padBars,0);if(on!==false){($('ed-draft')||$('ed-raw')).focus();preview()}}
async function save(){
  const d=$('ed-draft'), p=$('ed-plat');
  if(d&&p&&d.value!==d.defaultValue&&p.value===p.defaultValue) p.value = B.kind==='slack' ? toMrkdwn(d.value) : d.value;
  const body = $('ed-raw') ? {path:B.path,sha:B.sha,content:$('ed-raw').value}
                           : {path:B.path,sha:B.sha,draft:$('ed-draft').value,platform:$('ed-plat')?$('ed-plat').value:''};
  if(await post('/api/save',body)){toast('Saved, now pending');setTimeout(()=>go(),400)}
}
function copyText(){navigator.clipboard.writeText($('plat-src').textContent).then(()=>toast('Copied'))}
// Markdown -> Slack mrkdwn, good enough to start from; review before saving.
function toMrkdwn(md){
  const map = JSON.parse(B.mentions||'{}');
  return md
    .replace(/\*\*(.+?)\*\*/g,'*$1*')
    .replace(/\[([^\]]+)\]\((https?:[^)]+)\)/g,'<$2|$1>')
    .replace(/^(\s*)[-*] /gm,'$1• ')
    .replace(/(^|[^\w<])@([A-Za-z][\w.-]*)/g,(m,p,n)=>map[n]?p+'<@'+map[n]+'>':m);
}
function sync(){
  if(!$('ed-plat')) return;
  $('ed-plat').value = B.kind==='slack' ? toMrkdwn($('ed-draft').value) : $('ed-draft').value;
  preview(); toast('Platform text updated from draft');
}
function esc(s){return s.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
// static/preview.js renders the text as the destination app shows it (format from Settings).
function platHtml(t){
  const names = Object.fromEntries(Object.entries(JSON.parse(B.mentions||'{}')).map(([n,i])=>[i,n]));
  return window.platformRender ? platformRender(B.fmt||'text',t,{names,sender:B.sender||'You',platform:B.kind}) : '<pre>'+esc(t)+'</pre>';
}
function preview(){
  const src = $('ed-plat') ? $('ed-plat').value : null;
  if(src!==null && $('ed-prev')) $('ed-prev').innerHTML = platHtml(src);
}
// Drafts quote outside text (Slack, GitHub), so raw HTML in them is shown as text, never run,
// only Markdown's own tags and attributes survive, and web images show as links: a script here could press Accept.
const SAFE_URL=/^(https?:|mailto:)/i;
function renderMd(){
  if(!window.marked) return;
  document.querySelectorAll('.md').forEach(e=>{
    const src=e.querySelector('.md-src'); if(!src) return;
    // parsed into an inert template and cleaned there (static/preview.js cleanMd): set straight on the
    // page, an <img onerror> would run before any filter saw it
    const frag=window.renderGfm?renderGfm(src.textContent):null;
    if(!frag){e.textContent=src.textContent;return}
    e.replaceChildren(frag);
    // a GitHub PR or issue link reads as its number; web links open in a new tab
    e.querySelectorAll('a[href]').forEach(a=>{
      const h=a.getAttribute('href');
      if(!SAFE_URL.test(h)){a.removeAttribute('href');return}
      if(/^https?:\/\//i.test(h)){a.target='_blank';a.rel='noopener'}
      const m=h.match(/^https:\/\/github\.com\/[^/]+\/[^/]+\/(?:pull|issues)\/(\d+)/);
      if(m) a.textContent='#'+m[1];
    });
    // ```mermaid fences become diagrams; the source text is kept as-is, mermaid draws it
    e.querySelectorAll('pre > code.language-mermaid').forEach(c=>{
      const d=document.createElement('div'); d.className='mermaid-diagram'; d.textContent=c.textContent;
      c.parentNode.replaceWith(d);
    });
  });
  renderMermaid();
}
// mermaid.min.js is ~2.7 MB, so it loads only on a page that has a diagram. securityLevel strict:
// labels are sanitized and click handlers are off, since a diagram may come from outside text.
// Tapping a diagram opens it full screen: pinch or the +/- buttons zoom, drag scrolls, Esc or x closes.
function zoomDiagram(n){
  const svg=n.querySelector('svg'); if(!svg) return;
  const vb=(svg.getAttribute('viewBox')||'').split(/[ ,]+/).map(Number);
  const base=vb[2]||svg.getBoundingClientRect().width;
  const ov=document.createElement('div'); ov.className='mz';
  ov.innerHTML="<div class='mz-bar'><button data-z='-1' aria-label='Zoom out'>&minus;</button>"+
    "<span class='mz-pct'></span><button data-z='1' aria-label='Zoom in'>+</button>"+
    "<button data-z='0' aria-label='Fit'>Fit</button><button class='mz-x' aria-label='Close'>&times;</button></div><div class='mz-in'></div>";
  const box=ov.querySelector('.mz-in'), c=svg.cloneNode(true);
  c.removeAttribute('style'); c.removeAttribute('width'); c.removeAttribute('height'); box.appendChild(c);
  document.body.appendChild(ov); document.body.style.overflow='hidden';
  const fit=()=>Math.min(1,(box.clientWidth-16)/base);
  let k=fit();
  const set=v=>{k=Math.max(0.2,Math.min(6,v)); c.style.width=(base*k)+'px'; ov.querySelector('.mz-pct').textContent=Math.round(k*100)+'%'};
  set(k);
  const close=()=>{ov.remove(); document.body.style.overflow=''; removeEventListener('keydown',key)};
  const key=e=>{if(e.key==='Escape') close(); if(e.key==='+'||e.key==='=') set(k*1.25); if(e.key==='-') set(k/1.25)};
  addEventListener('keydown',key);
  ov.querySelector('.mz-x').onclick=close;
  ov.querySelectorAll('[data-z]').forEach(b=>b.onclick=()=>{const z=+b.dataset.z; set(z>0?k*1.25:z<0?k/1.25:fit())});
  box.addEventListener('wheel',e=>{if(e.ctrlKey||e.metaKey){e.preventDefault(); set(k*(e.deltaY<0?1.1:1/1.1))}},{passive:false});
  // pinch: two fingers scale from the distance when they touched down
  let d0=0,k0=k; const dist=t=>Math.hypot(t[0].clientX-t[1].clientX,t[0].clientY-t[1].clientY);
  box.addEventListener('touchstart',e=>{if(e.touches.length===2){d0=dist(e.touches); k0=k}},{passive:true});
  box.addEventListener('touchmove',e=>{if(e.touches.length===2&&d0){e.preventDefault(); set(k0*dist(e.touches)/d0)}},{passive:false});
  box.addEventListener('touchend',()=>{d0=0},{passive:true});
}
function renderMermaid(){
  const nodes=[...document.querySelectorAll('.mermaid-diagram:not([data-processed])')];
  if(!nodes.length) return;
  const go=()=>{
    const t=document.documentElement.dataset.theme;
    const dark=t?t==='dark':matchMedia('(prefers-color-scheme: dark)').matches;
    mermaid.initialize({startOnLoad:false,securityLevel:'strict',theme:dark?'dark':'default'});
    mermaid.run({nodes}).then(()=>nodes.forEach(n=>{
      n.title='Tap to zoom'; n.addEventListener('click',()=>zoomDiagram(n));
    })).catch(()=>{});
  };
  if(window.mermaid) return go();
  const sc=document.createElement('script'); sc.src='/_static/mermaid.min.js'; sc.onload=go;
  document.head.appendChild(sc);
}
document.addEventListener('DOMContentLoaded',()=>{
  renderMd();
  paint(); padBars(); window.addEventListener('resize',padBars);
  if(window.ResizeObserver) document.querySelectorAll('.bar').forEach(b=>new ResizeObserver(padBars).observe(b));
  document.querySelectorAll('.platprev[data-src]').forEach(e=>e.innerHTML=platHtml(e.dataset.src));
  ['ed-plat','ed-draft'].forEach(i=>$(i)&&$(i).addEventListener('input',preview));
  if(B.sha) setInterval(async()=>{
    try{const r=await fetch('/api/sha?path='+encodeURIComponent(B.path));const j=await r.json();
      if(j.sha!==B.sha) $('changed').style.display='block'}catch(e){}
  },8000);
});
document.addEventListener('keydown',e=>{
  const typing = /TEXTAREA|INPUT/.test(document.activeElement.tagName);
  if((e.metaKey||e.ctrlKey) && e.key==='Enter' && document.body.classList.contains('editing')){e.preventDefault();save();return}
  if(e.key==='Escape'){edit(false);document.activeElement.blur();return}
  if(e.key==='Enter' && document.activeElement.id==='note' && !e.shiftKey && asked){e.preventDefault();decide(asked);return}
  if(typing||e.metaKey||e.ctrlKey||e.altKey) return;
  if(!B.path && e.key==='j'){const a=document.querySelector('.row');a&&go(a.href)}
  if(!B.path) return;
  if(B.kind==='decisions'){
    const opts=[...document.querySelectorAll('button.opt')];
    if(/^[1-9]$/.test(e.key) && opts[+e.key-1]){toggleOpt(opts[+e.key-1].dataset.l);return}
    if(e.key==='g'){B.hasopts==='1'?choose(JSON.parse(B.rec||'[]').length?JSON.parse(B.rec):null):choose([]);return}
    if(e.key==='Enter' && !typing){choose();return}
    if(e.key==='n'){decide('dismissed');return}
  }
  if(e.key==='a' && B.kind!=='decisions') decide('accepted');
  else if(e.key==='r' && B.kind!=='decisions') decide('rejected');
  else if(e.key==='u') decide('refresh');
  else if(e.key==='e'){e.preventDefault();edit(true)}
  else if(e.key==='j' && B.next) go(B.next);
  else if(e.key==='k' && B.prev) go(B.prev);
  else if(e.key==='c' && $('plat-src')) copyText();
});
"""


def esc(s: str) -> str:
    return html.escape(s, quote=True)


def chip(platform: str) -> str:
    name, color = pinfo(platform)
    return f"<span class='chip' style='background:{color}'>{esc(name)}</span>"


def href(rel: str) -> str:
    return "/" + urllib.parse.quote(rel)


def sidebar(active: str, items: list) -> str:
    cur = active.split("/")[0] if active else ""
    pend = sum(1 for d in items if d["status"] == "pending")
    out = [
        "<div id='topbar'>" + deaf() + "<div id='mtop'><button class='navb' id='ho' aria-label='Show menu' title='Menu (m)'><svg width='18' height='18' viewBox='0 0 18 18' aria-hidden='true'><path d='M3 5h12M3 9h12M3 13h12' stroke='currentColor' stroke-width='1.8' stroke-linecap='round'/></svg></button>"
        "<a class='brand' href='/'><img class='logo' src='/_static/logo.svg' alt=''><span class='txt'>Hiroba</span></a></div></div><div id='scrim'></div>"
        "<script>(function(){const b=document.body,k='navClosed',wide=()=>!matchMedia('(max-width:900px)').matches;"
        "try{if(localStorage.getItem(k)==='1')b.classList.add('nav-closed')}catch(e){}"
        "function t(){if(wide()){b.classList.toggle('nav-closed');try{localStorage.setItem(k,b.classList.contains('nav-closed')?'1':'0')}catch(e){}}else b.classList.toggle('nav-open')}"
        "document.addEventListener('click',e=>{if(e.target.closest('#hb,#ho'))t();else if(e.target.id==='scrim')b.classList.remove('nav-open')});"
        "document.addEventListener('keydown',e=>{if(e.target.matches&&e.target.matches('input,textarea,[contenteditable]'))return;"
        "if(e.key==='m'&&!e.metaKey&&!e.ctrlKey){t();e.stopImmediatePropagation()}else if(e.key==='Escape')b.classList.remove('nav-open')},true)})()</script>"
        + "<aside class='side'><div class='shead'><a class='brand' href='/'><img class='logo' src='/_static/logo.svg' alt=''><span class='txt'>Hiroba</span></a>"
        "<button class='navb' id='hb' aria-label='Hide menu' title='Hide menu (m)'><svg width='18' height='18' viewBox='0 0 18 18' aria-hidden='true'><rect x='2.5' y='3.5' width='13' height='11' rx='2' fill='none' stroke='currentColor' stroke-width='1.5'/><path d='M7 3.5v11' stroke='currentColor' stroke-width='1.5'/></svg></button></div>",
        f"<a class='it{' on' if active == 'today' else ''}' href='/'><span class='lbl'>Today</span></a>",
        f"<a class='it{' on' if active == '' else ''}' href='/?show=pending'><span class='lbl'>All cards</span>"
        + (f"<span class='pill n'>{pend}</span>" if pend else "")
        + "</a>",
        (f"<a class='it{' on' if active == 'board' else ''}' href='/board'><span class='lbl'>Sessions</span></a>" if feature("board") else "")
        + (f"<a class='it{' on' if active == 'ref' else ''}' href='/ref'><span class='lbl'>Reference</span></a>" if ref_on() and feature("reference") else "")
        + f"<a class='it{' on' if active == 'settings' else ''}' href='/settings'><span class='lbl'>Settings</span></a><h6>Platforms</h6>",
    ]
    table = platform_table()
    # Queues first, then every enabled platform, ready before its first draft; a switched-off one
    # only while it still has something pending.
    keys = [k for k in SYSTEM_FOLDERS] + sorted((k for k in table if k not in SYSTEM_FOLDERS), key=lambda k: table[k]["label"].lower())
    for d in keys:
        mine = [x for x in items if x["platform"] == d]
        n = sum(1 for x in mine if x["status"] == "pending")
        t = table[d]
        if (t["system"] and not (ROOT / d).is_dir()) or (not t["enabled"] and not n):
            continue
        out.append(
            f"<a class='it{' on' if d == cur and '/' not in active else ''}' href='{href(d)}'><span class='sw' style='background:{t['color']}'></span>"
            f"<span class='lbl'>{esc(t['label'])}</span>" + (f"<span class='pill n'>{n}</span>" if n else "") + "</a>"
        )
        if d == cur and mine:
            out.append("<div class='sub'>")
            for x in mine:
                on = " on" if x["rel"] == active else ""
                out.append(f"<a class='it{on}' href='{href(x['rel'])}' title='{esc(x['name'])}'><span class='dot {x['status']}'></span><span class='lbl'>{esc(x['name'])}</span></a>")
            out.append("</div>")
    if active == "today":
        out.append("</aside>")
        return "".join(out)
    out.append(
        "<div class='keys'><kbd>a</kbd> accept <kbd>r</kbd> reject <kbd>e</kbd> edit<br><kbd>u</kbd> ask for an update<br>decisions: <kbd>1</kbd>-<kbd>9</kbd> pick <kbd>g</kbd> recommended <kbd>n</kbd> not now<br>"
        "<kbd>j</kbd>/<kbd>k</kbd> next/prev <kbd>c</kbd> copy<br><kbd>⌘</kbd><kbd>↵</kbd> save <kbd>esc</kbd> close</div></aside>"
    )
    return "".join(out)


def page(title: str, body: str, active: str = "", attrs: str = "", items: list | None = None, banner: bool = True) -> bytes:
    items = drafts() if items is None else items
    return (
        "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>" + ICON_LINKS +
        f"<title>{esc(title)} · Hiroba</title><style>{CSS}</style></head>"
        f"<body {attrs}>{sidebar(active, items)}<main>{signed_out_banner() if banner else ''}{body}</main><div id='toast'></div>"
        f"<script src='/_static/marked.min.js'></script><script src='/_static/preview.js'></script><script>{JS}</script></body></html>"
    ).encode()


def signed_out_banner() -> str:
    if not getattr(_req, "required", False) or getattr(_req, "signed_in", True):
        return ""
    return "<div id='signin'>You can read, but approving needs the reviewer passcode in this browser: <a href='/login'>sign in</a>.</div>"


def deaf() -> str:
    if listening() or not feature("listening_banner"):
        return ""
    return "<div id='deaf'>No agent is listening right now. Your clicks are saved and get picked up when one is back.</div>"


def ago(ts: float) -> str:
    s = int(time.time() - ts)
    return f"{s // 60}m ago" if s < 3600 else f"{s // 3600}h ago" if s < 86400 else datetime.fromtimestamp(ts).strftime("%m-%d %H:%M")


URL = re.compile(r"https?://[^\s)>\]|]+")


def short_url(u: str) -> str:
    """github.com/.../pull/N -> '#N', linear issue -> 'ENG-123', slack -> 'Slack thread'."""
    m = re.match(r"https://github\.com/[^/]+/([^/]+)/(?:pull|issues)/(\d+)", u)
    if m:
        return f"#{m.group(2)}"
    m = re.match(r"https://linear\.app/[^/]+/issue/([A-Z]+-\d+)", u)
    if m:
        return m.group(1)
    if "slack.com/archives/" in u:
        return "Slack thread"
    return re.sub(r"^https?://(www\.)?", "", u)[:48]


def dest_html(line: str, links: bool = True) -> str:
    out, last = [], 0
    for m in URL.finditer(line):
        out.append(esc(line[last:m.start()]))
        u = m.group(0).rstrip(".,")
        out.append(f"<a href='{esc(u)}' target='_blank' onclick='event.stopPropagation()'>{esc(short_url(u))}</a>" if links else esc(short_url(u)))
        last = m.start() + len(u)
    out.append(esc(line[last:]))
    return "".join(out)


_CODE = re.compile(r"(^(```|~~~).*?^\2[ \t]*$|`[^`\n]+`)", re.S | re.M)


def autolink(text: str) -> str:
    # Bare URLs -> <url> so markdown links them; leave [x](url), <url> and code alone.
    # Fenced blocks and code spans are skipped whole: a link written into a ```mermaid
    # or ```slack fence would change the code itself.
    def link(part: str) -> str:
        return re.sub(
            r"(?<![(<`\]])(?<!\]\()(https?://[^\s)>\]`]+)",
            lambda m: f"[{short_url(m.group(1).rstrip('.,'))}]({m.group(1).rstrip('.,')})" + m.group(1)[len(m.group(1).rstrip('.,')):],
            part,
        )
    out, last = [], 0
    for m in _CODE.finditer(text):
        out += [link(text[last:m.start()]), m.group(0)]
        last = m.end()
    return "".join(out + [link(text[last:])])


def row(d: dict) -> str:
    return (
        f"<a class='row' href='{href(d['rel'])}'><div class='top'>{chip(d['platform'])}<span class='ttl'>{esc(d['name'])}</span>"
        f"<span class='status {d['status']}'>{d['status']}</span><span class='meta' style='margin:0'>{ago(d['mtime'])}</span></div>"
        + (f"<div class='meta' style='margin:0 0 4px'>→ {dest_html(d['dest'], links=False)}</div>" if d["dest"] else "")
        + f"<div class='pv'>{esc(d['preview'])}</div></a>"
    )


# ---------- settings ----------

# Reviewer preferences, edited on /settings and read by agents from GET /api/settings. Network access
# (allowed MACs/IPs, host, port) is deliberately NOT here: it stays in the config file on this machine.
SETTINGS = REVIEW / "settings.json"
FEATURES = {
    "board": ("Sessions board", "The Sessions page and menu entry: what each agent session is doing.", True),
    "today_sessions": ("Sessions on Today", "The column of sessions next to the Today lane.", True),
    "feed": ("Recent clicks", "Your last clicks on Today, with a tick once the card's session picked them up.", True),
    "claims": ("Card claims", "Which session holds which card, on the board and the Today lane.", True),
    "backlog": ("Backlog", "The ready-backlog table on the Sessions page.", True),
    "prompts": ("Show last prompts", "Each session's last prompt on the board. Off by default: every allowed device can read it.", False),
    "messages": ("Agent messages", "What sessions say to each other (board.py send), on the Sessions page. Every allowed device can read them.", True),
    "history": ("Version history", "Every version of a draft, and what changed since your last click.", True),
    "reference": ("Reference", "The Reference page: the facts, rules and decisions agents look up (needs database_url).", True),
    "listening_banner": ("No-agent banner", "The banner shown while no agent is waiting for clicks.", True),
}
TONES = {
    "persona": "Write as me, using my voice/persona skill if there is one",
    "concise": "Short and direct, no filler",
    "friendly": "Warm and casual",
    "formal": "Polite and formal",
    "custom": "Only the instructions below",
}


FORGET_RANGE = (1, 365)


def _forget_days_of(v) -> int | None:
    """session_forget_days as a whole number of days in range, else None. A bool is not a number here."""
    if isinstance(v, bool) or not isinstance(v, int) or not FORGET_RANGE[0] <= v <= FORGET_RANGE[1]:
        return None
    return v


_FORGET: list = [None, ids.FORGET_DAYS]  # [file signature, days]: read the settings file only when it changed


def forget_days() -> int:
    """session_forget_days: a session counts as live until it ended or was silent this many days, and
    its id, name history and binding are purged after as many days with no sign of life."""
    try:
        st = SETTINGS.stat()
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        sig = None
    if _FORGET[0] != sig or sig is None:
        _FORGET[0] = sig
        got = _forget_days_of(_read_json(SETTINGS).get("session_forget_days")) if sig else None
        _FORGET[1] = got or ids.FORGET_DAYS
    return _FORGET[1]


def default_settings() -> dict:
    return {
        "session_forget_days": ids.FORGET_DAYS,
        "features": {k: v[2] for k, v in FEATURES.items()},
        "voice": {"sender": "", "tone": "persona", "language": "", "instructions": ""},
        "platforms": {k: {"label": v[0], "color": v[1], "format": v[2], "enabled": v[3], "connection": "", "notes": "", "custom": False}
                      for k, v in PLATFORM_DEFS.items()},
    }


def load_settings() -> dict:
    out = default_settings()
    saved = _read_json(SETTINGS)
    out["session_forget_days"] = _forget_days_of(saved.get("session_forget_days")) or ids.FORGET_DAYS
    for k in out["features"]:
        if isinstance(saved.get("features", {}).get(k), bool):
            out["features"][k] = saved["features"][k]
    for k in out["voice"]:
        v = saved.get("voice", {}).get(k)
        if isinstance(v, str):
            out["voice"][k] = v
    if out["voice"]["tone"] not in TONES:
        out["voice"]["tone"] = "persona"
    for k, got in (saved.get("platforms") or {}).items():
        if not isinstance(got, dict) or not PLATFORM_KEY.match(k) or k in SYSTEM_FOLDERS:
            continue
        if got.get("removed") is True:  # a built-in the reviewer removed; the defaults would bring it back
            if k != FALLBACK_PLATFORM:
                out["platforms"].pop(k, None)
            continue
        if k not in out["platforms"]:  # one the reviewer added
            out["platforms"][k] = {"label": k.title(), "color": auto_color(k), "format": "text", "enabled": True,
                                   "connection": "", "notes": "", "custom": True}
        _apply_platform(out["platforms"][k], got, strict=False)
    return out


def auto_color(key: str) -> str:
    return AUTO_COLORS[int(hashlib.sha256(key.encode()).hexdigest(), 16) % len(AUTO_COLORS)]


def _apply_platform(cur: dict, got: dict, strict: bool) -> None:
    """Copy valid fields of `got` into a platform's settings; with strict, a bad field raises ValueError."""
    for f, val in got.items():
        ok = (
            (f == "enabled" and isinstance(val, bool))
            or (f in ("connection", "notes") and isinstance(val, str))
            or (f == "label" and isinstance(val, str) and 0 < len(val.strip()) <= 40)
            or (f == "color" and isinstance(val, str) and bool(COLOR.match(val)))
            or (f == "format" and val in FORMATS)
        )
        if ok:
            cur[f] = val.strip()[:500] if isinstance(val, str) else val
        elif strict and f not in ("custom", "remove"):
            raise ValueError(f"bad field {f}")


def platform_table(st: dict | None = None) -> dict:
    """Every folder the inbox knows: configured platforms (enabled or not), the system queues, and any
    other folder on disk. key -> {label, color, format, enabled, system}."""
    st = st or load_settings()
    out = {k: {"label": v["label"], "color": v["color"], "format": v["format"], "enabled": v["enabled"], "system": False}
           for k, v in st["platforms"].items()}
    for k, (lbl, color) in SYSTEM_FOLDERS.items():
        out[k] = {"label": lbl, "color": color, "format": "markdown", "enabled": True, "system": True}
    try:
        on_disk = [p.name for p in ROOT.iterdir() if p.is_dir() and visible(p)]
    except OSError:
        on_disk = []
    for k in on_disk:
        out.setdefault(k, {"label": k.replace("-", " ").title(), "color": auto_color(k), "format": "text", "enabled": True, "system": False})
    return out


def pinfo(key: str) -> tuple:
    """(label, color) for a platform folder, for chips and tabs."""
    t = platform_table().get(key)
    return (t["label"], t["color"]) if t else ((key.title() or "Other"), auto_color(key or "other"))


def feature(name: str) -> bool:
    return load_settings()["features"].get(name, True)


def clean_settings(body) -> dict:
    """Validate a settings POST: known keys only, bounded strings. Raises ValueError."""
    if not isinstance(body, dict):
        raise ValueError("settings must be an object")
    cur = load_settings()
    removed = {k for k in PLATFORM_DEFS if k not in cur["platforms"]}
    if "session_forget_days" in body:
        days = _forget_days_of(body["session_forget_days"])
        if days is None:
            raise ValueError(f"session_forget_days must be a whole number of days from {FORGET_RANGE[0]} to {FORGET_RANGE[1]}")
        cur["session_forget_days"] = days
    for k, v in (body.get("features") or {}).items():
        if k not in FEATURES or not isinstance(v, bool):
            raise ValueError(f"unknown feature {k}")
        cur["features"][k] = v
    for k, v in (body.get("voice") or {}).items():
        if k not in cur["voice"] or not isinstance(v, str):
            raise ValueError(f"unknown voice field {k}")
        cur["voice"][k] = v[:2000]
    if cur["voice"]["tone"] not in TONES:
        raise ValueError("unknown tone")
    for k, v in (body.get("platforms") or {}).items():
        if not isinstance(v, dict) or not PLATFORM_KEY.match(k) or k in SYSTEM_FOLDERS:
            raise ValueError(f"bad platform {k}")
        if v.get("remove") is True:
            if k == FALLBACK_PLATFORM:
                raise ValueError(f"{k} catches drafts with no platform: switch it off instead")
            cur["platforms"].pop(k, None)
            if k in PLATFORM_DEFS:
                removed.add(k)
            continue
        removed.discard(k)
        if k not in cur["platforms"] and k in PLATFORM_DEFS:  # adding a removed built-in back: its defaults return
            cur["platforms"][k] = dict(default_settings()["platforms"][k])
        elif k not in cur["platforms"]:  # adding one
            cur["platforms"][k] = {"label": k.title(), "color": auto_color(k), "format": "text", "enabled": True,
                                   "connection": "", "notes": "", "custom": True}
        try:
            _apply_platform(cur["platforms"][k], v, strict=True)
        except ValueError as e:
            raise ValueError(f"{k}: {e}") from None
    for k in removed:
        cur["platforms"][k] = {"removed": True}
    return cur


def save_settings(new: dict) -> None:
    REVIEW.mkdir(exist_ok=True)
    tmp = SETTINGS.with_suffix(".tmp")
    tmp.write_text(json.dumps(new, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(SETTINGS)


def settings_api() -> dict:
    """What an agent reads before writing a draft: voice, enabled platforms and how to send there."""
    st = load_settings()
    return {
        **st,
        "tone_text": TONES[st["voice"]["tone"]],
        "platform_info": {k: {"label": v["label"], "color": v["color"], "format": v["format"], "folder": k + "/"}
                          for k, v in st["platforms"].items()},
        "enabled_platforms": [k for k, v in st["platforms"].items() if v["enabled"]],
    }


SET_CSS = """
.set h2{margin:28px 0 8px;font-size:17px;scroll-margin-top:68px}.set #machines{scroll-margin-top:68px}.set .card{padding:6px 16px}
.set p.meta{display:block;margin:0 0 10px}.set code{overflow-wrap:anywhere}
.set .savebar[hidden]{display:none}
.set .tp>h2:first-child,.set #machines>h2{display:none}
.set .row2{display:flex;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--line)}
.set .row2:last-child{border:0}.set .row2 .t{flex:1;min-width:0}.set .row2 .t b{display:block}
.set .row2 .t span{color:var(--muted);font-size:13px}
.set .row2 .t{overflow-wrap:anywhere}.set .row2>button{flex:none;align-self:center}
.set .row2 .t>.meta{display:block;margin:6px 0 0}.set .row2 .t>.meta:empty{display:none}
.set .row2 .t>.hint{display:block;margin-top:8px}
.set .row2.none .t,.set .row2.none .t span{color:var(--muted)}
.set .sub{font-size:12px;font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);padding:10px 0 0}
.set .card.attn{border-left:3px solid var(--warn)}.set .card.bad{border-left:3px solid var(--no)}
.set button.sm{padding:5px 12px;font-size:13px}
.set button.danger{color:var(--no);border-color:color-mix(in srgb,var(--no) 45%,var(--line))}
.set button.danger:hover{background:var(--nobg);border-color:var(--no)}
.set .inl{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px}
.set .inl input[type=text],.set .inl input[type=password]{flex:1;min-width:0;width:auto}
.set .inl #pair-pin{max-width:150px;letter-spacing:.06em;font-variant-numeric:tabular-nums}
.set .grp{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap;margin:34px 0 -12px;padding-top:16px;border-top:1px solid var(--line);font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.set .grp span{font-weight:500;letter-spacing:0;text-transform:none}
.set input[type=text],.set input[type=password],.set input[type=number],.set select,.set textarea{width:100%;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit;font-size:14px}
.set label.f{display:block;font-size:13px;font-weight:600;margin:10px 0 4px}
.set .sw2{position:relative;width:40px;height:22px;flex:none}.set .sw2 input{opacity:0;width:0;height:0}
.set .sw2 span{position:absolute;inset:0;background:var(--line);border-radius:999px;cursor:pointer;transition:.15s}
.set .sw2 span:before{content:'';position:absolute;width:16px;height:16px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.15s}
.set .sw2 input:checked+span{background:var(--ok)}.set .sw2 input:checked+span:before{transform:translateX(18px)}
.set .sw2 input:disabled+span{opacity:.6;cursor:default}
.set .pc{width:36px;height:36px;padding:3px;border:1px solid var(--line);border-radius:8px;background:var(--bg);cursor:pointer;flex:none}
.set .pc::-webkit-color-swatch-wrapper{padding:0}.set .pc::-webkit-color-swatch{border:0;border-radius:5px}.set .pc::-moz-color-swatch{border:0;border-radius:5px}
.set .plat{padding:14px 0;border-bottom:1px solid var(--line)}.set .plat:last-child{border:0}
.set .plat.off .pg,.set .plat.off .pf{opacity:.55}
.set .ph{display:flex;gap:10px;align-items:center}.set .ph .pn{flex:1;min-width:0;font-weight:600}
.set .ph .pf{flex:none;min-width:78px;text-align:center;box-sizing:border-box;font-size:12px;color:var(--muted);background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:0 8px;line-height:26px}
.set .ph .pk{width:130px;flex:none}.set .ph select{width:auto;flex:none}.set .ph button{flex:none;height:36px;padding:0 16px}
.set .pg{display:grid;grid-template-columns:minmax(130px,170px) 1fr;gap:10px 12px;margin:12px 0 0 46px}
.set .pg label{display:flex;flex-direction:column;gap:4px;min-width:0}.set .pg label.wide{grid-column:1/-1}
.set .pg label span{font-size:12px;font-weight:600;color:var(--muted)}
.set .pdel,.set .ph button.pdel{width:32px;height:32px;flex:none;padding:0;display:flex;align-items:center;justify-content:center;border:1px solid transparent;border-radius:8px;background:none;color:var(--muted);cursor:pointer}
.set button.pdel:hover{color:var(--no);background:var(--nobg);border-color:transparent}
.set .plat.add .sub{padding:0 0 8px}
.set .plat input[type=text],.set .plat select{height:36px;padding-top:0;padding-bottom:0;line-height:normal}
.set select{appearance:none;-webkit-appearance:none;padding-right:34px;cursor:pointer;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' viewBox='0 0 12 8'%3E%3Cpath d='M1 1.5l5 5 5-5' fill='none' stroke='%23888' stroke-width='1.6' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 12px center;background-size:12px 8px}
.set .lock{font-size:12px;color:var(--muted)}
.set .savebar{position:sticky;bottom:0;background:var(--bg);border-top:1px solid var(--line);margin-top:6px;padding:12px 0;display:flex;gap:10px;align-items:center}
.set .savebar .meta{margin:0}
@media (max-width:600px){
 .set input[type=text],.set input[type=password],.set select,.set textarea,.set .ovl-box input[type=password]{font-size:16px}
 .set button.sm{min-height:38px;padding:6px 14px}
 .set .pg{grid-template-columns:1fr;margin-left:0}
 .set .plat.add .ph{flex-wrap:wrap}.set .plat.add .pn{flex:1 1 100%;order:-1}
 .set .plat.add .pk{flex:1;width:auto}
 .set .plat input[type=text],.set .plat select,.set .ph button{height:42px}
 .set .savebar .ok{min-width:120px;min-height:42px}
}
"""


def _switch(name: str, on: bool, disabled: bool = False) -> str:
    return (f"<label class='sw2'><input type='checkbox' data-k='{esc(name)}'{' checked' if on else ''}{' disabled' if disabled else ''}>"
            "<span></span></label>")


def reviewer_html() -> str:
    """The Reviewer block on /settings: whether approvals need the passcode, and the signed-in browsers."""
    if not reviewer_required():
        return ("<h2 id='sec-reviewer'>Reviewer</h2><div class='card attn'><div class='row2'><div class='t'><b>Approvals aren't protected</b>"
                "<span>Any program on an allowed device, agents included, can click Accept or save a rule. Set a passcode on the "
                "server and sign in once per browser: <code>python3 serve.py set-passcode</code>, or in the container "
                "<code>docker exec -it hiroba python3 /app/serve.py set-passcode</code>.</span></div></div></div>")
    rows = "".join(
        f"<div class='row2'><div class='t'><b>{esc(x.get('label') or 'a browser')}</b><span>{esc(x.get('ip') or '')} · "
        f"signed in {esc(ago(x.get('ts') or 0))} · seen {esc(ago(x.get('seen') or 0))}</span></div>"
        f"<button class='sm danger' onclick=\"revAct('revoke','{esc(x.get('id') or '')}')\">Sign out</button></div>"
        for x in reviewer_sessions()
    ) or "<div class='row2 none'><div class='t'><span>No browser is signed in.</span></div></div>"
    return (
        "<h2 id='sec-reviewer'>Reviewer</h2><p class='meta'>Approvals need the passcode once per browser. Agents can read the pages but can't act.</p>"
        f"<div class='card'><div class='sub'>Signed-in browsers</div>{rows}"
        "<div class='row2'><div class='t'><b>This browser</b><span>Signing out here sends you to the sign-in page.</span></div>"
        "<button class='sm' onclick=\"revAct('logout','')\">Sign out here</button></div></div>"
        + passkeys_html() +
        "<script>async function revAct(a,id){if(a==='pkdel'&&!confirm('Remove this passkey? It can no longer sign in or confirm an update.'))return;"
        "const r=await fetch(a==='pkdel'?'/api/passkey/remove':'/api/reviewer/'+a,{method:'POST',"
        "headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});"
        "if(a==='logout')location.href='/login';else if(r.ok)location.reload()}</script>"
    )


def login_tries_html() -> str:
    """Wrong passcode tries since the server started, shown at the top of /settings: it may need acting on."""
    if not reviewer_required() or not _login_seen["n"]:
        return ""
    return (f"<div class='card bad'><div class='row2'><div class='t'><b style='color:var(--no)'>{_login_seen['n']} wrong passcode "
            f"tr{'y' if _login_seen['n'] == 1 else 'ies'} since the server started</b><span>last from "
            f"{esc(_login_seen['ip'])} · {esc(ago(_login_seen['ts']))}. If that wasn't you, something on that "
            "device is guessing.</span></div></div></div>")


def passkeys_html() -> str:
    """Passkeys on /settings: the registered ones, and adding one from this browser when it can."""
    rows = "".join(
        f"<div class='row2'><div class='t'><b>{esc(k.get('label') or 'a passkey')}</b><span>{esc(k.get('rp') or '')} · "
        f"added {esc(ago(k.get('ts') or 0))} · {'used ' + esc(ago(k['used'])) if k.get('used') else 'not used yet'}</span></div>"
        f"<button class='sm danger' onclick=\"revAct('pkdel','{esc(k.get('id') or '')}')\">Remove</button></div>"
        for k in passkeys()
    ) or "<div class='row2 none'><div class='t'><span>No passkeys yet.</span></div></div>"
    host = getattr(_req, "pk_host", "")
    if host:
        add = ("<div class='row2'><div class='t'><b>Add a passkey from this device</b><span>Enter the passcode, then confirm with "
               "Face ID, a fingerprint or the device PIN.</span><form id='pkf' class='inl'>"
               "<input id='pkp' type='password' autocomplete='current-password' placeholder='Passcode'>"
               "<button class='sm pri'>Add passkey</button></form><div id='pkm' class='meta'></div></div></div>"
               f"<script>{PK_JS}document.getElementById('pkf').onsubmit=e=>{{e.preventDefault();"
               "pkAdd(document.getElementById('pkp').value,document.getElementById('pkm'))}}</script>")
    elif HOST_NAMES:
        links = ", ".join(f"<a href='https://{esc(h)}/settings'>https://{esc(h)}</a>" for h in sorted(HOST_NAMES))
        add = f"<div class='row2 none'><div class='t'><span>To add a passkey, open Settings at {links}.</span></div></div>"
    else:
        add = ("<div class='row2 none'><div class='t'><span>Passkeys need this inbox on an HTTPS name: put it behind a proxy, "
               "then list the name in <code>hostnames</code> and the proxy in <code>trusted_proxies</code>.</span></div></div>")
    return ("<h2 id='sec-passkeys'>Passkeys</h2><p class='meta'>Sign in, or confirm an update, with Face ID or a fingerprint "
            f"instead of typing the passcode.</p><div class='card'>{rows}{add}</div>")


def notify_html() -> str:
    """Settings -> Notifications: the devices that get a push when a card lands, and turning it on here."""
    head = ("<h2 id='sec-notify'>Notifications</h2><p class='meta'>A notification on your phone or computer when an agent "
            "puts a new card in the inbox. The message is encrypted for your device: the push service (Apple, Google, "
            "Mozilla) only carries it.</p>")
    if not webpush.available():
        return head + ("<div class='card'><div class='row2 none'><div class='t'><span>Notifications need the "
                       "<code>cryptography</code> package on the server (the container has it).</span></div></div></div>")
    rows = "".join(
        f"<div class='row2'><div class='t'><b>{esc(x.get('label') or 'a device')}</b><span>on since {esc(ago(x.get('ts') or 0))} · "
        f"{'last sent ' + esc(ago(x['sent'])) if x.get('sent') else 'nothing sent yet'}"
        f"{' · ' + str(x['fails']) + ' failed' if x.get('fails') else ''}</span></div>"
        f"<button class='sm' onclick=\"pushAct('test','{esc(x.get('id') or '')}')\">Test</button>"
        f"<button class='sm danger' onclick=\"pushAct('remove','{esc(x.get('id') or '')}')\">Remove</button></div>"
        for x in push_subs()
    ) or "<div class='row2 none'><div class='t'><span>No device gets notifications yet.</span></div></div>"
    https = ", ".join(f"<a href='https://{esc(h)}/settings#sec-notify'>https://{esc(h)}</a>" for h in sorted(HOST_NAMES))
    where = (f"Open Settings at {https} to turn them on." if https else
             "They need this inbox on an HTTPS name (a proxy; ADMIN.md, \"Behind an HTTPS proxy\") or opened as localhost.")
    add = ("<div class='row2'><div class='t'><b>This device</b><span id='pushm'>Checking…</span></div>"
           "<button class='sm pri' id='pushon' hidden onclick='pushOn()'>Turn on here</button></div>")
    js = ("<script>const PJ={method:'POST',headers:{'Content-Type':'application/json'}};"
          "async function pushAct(a,id){if(a==='remove'&&!confirm('Stop notifications on this device?'))return;"
          "const r=await fetch('/api/push/'+a,{...PJ,body:JSON.stringify({id})});"
          "if(a==='test'){const o=r.ok?await r.json():{};document.getElementById('pushm').textContent=r.ok?(o.sent?'Test sent':'Not sent: the push service refused it'):await r.text()}else if(r.ok)location.reload()}"
          "function b64(s){s=s.replace(/-/g,'+').replace(/_/g,'/');s+='='.repeat((4-s.length%4)%4);return Uint8Array.from(atob(s),c=>c.charCodeAt(0))}"
          "async function pushOn(){const m=document.getElementById('pushm');try{"
          "const kr=await fetch('/api/push/key');if(!kr.ok){m.textContent=await kr.text();return}const key=(await kr.json()).key;"
          "const reg=await navigator.serviceWorker.register('/sw.js');await navigator.serviceWorker.ready;"
          "if(await Notification.requestPermission()!=='granted'){m.textContent='Notifications are blocked for this site: allow them in the browser or system settings.';return}"
          "let sub=await reg.pushManager.getSubscription();if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:b64(key)});"
          "const r=await fetch('/api/push/subscribe',{...PJ,body:JSON.stringify({subscription:sub.toJSON()})});"
          "m.textContent=r.ok?'On for this device':await r.text();if(r.ok)setTimeout(()=>location.reload(),700)}catch(e){m.textContent='Could not turn them on: '+e.message}}"
          "(async function(){const m=document.getElementById('pushm'),b=document.getElementById('pushon');"
          "const ios=/iPhone|iPad/.test(navigator.userAgent),app=matchMedia('(display-mode: standalone)').matches||navigator.standalone;"
          f"if(!window.isSecureContext){{m.innerHTML={json.dumps(where)};return}}"
          "if(!('serviceWorker' in navigator)||!('PushManager' in window)){m.textContent=ios&&!app?"
          "'On iPhone and iPad: Share, then Add to Home Screen, open Hiroba from there and turn them on.':'This browser has no Web Push.';return}"
          "const reg=await navigator.serviceWorker.getRegistration('/');const sub=reg&&await reg.pushManager.getSubscription();"
          "if(sub&&Notification.permission==='granted'){m.textContent='On for this device.';return}"
          "m.textContent='Off on this device.';b.hidden=false})()</script>")
    return head + f"<div class='card'>{rows}{add}</div>" + js


def machines_html() -> str:
    """The Machines block on /settings: pending pairing requests, the PIN box, paired machines."""
    reqs = "".join(
        f"<div class='row2'><div class='t'><b>{esc(p['name'])}</b><span>wants to pair · {esc(p['ip'])} · {esc(ago(p['ts']))}</span></div>"
        f"<button class='sm' onclick=\"pairAct('deny','{esc(p['id'])}','')\">Deny</button></div>"
        for p in pending_pairs()
    )
    waiting = (f"<div class='sub'>Waiting for your PIN</div>{reqs}" if reqs else
               "<div class='row2 none'><div class='t'><span>No machine is asking to pair right now.</span></div></div>")
    approve = (
        "<div class='row2'><div class='t'><b>Approve with the PIN</b><span>The machine shows it after <code>board.py pair</code>. "
        "Only approve a request you started yourself.</span>"
        "<form class='inl' onsubmit='pairApprove();return false'>"
        "<input type='text' id='pair-pin' inputmode='numeric' autocomplete='off' placeholder='123-456' aria-label='Pairing PIN'>"
        "<button class='sm pri'>Approve</button></form>"
        "<div id='pair-msg' class='meta'></div></div></div>"
    )
    rows = []
    for d in load_devices():
        seen = ("last seen " + ago(d["last_seen"])) if d.get("last_seen") else "not seen yet"
        paired = datetime.fromtimestamp(d.get("created", 0)).strftime("%Y-%m-%d")
        rows.append(
            f"<div class='row2'><div class='t'><b>{esc(d.get('name', ''))}</b><span>{esc(d.get('ip', ''))} · paired {paired} · {esc(seen)}</span></div>"
            f"<button class='sm danger' onclick=\"pairAct('revoke','{esc(d.get('id', ''))}','{esc(d.get('name', ''))}')\">Revoke</button></div>"
        )
    devs = "".join(rows) or "<div class='row2 none'><div class='t'><span>No paired machines yet.</span></div></div>"
    shared = "is set" if TOKEN else "isn't set"
    # Pending requests and the PIN box come first on the page: they are the one thing here with a clock on it.
    return (
        "<div id='machines'><h2>Machines</h2><p class='meta'>To add an agent machine, run "
        f"<code>board.py pair --url http://&lt;this inbox&gt;:{PORT}</code> on it, then type the PIN it shows here.</p>"
        f"<div class='card{' attn' if reqs else ''}'>{waiting}{approve}</div>"
        f"<div class='card'><div class='sub'>Paired machines</div>{devs}</div>"
        "<p class='meta'>A paired machine gets a key of its own (stored here only as a hash) and access from its address. "
        f"Revoking a machine cuts only its key. The shared token in the config file {shared}; it keeps working alongside paired keys.</p></div>"
    )


def tabs_js(first: str, aliases: str = "{}", after: str = "") -> str:
    """Tabs driven by the URL hash, so a reload (Save, auto-refresh) and a shared link land on the same tab.
    `after(t)` runs on every switch; `aliases` maps old anchors to their tab."""
    return ("<script>(function(){const A=" + aliases + ";"
            "function show(t){t=A[t]||t;let el=null;"
            "if(!document.querySelector('.tp[data-t=\"'+t+'\"]')){el=t&&document.getElementById(t);const p=el&&el.closest('.tp');t=p?p.dataset.t:'" + first + "'}"
            "document.querySelectorAll('.tp').forEach(p=>p.hidden=p.dataset.t!==t);"
            "document.querySelectorAll('.stab a').forEach(a=>a.classList.toggle('on',a.getAttribute('href')==='#'+t));"
            "if(el)el.scrollIntoView({block:'center'});else history.replaceState(null,'','#'+t);" + after + "}"
            "document.querySelectorAll('.stab a').forEach(a=>a.onclick=e=>{e.preventDefault();show(a.getAttribute('href').slice(1))});"
            "addEventListener('hashchange',()=>show(location.hash.slice(1)));show(location.hash.slice(1))})()</script>")


SET_TABS = (("machines", "Machines"), ("sec-update", "Hub version"), ("sec-reviewer", "Reviewer"), ("sec-notify", "Notifications"),
            ("sec-features", "Features"), ("sec-voice", "Voice"), ("sec-platforms", "Platforms"))


def settings_page() -> bytes:
    st = load_settings()
    feats = "".join(
        f"<div class='row2'><div class='t'><b>{esc(lbl)}</b><span>{esc(help_)}</span></div>{_switch('features.' + k, st['features'][k])}</div>"
        for k, (lbl, help_, _) in FEATURES.items()
    ) + (
        "<div class='row2'><div class='t'><b>Prod go confirmation</b><span>A [go] card needs Go, then Confirm prod go. "
        "Always on: agents treat only a confirmed go as authorization.</span></div>"
        + _switch("locked", True, True) + "</div>"
        + "<div class='row2'><div class='t'><b>Forget a session after N days without activity</b>"
        "<span>A session counts as live until it ends or stays silent this long. Then its id, name history and "
        "machine binding are dropped; the id is never reissued. 1 to 365 days.</span></div>"
        f"<input type='number' min='{FORGET_RANGE[0]}' max='{FORGET_RANGE[1]}' step='1' style='width:90px' "
        f"data-k='session_forget_days' value='{st['session_forget_days']}' aria-label='Days without activity'></div>"
    )
    v = st["voice"]
    tones = "".join(f"<option value='{k}'{' selected' if v['tone'] == k else ''}>{esc(t)}</option>" for k, t in TONES.items())
    voice = (
        "<label class='f'>Sender name in previews</label>"
        f"<input type='text' data-k='voice.sender' value='{esc(v['sender'])}' placeholder='e.g. your name as it shows in Slack'>"
        f"<label class='f'>Tone</label><select data-k='voice.tone'>{tones}</select>"
        "<label class='f'>Language</label>"
        f"<input type='text' data-k='voice.language' value='{esc(v['language'])}' placeholder='Default: the language of the conversation'>"
        "<label class='f'>Instructions for agents</label>"
        f"<textarea data-k='voice.instructions' rows='4' placeholder='e.g. no em dashes, no sign-off, link PRs, keep it under 3 lines'>{esc(v['instructions'])}</textarea>"
    )
    fmt_opts = lambda cur: "".join(f"<option value='{f}'{' selected' if f == cur else ''}>{f}</option>" for f in FORMATS)
    plats = ""
    for k, p in st["platforms"].items():
        ek = esc(k)
        plats += (
            f"<div class='plat{'' if p['enabled'] else ' off'}' data-p='{ek}'>"
            "<div class='ph'>"
            f"<input type='color' class='pc' data-k='platforms.{ek}.color' value='{esc(p['color'])}' title='Tab and chip color' aria-label='Color'>"
            f"<input type='text' class='pn' data-k='platforms.{ek}.label' value='{esc(p['label'])}' title='Name shown on the tab' aria-label='Name'>"
            f"<code class='pf' title='Folder agents write drafts in'>{ek}/</code>"
            f"{_switch('platforms.' + k + '.enabled', p['enabled'])}"
            + (f"<button class='pdel' onclick=\"removePlat('{ek}')\" title='Remove platform' aria-label='Remove {esc(p['label'])}'><svg width='15' height='15' viewBox='0 0 16 16' aria-hidden='true'><path d='M2.5 4h11M6 4V2.5h4V4M4 4l.7 9.5h6.6L12 4M6.8 6.5v4.5M9.2 6.5v4.5' fill='none' stroke='currentColor' stroke-width='1.4' stroke-linecap='round' stroke-linejoin='round'/></svg></button>"
               if k != FALLBACK_PLATFORM else "<span class='pdel'></span>")
            + "</div>"
            "<div class='pg'>"
            f"<label><span>Preview</span><select data-k='platforms.{ek}.format'>{fmt_opts(p['format'])}</select></label>"
            f"<label><span>Sends through</span><input type='text' data-k='platforms.{ek}.connection' value='{esc(p['connection'])}' "
            "placeholder='e.g. Slack MCP, gh CLI, SMTP'></label>"
            f"<label class='wide'><span>Notes for agents</span><input type='text' data-k='platforms.{ek}.notes' value='{esc(p['notes'])}' "
            "placeholder='Channels, recipients, formatting rules'></label></div>"
            + "</div>"
        )
    plats += (
        "<div class='plat add' id='addp'><div class='sub'>Add a platform</div><div class='ph'>"
        "<input type='color' class='pc' id='np-color' value='#0e7490' aria-label='Color'>"
        "<input type='text' class='pn' id='np-label' placeholder='Name, e.g. Discord' aria-label='Name'>"
        "<input type='text' class='pk' id='np-key' placeholder='folder' aria-label='Folder'>"
        f"<select id='np-format' aria-label='Preview'>{fmt_opts('markdown')}</select>"
        "<button class='sm pri' onclick='addPlat()'>Add</button></div></div>"
    )
    body = (
        f"<style>{SET_CSS}</style><div class='set'><h1>Settings</h1>"
        + "<nav class='stab' role='tablist'>"
        + "".join(f"<a href='#{a}' role='tab'>{t}</a>" for a, t in SET_TABS)
        + "</nav>"
        # Alerts that need acting on stay above the tabs; each section is a tab panel.
        + login_tries_html()
        + "<div class='tp' data-t='machines'>" + machines_html() + "</div>"
        + "<div class='tp' data-t='sec-update' hidden>" + update_html() + "</div>"
        + "<div class='tp' data-t='sec-reviewer' hidden>" + reviewer_html() + "</div>"
        + "<div class='tp' data-t='sec-notify' hidden>" + notify_html() + "</div>"
        + f"<div class='tp' data-t='sec-features' hidden><h2 id='sec-features'>Features</h2><div class='card'>{feats}</div></div>"
        + f"<div class='tp' data-t='sec-voice' hidden><h2 id='sec-voice'>Voice</h2><div class='card' style='padding:6px 16px 14px'>{voice}</div></div>"
        + "<div class='tp' data-t='sec-platforms' hidden><h2 id='sec-platforms'>Platforms</h2><p class='meta'>Every platform switched on gets its tab, name and color in the menu, ready before its first draft. "
        "Agents write its drafts in its folder. The inbox only reviews: the agent sends through the connection you name here, "
        "so a platform with no connection stays draft-only.</p>"
        f"<div class='card'>{plats}</div>"
        "<p class='meta'>Saved in <code>.review/settings.json</code>. Agents read it from <code>/api/settings</code> before writing a draft. "
        "Access rules (allowed devices, port) stay in the config file on this machine.</p></div>"
        "<div class='savebar' hidden><button class='ok' onclick='saveSettings()'>Save</button><span id='saved' class='meta'>Features, Voice and Platforms save together.</span></div></div>"
        "<script>"
        # Tabs: the hash picks the panel, so a reload (after Save) and old #sec-… links land on the same tab.
        "function markTabs(){document.querySelectorAll('.stab a').forEach(a=>{const p=document.querySelector('.tp[data-t=\"'+a.getAttribute('href').slice(1)+'\"]');"
        "a.classList.toggle('flag',!!(p&&p.querySelector('.card.attn,.card.bad')))})}markTabs();"
        "function collect(){const out={features:{},voice:{},platforms:{}};"
        "document.querySelectorAll('.set [data-k]').forEach(e=>{if(e.disabled)return;const k=e.dataset.k.split('.');"
        "const v=e.type==='checkbox'?e.checked:e.type==='number'?parseInt(e.value,10):e.value;if(k[0]==='platforms'){(out.platforms[k[1]]=out.platforms[k[1]]||{})[k[2]]=v}"
        "else if(k.length===1)out[k[0]]=v;else if(out[k[0]])out[k[0]][k[1]]=v});return out}"
        "async function post(out){const r=await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(out)});"
        "document.getElementById('saved').textContent=r.ok?'Saved':'Error: '+await r.text();if(r.ok)setTimeout(()=>location.reload(),500);return r.ok}"
        "function saveSettings(){post(collect())}"
        "document.querySelector('.set').addEventListener('input',e=>{if(e.target.dataset&&e.target.dataset.k)"
        "document.getElementById('saved').textContent='Unsaved changes'});"
        "function addPlat(){const key=document.getElementById('np-key').value.trim().toLowerCase(),label=document.getElementById('np-label').value.trim();"
        "if(!key||!label){document.getElementById('saved').textContent='Give the new platform a name and a folder';return}"
        "const out=collect();out.platforms[key]={label,color:document.getElementById('np-color').value,format:document.getElementById('np-format').value,enabled:true};post(out)}"
        "function removePlat(k){if(!confirm('Remove this platform? Drafts already in its folder stay there. Add it back with the same folder to restore it.'))return;const out=collect();out.platforms[k]={remove:true};post(out)}"
        "document.getElementById('np-label').addEventListener('input',e=>{const k=document.getElementById('np-key');"
        "if(!k.dataset.touched)k.value=e.target.value.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'')});"
        "document.getElementById('np-key').addEventListener('input',e=>e.target.dataset.touched='1');"
        "const J={method:'POST',headers:{'Content-Type':'application/json'}};"
        "async function pairApprove(){const pin=document.getElementById('pair-pin').value.trim();if(!pin)return;"
        "const r=await fetch('/api/pair/approve',{...J,body:JSON.stringify({pin})});const m=document.getElementById('pair-msg');"
        "if(r.ok){m.textContent='Paired '+(await r.json()).name;setTimeout(()=>location.reload(),800)}else m.textContent=await r.text()}"
        "async function pairAct(a,id,name){if(a==='revoke'&&!confirm('Revoke '+name+'? Its key stops working right away.'))return;"
        "const r=await fetch('/api/pair/'+a,{...J,body:JSON.stringify({id})});if(r.ok)location.reload()}"
        # New requests show up without a reload, so unsaved settings edits survive: swap only the Machines block.
        "setInterval(async()=>{const p=document.getElementById('pair-pin');if(document.activeElement===p||p.value)return;"
        "const n=new DOMParser().parseFromString(await (await fetch('/settings')).text(),'text/html').getElementById('machines');"
        "const o=document.getElementById('machines');if(n&&o&&n.innerHTML!==o.innerHTML){o.replaceWith(n);markTabs()}},5000);"
        "</script>"
        + tabs_js("machines", "{'sec-passkeys':'sec-reviewer'}",
                  "document.querySelector('.set .savebar').hidden=!['sec-features','sec-voice','sec-platforms'].includes(t);")
    )
    return page("Settings", body, "settings", "", drafts())


def context_chip(dest: str) -> str:
    """For a decision card: what it is about, read from its Destination line (GitHub #N, Linear ABC-1...)."""
    m = re.search(r"github\.com/[^/\s)]+/([^/\s)]+)/(?:pull|issues)/(\d+)", dest or "")
    if m:
        return f"<span class='chip' style='background:{pinfo('github')[1]}'>GitHub {esc(m.group(1))}#{m.group(2)}</span>"
    m = re.search(r"linear\.app/[^\s)]*/issue/([A-Z][A-Z0-9]*-\d+)", dest or "")
    if m:
        return f"<span class='chip' style='background:{pinfo('linear')[1]}'>Linear {esc(m.group(1))}</span>"
    m = re.search(r"atlassian\.net/browse/([A-Z][A-Z0-9]*-\d+)", dest or "")
    if m:
        return f"<span class='chip' style='background:{pinfo('jira')[1]}'>Jira {esc(m.group(1))}</span>"
    if re.search(r"slack\.com/archives/|(?<![\w-])#[a-z][\w-]+ \(C[A-Z0-9]+\)", dest or ""):
        return f"<span class='chip' style='background:{pinfo('slack')[1]}'>Slack</span>"
    return ""


# ---------- session board ----------

SESSIONS = ROOT / ".sessions"
CLAIMS = ROOT / ".claims"
BOARD_CSS = """
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px;margin:10px 0 24px}
.quiet summary{cursor:pointer;display:flex;gap:10px;align-items:baseline}.quiet summary h2{display:inline;margin:0}.quiet .sc{opacity:.65}
.sc{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;box-shadow:var(--shadow);border-left:4px solid var(--muted)}
.sc.working{border-left-color:var(--ok)}.sc.waiting{border-left-color:var(--warn)}.sc.blocked{border-left-color:var(--no)}.sc.stale{opacity:.65}
.sc h3{margin:0;font-size:15px;display:flex;gap:8px;align-items:center}.sc h3 span.st{margin-left:auto;font-size:12px;font-weight:600}
.sc h3 .sid{font-size:12px;font-weight:400;color:var(--muted)}.sc h3 .sid::before{content:"· "}
.msg .sid,.cl .sid{font-size:11px;font-weight:400;color:var(--muted)}.msg .sid::before{content:"· "}
.st.working{color:var(--ok)}.st.waiting{color:var(--warn)}.st.idle,.st.stale{color:var(--muted)}
.sc .meta{color:var(--muted);font-size:12px;word-break:break-all}.sc .task{margin:6px 0 2px;font-weight:600}
.sc ul{margin:4px 0 0;padding-left:18px;font-size:13px}.sc .blk{color:var(--no);font-size:13px;margin-top:4px}
.sc .ls.on{color:var(--ok)}.sc .ls b{color:var(--no)}
.sc .ask{font-size:12px;color:var(--muted);margin-top:6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.summary{display:flex;gap:10px;flex-wrap:wrap;margin:6px 0 4px}.summary span{background:var(--card);border:1px solid var(--line);border-radius:999px;padding:2px 12px;font-size:13px}
table.cl{display:table;width:100%;font-size:13px;background:var(--card)}
.msgs{display:flex;flex-direction:column;gap:8px;margin:10px 0 24px;max-height:520px;overflow:auto}
.msg{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:9px 12px;box-shadow:var(--shadow)}
.msg:target{border-color:var(--acc)}
.msg .mh{font-size:13px;display:flex;gap:6px;align-items:baseline;flex-wrap:wrap}.msg .mt{margin-left:auto;color:var(--muted);font-size:12px}
.msg .tk{color:var(--muted);margin-right:6px}.msg .tk.ok{color:var(--ok)}
.msg .vf{font-size:11px;color:var(--ok);border:1px solid var(--ok);border-radius:999px;padding:0 6px}
.say{display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start;margin:8px 0}.say textarea{flex:1;min-width:200px;font:inherit;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:7px 10px}
.msg .mb{margin-top:4px;font-size:14px;white-space:pre-wrap;word-break:break-word}
"""


def _read_json(p: Path) -> dict:
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


BORN = None  # how a new session counts the logs it starts after: None = their length now; migrate_ids uses (0, 0)
_SWEEP_AT = [0.0]


def _status_file(id_: str) -> Path:
    return SESSIONS / "by-id" / f"{id_}.json"


def purge_sessions() -> int:
    """Drop every session with no sign of life for session_forget_days: its record, names, status and
    read cursors. Its id stays in ids-retired.jsonl, so it is never issued again."""
    before = set(ids.load(ROOT)["sessions"])
    n = ids.sweep(ROOT, forget_days=forget_days())
    if not n:
        return 0
    gone = before - set(ids.load(ROOT)["sessions"])
    with POLLS_LOCK:
        d = polls()
        if any(i in d for i in gone):
            _save_polls({k: v for k, v in d.items() if k not in gone})
    for i in gone:
        try:
            _status_file(i).unlink()
        except OSError:
            pass
        LISTENERS.pop(i, None)
        MSG_LISTENERS.pop(i, None)
    return n


def _status_owner(n: str, ts: float, beat_sid: dict, ended_at: dict, now: float, win: float, fd: int):
    """The session an old name-keyed status belongs to: the one live session called that, else the
    session of the newest heartbeat with that name, else (for a status inside the window) a new named
    session. A name whose heartbeat ended after the status was written is that ended session's: it is
    never turned into a named session of its own."""
    try:
        return ids.actor(ROOT, n, caller="local", mint=False, forget_days=fd)
    except ids.IdError as e:
        if e.error == "ambiguous" or e.code == 503:
            raise
    hn = ids.norm(n)
    rec = ids.by_sid(ROOT, beat_sid[hn][1]) if hn in beat_sid else None
    if rec is not None:
        return rec
    if now - ts > win or ended_at.get(hn, 0) >= ts:
        return None
    return ids.actor(ROOT, n, caller="local", mint=True, born=BORN, forget_days=fd)


def sync_sessions() -> dict:
    """Bring the files into line with the registry; cheap when there is nothing to do. It gives an id
    to every live heartbeat file that has none (a session that started before ids, or under an old
    local hook), follows a rename the heartbeat shows, moves name-keyed statuses (an old local
    board.py still writes them) to by-id/, and adds owner_id to live claims. It is both the one-time
    migration and the compatibility path. Returns how much it did."""
    out = {"sessions": 0, "statuses": 0, "claims": 0, "unresolved": 0}
    now, fd = time.time(), forget_days()
    win = fd * 86400
    with BOARD_LOCK:
        beat_sid, ended_at = {}, {}  # heartbeat name -> its newest sid; name -> when its newest heartbeat ended
        for f in SESSIONS.glob("*.json"):
            d = _read_json(f)
            sid, ts = d.get("sid"), d.get("ts")
            if not isinstance(sid, str) or not SID_RE.fullmatch(sid) or isinstance(ts, bool) or not isinstance(ts, (int, float)):
                continue
            hn = ids.norm(d.get("name"))
            if hn and ts >= beat_sid.get(hn, (0, ""))[0]:
                beat_sid[hn] = (ts, sid)
                ended_at[hn] = ts if d.get("state") == "ended" else 0
            # A session that ended over an hour ago is off the board, so it gets no id; one that ended
            # within the hour still shows (greyed) and does.
            if now - ts > win or (d.get("state") == "ended" and now - ts > 3600):
                continue
            host, name = str(d.get("host") or ""), sender_name(d.get("name"))
            rec = ids.by_sid(ROOT, sid, host)
            if rec is not None and (not name or name == rec.get("name")):
                continue
            try:
                ids.ensure(ROOT, sid, host=host, kind="claude", name=name,
                           caller="shared" if host else "local", born=BORN, forget_days=fd)
            except ids.IdError as e:
                if e.code == 503:  # busy or unusable registry: stop, do not half-migrate
                    raise
                continue
            out["sessions"] += rec is None
        for f in sorted((SESSIONS / "by-name").glob("*.json")):
            d = _read_json(f)
            n, sid = d.get("name"), d.get("sid")
            if not isinstance(n, str) or not n:
                continue
            ts = d.get("ts") if isinstance(d.get("ts"), (int, float)) else 0
            try:
                rec = ids.by_sid(ROOT, sid) if isinstance(sid, str) and sid else None
                if rec is not None:  # the status says which session it belongs to: the name is an alias of it
                    ids.ensure(ROOT, rec["sid"], host=rec.get("host", ""), kind=rec["kind"], alias=n,
                               caller="local", forget_days=fd)
                    rec = ids.get(ROOT, rec["id"])
                else:
                    rec = _status_owner(n, ts, beat_sid, ended_at, now, win, fd)
            except ids.IdError as e:
                if e.code == 503:  # busy or unusable registry: stop, do not half-migrate
                    raise
                rec = None
            if rec is None:
                out["unresolved"] += 1
                continue
            dest = _status_file(rec["id"])
            cur = board.read(dest)
            new = dict(cur if cur.get("ts", 0) > ts else d)
            new["id"], new["name"] = rec["id"], rec.get("name") or rec["id"]
            if rec["kind"] == "name":
                new.pop("sid", None)  # a named session has no host session id
            if new != cur:
                dest.parent.mkdir(parents=True, exist_ok=True)
                board.write(dest, new)
            try:
                f.unlink()
            except OSError:
                pass
            out["statuses"] += 1
        for f in CLAIMS.glob("*.json"):
            c = _read_json(f)
            if c.get("owner_id") or not c.get("owner") or c.get("expires", 0) <= now:
                continue
            try:
                rec = ids.actor(ROOT, str(c["owner"]), caller="local", mint=False, forget_days=fd)
            except ids.IdError as e:
                if e.code == 503:  # busy or unusable registry: stop, do not half-migrate
                    raise
                continue
            c["owner_id"] = rec["id"]
            board.write(f, c)
            out["claims"] += 1
        if now - _SWEEP_AT[0] > 60:
            _SWEEP_AT[0] = now
            try:
                purge_sessions()
            except ids.IdError as e:  # a busy lock or a registry it will not touch: try again next minute
                print(f"Session purge skipped: {e.message}", flush=True)
    fold_merged()
    return out


def migrate_ids() -> None:
    """The one-time upgrade to session ids (the first start of a hub that has them), under BORN = (0, 0):
    these sessions predate the stamp, so they keep the mail and clicks addressed to their names."""
    global BORN
    if ids.migrated(ROOT):
        return
    BORN = lambda: (0, 0)
    try:
        done = sync_sessions()
        moved = 0
        with OWNERS_LOCK:  # card owners: the id of whoever posted each card, found by session id, then by name
            owners = load_owners()
            for rel, o in owners.items():
                if not isinstance(o, dict) or o.get("owner_id") or not o.get("owner"):
                    continue
                rec = ids.by_sid(ROOT, o["sid"]) if o.get("sid") else None
                try:
                    rec = rec or ids.actor(ROOT, str(o["owner"]), caller="local", mint=False, forget_days=forget_days())
                except ids.IdError as e:
                    if e.code == 503:  # busy or unusable registry: stop, do not half-migrate
                        raise
                    continue
                o["owner_id"] = rec["id"]
            if owners:
                tmp = OWNERS.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
                tmp.write_text(json.dumps(owners, indent=1, ensure_ascii=False))
                os.replace(tmp, OWNERS)
        lost = done["unresolved"]
        with POLLS_LOCK:  # read cursors: rekeyed from names to ids; a name with no live session is dropped
            old = polls()
            if old:
                backup = POLLS.with_name("polls.pre-ids.json")
                if not backup.exists():  # the first copy is the one worth keeping
                    backup.write_text(POLLS.read_text())
                fresh: dict = {}
                for key, v in old.items():
                    try:
                        rec = ids.actor(ROOT, key, caller="local", mint=False, forget_days=forget_days())
                    except ids.IdError as e:
                        if e.code == 503:  # busy or unusable registry: stop, do not half-migrate
                            raise
                        # A 0.13 listener known only from polls.json (no status, no heartbeat): it still
                        # has mail waiting past its cursors, so it becomes a named session that starts
                        # at those cursors and gets that mail once.
                        cur = lambda k: v[k] if isinstance(v.get(k), int) and not isinstance(v.get(k), bool) and v[k] >= 0 else 0
                        try:
                            rec = ids.actor(ROOT, key, caller="shared", mint=True, born=lambda: (cur("msg"), cur("click")),
                                            forget_days=forget_days())
                        except ids.IdError as e2:
                            if e2.code == 503:
                                raise
                            lost += 1
                            continue
                    fresh[rec["id"]] = _higher(fresh.get(rec["id"], {}), v)
                    moved += 1
                _save_polls(fresh)
        ids.stamp_migrated(ROOT)
    finally:
        BORN = None
    print(f"Session ids: migrated {done['sessions']} sessions, {done['statuses']} statuses, "
          f"{moved} read cursors ({lost} names had no live session)", flush=True)


def start_migration(tries: int = 5, wait: float = 0.5) -> None:
    """migrate_ids() at hub start. A busy registry lock (503) is retried briefly; if it stays busy, or the
    registry file is unusable, the hub logs it and starts anyway (it answers 503 until it is fixed)."""
    for k in range(tries):
        try:
            migrate_ids()
            return
        except ids.IdError as e:
            if e.error != "busy" or k == tries - 1:
                print(f"Session ids: migration skipped ({e.message})", flush=True)
                return
            time.sleep(wait)


def board_data() -> dict:
    """The sessions on the board, keyed by id: {"sessions": {id: public() + beat + stat}, "claims", "now"}.
    A session is on it with a heartbeat from the last session_forget_days that did not end over an hour
    ago, or a status in the same window whose session did not end over an hour after the status."""
    sync_sessions()
    now, fd = time.time(), forget_days()
    win = fd * 86400
    sessions = {}
    for rec in list(ids.load(ROOT)["sessions"].values()):
        if rec.get("merged"):
            continue
        b, s = ids.beat_of(ROOT, rec), _read_json(_status_file(rec["id"]))
        if not b.get("ts"):
            b = {}
        # A heartbeat says it ended itself; a session with no heartbeat (cli, named) is ended by its record.
        ended_at = b["ts"] if b.get("state") == "ended" else (rec.get("ended") or 0)
        gone = bool(ended_at) and now - ended_at > 3600
        beat = b if b and now - b["ts"] <= win and not gone else {}
        # A task status lives as long as its session: it goes once the session ended (an hour on)
        # or nothing came from it for the window. Otherwise every session that ever reported a task
        # would stay on the board as a stale card for good.
        if s and (now - max(s.get("ts", 0), b.get("ts", 0)) > win or (gone and ended_at >= s.get("ts", 0))):
            s = {}
        if beat or s:
            sessions[rec["id"]] = {**ids.public(ROOT, rec, now, fd), "beat": beat, "stat": s}
    claims = [c for c in (_read_json(f) for f in CLAIMS.glob("*.json")) if c.get("expires", 0) > now]
    return {"sessions": sessions, "claims": claims, "now": now}


def board_api() -> dict:
    """What /api/board answers: `beats` and `stats` still keyed by session name (its id when it has
    none) for older clients, each entry with its `id`, plus `sessions`, a flat list with the ids."""
    d = board_data()
    beats, stats, flat = {}, {}, []
    for id_, s in d["sessions"].items():
        key, b, st = s["name"] or id_, s["beat"], s["stat"]
        if b and b.get("ts", 0) >= beats.get(key, {}).get("ts", 0):
            beats[key] = {**b, "id": id_}
        if st and st.get("ts", 0) >= stats.get(key, {}).get("ts", 0):
            stats[key] = {**st, "id": id_}
        flat.append({"id": id_, "name": s["name"], "names": s["names"], "host": s["host"], "kind": s["kind"],
                     "state": s["state"], "was": s["was"], "aka": s["aka"],
                     "listening": msg_state(ids.get(ROOT, id_))["listening"],
                     "task": st.get("task", ""), "card": st.get("card", ""), "blocker": st.get("blocker", ""),
                     "ts": b.get("ts") or st.get("ts") or 0, "beat_ts": b.get("ts") or 0})
    if not feature("prompts"):
        for b in beats.values():
            b.pop("last_prompt", None)
    return {"beats": beats, "stats": stats, "claims": d["claims"], "sessions": flat, "now": d["now"]}


QUIET_AFTER = 6 * 3600  # idle or stale this long, a session folds into the Quiet group


def is_quiet(st: str, b: dict, s: dict, now: float) -> bool:
    return st in ("idle", "stale") and now - max(b.get("ts") or 0, s.get("ts") or 0) > QUIET_AFTER


def session_state(b: dict, s: dict, now: float) -> str:
    if not b:
        return "stale"
    age = now - b["ts"]
    st = b.get("state", "idle")
    if st == "working" and age > 2 * 3600:
        return "stale"
    if st == "waiting" and "waiting for your input" in (b.get("detail") or ""):
        return "idle"
    return st


# Stops at "|" so Slack's <url|label> keeps its label out of the link target.
MSG_LINK = re.compile(r"https?://[^\s<>\"'`|]+")


def linkify(text: str, short: bool = True) -> str:
    """Escaped text with its http(s) URLs as real links, for plain HTML that never goes through
    Markdown. Split first, then escape each piece: linking already-escaped text would let a URL
    swallow entities like &#x27;. short=False shows each URL in full, for text the reviewer
    accepts byte for byte."""
    out, last = [], 0
    for m in MSG_LINK.finditer(text):
        url = m.group(0).rstrip(".,;:!?)")
        out.append(esc(text[last:m.start()]))
        out.append(f"<a href='{esc(url)}' target='_blank' rel='noopener'>{esc(short_url(url) if short else url)}</a>")
        last = m.start() + len(url)
    out.append(esc(text[last:]))
    return "".join(out)


def listen_html(rec) -> str:
    """One line on a session's board card: is it listening for messages, and how many wait for it."""
    s = msg_state(rec)
    if s["listening"]:
        txt, cls = "listening", "on"
    elif s["last"]:
        t = datetime.fromtimestamp(s["last"])
        txt, cls = "deaf since " + t.strftime("%H:%M" if t.date() == datetime.now().date() else "%b %d %H:%M"), "off"
    else:
        txt, cls = "never listened", "off"
    unread = f" · <b>{s['unread']} unread</b>" if s["unread"] else ""
    return f"<div class='meta ls {cls}'>messages: {txt}{unread}</div>"


def end_html(name: str, id_) -> str:
    """One end of a message: the name it had when sent, and its id beside it (when it had one)."""
    code = f"<code class='sid'>{esc(str(id_))}</code>" if id_ and id_ not in ("*", "user") and id_ != name else ""
    return f"<b>{esc(name)}</b>{code}"


def message_html(m: dict, seen: dict | None = None) -> str:
    try:
        ts = datetime.fromisoformat(m["ts"]).timestamp()
        when = f"<span title='{esc(m['ts'])}'>{esc(ago(ts))}</span>"
    except (KeyError, ValueError):
        when = ""
    to = "<i>everyone</i>" if m.get("to") == "*" else end_html(str(m.get("to", "")), m.get("to_id"))
    re_ = m.get("re")
    reply = f" · re <a href='#m{re_}'>#{re_}</a>" if isinstance(re_, int) else ""
    mid = int(m.get("id", 0))
    tick, to_name = "", str(m.get("to", ""))
    if seen is not None and to_name not in ("*", "user"):  # one named reader: has its cursor passed this message?
        reader = m.get("to_id") or to_name  # cursors are kept by id; a line from before ids has only the name
        tick = (f"<span class='tk ok' title='read by {esc(to_name)}'>✓</span>" if mid <= seen.get(reader, 0)
                else f"<span class='tk' title='not read by {esc(to_name)} yet'>…</span>")
    vf = ("<span class='vf' title='sent by the signed-in reviewer'>verified</span>"
          if m.get("verified") is True and m.get("from") == "user" else "")
    return (f"<div class='msg' id='m{mid}'><div class='mh'>{end_html(str(m.get('from', '')), m.get('from_id'))}{vf} → {to}{reply}"
            f"<span class='mt'>{tick}#{mid} · {when}</span></div>"
            f"<div class='mb'>{linkify(str(m.get('body', '')))}</div></div>")


def say_html(sessions: list) -> str:
    """The reviewer's compose box on the Sessions page. Only a signed-in reviewer gets it: what it
    sends is stamped from "user" and verified, so it must never be open to every allowed device."""
    if not getattr(_req, "required", False):
        return ("<div class='meta'>To message sessions from here, set a reviewer passcode "
                "(<code>serve.py set-passcode</code>) and sign in.</div>")
    if not getattr(_req, "signed_in", False):
        return "<div class='meta'><a href='/login'>Sign in</a> to message sessions from here.</div>"
    opts = "<option value='*'>everyone</option>" + "".join(
        f"<option value='{esc(i)}'>{esc(n + ' · ' + i if n else i)}</option>" for i, n in sessions)
    return ("<form id='say' class='say'><select id='say-to' aria-label='To'>" + opts + "</select>"
            "<textarea id='say-body' rows='2' maxlength='8000' placeholder='Message a session as yourself'></textarea>"
            "<label class='meta' title='Reaches a running turn after its current tool call, instead of waiting for the turn to end'>"
            "<input type='checkbox' id='say-urgent'> urgent</label>"
            "<button type='submit'>Send</button><span id='say-st' class='meta'></span></form>")


def owner_cell(label: str, oid: str = "", extra: str = "") -> str:
    """A table cell naming a card's owner: the session's current name, its id in the tooltip."""
    rec = ids.get(ROOT, oid) if oid else None
    if rec is not None:
        label, oid = rec.get("name") or rec["id"], rec["id"]
    return f"<td title='{esc(oid)}'{extra}>{esc(label)}</td>" if oid else f"<td{extra}>{esc(label)}</td>"


def board_page() -> bytes:
    d = board_data()
    now, sessions, claims = d["now"], d["sessions"], d["claims"]
    f = load_settings()["features"]
    order = {"waiting": 0, "working": 1, "idle": 2, "stale": 3, "quiet": 4, "ended": 5}
    rows = []
    for id_, sx in sessions.items():
        b, s = sx["beat"], sx["stat"]
        st = session_state(b, s, now)
        rows.append((order.get(st, 5), -(b.get("ts") or s.get("ts") or 0), id_, sx, b, s, st))
    rows.sort()
    counts = {}
    cards, quiet = [], []
    for _, _, id_, sx, b, s, st in rows:
        q = is_quiet(st, b, s, now)
        counts["quiet" if q else st] = counts.get("quiet" if q else st, 0) + 1
        cls = st + (" blocked" if s.get("blocker") else "")
        label = {"waiting": "needs you", "working": "working", "idle": "idle", "stale": "stale", "ended": "ended"}.get(st, st)
        since = ago(b["ts"]) if b else (ago(s["ts"]) if s.get("ts") else "")
        where = ""
        if b.get("cwd"):
            where = esc(b["cwd"].replace(str(Path.home()), "~")) + (f" @ <code>{esc(b['branch'])}</code>" if b.get("branch") else "")
        if b.get("host"):  # a session on another machine, reported over /api/beat
            where = f"<b>{esc(b['host'])}</b>" + (f": {where}" if where else "")
        name = sx["name"]
        title = (f"{esc(name)}<code class='sid' title='board.py send --to {esc(id_)}'>{esc(id_)}</code>" if name else esc(id_))
        names_line = " · ".join(x for x in (f"was {esc(sx['was'])}" if sx["was"] else "",
                                            f"aka {esc(', '.join(sx['aka']))}" if sx["aka"] else "") if x)
        names_line = (f"<div class='meta' title='{esc('names: ' + ', '.join(sx['names']))}'>{names_line}</div>"
                      if names_line else "")
        task = f"<div class='task'>{esc(s['task'])}</div>" if s.get("task") else "<div class='meta'>no task reported</div>"
        card = f"<div class='meta'>card: <a href='{href(s['card'])}'>{esc(Path(s['card']).stem)}</a></div>" if s.get("card") else ""
        mine = {id_, *ids.names_of(ids.get(ROOT, id_) or {})}
        held = "" if not f["claims"] else "".join(
            f"<div class='meta'>holds: <a href='{href(c['card'])}'>{esc(Path(c['card']).stem)}</a> until {datetime.fromtimestamp(c['expires']).strftime('%H:%M')}</div>"
            for c in claims if (c.get("owner_id") or c.get("owner")) in mine)
        # linkify, not autolink: these are plain <li>s, which the page doesn't run Markdown on.
        pts = "".join(f"<li>{linkify(p['text'])}</li>" for p in reversed(s.get("points", [])[-3:]))
        pts = f"<ul>{pts}</ul>" if pts else ""
        blk = f"<div class='blk'>blocked: {esc(s['blocker'])}</div>" if s.get("blocker") else ""
        wait = f"<div class='blk'>{esc(b.get('detail', ''))}</div>" if st == "waiting" and b.get("detail") else ""
        ask = f"<div class='ask' title='{esc(b['last_prompt'])}'>last ask: {esc(b['last_prompt'])}</div>" if f["prompts"] and b.get("last_prompt") else ""
        lis = listen_html(ids.get(ROOT, id_)) if f["messages"] else ""
        (quiet if q else cards).append(
            f"<div class='sc {cls}'><h3>{title}<span class='st {st}'>{label} · {esc(since)}</span></h3>"
            f"<div class='meta'>{where}</div>{names_line}{task}{card}{held}{pts}{blk}{wait}{lis}{ask}</div>"
        )
    summary = "".join(f"<span>{k}: <b>{v}</b></span>" for k, v in sorted(counts.items(), key=lambda kv: order.get(kv[0], 9)))
    items = drafts()
    pending = [x for x in items if x["status"] == "pending"]
    owner_of = card_owners(claims, stats_of(d))
    inbox = "".join(
        f"<tr><td>{chip(x['platform'])}</td><td><a href='{href(x['rel'])}'>{esc(x['name'])}</a></td>"
        f"{owner_cell(*owner_of.get(x['rel'], ('', '', ''))[::2])}<td>{ago(x['mtime'])}</td></tr>"
        for x in pending
    ) or "<tr><td colspan=4>Nothing pending.</td></tr>"
    backlog = [x for x in items if x["platform"] == "backlog" and x["status"] in ("pending", "updating")]
    bl = "".join(
        f"<tr><td><a href='{href(x['rel'])}'>{esc(x['name'])}</a></td>"
        f"{owner_cell(*(owner_of[x['rel']][::2] if x['rel'] in owner_of else ('open', '')))}<td>{ago(x['mtime'])}</td></tr>"
        for x in backlog
    ) or "<tr><td colspan=3>Empty. Ready tasks go in backlog/.</td></tr>"
    other = [c for c in claims if c["card"] not in {x["rel"] for x in items}]
    oc = "".join(f"<tr><td>{esc(c['card'])}</td>{owner_cell(c['owner'], c.get('owner_id', ''))}<td>{datetime.fromtimestamp(c['expires']).strftime('%H:%M')}</td><td>{esc(c.get('note', ''))}</td></tr>" for c in other)
    seen = {k: v.get("msg", 0) for k, v in polls().items()}  # how far each session has read
    msgs = "".join(message_html(m, seen) for m in recent_messages()) if f["messages"] else ""
    msgs = msgs or "<div class='empty'>No messages yet. Sessions send them with <code>board.py send</code>.</div>"
    people = sorted(((i, sx["name"]) for i, sx in sessions.items() if sx["state"] not in ("ended", "stale")),
                    key=lambda t: (t[1] or t[0], t[0]))
    body = (
        f"<style>{BOARD_CSS}</style><h1>Sessions</h1>"
        + "<nav class='stab' role='tablist'>"
        + "".join(f"<a href='#{t}' role='tab'{' class=flag' if hot else ''}>{lbl}<span class='n'>{n}</span></a>"
                  for t, lbl, n, hot, on in (
                      ("sessions", "Sessions", len(cards), counts.get("waiting", 0) > 0, True),
                      ("messages", "Messages", len(recent_messages()) if f["messages"] else 0, False, f["messages"]),
                      ("inbox", "Inbox", len(pending), bool(pending), True),
                      ("backlog", "Backlog", len(backlog), False, f["backlog"]),
                      ("claims", "Claims", len(other), False, bool(other) and f["claims"]),
                  ) if on)
        + "</nav>"
        + f"<div class='tp' data-t='sessions'><div class='summary'>{summary}</div>"
        f"<div class='grid'>{''.join(cards) or ('' if quiet else '<div class=empty>No session has reported yet.</div>')}</div>"
        + (f"<details class='quiet'><summary><h2>Quiet ({len(quiet)})</h2><span class='meta'>idle or silent for over {QUIET_AFTER // 3600}h</span></summary>"
           f"<div class='grid'>{''.join(quiet)}</div></details>" if quiet else "")
        + "</div>"
        + (f"<div class='tp' data-t='messages' hidden>{say_html(people)}<div class='msgs'>{msgs}</div></div>" if f["messages"] else "")
        + f"<div class='tp' data-t='inbox' hidden><table class='cl'><tr><th></th><th>Card</th><th>Owner</th><th>Updated</th></tr>{inbox}</table></div>"
        + (f"<div class='tp' data-t='backlog' hidden><table class='cl'><tr><th>Task</th><th>Owner</th><th>Added</th></tr>{bl}</table></div>" if f["backlog"] else "")
        + (f"<div class='tp' data-t='claims' hidden><table class='cl'><tr><th>Task</th><th>Owner</th><th>Until</th><th>Note</th></tr>{oc}</table></div>" if oc and f["claims"] else "")
        + tabs_js("sessions")
        + "<script>setInterval(()=>{const b=document.getElementById('say-body');"
          "if((b&&b.value)||(document.activeElement&&document.activeElement!==document.body))return;location.reload()},20000);"
          "const sf=document.getElementById('say');if(sf)sf.addEventListener('submit',async e=>{e.preventDefault();"
          "const b=document.getElementById('say-body'),st=document.getElementById('say-st');if(!b.value.trim())return;"
          "const r=await fetch('/api/say',{method:'POST',headers:{'Content-Type':'application/json'},"
          "body:JSON.stringify({to:document.getElementById('say-to').value,body:b.value,"
          "urgent:document.getElementById('say-urgent').checked})});"
          "if(r.ok){b.value='';location.reload()}else{const t=await r.text();let m=t;try{m=JSON.parse(t).message||t}catch(_){}st.textContent=m}});</script>"
    )
    return page("Sessions", body, "board", "", items)


# ---------- reference page ----------

REF_CSS = """
.rf-search{display:flex;gap:8px;margin:10px 0 6px}.rf-search input{flex:1;min-width:0}
.rf input,.rf textarea,.rf select{font:inherit;padding:7px 9px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:inherit}
.rf textarea{width:100%;box-sizing:border-box;min-height:140px;font-family:ui-monospace,Menlo,monospace;font-size:13px}
.rf .tabs{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 14px}.rf .tabs a{padding:3px 10px;border:1px solid var(--line);border-radius:99px;text-decoration:none;color:inherit;font-size:13px}
.rf .tabs a.on{background:var(--acc);border-color:var(--acc);color:#fff}
.rf .hit{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:9px 12px;margin:0 0 8px;box-shadow:var(--shadow)}
.rf .hit .r{font-family:ui-monospace,Menlo,monospace;font-size:12px;color:var(--muted)}.rf .hit .s{font-size:13px;color:var(--muted);margin-top:3px}
.rf .tag{display:inline-block;font-size:11px;padding:1px 7px;border-radius:99px;border:1px solid var(--line);color:var(--muted);margin-left:6px}
.rf .tag.user{border-color:var(--acc);color:var(--acc)}.rf .tag.warn{border-color:var(--warn);color:var(--warn)}
.rf .body{white-space:pre-wrap;word-break:break-word;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px;font-size:14px}
.rf .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}.rf .row label{font-size:13px;color:var(--muted)}
.rf details{margin:14px 0}.rf summary{cursor:pointer;font-weight:600}
.rf table{border-collapse:collapse;width:100%;font-size:13px}.rf td{padding:5px 6px;border-top:1px solid var(--line);vertical-align:top}
"""

REF_JS = """
async function refPost(path, body){
  const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const t = await r.text();
  if(!r.ok){ alertBox(t || r.status); return null }
  try{ return JSON.parse(t) }catch(e){ return {} }
}
function alertBox(msg){ const el=document.getElementById('rf-err'); if(el){ el.textContent=msg; el.style.display='block' } }
function refForm(id){ const f=document.getElementById(id); const o={}; for(const el of f.querySelectorAll('[name]')) o[el.name]=el.value; return o }
async function refSave(formId, extra){
  const o = Object.assign(refForm(formId), extra||{});
  if(o.version!==undefined) o.version = o.version===''? null : Number(o.version);
  const res = await refPost('/api/refui/save', o);
  if(res) location.href = '/ref/' + res.kind + '/' + res.id;
}
async function refRestore(ref, v){ if(await refPost('/api/refui/restore', {ref:ref, version:v})) location.reload() }
async function refUnlink(f, rel, t){ if(await refPost('/api/refui/unlink', {ref:f, from:f, rel:rel, to:t})) location.reload() }
"""


def _ref_source(src: dict) -> str:
    if not src:
        return ""
    if src.get("by") == "user":
        how = "card" if src.get("via") == "card" else "you"
        extra = f", proposed by {esc(src['proposed_by'])}" if src.get("proposed_by") else ""
        card = f" · <a href='{href(src['card'])}'>card</a>" if src.get("card") else ""
        return f"<span class='tag user'>from {how}{extra}</span>{card}"
    return f"<span class='tag'>by {esc(str(src.get('by', '?')))}</span>"


def _ref_unavailable() -> bytes:
    msg = ("The reference store is off (<code>database_url</code> is <code>off</code> in the server's config)." if not ref_on()
           else "The reference store can't be reached right now" + (f": <code>{esc(_ref['err'])}</code>" if _ref["err"] else "") + ".")
    return page("Reference", f"<h1>Reference</h1><div class='empty'>{msg}</div>", active="ref")


def ref_page(q: str = "", kind: str = "", retired: bool = False) -> bytes:
    import ref as refmod
    st = ref_store()
    if st is None:
        return _ref_unavailable()
    try:
        ix = st.index()
        hits = st.search(q, kind if kind in refmod.KINDS else None, 60, include_retired=retired)
    except Exception as e:
        print(f"reference store error: {e}", flush=True)
        return _ref_unavailable()
    counts = ix["counts"]
    qs = lambda k: "/ref?" + urllib.parse.urlencode({k2: v for k2, v in (("q", q), ("kind", k)) if v})
    tabs = f"<a class='{'on' if not kind else ''}' href='{qs('')}'>all {sum(counts.values())}</a>" + "".join(
        f"<a class='{'on' if kind == k else ''}' href='{qs(k)}'>{k} {counts.get(k, 0)}</a>" for k in refmod.KINDS)
    rows = "".join(
        f"<div class='hit'><div><a href='/ref/{esc(h['ref'])}'><b>{esc(h['title'])}</b></a>"
        + ("<span class='tag'>retired</span>" if h["state"] != "active" else "")
        + ("<span class='tag warn'>unverified</span>" if h.get("unverified") else "")
        + _ref_source(h.get("source") or {})
        + f"</div><div class='r'>{esc(h['ref'])} · v{h['version']}</div>"
        + (f"<div class='s'>{esc(h['snippet'])}</div>" if h["snippet"] else "") + "</div>"
        for h in hits
    ) or "<div class='empty'>" + ("Nothing matches." if q else "Nothing here yet. Agents add facts with <code>board.py ref set</code>.") + "</div>"
    opts = "".join(f"<option>{k}</option>" for k in refmod.KINDS)
    new = (
        "<details><summary>New entry</summary><form id='rf-new' class='rf' onsubmit='refSave(\"rf-new\");return false'>"
        f"<div class='row'><select name='kind' onchange='this.form.ref.value=this.value+\"/\"+this.form.slug.value'>{opts}</select>"
        "<input name='slug' placeholder='id, e.g. build-box' oninput='this.form.ref.value=this.form.kind.value+\"/\"+this.value'>"
        "<input type='hidden' name='ref'></div>"
        "<div class='row'><input name='title' placeholder='One-line title' style='flex:1'></div>"
        "<textarea name='body' placeholder='The details, in Markdown'></textarea>"
        "<div class='row'><button>Save</button><span class='meta'>A rule you save here binds every session.</span></div></form></details>"
    )
    body = (
        f"<style>{REF_CSS}</style><div class='rf'><h1>Reference</h1>"
        "<div class='meta'>What agents look up before asking each other. Facts come from agents; "
        "rules and decisions only from you.</div>"
        f"<form class='rf-search' action='/ref'><input name='q' value='{esc(q)}' placeholder='Search: build box, go card, release…' autofocus>"
        + (f"<input type='hidden' name='kind' value='{esc(kind)}'>" if kind else "")
        + f"<button>Search</button></form><div class='tabs'>{tabs}</div><div id='rf-err' class='blk' style='display:none'></div>"
        f"{rows}{new}</div><script>{REF_JS}</script>"
    )
    return page("Reference", body, active="ref")


def ref_entry_page(raw: str) -> bytes:
    import ref as refmod
    st = ref_store()
    if st is None:
        return _ref_unavailable()
    kind, id_ = ref_parse(raw)
    try:
        e = st.get(kind, id_) if kind else None
        hist = st.versions(kind, id_) if e else []
    except Exception as ex:
        print(f"reference store error: {ex}", flush=True)
        return _ref_unavailable()
    if not e:
        return page("Not found", f"<div class='empty'>No <code>{esc(raw)}</code> in the reference. <a href='/ref'>Search</a></div>", active="ref")
    ref_ = f"{kind}/{id_}"
    fields = "".join(f"<tr><td>{esc(k)}</td><td>{linkify(json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v)}</td></tr>"
                     for k, v in (e.get("fields") or {}).items())
    links = "".join(
        f"<tr><td><a href='/ref/{esc(l['from'])}'>{esc(l['from'])}</a></td><td>{esc(l['rel'])}</td>"
        f"<td><a href='/ref/{esc(l['to'])}'>{esc(l['to'])}</a></td>"
        f"<td><button class='sm' onclick=\"refUnlink('{esc(l['from'])}','{esc(l['rel'])}','{esc(l['to'])}')\">Remove</button></td></tr>"
        for l in e.get("links", []))
    hist_rows = "".join(
        f"<tr><td>v{h.get('version')}</td><td>{esc(str(h.get('updated_at', ''))[:16].replace('T', ' '))}</td><td>{esc(h.get('title', ''))}</td>"
        f"<td>{_ref_source(h.get('source') or {})}</td><td><button class='sm' onclick='refRestore(\"{esc(ref_)}\",{int(h.get('version', 0))})'>Restore</button></td></tr>"
        for h in hist)
    states = "".join(f"<option{' selected' if s_ == e['state'] else ''}>{s_}</option>" for s_ in refmod.STATES)
    edit = (
        f"<details><summary>Edit</summary><form id='rf-edit' onsubmit='refSave(\"rf-edit\");return false'>"
        f"<input type='hidden' name='ref' value='{esc(ref_)}'><input type='hidden' name='version' value='{e['version']}'>"
        f"<div class='row'><input name='title' value='{esc(e['title'])}' style='flex:1'>"
        f"<select name='state'>{states}</select></div>"
        f"<textarea name='body'>{esc(e['body'])}</textarea><div class='row'><button>Save</button></div></form></details>"
    )
    promote = ""
    if kind == "decision":
        promote = (
            "<details><summary>Make it a rule</summary><div class='meta'>A decision covers this one case; a rule binds every session. "
            "Write the rule as narrowly as you mean it.</div>"
            f"<form id='rf-rule' onsubmit='refSave(\"rf-rule\",{{from:\"{esc(ref_)}\"}});return false'>"
            f"<div class='row'><label>rule/</label><input name='slug' value='{esc(id_)}' oninput='this.form.ref.value=\"rule/\"+this.value'>"
            f"<input type='hidden' name='ref' value='rule/{esc(id_)}'></div>"
            f"<div class='row'><input name='title' value='{esc(e['title'])}' style='flex:1'></div>"
            "<textarea name='body' placeholder='The rule, as every session should read it'></textarea>"
            "<div class='row'><button>Save rule</button></div></form></details>"
        )
    seen = str(e.get("verified_at") or "")[:16].replace("T", " ")
    body = (
        f"<style>{REF_CSS}</style><div class='rf'><div class='meta'><a href='/ref'>Reference</a> · <a href='/ref?kind={kind}'>{kind}</a></div>"
        f"<h1>{esc(e['title'])}</h1><div class='meta'><code>{esc(ref_)}</code> · v{e['version']} · checked {esc(seen)}"
        + (" <span class='tag warn'>unverified</span>" if e.get("unverified") else "")
        + (" <span class='tag'>retired</span>" if e["state"] != "active" else "")
        + f" {_ref_source(e.get('source') or {})}</div><div id='rf-err' class='blk' style='display:none'></div>"
        + (f"<div class='body'>{linkify(e['body'])}</div>" if e["body"] else "")
        + (f"<h2>Fields</h2><table>{fields}</table>" if fields else "")
        + (f"<h2>Links</h2><table>{links}</table>" if links else "")
        + edit + promote
        + (f"<details><summary>History ({len(hist)})</summary><table>{hist_rows}</table></details>" if hist else "")
        + f"</div><script>{REF_JS}</script>"
    )
    return page(e["title"], body, active="ref")


# ---------- today view (v2 home) ----------

T_CSS = r"""
.tw{margin-left:250px;padding:20px 24px 80px;display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:24px;max-width:1400px}
@media (max-width:1100px){.tw{grid-template-columns:minmax(0,1fr)}}
@media (max-width:760px){.side{display:none}.tw{margin-left:0;padding:12px}.kpi{padding:4px 10px}.top h1{font-size:19px}.acts input{flex-basis:100%}}
.top{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px;grid-column:1/-1}
.top h1{margin:0 12px 0 0;font-size:22px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:6px 14px;font-size:13px;color:var(--muted)}
.kpis{display:flex;gap:8px;flex-wrap:wrap}
@media (hover:none){.khint,.side .keys{display:none!important}}
.kpi b{font-size:18px;color:var(--fg);margin-right:2px;font-variant-numeric:tabular-nums}.kpi.hot{border-color:var(--warn)}.kpi.hot b{color:var(--warn)}.kpi.zero b{color:var(--muted)}
@media (max-width:760px){.top h1{flex:1 1 100%;margin:0}.kpis{width:100%;display:grid;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr);gap:6px}.kpi{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;padding:8px 4px;text-align:center;min-width:0}.kpi b{font-size:20px;line-height:1;margin:0}.kpi span{font-size:11px;line-height:1.2}}
.lane h2{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:18px 0 8px}
.c{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:12px;box-shadow:var(--shadow);border-left:5px solid var(--line);outline:none;transition:opacity .3s}
.c:focus{box-shadow:0 0 0 2px var(--acc)}.c.go{border-left-color:var(--no)}.c.decision{border-left-color:var(--warn)}.c.draft{border-left-color:var(--pc,var(--acc))}.c.rec{border-left-color:var(--muted)}
.c.done{opacity:.45}.c.resolved{border-left-color:var(--ok);padding:10px 14px}.c.resolved .kind{background:var(--ok)}.res summary{cursor:pointer;list-style:none}.res summary::-webkit-details-marker{display:none}
.c .hd{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}
.c .kind{font-size:11px;font-weight:700;letter-spacing:.05em;border-radius:5px;padding:1px 7px;color:#fff;background:var(--muted)}
.c.go .kind{background:var(--no)}.c.decision .kind{background:var(--warn)}.c.draft .kind{background:var(--pc,var(--acc))}.c .hd .chip{font-size:11px;padding:1px 8px}
.c .t{font-weight:650;font-size:15px;flex:1;min-width:200px}.c .t a{color:var(--fg)}
.c .age{font-size:12px;color:var(--muted)}
.c .own{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:0 8px;white-space:nowrap}
.c .dest{font-size:12px;color:var(--muted);margin-top:2px;word-break:break-all}
.c .warn{background:var(--nobg);color:var(--no);border-radius:8px;padding:8px 10px;font-size:13px;margin:10px 0}
.c .goline{display:flex;gap:8px;align-items:center;margin-top:6px}.c .goline code{flex:1;padding:6px 8px;color:var(--fg)}
.c .q{margin-top:10px}.c .q .qt{font-size:13px;font-weight:600;margin-bottom:6px}
.opts{display:flex;flex-direction:column;gap:6px}
.opt{display:flex;gap:10px;align-items:flex-start;text-align:left;background:var(--bg);border:1px solid var(--line);border-radius:9px;padding:8px 10px;cursor:pointer;color:var(--fg);font:inherit;font-size:14px}
.opt:hover{border-color:var(--acc)}.opt .k{font:600 12px ui-monospace,Menlo,monospace;color:var(--muted);min-width:18px}
.opt.recd{border-color:var(--ok)}.opt.recd .k{color:var(--ok)}.opt.sel{background:var(--okbg);border-color:var(--ok)}
.bubble{background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-top:10px;font-size:14px;white-space:pre-wrap;word-break:break-word;max-height:260px;overflow:auto}
.acts{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;align-items:center}
.acts input{flex:1;min-width:160px;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit;font-size:13px}
.b{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:8px;padding:7px 12px;font:inherit;font-size:13px;font-weight:600;cursor:pointer}
.b:hover{border-color:var(--acc)}.b.pri{background:var(--ok);border-color:var(--ok);color:#fff}.b.dng{color:var(--no)}.b:disabled{opacity:.4;cursor:default}
.empty2{background:var(--card);border:1px dashed var(--line);border-radius:12px;padding:20px;text-align:center;color:var(--muted)}
.rail .s{display:flex;gap:10px;padding:8px 0;border-bottom:1px solid var(--line)}
.rail .s:last-child{border:0}.rail .s .d{width:9px;height:9px;border-radius:50%;margin-top:6px;flex:none;background:var(--muted)}
.rail .s .d.working{background:var(--ok)}.rail .s .d.waiting{background:var(--warn)}.rail .s .d.stale{background:transparent;border:1px solid var(--muted)}
.rail .s .nm{font-weight:600;font-size:14px}.rail .s .x{font-size:12px;color:var(--muted)}.rail .s .p{font-size:12px}
.box{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:6px 14px;box-shadow:var(--shadow)}
.feed{font-size:12px}.feed div{display:flex;gap:6px;padding:5px 0;border-bottom:1px solid var(--line)}.feed div:last-child{border:0}
.feed .ok{color:var(--ok)}.feed .q{color:var(--warn)}.feed .w{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.feed .result{max-width:50%;min-width:0;overflow-wrap:anywhere}
#toast2{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:8px 16px;border-radius:999px;font-size:13px;opacity:0;transition:opacity .2s;pointer-events:none}
#toast2.show{opacity:1}
.hint{font-size:12px;color:var(--muted);margin-top:16px}
"""

T_JS = r"""
const $$=s=>[...document.querySelectorAll(s)];
function toast(t){const e=document.getElementById('toast2');e.textContent=t;e.classList.add('show');setTimeout(()=>e.classList.remove('show'),2000)}
let busy=false;
async function send(card,action,note,confirmed){
  busy=true;
  const r=await fetch('/api/decision',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({path:card.dataset.path,sha:card.dataset.sha,action,note,confirmed:confirmed===true})});
  busy=false;
  if(!r.ok){toast(r.status===409?'This card changed. Reloading':'Error: '+await r.text());if(r.status===409)setTimeout(()=>location.reload(),900);return}
  card.classList.add('done');card.querySelectorAll('button,input').forEach(x=>x.disabled=true);
  toast({chose:'Decided '+note,accepted:'Accepted',rejected:'Rejected',refresh:'Asked for an update',dismissed:'Cleared'}[action]||'Done');
  setTimeout(()=>{card.remove();next()},700)
}
function fmt(card){const multi=card.dataset.multi==='1';const per={};
  card.querySelectorAll('.opt.sel').forEach(b=>{(per[b.dataset.q]=per[b.dataset.q]||[]).push(b.dataset.l)});
  const qs=Object.keys(per).sort((a,b)=>a-b);
  if(!qs.length)return '';
  if(!multi)return per[qs[0]].sort().join('+');
  const need=JSON.parse(card.dataset.qs);const miss=need.find(q=>!per[q]);if(miss)return 'MISSING:'+miss;
  return qs.map(q=>q+':'+per[q].sort().join('+')).join(' ')}
function paint(card){const v=fmt(card);const b=card.querySelector('.sendsel');if(!b)return;
  b.disabled=!v||v.startsWith('MISSING');b.textContent=!v?'Pick an option':v.startsWith('MISSING')?'Answer question '+v.slice(8):(card.classList.contains('go')?'Authorize ':'Send ')+v}
function note(card){const i=card.querySelector('input.nt');return i?i.value.trim():''}
document.addEventListener('click',e=>{
  const o=e.target.closest('.opt');const card=e.target.closest('.c');if(!card)return;
  if(o){const q=o.dataset.q,comb=o.dataset.combine==='1';
    if(!o.classList.contains('sel')&&!comb&&q){card.querySelectorAll('.opt[data-q="'+q+'"]').forEach(b=>b.classList.remove('sel'))}
    o.classList.toggle('sel');paint(card);return}
  const a=e.target.closest('[data-act]');if(!a)return;const act=a.dataset.act;
  if(act==='copy'){navigator.clipboard.writeText(a.dataset.v).then(()=>toast('Copied the go line'));return}
  if(act==='sendsel'){const v=fmt(card);if(!v||v.startsWith('MISSING'))return;const n=note(card);goOrSend(card,'chose',v+(n?' | '+n:''));return}
  if(act==='rec'){const v=card.dataset.rec;const n=note(card);goOrSend(card,'chose',v+(n?' | '+n:''));return}
  if(act==='asked'){const i=card.querySelector('input.nt');const q=i?i.value.trim():'';if(!q){if(i){i.placeholder='Type your question, then Ask again';i.focus()}return}ask(card,q);return}
  if(act==='accepted'&&card.classList.contains('go')){goOrSend(card,'accepted',note(card));return}
  send(card,act,note(card))
});
function goOrSend(card,action,value){
  if(!card.classList.contains('go')){send(card,action,value);return}
  if(card.querySelector('.confirmgo'))return;
  const acts=card.querySelector('.acts');acts.style.display='none';
  const bar=document.createElement('div');bar.className='confirmgo';
  const lbl=document.createElement('span');lbl.innerHTML='\u26a0 <b>Confirm prod go.</b> This authorizes: ';
  const code=document.createElement('code');code.textContent=card.dataset.goline||'the change on this card';lbl.appendChild(code);
  const ok=document.createElement('button');ok.className='b pri';ok.textContent='Confirm prod go';
  const no=document.createElement('button');no.className='b';no.textContent='Cancel';
  bar.appendChild(lbl);bar.appendChild(ok);bar.appendChild(no);acts.after(bar);
  ok.onclick=()=>send(card,action,value,true);
  no.onclick=()=>{bar.remove();acts.style.display=''};
}
async function ask(card,q){busy=true;
  const sel=fmt(card);const pre=(sel&&!sel.startsWith('MISSING'))?'About '+sel+': ':'';
  const r=await fetch('/api/decision',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({path:card.dataset.path,sha:card.dataset.sha,action:'asked',note:pre+q})});
  busy=false;
  if(!r.ok){toast(r.status===409?'This card changed. Reloading':'Error: '+await r.text());if(r.status===409)setTimeout(()=>location.reload(),900);return}
  const i=card.querySelector('input.nt');if(i){i.value='';i.placeholder='Question sent ✓'}
  toast('Question sent, card stays open')}
function cards(){return $$('.c:not(.done)')}
function next(){const c=cards();const i=c.indexOf(document.activeElement);(c[i+1]||c[0])?.focus()}
document.addEventListener('keydown',e=>{
  if(e.target.matches('input,textarea'))return;
  const c=cards();const card=document.activeElement.closest?.('.c');
  if(e.key==='j'||e.key==='k'){const i=c.indexOf(card);const n=e.key==='j'?c[i+1]||c[0]:c[i-1]||c[c.length-1];n?.focus();e.preventDefault();return}
  if(!card)return;
  if(/^[1-9]$/.test(e.key)){const b=card.querySelectorAll('.opt')[+e.key-1];b?.click();return}
  const map={g:'[data-act=rec]',a:'[data-act=accepted]',s:'[data-act=sendsel]',x:'[data-act=dismissed]',u:'[data-act=refresh]'};
  if(map[e.key]){card.querySelector(map[e.key])?.click();return}
  if(e.key==='r'){const i=card.querySelector('input.nt');if(i&&!i.value){i.placeholder='Why reject? Then press r again';i.focus();return}card.querySelector('[data-act=rejected]')?.click();return}
  if(e.key==='n'){card.querySelector('input.nt')?.focus();e.preventDefault();return}
  if(e.key==='o'){const l=card.querySelector('.t a');if(l)location.href=l.href}
});
// Background refresh. It must never move the reader: skip while they scroll or touch, swap only
// what changed, and pin the first visible card to the same screen position afterwards.
let lastTouch=0;['scroll','touchstart','touchmove','wheel'].forEach(t=>addEventListener(t,()=>{lastTouch=Date.now()},{passive:true}));
setInterval(()=>{const f=document.activeElement;if(busy||document.hidden||Date.now()-lastTouch<4000||$$('.opt.sel').length||(f&&f.matches('input')&&f.value))return;
  fetch(location.href).then(r=>r.text()).then(h=>{if(Date.now()-lastTouch<4000)return;
  const d=new DOMParser().parseFromString(h,'text/html');
  const keep=f&&f.closest?.('.c')?.dataset.path;
  const vis=[...document.querySelectorAll('.c[data-path]')].find(c=>c.getBoundingClientRect().bottom>0);
  const anchor=vis&&{path:vis.dataset.path,top:vis.getBoundingClientRect().top}, y=scrollY;
  let changed=false;
  ['#lane','#rail'].forEach(s=>{const n=d.querySelector(s),o=document.querySelector(s);if(n&&o&&n.innerHTML!==o.innerHTML){o.replaceWith(n);changed=true}});
  if(!changed)return;
  if(keep){document.querySelector(`.c[data-path="${CSS.escape(keep)}"]`)?.focus({preventScroll:true})}
  const a=anchor&&document.querySelector(`.c[data-path="${CSS.escape(anchor.path)}"]`);
  if(a)scrollBy(0,a.getBoundingClientRect().top-anchor.top);else scrollTo(0,y)})},15000);
window.addEventListener('load',()=>{if(location.hash!=='#nofocus')cards()[0]?.focus({preventScroll:true})});
"""

# The exact go a [go] card asks for: "Go line: "..."" or "Go line to type in my tab: `...`". Only the words
# "go line" count: a bare "type" also matches kubectl's --type and picked up command fragments.
GO_LINE = re.compile(r"""\bgo line\b[^"“`\n]*["“`]([^"”`\n]{6,200})["”`]""", re.I)


def go_line(text: str, title: str) -> str:
    """What the confirm step says it authorizes: the card's go line, else its title."""
    m = GO_LINE.search(text)
    return m.group(1).strip() if m else re.sub(r"^\[(go|done|decision)\]\s*", "", title, flags=re.I)


RESOLVED = re.compile(r"^\*\*(outcome|decision|resolved|moot|done|applied)\b", re.M | re.I)


def resolved_line(text: str):
    """The card's own outcome line, read only from the lead (before the first ## section),
    so an "**Outcome:**" inside a sub-check section doesn't mark a live card resolved."""
    return RESOLVED.search(re.split(r"^## ", text, maxsplit=1, flags=re.M)[0])


def _kind(d: dict) -> str:
    n = d["name"].lower()
    if d["platform"] == "decisions":
        try:
            if resolved_line((ROOT / d["rel"]).read_text(errors="replace")):
                return "resolved"
        except OSError:
            pass
    if n.startswith("[go]"):
        return "go"
    if n.startswith("[done]"):
        return "rec"
    if d["platform"] == "decisions":
        return "decision"
    return "draft"


def _card(d: dict, owner: tuple | None = None) -> str:
    target = ROOT / d["rel"]
    raw = target.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    k = _kind(d)
    title = re.sub(r"^\[(go|done|decision)\]\s*", "", d["name"], flags=re.I)
    label = {"go": "PROD GO", "rec": "RECORD", "decision": "DECISION", "resolved": "RESOLVED"}.get(k) or pinfo(d["platform"])[0].upper()
    attrs = f"data-path='{esc(d['rel'])}' data-sha='{sha(raw)}'"
    if k == "draft":  # a message card takes its platform's color, as in the menu
        attrs += f" style='--pc:{pinfo(d['platform'])[1]}'"
    ctx = context_chip(d.get("dest", "")) if k in ("go", "decision", "resolved", "rec") else ""
    own = ""
    if owner:  # (label, how, id) from card_owners()
        how = {"posted": "posted by", "claimed": "claimed by", "working": "status card of"}.get(owner[1], "owner")
        own = f"<span class='own' title='{how} {esc(owner[0])}{' · ' + esc(owner[2]) if owner[2] else ''}'>{esc(owner[0])}</span>"
    head = (
        f"<div class='hd'><span class='kind'>{esc(label)}</span>{ctx}{own}<span class='t'><a href='{href(d['rel'])}'>{esc(title)}</a></span>"
        f"<span class='age'>{'revised · ' if d.get('revised') else ''}{ago(d['mtime'])}</span></div>"
    )
    if d.get("dest"):
        head += f"<div class='dest'>→ {dest_html(d['dest'], links=False)}</div>"
    body, acts = "", ""
    nt = "<input class='nt' placeholder='Note, or a question then Ask (n)'>"
    if k in ("go", "decision"):
        dec = parse_decision(text)
        if k == "go":
            gl = go_line(text, d["name"])
            body += ("<div class='warn'><b>Prod change.</b> Pick or Go, then <b>Confirm prod go</b> to authorize it. Your confirmed go is relayed to the session that runs it.</div>")
            if gl:
                body += f"<div class='goline'><code>{esc(gl)}</code><button class='b' data-act='copy' data-v='{esc(gl)}'>Copy</button></div>"
            attrs += f" data-goline='{esc(gl)}'"
        qs = []
        for g in dec["groups"]:
            qs.append(g["q"] or "1")
            opts = "".join(
                f"<button class='opt{' recd' if i in g['rec_ids'] else ''}' data-q='{esc(g['q'] or '1')}' data-combine='{'1' if g['combinable'] else '0'}' data-l='{esc(l)}'><span class='k'>{esc(l)}{' ★' if i in g['rec_ids'] else ''}</span><span>{esc(t)}</span></button>"
                for i, l, t in g["ids"]
            )
            hint = "<span class='qhint2'>choose any that apply</span>" if g["combinable"] else ""
            qt = f"<div class='qt'>{esc(g['q'] + '. ' if g['q'] else '')}{esc(g['title'])}{hint}</div>" if (g["title"] or hint) else ""
            body += f"<div class='q'>{qt}<div class='opts'>{opts}</div></div>"
        rec = fmt_choice(dec["recommended"], dec["multi"]) if dec["recommended"] else ""
        attrs += f" data-multi='{'1' if dec['multi'] else '0'}' data-qs='{esc(json.dumps(qs))}' data-rec='{esc(rec)}'"
        if dec["options"]:
            acts = (
                (f"<button class='b pri' data-act='rec'>★ Recommended ({esc(rec)})</button>" if rec else "")
                + "<button class='b sendsel' data-act='sendsel' disabled>Pick an option</button>"
                + "<button class='b' data-act='dismissed'>Not now</button><button class='b' data-act='asked'>Ask</button>"
            )
        elif is_proposal(d["rel"]):
            acts = "<button class='b pri' data-act='accepted'>Save</button><button class='b' data-act='rejected'>Drop</button><button class='b' data-act='asked'>Ask</button>"
        else:
            acts = "<button class='b pri' data-act='accepted'>Authorize</button><button class='b' data-act='dismissed'>Not now</button><button class='b' data-act='asked'>Ask</button>"
    elif k == "resolved":
        m = resolved_line(text)
        line = text[m.start():].splitlines()[0] if m else ""
        body = f"<div class='dest'>{esc(re.sub(r'[*]', '', line)[:400])}</div>"
        acts = "<button class='b pri' data-act='dismissed'>Done</button>"
        nt = ""
    elif k == "rec":
        info = parse(text)
        body = f"<div class='bubble'>{esc((info['header'] or text)[:700])}</div>"
        acts = "<button class='b pri' data-act='dismissed'>Got it</button>"
        nt = ""
    else:
        info = parse(text)
        msg = info["platform"] if info["platform"] and not info["mirror"] else info["draft"] or text
        # The exact text Accept sends: links clickable, but every character shown as is.
        body = f"<div class='bubble'>{linkify(msg, short=False)}</div>"
        acts = "<button class='b pri' data-act='accepted'>Accept &amp; send</button><button class='b dng' data-act='rejected'>Reject</button><button class='b' data-act='refresh'>Ask update</button><button class='b' data-act='asked'>Ask</button>"
    return f"<article class='c {k}' tabindex='0' {attrs}>{head}{body}<div class='acts'>{nt}{acts}</div></article>"


def _feed() -> str:
    try:
        lines = jsonl_lines(DECISIONS)
    except FileNotFoundError:
        return ""
    try:
        cursor = int((REVIEW / WATCH_CURSOR).read_text().strip() or 0)
    except Exception:
        cursor = 0
    seen = {k: v.get("click", 0) for k, v in polls().items()}  # how far each named session has read
    anyone = max([0, *seen.values()])
    out = []
    for n in range(len(lines), max(0, len(lines) - 12), -1):
        try:
            e = json.loads(lines[n - 1])
        except Exception:
            continue
        owner = e.get("owner") or ""
        # Picked up: watch.sh's shared cursor passed it, or its owner did (anyone, when nobody owns it).
        # Cursors are kept by id; a click logged before ids names its owner only.
        ok = n <= cursor or n <= (seen.get(e.get("owner_id") or owner, 0) if owner else anyone)
        what = e["action"] + (f" {e['note'].split(' | ')[0]}" if e["action"] == "chose" and e.get("note") else "")
        name = re.sub(r"^\[(go|done|decision)\]\s*", "", Path(e["path"]).stem, flags=re.I)
        approval_id = e.get("id")
        outcome = ""
        if isinstance(approval_id, str) and APPROVAL_ID.fullmatch(approval_id):
            result = board.read(OUTCOMES / f"{approval_id}.json")
            if isinstance(result, dict) and isinstance(detail := result.get("detail"), str):
                status = result.get("status")
                if status == "sent" and SLACK_PERMALINK.fullmatch(detail):
                    outcome = f"<a class='ok' href='{esc(detail)}' aria-label='Open sent Slack message'>Sent ↗</a>"
                elif status in ("failed", "unconfirmed"):
                    outcome = f"<span class='result'>{status.capitalize()} · {esc(detail)}</span>"
        pickup = "" if outcome else f"<span class='{'ok' if ok else 'q'}'>{'✓' if ok else '…'}</span>"
        out.append(
            f"<div title='{esc(e.get('note', ''))}'>{pickup}"
            f"<span>{esc(e['ts'][11:16])}</span><b>{esc(what)}</b><span class='w'>{esc(name)}{' → ' + esc(owner) if owner else ''}</span>{outcome}</div>"
        )
    return "".join(out)


STUCK_AFTER = 15 * 60  # blocked, or holding an unread message, for this long: Today says so


def stuck(sessions: list, now: float) -> list:
    """(name, kind, text, since) for each session blocked for over 15 minutes ("BLOCKED"), or with a
    message addressed to it that it hasn't read for that long ("UNREAD"). `sessions` are
    (id, name, status) triples; a session with no name is shown by its id."""
    out = []
    msgs = feature("messages")
    for id_, name, s in sessions:
        n = name or id_
        since = s.get("blocker_since") or s.get("ts") or now
        if s.get("blocker") and now - since > STUCK_AFTER:
            out.append((n, "BLOCKED", s["blocker"], since))
        m = msg_state(ids.get(ROOT, id_) or id_) if msgs else {"waiting_since": 0}
        if m["waiting_since"] and now - m["waiting_since"] > STUCK_AFTER:
            k = m["unread"]
            out.append((n, "UNREAD", f"{k} message{'' if k == 1 else 's'} waiting, not picked up", m["waiting_since"]))
    return out


def today_page() -> bytes:
    items = drafts()
    pend = [d for d in items if d["status"] in ("pending",)]
    rank = {"go": 0, "decision": 1, "draft": 2, "rec": 3, "resolved": 4}
    pend.sort(key=lambda d: (rank[_kind(d)], -d["mtime"]))
    bd = board_data()
    who = card_owners(bd["claims"], stats_of(bd)) if feature("claims") else {}
    now = bd["now"]
    sess = []
    for id_, sx in bd["sessions"].items():
        b, s = sx["beat"], sx["stat"]
        st = session_state(b, s, now)
        if st == "ended" or is_quiet(st, b, s, now):
            continue
        n = sx["name"] or id_
        sess.append(({"waiting": 0, "working": 1, "idle": 2, "stale": 3}.get(st, 4), -(b.get("ts") or s.get("ts") or 0), id_, n, b, s, st))
    sess.sort()
    waiting = [x for x in sess if x[6] == "waiting"]
    working = sum(1 for x in sess if x[6] == "working")
    idle = sum(1 for x in sess if x[6] == "idle")
    lane = ""
    if waiting:
        lane += "<h2>Waiting on you in a tab</h2>" + "".join(
            f"<article class='c go' tabindex='0'><div class='hd'><span class='kind'>TAB</span><span class='t'>{esc(n)}</span><span class='age'>{ago(b['ts'])}</span></div>"
            f"<div class='dest'>{esc(b.get('detail') or 'needs your input in its terminal')}</div></article>"
            for _, _, _, n, b, s, st in waiting
        )
    stk = stuck([(x[2], bd["sessions"][x[2]]["name"], x[5]) for x in sess], now)
    if stk:
        lane += f"<h2>Blocked or unanswered over 15 min ({len(stk)})</h2>" + "".join(
            f"<article class='c go' tabindex='0'><div class='hd'><span class='kind'>{k}</span><span class='t'>{esc(n)}</span>"
            f"<span class='age'>{ago(since)}</span></div><div class='dest'>{linkify(text)}</div></article>"
            for n, k, text, since in stk
        )
    # Today means today (local time): cards last written before midnight fold away below, so an
    # old prod go isn't sitting at the top looking current.
    midnight = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    older = [d for d in pend if d["mtime"] < midnight and _kind(d) != "resolved"]
    groups = [("go", "Prod gos"), ("decision", "Decisions"), ("draft", "Messages to send"), ("rec", "Records to acknowledge")]
    for k, label in groups:
        mine = [d for d in pend if _kind(d) == k and d["mtime"] >= midnight]
        if mine:
            lane += f"<h2>{label} ({len(mine)})</h2>" + "".join(_card(d, who.get(d["rel"])) for d in mine)
    if older:
        lane += (f"<details class='res'><summary><h2 style='display:inline'>Older, still pending ({len(older)})</h2></summary>"
                 "<p class='meta'>Posted before today. Check a prod go still applies before you authorize it.</p>"
                 + "".join(_card(d, who.get(d["rel"])) for d in older) + "</details>")
    done = [d for d in pend if _kind(d) == "resolved"]
    if done:
        lane += f"<details class='res'><summary><h2 style='display:inline'>Already resolved, clear when you like ({len(done)})</h2></summary>" + "".join(_card(d, who.get(d["rel"])) for d in done) + "</details>"
    pend = [d for d in pend if _kind(d) != "resolved" and d["mtime"] >= midnight]
    if not pend and not waiting and not stk:
        lane += ("<div class='empty2'>Nothing new today.</div>" if older else
                 "<div class='empty2'>Nothing needs you. Sessions will put cards here when they do.</div>")
    lane += "<div class='hint khint'><kbd>j</kbd>/<kbd>k</kbd> move · <kbd>1</kbd>-<kbd>9</kbd> pick · <kbd>s</kbd> send picks · <kbd>g</kbd> recommended · <kbd>a</kbd> accept · <kbd>r</kbd> reject · <kbd>u</kbd> update · <kbd>x</kbd> not now · <kbd>n</kbd> note · <kbd>o</kbd> open</div>"
    rail = "".join(
        f"<div class='s'><span class='d {st}'></span><div style='min-width:0'><div class='nm' title='{esc(id_)}'>{esc(n)}</div>"
        f"<div class='x'>{esc({'waiting': 'needs you', 'stale': 'stale'}.get(st, st))} · {ago(b['ts']) if b else '-'}"
        + (f" · <code>{esc(b['branch'])}</code>" if b.get("branch") and b["branch"] != "main" else "") + "</div>"
        + (f"<div class='p'>{esc(s['task'])}</div>" if s.get("task") else "")
        + (f"<div class='x'>{linkify(s['points'][-1]['text'])}</div>" if s.get("points") else "")
        + (f"<div class='x' style='color:var(--no)'>blocked: {esc(s['blocker'])}</div>" if s.get("blocker") else "")
        + "</div></div>"
        for _, _, id_, n, b, s, st in sess
    ) or "<div class='x' style='padding:10px 0'>No session has reported yet.</div>"
    def kpi(n: int, label: str, hot: bool = False) -> str:
        return f"<span class='kpi{' hot' if hot else ''}{' zero' if not n else ''}'><b>{n}</b> <span>{label}</span></span>"
    kpis = ("<div class='kpis'>" + kpi(len(pend), "need you", bool(pend))
            + (kpi(len(older), "older") if older else "")
            + kpi(working, "working") + kpi(idle, "idle") + kpi(len(waiting), "waiting in a tab") + "</div>")
    f = load_settings()["features"]
    side = ""
    if f["today_sessions"] and f["board"]:
        side += f"<h2>Sessions · <a href='/board'>board</a></h2><div class='box'>{rail}</div>"
    if f["feed"]:
        side += f"<h2>Your recent clicks</h2><div class='box feed'>{_feed()}</div><div class='hint'>✓ picked up by the agent · … not yet</div>"
    side = f"<div id='rail' class='lane rail'>{side}"
    body = (
        f"<div class='tw'>{signed_out_banner()}<div class='top'><h1>Today</h1>{kpis}</div>"
        f"<div id='lane' class='lane'>{lane}</div>"
        + side + "</div></div>"
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>" + ICON_LINKS +
        f"<title>Today ({len(pend)}) · Hiroba</title><style>{CSS}{T_CSS}</style></head>"
        f"<body>{sidebar('today', items)}{body}<div id='toast2'></div><script>{T_JS}</script></body></html>"
    ).encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "hiroba"

    def handle(self):
        with ACTIVE_LOCK:
            ACTIVE[0] += 1
        try:
            super().handle()
        finally:
            with ACTIVE_LOCK:
                ACTIVE[0] -= 1

    def client_ip(self) -> str:
        """The client's address: the socket's peer, or what a trusted proxy says the client was."""
        peer = self.client_address[0].removeprefix("::ffff:")
        if peer in TRUSTED_PROXIES and getattr(self, "headers", None) is not None:  # no headers yet on a garbled request
            real = str(self.headers.get("X-Real-IP", "")).strip().removeprefix("::ffff:")
            try:
                return str(ipaddress.ip_address(real))
            except ValueError:
                pass
        return peer

    def update_post(self, path: str, body: dict, ip: str) -> None:
        action = path.rsplit("/", 1)[-1]
        # Belt and braces: the reviewer gate matches these exact paths, so refuse anything else, and
        # never act without a signed-in reviewer even if routing changes.
        if path not in REVIEWER_PATHS or action not in UPDATE_ACTIONS:
            return self.send(404, b"not found", "text/plain")
        if reviewer_required() and reviewer_session(self.headers.get("Cookie", ""), ip) is None:
            return self.send(401, b"Sign in first: open /login in this browser.", "text/plain")
        if not update_status():
            return self.send(409, b"Self-update isn't set up on this server.", "text/plain")
        if update_busy(update_status()):
            return self.send(409, b"An update is already running.", "text/plain")
        if action != "check":
            st, why = reauth(body, self.headers.get("Host", ""), ip)
            if st == "wait":
                return self.send(429, f"Too many failed tries. Try again in {why} s.".encode(), "text/plain",
                                 headers={"Retry-After": str(why)})
            if st != "ok":
                return self.send(409 if st == "unset" else 401, str(why).encode(), "text/plain")
        sha_ = str(body.get("sha") or "")
        if action == "apply" and not re.fullmatch(r"[0-9a-f]{7,40}", sha_):
            return self.send(400, b"bad request: sha", "text/plain")
        sess = reviewer_session(self.headers.get("Cookie", "")) or {}
        label = sess.get("label") or "the reviewer"
        req = update_request(action, sha_, label)
        # Flip the status to "queued" at once (guarded) so update_busy() is true before the host updater
        # wakes and the page's poller has something to show. Never for "check", which only fetches.
        if action in ("apply", "rollback"):
            update_write_queued(label)
        print(f"update requested: {action} {sha_[:12]} from {ip}", flush=True)
        return self.send_json(202, req)

    def push_post(self, path: str, body: dict) -> None:
        if not webpush.available():
            return self.send(503, b"notifications need the cryptography package on the server (the container has it)", "text/plain")
        if path == "/api/push/subscribe":
            try:
                rec = push_subscribe(body.get("subscription"), device_label(self.headers.get("User-Agent", "")))
            except webpush.PushError as e:
                return self.send(400, f"Notifications not turned on: {e}.".encode(), "text/plain")
            print(f"push: notifications on for {rec['label']}", flush=True)
            return self.send_json(200, {"id": rec["id"], "label": rec["label"]})
        if path == "/api/push/remove":
            return self.send_json(200 if push_remove(str(body.get("id") or "")) else 404, {})
        out = push_send({"title": "Hiroba", "body": "Notifications work on this device.", "url": "/settings#sec-notify",
                         "tag": "hiroba-test"}, only=str(body.get("id") or ""))
        return self.send_json(200, out)

    def session_cookie(self, tok: str) -> str:
        # Secure when the browser reached us over HTTPS (through the proxy): then it's never sent in clear.
        return (f"{REVIEWER_COOKIE}={tok}; Path=/; Max-Age={REVIEWER_TTL}; HttpOnly; SameSite=Lax"
                + ("; Secure" if self.via_https() else ""))

    def passkey_unusable(self) -> str:
        """Why passkeys can't be used on this request, or ""."""
        if not passkey.available():
            return "Passkeys need the cryptography package on the server (the container has it)."
        if not passkey_host(self.headers.get("Host", "")) or not self.via_https():
            names = ", ".join(f"https://{h}" for h in sorted(HOST_NAMES)) or "an https name listed in hostnames"
            return f"Passkeys work only over HTTPS on this inbox's name: open {names}."
        return ""

    def via_https(self) -> bool:
        peer = self.client_address[0].removeprefix("::ffff:")
        return (peer in TRUSTED_PROXIES and getattr(self, "headers", None) is not None
                and str(self.headers.get("X-Forwarded-Proto", "")).lower() == "https")

    def bearer(self) -> str:
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.startswith("Bearer ") else ""

    def via_proxy(self) -> bool:
        """Whether this request reached us through a trusted reverse proxy, so client_ip() is a
        forwarded address (X-Real-IP) and the socket peer is the proxy, not the client. A forwarded
        address is attacker-controlled, so it must never earn the machine-local shortcut below."""
        peer = self.client_address[0].removeprefix("::ffff:")
        if peer not in TRUSTED_PROXIES or getattr(self, "headers", None) is None:
            return False
        real = str(self.headers.get("X-Real-IP", "")).strip().removeprefix("::ffff:")
        try:
            ipaddress.ip_address(real)
            return True
        except ValueError:
            return False

    # Headers a reverse proxy or tunnel adds (nginx, Caddy, cloudflared, tailscale serve...). A request
    # carrying one came from somewhere else, whatever the socket's address says.
    FORWARD_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto",
                       "Via", "Cf-Connecting-Ip", "Tailscale-User-Login")

    def direct_from_here(self) -> bool:
        """A connection from one of this machine's own addresses that no proxy or tunnel relayed: not
        through a trusted proxy, no forwarding header, and a Host that is an IP address or localhost.
        A proxy or tunnel on this host (nginx, cloudflared, ssh -R) that isn't in trusted_proxies
        connects from 127.0.0.1 too, and passes on the public name it was reached by."""
        if self.via_proxy() or self.client_ip() not in own_addresses():
            return False
        if any(self.headers.get(h) is not None for h in self.FORWARD_HEADERS):
            return False
        host = str(self.headers.get("Host", "")).strip().lower()
        name = host[1:host.index("]")] if host.startswith("[") and "]" in host else host.rsplit(":", 1)[0]
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            return name == "localhost" or name.endswith(".localhost")

    def allowed(self) -> bool:
        ip = self.client_ip()
        # The "this machine" shortcut is only for a genuine direct connection from a loopback/own
        # address: a proxied request claiming X-Real-IP: 127.0.0.1 gets the normal allowlist/auth.
        if self.direct_from_here():
            return True
        mac = mac_of(ip)
        self.mac = mac
        if mac in ALLOWED_MACS or ip in ALLOWED_IPS or ip in device_ips():
            return True
        # A paired machine's key opens the agent API from any address (its lease changed, say);
        # never the pages or the approvals.
        if is_agent_path(urllib.parse.urlparse(self.path).path) and device_for_token(self.bearer()):
            return True
        self.send(403, b"forbidden", "text/plain")
        return False

    def resolve(self, raw: str):
        # A non-str path (bad JSON body) or an embedded NUL byte would raise rather than 404, dropping
        # the connection; treat anything malformed as "not found" so the caller answers a clean 4xx.
        try:
            rel = Path(urllib.parse.unquote(raw).lstrip("/"))
            target = (ROOT / rel).resolve()
            if not target.is_relative_to(ROOT) or any(p.startswith(".") for p in rel.parts) or not target.exists():
                return None, None
        except (TypeError, ValueError):
            return None, None
        return rel, target

    def do_GET(self):
        try:
            self._get()
        except ids.IdError as e:  # e.g. a registry file that is empty or garbled: 503, never a silent reset
            self.id_error(e)

    def _get(self):
        url = urllib.parse.urlparse(self.path)
        # DNS-rebinding: a page on an attacker's domain that re-points at this inbox's address would be
        # same-origin and could read these responses. The POST side checks the Host in same_site(); do
        # the same for GET, so the inbox answers only to an IP, a local name, or a configured hostname.
        if not local_host(self.headers.get("Host", "")):
            return self.send(403, b"forbidden: unexpected host", "text/plain")
        if url.path == "/api/pair/poll":  # the asking machine isn't allowlisted yet; see pairing above
            return self.pair_poll_req(url.query)
        if not self.allowed():
            return
        _req.required = reviewer_required()
        _req.signed_in = not _req.required or reviewer_session(self.headers.get("Cookie", "")) is not None
        # Re-issue a valid cookie on pages, so ones set before 0.14.5 (SameSite=Strict) turn Lax.
        _req.refresh = _cookie_token(self.headers.get("Cookie", "")) if _req.required and _req.signed_in else ""
        _req.pk_host = "" if self.passkey_unusable() else passkey_host(self.headers.get("Host", ""))
        if url.path in ("/login", "/login/"):
            return self.send(200, login_page(_req.signed_in, _req.required, passkey_host(self.headers.get("Host", "")),
                                             self.via_https()))
        if url.path.startswith("/_static/") and url.path[9:] in STATIC:
            try:
                name = url.path[9:]
                return self.send(200, (HERE / STATIC[name]).read_bytes(), STATIC_TYPES[Path(name).suffix])
            except OSError:
                return self.send(404, b"static file missing; reinstall", "text/plain")
        if url.path == "/sw.js":  # at the root, so the worker's scope is the whole inbox
            return self.send(200, (HERE / "static" / "sw.js").read_bytes(), "text/javascript; charset=utf-8")
        if url.path == "/manifest.webmanifest":  # lets a phone add the inbox to its Home Screen (iOS push needs that)
            return self.send(200, json.dumps(MANIFEST).encode(), "application/manifest+json")
        if url.path == "/api/push/key":
            if not webpush.available():
                return self.send(503, b"notifications need the cryptography package on the server (the container has it)", "text/plain")
            return self.send_json(200, {"key": push_keys()["public"]})
        if url.path == "/favicon.ico":  # browsers that ignore <link rel=icon> still get the mark
            return self.send(200, (HERE / STATIC["favicon.svg"]).read_bytes(), "image/svg+xml")
        if url.path in ("/today", "/today/") or (url.path == "/" and not url.query):
            return self.send(200, today_page())
        if url.path in ("/settings", "/settings/"):
            return self.send(200, settings_page())
        if url.path == "/api/settings":
            return self.send(200, json.dumps(settings_api(), ensure_ascii=False).encode(), "application/json")
        if url.path == "/api/update":
            return self.send(200, json.dumps(update_status()).encode(), "application/json")
        if url.path in ("/board", "/board/"):
            if not feature("board"):
                return self.send(404, page("Not found", "<div class='empty'>The Sessions board is off. Turn it on in <a href='/settings'>Settings</a>.</div>"))
            return self.send(200, board_page())
        if url.path == "/api/board":
            if not feature("board"):
                return self.send(404, b"board is off", "text/plain")
            return self.send(200, json.dumps(board_api(), default=str).encode(), "application/json")
        if url.path == "/api/session":
            return self.session_get(url.query)
        if url.path == "/api/outcome":
            return self.send(405, b"use POST", "text/plain", headers={"Allow": "POST"})
        if url.path == "/api/inbox":
            return self.inbox(url.query)
        if url.path == "/api/ref" or url.path.startswith("/api/ref/"):
            return self.ref_get(url.path, url.query)
        if url.path in ("/ref", "/ref/") or url.path.startswith("/ref/"):
            if not feature("reference"):
                return self.send(404, page("Not found", "<div class='empty'>The Reference page is off. Turn it on in <a href='/settings'>Settings</a>.</div>"))
            q = urllib.parse.parse_qs(url.query)
            if url.path.strip("/") == "ref":
                return self.send(200, ref_page(q.get("q", [""])[0][:300], q.get("kind", [""])[0], q.get("retired", [""])[0] == "1"))
            return self.send(200, ref_entry_page(urllib.parse.unquote(url.path[len("/ref/"):])))
        if url.path == "/api/wait":
            q = urllib.parse.parse_qs(url.query)
            try:
                after, timeout = int(q.get("after", ["0"])[0]), min(float(q.get("timeout", ["1500"])[0]), 3000)
                mafter = max(0, int(q.get("mafter", ["0"])[0]))
            except ValueError:
                return self.send(400, b"bad request", "text/plain")
            if "as" in q:
                # One session's wait: clicks on its cards, and, with a key, its messages too. Only a
                # caller with a key may register a session by naming it.
                keyed = self.has_key()
                rec = self.actor(q["as"][0], q.get("sid", [""])[0], q.get("host", [""])[0], mint=keyed, standin=not keyed, touch=keyed)
                if rec is None:
                    return
                msgs = q.get("msgs", ["1"])[0] != "0" and keyed
                d = wait_both(rec, after, mafter, max(0.0, timeout), msgs, wake=q.get("wake", ["0"])[0] == "1")
                return self.send_json(200, {**d, "me": self.me(rec)})
            d = wait_clicks(q.get("who", ["agent"])[0][:64], after, timeout)
            return self.send(200, json.dumps(d).encode(), "application/json")
        if url.path == "/api/signal":
            return self.signal_req(url.query)
        if url.path == "/api/listening":
            return self.send(200, json.dumps({k: listening(k) for k in list(LISTENERS)}).encode(), "application/json")
        if url.path == "/api/sha":
            rel, target = self.resolve(urllib.parse.parse_qs(url.query).get("path", [""])[0])
            s = sha(target.read_bytes()) if target is not None and target.is_file() else ""
            return self.send(200, json.dumps({"sha": s}).encode(), "application/json")
        rel, target = self.resolve(url.path)
        key = urllib.parse.unquote(url.path).strip("/")
        if target is None and key in platform_table():
            # a platform set up in Settings whose folder doesn't exist yet: an empty tab, ready for drafts
            self.send(200, self.listing(Path(key), urllib.parse.parse_qs(url.query).get("show", ["pending"])[0]))
        elif target is None:
            self.send(404, page("Not found", "<div class='empty'>Not found. It may have been sent and removed.</div>"))
        elif target.is_dir():
            self.send(200, self.listing(rel, urllib.parse.parse_qs(url.query).get("show", ["pending"])[0]))
        elif target.suffix.lower() == ".md":
            self.send(200, self.draft(target, rel))
        else:
            ctype = {".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".png": "image/png", ".svg": "image/svg+xml"}.get(target.suffix.lower(), "application/octet-stream")
            # Anything in the drafts folder can be agent-written. Sandboxed with no scripts, an .html or
            # .svg can't act as this origin (which would carry the reviewer's sign-in cookie).
            self.send(200, target.read_bytes(), ctype, headers={
                "Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'",
                "X-Content-Type-Options": "nosniff"})

    def same_site(self) -> bool:
        """Refuse cross-site request forgery. A page on another site, open in the browser of an
        allowed device (the reviewer's phone), could otherwise POST here and pass the address check,
        approving a pairing or a decision. Three checks: a JSON body, which a browser sends to
        another site only after a CORS preflight this server never answers; an Origin, when sent,
        that is this server; and a Host that is an address or a local name, so a DNS-rebinding page
        posing as this server is refused too. board.py, the hook and the pages all send JSON."""
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        host, origin = self.headers.get("Host", ""), self.headers.get("Origin")
        if ctype == "application/json" and local_host(host) and (not origin or urllib.parse.urlparse(origin).netloc.lower() == host.lower()):
            return True
        self.send(403, b"forbidden: cross-site request", "text/plain")
        return False

    def do_POST(self):
        try:
            self._post()
        except ids.IdError as e:
            self.id_error(e)

    def _post(self):
        path = urllib.parse.urlparse(self.path).path
        _req.refresh = ""  # set per GET; a kept-alive thread mustn't carry it into a POST's reply
        if not self.same_site():
            return
        if path == "/api/pair/start":  # the asking machine isn't allowlisted yet; see pairing above
            return self.pair_start_req()
        if not self.allowed():
            return
        body = self.read_json()
        if not isinstance(body, dict):
            return self.send(400, b"bad request", "text/plain")
        ip = self.client_ip()
        if path == "/api/login":
            st, tok = reviewer_login(str(body.get("passcode") or ""), ip, device_label(self.headers.get("User-Agent", "")))
            if st == "ok":
                return self.send(200, b"signed in", "text/plain", headers={"Set-Cookie": self.session_cookie(tok)})
            if st == "wait":
                return self.send(429, f"Too many wrong passcodes. Try again in {tok} s.".encode(), "text/plain",
                                 headers={"Retry-After": str(tok)})
            if st == "unset":
                return self.send(409, b"No reviewer passcode is set on the server.", "text/plain")
            return self.send(401, b"Wrong passcode.", "text/plain")
        if path.startswith("/api/passkey/"):
            why = self.passkey_unusable()
            if why:
                return self.send(400, why.encode(), "text/plain")
        if path == "/api/passkey/login/options":
            return self.send_json(200, passkey_login_options(self.headers.get("Host", "")))
        if path == "/api/passkey/login":
            st, extra = passkey_login(self.headers.get("Host", ""), body, ip, device_label(self.headers.get("User-Agent", "")))
            if st == "ok":
                return self.send(200, b"signed in", "text/plain", headers={"Set-Cookie": self.session_cookie(extra)})
            if st == "wait":
                return self.send(429, f"Too many failed sign-ins. Try again in {extra} s.".encode(), "text/plain",
                                 headers={"Retry-After": str(extra)})
            if st == "unset":
                return self.send(409, b"No reviewer passcode is set on the server.", "text/plain")
            return self.send(401, str(extra).encode(), "text/plain")
        # Reviewer actions: an allowed address isn't enough once a passcode is set (agents share it).
        if is_reviewer_path(path) and reviewer_required():
            sess = reviewer_session(self.headers.get("Cookie", ""), ip)
            if sess is None:
                return self.send(401, b"Sign in first: open /login in this browser. Approvals need the reviewer's passcode.", "text/plain")
            if path == "/api/reviewer/logout":
                reviewer_drop(sess["id"])
                return self.send(200, b"signed out", "text/plain",
                                 headers={"Set-Cookie": f"{REVIEWER_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"})
            if path == "/api/reviewer/revoke":
                return self.send_json(200 if reviewer_drop(str(body.get("id") or "")) else 404, {})
            if path == "/api/passkey/register/options":
                # The passcode again, so a browser session alone (left open, or its cookie copied) can't add a key.
                with _rev_lock:
                    st, wait = _check_passcode(_rev_load(), str(body.get("passcode") or ""), ip)
                if st == "wait":
                    return self.send(429, f"Too many wrong passcodes. Try again in {wait} s.".encode(), "text/plain",
                                     headers={"Retry-After": str(wait)})
                if st != "ok":
                    return self.send(401, b"Wrong passcode.", "text/plain")
                return self.send_json(200, passkey_register_options(self.headers.get("Host", "")))
            if path == "/api/passkey/register":
                try:
                    k = passkey_add(self.headers.get("Host", ""), body, device_label(self.headers.get("User-Agent", "")))
                except passkey.PasskeyError as e:
                    return self.send(400, f"Passkey not added: {e}.".encode(), "text/plain")
                return self.send_json(200, {"id": k["id"], "label": k["label"]})
            if path == "/api/passkey/remove":
                return self.send_json(200 if passkey_remove(str(body.get("id") or "")) else 404, {})
        if path in ("/api/update/check", "/api/update/apply", "/api/update/rollback"):
            return self.update_post(path, body, ip)
        elif path.startswith("/api/passkey/") and path not in ("/api/passkey/login/options", "/api/passkey/login"):
            return self.send(409, b"Set a reviewer passcode first: passkeys sign in to the same reviewer.", "text/plain")
        # Pairing approvals: the review pages only, never an agent key (allowed() keeps those to AGENT_PATHS).
        if path in ("/api/push/subscribe", "/api/push/remove", "/api/push/test"):
            return self.push_post(path, body)
        if path == "/api/pair/approve":
            dev = pair_approve(str(body.get("pin") or ""))
            return self.send_json(200, {"name": dev["name"], "ip": dev["ip"]}) if dev else \
                self.send(404, b"no pending request with that PIN (it may have expired)", "text/plain")
        if path == "/api/pair/deny":
            return self.send_json(200 if pair_deny(str(body.get("id") or "")) else 404, {})
        if path == "/api/pair/revoke":
            return self.send_json(200 if revoke_device(str(body.get("id") or "")) else 404, {})
        if path == "/api/settings":
            try:
                save_settings(clean_settings(body))
            except ValueError as e:
                return self.send(400, str(e).encode(), "text/plain")
            return self.send(200, b"ok", "text/plain")
        if path == "/api/say":
            # The reviewer's own words to a session: stamped from "user" and verified. The gate above
            # already required the reviewer's cookie when a passcode is set; with none set, any
            # allowed device could post here, so it stays off.
            if not reviewer_required():
                return self.send(409, b"Set a reviewer passcode first: only the signed-in reviewer can message sessions as the user.", "text/plain")
            to, text = str(body.get("to") or "").strip(), body.get("body")
            if not to or agent_name(to) in RESERVED_NAMES or not isinstance(text, str) or not text.strip() or len(text) > 8000:
                return self.send(400, b"bad request: needs to (a session id, name or *) and body (1-8000 chars)", "text/plain")
            got = self.recipient(to)
            if got is None:
                return
            return self.send_json(201, {"id": post_message({"id": "user", "name": "user"}, got[0], text, verified=True,
                                                           urgent=body.get("urgent") is True)})
        if path == "/api/draft":
            return self.create_draft(body)
        if path.startswith("/api/ref/"):
            return self.ref_post(path, body)
        if path.startswith("/api/refui/"):
            return self.ref_ui(path, body)
        if path in ("/api/status", "/api/claim", "/api/release", "/api/beat"):
            return self.presence(path, body)
        if path == "/api/message":
            return self.post_msg(body)
        if path == "/api/outcome":
            return self.post_outcome(body)
        if path == "/api/session":
            return self.session_post(body)
        try:
            rel, target = self.resolve(body["path"])
        except KeyError:
            return self.send(400, b"bad request", "text/plain")
        if target is None or target.is_dir() or target.suffix.lower() != ".md":
            return self.send(404, b"not found", "text/plain")
        data = target.read_bytes()
        # Refuse to act on a version the reviewer didn't see (e.g. the agent revised it meanwhile).
        if body.get("sha") != sha(data):
            return self.send(409, b"The draft changed since you opened it. Reload first.", "text/plain")
        if path == "/api/decision" and body.get("action") in SIGNAL:
            # A [go] card is a prod change: the page asks Go, then Confirm prod go, and the server holds
            # it to that, so one stray POST can't authorize it.
            if (rel.name.lower().startswith("[go]") and body["action"] in ("accepted", "chose")
                    and body.get("confirmed") is not True):
                return self.send(409, b"A [go] card needs Confirm prod go.", "text/plain")
            record(rel.as_posix(), body["action"], str(body.get("note", ""))[:2000], data)
        elif path == "/api/save":
            if isinstance(body.get("content"), str):
                new = body["content"]
            elif isinstance(body.get("draft"), str):
                try:
                    new = rebuild(data.decode("utf-8"), body["draft"], str(body.get("platform", "")))
                except ValueError:
                    return self.send(400, b"draft has no Draft/platform sections", "text/plain")
            else:
                return self.send(400, b"bad request", "text/plain")
            new_b = new.replace("\r\n", "\n").encode()
            target.write_bytes(new_b)
            record(rel.as_posix(), "edited", "", new_b)
        else:
            return self.send(400, b"bad request", "text/plain")
        self.send(200, b"ok", "text/plain")

    def has_key(self) -> bool:
        """Whether the request carries a valid agent key: the shared TOKEN from the config file, or
        a machine's own key from pairing. Sends nothing, so a caller can serve less instead of refusing."""
        sent = self.bearer()
        # compare_digest raises TypeError on a non-ASCII str: a garbled bearer must not match, nor drop
        # the connection. A non-ASCII token can't match the hex TOKEN anyway.
        try:
            if TOKEN and hmac.compare_digest(sent, TOKEN):
                return True
        except TypeError:
            pass
        dev = device_for_token(sent)
        if dev:
            touch_device(dev, self.client_ip())
            return True
        # One machine, no token, no pairing: a direct connection from this machine's own address is
        # keyed. It could write <root> itself, so there is nothing it can do that it couldn't already.
        return single_machine() and self.is_local()

    def is_local(self) -> bool:
        """This machine's own agent: a direct connection from here (direct_from_here) that no browser made."""
        if not self.direct_from_here():
            return False
        # A browser on this machine is local too, and any page it visits can fire requests here. Browsers
        # send Origin or Sec-Fetch-Site/-Dest/-User; board.py, curl and the hooks never do. Node's fetch
        # sends Sec-Fetch-Mode alone, so that one doesn't count (the Pi extension runs under Node).
        return not (self.headers.get("Origin") is not None
                    or any(self.headers.get(h) is not None for h in ("Sec-Fetch-Site", "Sec-Fetch-Dest", "Sec-Fetch-User")))

    def caller(self) -> str:
        """Who is asking, for the binding of a session id to a machine: "dev:<id>" for a paired
        machine's key, "local" for this machine, else "shared" (the shared token, or a bare address)."""
        dev = device_for_token(self.bearer())
        if dev:
            return "dev:" + dev["id"]
        return "local" if self.is_local() else "shared"

    def devices(self) -> set:
        return {d["id"] for d in load_devices()}

    def token_ok(self) -> bool:
        # The agent API (drafts, presence, claims, messages) needs a key. Fail closed: without one, 401.
        if self.has_key():
            return True
        self.send(401, b"unauthorized", "text/plain")
        return False

    def read_json(self, limit: int = 2 * 1024 * 1024):
        # A negative Content-Length would make read() run until the sender hangs up, unbounded:
        # refuse it, and anything past the limit, without reading the body.
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if n < 0 or n > limit:
            return None
        try:
            return json.loads(self.rfile.read(n))
        except ValueError:
            return None

    def pair_start_req(self) -> None:
        # Open to any device that reaches the port directly (LAN pairing): small body, capped and
        # expiring requests. Through a trusted proxy the source address is whatever the proxy forwarded
        # and a stranger can forge it, so a proxied request must already be allowlisted; that keeps the
        # internet from exhausting the pending-pairing slots. Pairing is a reviewer-present LAN flow.
        if self.via_proxy() and not self.allowed():
            return
        body = self.read_json(limit=2048)
        name = agent_name((body or {}).get("name")) if isinstance(body, dict) else ""
        if not name:
            return self.send(400, b"bad request: name must be a machine or session name", "text/plain")
        r = pair_start(name, self.client_ip())
        if r is None:
            return self.send(429, b"too many pairing requests waiting; try again in a few minutes", "text/plain")
        self.send_json(201, r)

    def pair_poll_req(self, query: str) -> None:
        q = urllib.parse.parse_qs(query)
        try:
            timeout = min(max(0.0, float(q.get("timeout", ["0"])[0])), 60)
        except ValueError:
            return self.send(400, b"bad request", "text/plain")
        r = pair_poll(q.get("id", [""])[0][:64], self.client_ip(), timeout)
        if r is None:
            return self.send(404, b"no such pairing request from this address", "text/plain")
        self.send_json(200, r)

    # ----- reference store -----

    def ref_ready(self):
        """The store, or None after answering 503 (not configured, or the database is down)."""
        st = ref_store()
        if st is None:
            msg = "reference store is off: database_url is \"off\" in the server's config" if not ref_on() \
                else "reference store unavailable right now; try again shortly"
            self.send(503, msg.encode(), "text/plain")
        return st

    def ref_call(self, fn, *a, code: int = 200, **kw):
        import ref as refmod
        try:
            out = fn(*a, **kw)
        except refmod.RefError as e:
            return self.send(e.code, str(e).encode(), "text/plain")
        except Exception as e:  # the database went away mid-request
            print(f"reference store error: {e}", flush=True)
            with _ref_lock:
                _ref["store"], _ref["tried"] = None, 0.0  # reconnect on the next call
            return self.send(503, b"reference store unavailable right now; try again shortly", "text/plain")
        if out is None:
            return self.send(404, b"no such entry", "text/plain")
        self.send_json(code, out)

    def ref_get(self, path: str, query: str) -> None:
        if not self.token_ok():
            return
        st = self.ref_ready()
        if st is None:
            return
        q = urllib.parse.parse_qs(query)
        if path == "/api/ref":
            kind = q.get("kind", [""])[0]
            try:
                limit = min(max(1, int(q.get("limit", ["20"])[0])), 100)
            except ValueError:
                return self.send(400, b"bad request", "text/plain")
            return self.ref_call(st.search, q.get("q", [""])[0][:300], kind or None, limit,
                                 include_retired=q.get("retired", [""])[0] == "1")
        if path == "/api/ref/index":
            return self.ref_call(lambda: {**st.index(), "text": ref_index_text()})
        versions = path.endswith("/versions")
        kind, id_ = ref_parse(path[len("/api/ref/"):].removesuffix("/versions"))
        if not kind:
            return self.send(400, b"bad request: expected /api/ref/<kind>/<id>", "text/plain")
        self.ref_call(st.versions if versions else st.get, kind, id_)

    def ref_post(self, path: str, body: dict) -> None:
        """Agent writes. Facts only: a rule or decision needs the user (see ref_propose)."""
        import ref as refmod
        if not self.token_ok():
            return
        st = self.ref_ready()
        if st is None:
            return
        rec = self.actor(body.get("as"), body.get("sid"))
        if rec is None:
            return
        who = rec.get("name") or rec["id"]
        ip = self.client_ip()
        src = {"by": who, "via": "agent", "ip": ip}
        if path in ("/api/ref/link", "/api/ref/unlink"):
            (fk, fi), (tk, ti) = ref_parse(body.get("from")), ref_parse(body.get("to"))
            rel = str(body.get("rel") or "")
            if not fk or not tk or not REL_RE.match(rel):
                return self.send(400, b"bad request: from and to are kind/id, rel is lowercase-with-dashes", "text/plain")
            if fk in refmod.USER_KINDS:
                return self.send(403, b"links from a rule or decision are the user's to make", "text/plain")
            if path == "/api/ref/unlink":
                return self.ref_call(lambda: {"removed": st.unlink(f"{fk}/{fi}", rel, f"{tk}/{ti}")})
            return self.ref_call(st.link, f"{fk}/{fi}", rel, f"{tk}/{ti}", src, code=201)
        if path == "/api/ref/propose":
            kind, id_ = ref_parse(body.get("ref"))
            frm = "/".join(ref_parse(body.get("from"))) if body.get("from") else ""
            title, text = str(body.get("title") or "").strip(), body.get("body") or ""
            if kind not in refmod.USER_KINDS or frm == "/":
                return self.send(400, b"bad request: propose a rule/<id> or decision/<id>; from, if set, is kind/id", "text/plain")
            try:
                refmod.check_entry(kind, title, text, {})
            except refmod.RefError as e:
                return self.send(e.code, str(e).encode(), "text/plain")
            return self.send_json(201, {"card": ref_propose(who, ip, kind, id_, title, text, frm)})
        verify = path.endswith("/verify")
        kind, id_ = ref_parse(path[len("/api/ref/"):].removesuffix("/verify"))
        if not kind:
            return self.send(400, b"bad request: expected /api/ref/<kind>/<id>", "text/plain")
        if kind in refmod.USER_KINDS:
            return self.send(403, f"a {kind} comes only from the user: propose it with board.py ref propose".encode(), "text/plain")
        if verify:
            return self.ref_call(st.verify, kind, id_)
        v = body.get("version")
        if v is not None and (isinstance(v, bool) or not isinstance(v, int)):
            return self.send(400, b"bad request: version is a number", "text/plain")
        self.ref_call(st.put, kind, id_, str(body.get("title") or ""), body.get("body") or "",
                      body.get("fields") or {}, src, v, str(body.get("state") or "active"))

    def ref_ui(self, path: str, body: dict) -> None:
        """The Reference page's writes: the user's own, so any kind, rules included."""
        import ref as refmod
        st = self.ref_ready()
        if st is None:
            return
        kind, id_ = ref_parse(body.get("ref"))
        if not kind:
            return self.send(400, b"bad request: ref is kind/id", "text/plain")
        src = {"by": "user", "via": "reference page"}
        if path == "/api/refui/save":
            v = body.get("version")
            if v is not None and (isinstance(v, bool) or not isinstance(v, int)):
                return self.send(400, b"bad request", "text/plain")
            fields = body.get("fields") or {}
            frm = "/".join(ref_parse(body.get("from"))) if body.get("from") else ""

            def save():
                e = st.put(kind, id_, str(body.get("title") or ""), body.get("body") or "", fields, src, v,
                           str(body.get("state") or "active"))
                if frm and frm != "/":
                    st.link(f"{kind}/{id_}", "derived-from", frm, src)
                return e
            return self.ref_call(save)
        if path == "/api/refui/restore":
            cur = st.get(kind, id_)
            old = next((h for h in st.versions(kind, id_) if h.get("version") == body.get("version")), None)
            if not cur or not old:
                return self.send(404, b"no such version", "text/plain")
            return self.ref_call(st.put, kind, id_, old["title"], old["body"], old.get("fields") or {},
                                 {**src, "restored": old["version"]}, cur["version"], old.get("state", "active"))
        if path == "/api/refui/unlink":
            (fk, fi), (tk, ti) = ref_parse(body.get("from")), ref_parse(body.get("to"))
            return self.ref_call(lambda: {"removed": st.unlink(f"{fk}/{fi}", str(body.get("rel") or ""), f"{tk}/{ti}")})
        self.send(404, b"not found", "text/plain")

    def send_json(self, code: int, d) -> None:
        self.send(code, json.dumps(d, ensure_ascii=False).encode(), "application/json")

    # ---- sessions: who is asking, and who is meant ----

    def id_error(self, e) -> None:
        self.send_json(e.code, e.body())

    def actor(self, raw, sid=None, host=None, mint: bool = True, standin: bool = False, touch: bool = True):
        """The session record that `as` / `from` names (an id or a name), or None after answering with
        the JSON error. `sid` (the host's session id) wins over a name when it is registered. With
        `standin`, a name no session answers to gets a stand-in record instead of a 404: a caller with
        no key may still read its clicks as before, but never registers anything."""
        sid = sid if isinstance(sid, str) and SID_RE.fullmatch(sid) else None
        try:
            rec = ids.actor(ROOT, raw, sid=sid, host=host or None, caller=self.caller(), devices=self.devices(),
                            mint=mint, born=BORN, forget_days=forget_days(), touch=touch)
        except ids.IdError as e:
            if standin and e.error == "unknown":
                return {"id": ids.norm(raw), "name": ids.norm(raw)}
            self.id_error(e)
            return None
        fold_merged()
        return rec

    def recipient(self, raw):
        """(record, via) for `to`, or None after answering 404, 409 or 410. Never mints or writes."""
        try:
            return ids.recipient(ROOT, raw, forget_days=forget_days())
        except ids.IdError as e:
            self.id_error(e)
            return None

    @staticmethod
    def me(rec) -> dict:
        return {"id": rec["id"], "name": rec.get("name", "")}

    def session_get(self, query: str) -> None:
        """Who is this session? By the host's session id (?sid=...) or by id or name (?as=...). Never
        mints and never writes: it only answers, so a client can ask until the heartbeat has registered."""
        if not self.token_ok():
            return
        q = urllib.parse.parse_qs(query)
        rec, err = None, None
        if q.get("sid"):
            rec = ids.by_sid(ROOT, q["sid"][0])  # the sid alone: a host is only a label
            if rec is not None and not ids.may_act(rec, self.caller(), self.devices()):
                return self.id_error(ids.IdError(403, "not-yours", f"{ids.label(rec)} belongs to another machine"))
        elif q.get("as"):
            raw = q["as"][0]
            rec = ids.get(ROOT, raw)  # reading who an id is stays open to every keyed caller
            if rec is None:
                try:
                    rec = self.peek(raw)
                except ids.IdError as e:
                    err = e
        else:
            return self.send(400, b"bad request: ask with ?sid=... or ?as=...", "text/plain")
        if err is not None:
            return self.id_error(err)
        if rec is None:
            return self.send_json(404, {"error": "unknown", "message": "no session is known by that id or name", "candidates": []})
        self.send_json(200, ids.public(ROOT, rec, forget_days=forget_days()))

    def peek(self, raw):
        """actor() for a name, read only: the one live session this caller may act as that is called
        that (now, then in its name history), or None. Raises ids.IdError for a bad or ambiguous name."""
        n = ids.norm(raw)
        if not n or n in ids.RESERVED:
            raise ids.IdError(400, "bad", "'as' must be a session id or name")
        caller, devs, fd = self.caller(), self.devices(), forget_days()
        mine = [r for r in ids.load(ROOT)["sessions"].values()
                if not r.get("merged") and ids.is_live(ROOT, r, forget_days=fd) and ids.may_act(r, caller, devs)]
        for hits in ([r for r in mine if r.get("kind") != "name" and r.get("name") == n],
                     [r for r in mine if r.get("kind") != "name" and n in ids.names_of(r)],
                     [r for r in mine if r.get("kind") == "name" and r.get("sid") == n]):
            if len(hits) == 1:
                return hits[0]
            if len(hits) > 1:
                who = ", ".join(f"{r['id']} ({r.get('name') or 'no name'})" for r in hits)
                raise ids.IdError(409, "ambiguous", f"{len(hits)} live sessions are named {n}: {who}. Use the id.",
                                  [ids.public(ROOT, r, forget_days=fd) for r in hits])
        return None

    def session_post(self, body: dict) -> None:
        """Register a session (sid, kind, host?, name?, alias?), resolve an actor (as, sid?, host?), or
        end a hand-registered one (as, end)."""
        if not self.token_ok():
            return
        fd = forget_days()
        if body.get("as") is not None and body.get("end") is True:
            rec = self.actor(body.get("as"), mint=False)
            if rec is None:
                return
            if rec.get("kind") not in ("cli", "name"):
                return self.send_json(400, {"error": "bad", "candidates": [],
                                            "message": f"{ids.label(rec)} is a {rec.get('kind')} session: it ends with its last heartbeat"})
            try:
                ids.end(ROOT, rec["id"])
            except ids.IdError as e:
                return self.id_error(e)
            return self.send_json(200, ids.public(ROOT, ids.get(ROOT, rec["id"]) or rec, forget_days=fd))
        if body.get("as") is not None:
            rec = self.actor(body.get("as"), str(body.get("sid") or ""), str(body.get("host") or "")[:200] or None)
            if rec is None:
                return
            return self.send_json(200, ids.public(ROOT, rec, forget_days=fd))
        try:
            rec, events = ids.ensure(ROOT, str(body.get("sid") or ""), host=str(body.get("host") or "")[:200],
                                     kind=str(body.get("kind") or "cli"), name=sender_name(body.get("name")),
                                     caller=self.caller(), devices=self.devices(), alias=sender_name(body.get("alias")),
                                     born=BORN, forget_days=fd)
        except ids.IdError as e:
            return self.id_error(e)
        fold_merged()
        self.send_json(200, {**ids.public(ROOT, rec, forget_days=fd), "created": "new" in events})

    def post_outcome(self, body: dict) -> None:
        if not self.token_ok():
            return
        approval_id, status, detail = body.get("approval_id"), body.get("status"), body.get("detail")
        if (not isinstance(approval_id, str) or not APPROVAL_ID.fullmatch(approval_id)
                or status not in ("sent", "failed", "unconfirmed") or not isinstance(detail, str)
                or not detail.strip() or len(detail) > 1000):
            return self.send(400, b"bad request: needs an approval ID, an outcome and a detail (1-1000 chars)", "text/plain")
        detail = detail.strip()
        if status == "sent" and not SLACK_PERMALINK.fullmatch(detail):
            return self.send(400, b"Sent needs an HTTPS Slack message permalink", "text/plain")
        rec = self.actor(body.get("as"), body.get("sid"), mint=False, touch=False)
        if rec is None:
            return
        result = {"status": status, "detail": detail}
        path = OUTCOMES / f"{approval_id}.json"
        try:
            approval = find_approval(approval_id)
            if approval is None:
                return self.send(404, b"Slack approval not found", "text/plain")
            if approval["owner_id"] not in ids.ids_of(ROOT, rec):
                return self.send(403, b"Only the approval's session can report its outcome", "text/plain")
            with LOCK:
                try:
                    previous = json.loads(path.read_text())
                except FileNotFoundError:
                    previous = {}
                if not isinstance(previous, dict):
                    raise ValueError("invalid outcome")
                conflict = previous.get("status") in ("sent", "failed") and previous != result
                if not conflict and previous != result:
                    OUTCOMES.mkdir(mode=0o700, exist_ok=True)
                    board.write(path, result)
        except (OSError, ValueError):
            return self.send(500, b"Couldn't save the approval outcome", "text/plain")
        if conflict:
            return self.send(409, b"This approval already has a final outcome", "text/plain")
        self.send_json(200, result)

    def post_msg(self, body: dict) -> None:
        if not self.token_ok():
            return
        to, text, re_ = str(body.get("to") or "").strip(), body.get("body"), body.get("re")
        if not isinstance(text, str) or not text.strip() or len(text) > 8000 \
                or (re_ is not None and (isinstance(re_, bool) or not isinstance(re_, int) or re_ < 1)) \
                or (not to and re_ is None) or (to and to != "*" and not ids.norm(to)):
            return self.send(400, b"bad request: needs from, to (a session id, name or *), body (1-8000 chars)", "text/plain")
        if not to:  # a reply with no `to` goes to whoever sent the message it answers
            try:
                answered = json.loads(jsonl_lines(MSGLOG)[re_ - 1])  # a message's id is its line number
            except (OSError, IndexError, ValueError):
                answered = None
            if not isinstance(answered, dict):
                return self.send(400, f"bad request: no message #{re_} to answer".encode(), "text/plain")
            if answered.get("from_id") == "user" or (not answered.get("from_id") and answered.get("from") == "user"):
                return self.send(400, f"bad request: #{re_} came from the reviewer; reply in the inbox".encode(), "text/plain")
            if answered.get("from_id") and answered["from_id"] != "*":
                to = answered["from_id"]
            elif not answered.get("from_id") and isinstance(answered.get("from"), str) and answered["from"] not in ("", "*", "hub"):
                to = answered["from"]  # a line from before ids: its sender's name, resolved like any recipient
            else:
                return self.send(400, f"bad request: no message #{re_} to answer".encode(), "text/plain")
        got = self.recipient(to)  # first, and read only: a refused message registers nobody
        if got is None:
            return
        rec = self.actor(body.get("from"), body.get("sid"), body.get("host"))
        if rec is None:
            return
        target, via = got
        mid = post_message({"id": rec["id"], "name": rec.get("name", "")}, target, text, re_,
                           urgent=body.get("urgent") is True)
        out = {"id": mid, "to": "*"}
        if target["id"] != "*":
            direct = ids.get(ROOT, target["id"])
            out["to"] = {"id": target["id"], "name": target.get("name", ""),
                         "state": ids.state_of(ROOT, direct, forget_days=forget_days()) if direct else "idle",
                         "listening": msg_state(direct)["listening"] if direct else False}
            if via == "was":
                out["note"] = f"was {ids.norm(to)}"
        self.send_json(201, out)

    def signal_req(self, query: str) -> None:
        if not self.token_ok():
            return
        q = urllib.parse.parse_qs(query)
        try:
            after = int(q["after"][0]) if "after" in q else None
            mafter = int(q["mafter"][0]) if "mafter" in q else None
        except ValueError:
            return self.send(400, b"bad request", "text/plain")
        try:  # asking writes nothing: a name nobody answers to is not registered
            rec = ids.actor(ROOT, q.get("as", [""])[0], sid=q.get("sid", [""])[0] or None, caller=self.caller(),
                            devices=self.devices(), mint=False, forget_days=forget_days())
        except ids.IdError as e:
            if e.error != "unknown":
                return self.id_error(e)
            n = len(jsonl_lines(DECISIONS)) if DECISIONS.exists() else 0
            m = len(jsonl_lines(MSGLOG)) if MSGLOG.exists() else 0
            return self.send_json(200, {"pending": 0, "urgent": 0, "waking": 0, "cursor": {"click": n, "msg": m}, "me": None})
        self.send_json(200, {**signal_counts(rec, after, mafter), "me": self.me(rec)})

    def inbox(self, query: str) -> None:
        if not self.token_ok():
            return
        q = urllib.parse.parse_qs(query)
        try:
            after = max(0, int(q.get("after", ["0"])[0]))
            timeout = min(max(0.0, float(q.get("timeout", ["0"])[0])), 3000)
        except ValueError:
            return self.send(400, b"bad request", "text/plain")
        rec = self.actor(q.get("as", [""])[0], q.get("sid", [""])[0], q.get("host", [""])[0])
        if rec is None:
            return
        self.send_json(200, {**wait_messages(rec, after, timeout), "me": self.me(rec)})

    def presence(self, path: str, body: dict) -> None:
        """Remote agents' side of board.py: status, claims and heartbeats, written to the same
        files the CLI and the heartbeat hook write locally, so both kinds share one board."""
        if not self.token_ok():
            return
        if path == "/api/beat":
            sid, state, name = str(body.get("sid") or ""), body.get("state"), sender_name(body.get("name"))
            if not SID_RE.fullmatch(sid) or state not in BEAT_STATES:
                return self.send(400, b"bad request", "text/plain")
            beat = {k: str(body.get(k) or "")[:200] for k in ("event", "cwd", "branch", "detail", "host")}
            beat.update(sid=sid, name=name, state=state, ts=int(time.time()))
            # Same rule as the local hook: the prompt is kept only when Settings allows it.
            if feature("prompts") and body.get("last_prompt"):
                beat["last_prompt"] = str(body["last_prompt"])[:200]
            # Registered before anything is written: a heartbeat for an id that belongs to another
            # machine is refused, and leaves nothing behind.
            try:
                rec, _events = ids.ensure(ROOT, sid, host=beat["host"], kind="claude", name=name, caller=self.caller(),
                                          devices=self.devices(), born=BORN, forget_days=forget_days())
            except ids.IdError as e:
                return self.id_error(e)
            SESSIONS.mkdir(parents=True, exist_ok=True)
            board.write(SESSIONS / f"{sid}.json", beat)
            fold_merged()
            return self.send_json(200, {"ok": True, "id": rec["id"], "name": rec.get("name", "")})
        if path == "/api/status":
            pts = body.get("points") or []
            if not isinstance(pts, list) or not all(isinstance(p, str) for p in pts):
                return self.send(400, b"bad request: points must be a list of strings", "text/plain")
        elif path == "/api/claim":
            try:
                ttl = board.ttl_seconds(body.get("ttl") or "2h")
            except ValueError as e:
                return self.send(400, str(e).encode(), "text/plain")
        card = str(body.get("card") or "").strip()
        if path != "/api/status" and (not card or len(card) > 300):
            return self.send(400, b"bad request: card", "text/plain")
        rec = self.actor(body.get("as"), body.get("sid"), body.get("host"))
        if rec is None:
            return
        label = rec.get("name") or rec["id"]
        if path == "/api/status":
            opt = lambda k: str(body[k]) if body.get(k) is not None else None
            d = board.set_status(ROOT, rec["id"], opt("task"), opt("card"), pts[:5], opt("blocker"),
                                 bool(body.get("clear_blocker")), from_cwd=False,
                                 sid=rec["sid"] if rec["kind"] != "name" else None, label=label)
            return self.send_json(200, d)
        # Serialized: taking over an expired claim is read-then-write, not atomic on its own.
        with BOARD_LOCK:
            if path == "/api/claim":
                ok, c = board.claim(ROOT, card, rec["id"], ttl, str(body.get("note") or "")[:300], from_cwd=False,
                                    label=label, aka=tuple(ids.names_of(rec)))
                return self.send_json(200 if ok else 409, {"claimed": ok, "claim": c})
            res, c = board.release(ROOT, card, rec["id"], from_cwd=False, aka=tuple(ids.names_of(rec)))
            return self.send_json(409 if res == "held" else 200, {"result": res, "claim": c})

    def create_draft(self, body: dict) -> None:
        # Token-gated write path so agents on other machines can post a draft over HTTP.
        if not self.token_ok():
            return
        raw_platform = str(body.get("platform") or "others").strip()
        raw_title = str(body.get("title") or "").strip()
        platform = sanitize_seg(raw_platform)
        title = sanitize_seg(raw_title)
        content = body.get("content")
        # Reject rather than mangle: a leading dot (.review, ..) or any residue that isn't a clean
        # segment is a caller mistake, not something to silently coerce into a junk folder.
        if not isinstance(content, str) or raw_platform.startswith(".") or raw_title.startswith(".") \
                or ".." in platform or ".." in title \
                or not SAFE_SEG.match(platform) or not TITLE_SEG.match(title):
            return self.send(400, b"bad request", "text/plain")
        # Who the card belongs to: optional, so older clients keep working. Kept in owners.json.
        sid = str(body.get("sid") or "")
        rec = None
        if body.get("as") is not None:
            rec = self.actor(body.get("as"), sid)
            if rec is None:
                return
        owner = (rec.get("name") or rec["id"]) if rec else ""
        rel = Path(platform) / f"{title}.md"
        target = (ROOT / rel).resolve()
        # Same guards as resolve(), minus the exists() check: no traversal, no dotfile, must be .md.
        if not target.is_relative_to(ROOT) or any(p.startswith(".") for p in rel.parts) or target.suffix.lower() != ".md":
            return self.send(400, b"bad request", "text/plain")
        if target.exists() and not body.get("overwrite"):
            return self.send(409, b"a draft with that title already exists", "text/plain")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.replace("\r\n", "\n").encode())
        # No decisions.jsonl entry: creating a draft is not a reviewer decision. The Today page
        # picks the new pending file up on its next refresh.
        reply = {"path": rel.as_posix()}
        if rec:
            # Don't let a re-post hand another session's card to a new owner (clicks route to the
            # owner): if a different session already holds it by a live claim or an earlier post,
            # keep that owner. A weak "working" link (just a status --card mention) doesn't block a
            # real post. Names aren't authenticated, so this is integrity for distinct names, not
            # proof of identity.
            held = card_owners().get(rel.as_posix())
            mine = ids.ids_of(ROOT, rec)
            if held and (held[2] not in mine if held[2] else held[0] not in ids.names_of(rec)) and held[1] in ("posted", "claimed"):
                reply["owner"], reply["owner_id"] = held[0], held[2]
            else:
                set_owner(rel.as_posix(), owner, sid if SID_RE.fullmatch(sid) else "", rec["id"])
                reply["owner"], reply["owner_id"] = owner, rec["id"]
        self.send(201, json.dumps(reply).encode(), "application/json")

    def draft(self, target: Path, rel: Path) -> bytes:
        items = drafts()
        relp = rel.as_posix()
        data = target.read_bytes()
        text = data.decode("utf-8", errors="replace")
        info = parse(text)
        platform = rel.parts[0] if len(rel.parts) > 1 else ""
        st = load_state().get(relp, {})
        status = status_of(load_state(), relp, data)
        mentions = mention_map(info["draft"], info["platform"]) if platform == "slack" else {}
        # the source, escaped; renderMd() in the page turns it into HTML (shown as text without JS)
        md = lambda s: f"<div class='md'><pre class='md-src'>{esc(autolink(s))}</pre></div>"

        pend = [d["rel"] for d in items if d["status"] == "pending" and d["rel"] != relp]
        order = [d["rel"] for d in items]
        i = order.index(relp) if relp in order else -1
        nxt = pend[0] if pend else ""
        prv = order[i - 1] if i > 0 else ""

        dest = ""
        if info["dest_line"]:
            dest = f"<span class='dest'>→ {dest_html(info['dest_line'])}</span>"
        elif info["dest_url"] or info["dest_label"]:
            label = esc(info["dest_label"] or short_url(info["dest_url"]))
            dest = f"<a href='{esc(info['dest_url'])}' target='_blank'>→ {label}</a>" if info["dest_url"] else f"→ {label}"
        reason = f"<div class='reason'>Rejected: {esc(st['note'])}</div>" if status == "rejected" and st.get("note") else ""
        if status == "updating":
            reason = "<div class='upd'>Update requested, the agent is re-checking the data" + (f": {esc(st['note'])}" if st.get("note") else "") + "</div>"

        if info["structured"]:
            if info["mirror"] or not info["platform"]:
                plat_view = ""
            else:
                # rendered as the destination app shows it (static/preview.js); the raw text stays for Copy
                plat_view = (
                    f"<div class='card'><h3>{esc(info['platform_title'])}<span class='sp'></span>"
                    "<button class='sm' onclick='copyText()'>Copy</button></h3>"
                    f"<div class='slackprev platprev' data-src='{esc(info['platform'])}'></div>"
                    f"<pre id='plat-src' hidden>{esc(info['platform'])}</pre></div>"
                )
            view = f"<div class='card'><h3>Draft</h3>{md(info['draft'])}</div>{plat_view}"
            plat_editor = "" if info["mirror"] else (
                f"<div><div class='card'><h3>{esc(info['platform_title'])} — sent as-is<span class='sp'></span>"
                "<button class='sm' onclick='sync()'>Sync from draft</button></h3>"
                f"<textarea id='ed-plat' rows='16'>{esc(info['platform'])}</textarea></div>"
                "<div class='card'><h3>Preview</h3><div id='ed-prev' class='slackprev'></div></div></div>"
            )
            editor = (
                "<div class='grid2'><div class='card'><h3>Draft (markdown)</h3>"
                f"<textarea id='ed-draft' rows='16'>{esc(info['draft'])}</textarea></div>{plat_editor}</div>"
            )
        elif info["platform_only"]:
            # notes + the text to send, previewed as the app shows it; edited as the raw file
            pre = text[: text.index("## " + info["platform_title"])].strip()
            view = (f"<div class='card'>{md(pre)}</div>" if pre else "") + (
                f"<div class='card'><h3>{esc(info['platform_title'])}<span class='sp'></span>"
                "<button class='sm' onclick='copyText()'>Copy</button></h3>"
                f"<div class='slackprev platprev' data-src='{esc(info['platform'])}'></div>"
                f"<pre id='plat-src' hidden>{esc(info['platform'])}</pre></div>"
            )
            editor = f"<div class='card'><h3>Raw file</h3><textarea id='ed-raw' rows='24'>{esc(text)}</textarea></div>"
        else:
            view = f"<div class='card'>{md(text)}</div>"
            editor = f"<div class='card'><h3>Raw file</h3><textarea id='ed-raw' rows='24'>{esc(text)}</textarea></div>"

        if info["header"] and info["structured"]:
            extra = "\n".join(l for l in info["header"].splitlines() if not l.lower().startswith("destination:")).strip()
            if extra:
                view = f"<div class='card'><h3>Notes</h3>{md(extra)}</div>" + view

        snapshot(relp, data)
        hist = history(relp)
        vers = versions(relp)
        cur_sha = sha(data)
        acted = [h for h in hist if h.get("action") in ("accepted", "rejected", "refresh", "chose", "dismissed")]
        last_act = acted[-1] if acted else None
        vnum = {v["sha"]: n for n, v in enumerate(vers, 1)}
        revised_banner = diff_html = hist_html = ""
        base_sha = None
        if last_act and last_act.get("sha") != cur_sha and version_text(last_act.get("sha", "")):
            base_sha = last_act["sha"]
            label = {"accepted": "Accept", "rejected": "Reject", "refresh": "Update request", "chose": "decision", "dismissed": "Not now"}[last_act["action"]]
            revised_banner = (f"<div class='upd'>Revised after your {label}"
                              + (f" (\u201c{esc(last_act['note'])}\u201d)" if last_act.get("note") else "")
                              + " · <a href='#changes'>see what changed</a></div>")
        elif len(vers) > 1:
            base_sha = vers[-2]["sha"]
        if base_sha and base_sha != cur_sha:
            d = list(difflib.unified_diff(version_text(base_sha).splitlines(), data.decode("utf-8", "replace").splitlines(), lineterm="", n=1))[2:]
            if d:
                rows = []
                for line in d:
                    cls = "add" if line.startswith("+") else "del" if line.startswith("-") else "hunk" if line.startswith("@@") else "ctx"
                    rows.append(f"<div class='{cls}'>{esc(line) or '&nbsp;'}</div>")
                diff_html = (f"<div class='card' id='changes'><h3>What changed (v{vnum.get(base_sha, '?')} → v{vnum.get(cur_sha, len(vers))})</h3>"
                             f"<div class='diff'>{''.join(rows)}</div></div>")
        if vers or hist:
            ev = [(v["ts"], f"<b>v{n}</b> {'created' if n == 1 else 'revised'}") for n, v in enumerate(vers, 1)]
            ev += [(h["ts"], f"you: <b>{esc(h['action'])}</b> on v{vnum.get(h.get('sha'), '?')}" + (f" · {esc(h['note'])}" if h.get("note") else ""))
                   for h in hist if h.get("action") != "edited"]
            ev += [(h["ts"], f"you edited the text (v{vnum.get(h.get('sha'), '?')})") for h in hist if h.get("action") == "edited"]
            ev.sort(key=lambda e: e[0], reverse=True)
            lines = "".join(f"<div>{esc(ts.replace('T', ' '))} · {txt}</div>" for ts, txt in ev[:30])
            hist_html = f"<div class='card hist'><h3>History · v{vnum.get(cur_sha, len(vers))} of {len(vers)}</h3>{lines}</div>"
        reason = revised_banner + reason
        hist_html = diff_html + hist_html if feature("history") else ""

        crumbs = f"<div class='crumbs'><a href='/'>Inbox</a> / <a href='{href(platform)}'>{esc(platform)}</a></div>" if platform else ""
        dec = parse_decision(text) if platform == "decisions" else None
        decide_card = ""
        resolved = dec is not None and (bool(resolved_line(text)) or status == "dismissed")
        if dec is not None and resolved and not resolved_line(text):
            parked_note = st.get("note", "")
            decision_bar = (
                "<div class='bar' id='vbar'><div class='in'>"
                "<span class='parked-tag'>\u23f8 Set aside (Not now)" + (f": {esc(parked_note[:140])}" if parked_note else "") + "</span><span class='sp'></span>"
                "<button onclick='edit(true)'>Edit</button>"
                "<button class='ok' onclick='reopen()'>Reopen</button>"
                + (f"<button onclick=\"go('{href(nxt)}')\">Next \u2192</button>" if nxt else "")
                + "<div id='reasonbox'><textarea id='note' rows='2'></textarea></div></div></div>"
            )
        elif dec is not None and resolved:
            decision_bar = (
                "<div class='bar' id='vbar'><div class='in'>"
                "<span class='resolved-tag'>\u2713 Resolved \u2014 no action needed</span><span class='sp'></span>"
                "<button onclick='edit(true)'>Edit</button>"
                "<button class='ok' onclick='ack()'>Done</button>"
                + (f"<button onclick=\"go('{href(nxt)}')\">Next \u2192</button>" if nxt else "")
                + "<div id='reasonbox'><textarea id='note' rows='2'></textarea></div></div></div>"
            )
        elif dec is not None:
            st_note = st.get("note", "") if status in ("decided", "dismissed") else ""
            if st_note:
                reason = f"<div class='upd'>{'Decided' if status == 'decided' else 'Set aside'}: {esc(st_note)}</div>" + reason
            rec = dec["recommended"]
            def _btn(i, l, title, q, comb):
                return (f"<button class='opt{' rec' if i in rec else ''}' data-l='{i}' data-q='{esc(q)}' data-combine='{'1' if comb else '0'}' onclick=\"toggleOpt('{i}')\" title='{esc(title)}'>"
                        f"<b>({l})</b>{esc(title[:60])}{'<span class=rectag>recommended</span>' if i in rec else ''}</button>")
            if dec["multi"]:
                optbtns = "".join(
                    f"<div class='qgrp'><div class='qt'>{esc(g['q'])}. {esc(g['title'])}{' <span class=qhint>choose any</span>' if g['combinable'] else ''}</div><div class='opts'>"
                    + "".join(_btn(i, l, tt, g['q'], g['combinable']) for i, l, tt in g["ids"]) + "</div></div>"
                    for g in dec["groups"]
                )
            else:
                optbtns = "<div class='opts'>" + "".join(_btn(i, l, tt, (g['q'] or '1'), g['combinable']) for g in dec["groups"] for i, l, tt in g["ids"]) + "</div>"
            if dec["options"]:
                main = (f"<button class='ok' onclick=\"choose({esc(json.dumps(rec))})\">✓<span class='lbl'> Recommended</span> {esc(fmt_choice(rec, dec['multi']))}</button>" if rec else "")
                main += "<button class='pri' id='gosel' onclick='choose()'>Pick an option</button>"
                decide_card = f"<div class='card' id='decide'><h3>Your decision</h3>{optbtns}<p class='meta' style='margin:8px 0'>{'Answer each question, then Go.' if dec['multi'] else ('Combine any that apply, then Go.' if dec['groups'][0]['combinable'] else 'Pick one, then Go.')}</p><textarea id='dnote' rows='2' placeholder='Changes or conditions (optional). Sent with your choice, e.g. \"but skip X\" or \"after 18:00\"'></textarea></div>"
                decision_bar = (
                    "<div class='bar' id='vbar'><div class='in'>" + main
                    + "<button onclick=\"decide('dismissed')\">Not now</button><button onclick='edit(true)'>Edit</button>"
                    "<button onclick=\"decide('refresh')\" title='Update'>↻<span class='lbl'> Update</span></button><button onclick=\"decide('asked')\" title='Ask a question or add an instruction (does not decide)'>Ask</button><span class='sp'></span>"
                    + (f"<button onclick=\"go('{href(nxt)}')\">Next →</button>" if nxt else "")
                    + "<div id='reasonbox'><textarea id='note' rows='2'></textarea></div></div></div>"
                )
            else:
                decide_card = "<div class='card' id='decide'><h3>Your decision</h3><textarea id='dnote' rows='2' placeholder='Changes or conditions (optional). Sent with your choice, e.g. \"but skip X\" or \"after 18:00\"'></textarea></div>"
                prop = is_proposal(rel.as_posix())
                decision_bar = (
                    "<div class='bar' id='vbar'><div class='in'>"
                    f"<button class='ok' onclick='choose([])'>{'✓ Save' if prop else '✓ Authorize' if rel.name.lower().startswith('[go]') else '✓ Go ahead'}</button>"
                    + ("<button onclick=\"decide('rejected')\">Drop</button>" if prop else "<button onclick=\"decide('dismissed')\">Not now</button>")
                    + "<button onclick='edit(true)'>Edit</button>"
                    "<button onclick=\"decide('refresh')\" title='Update'>↻<span class='lbl'> Update</span></button><button onclick=\"decide('asked')\" title='Ask a question or add an instruction (does not decide)'>Ask</button><span class='sp'></span>"
                    + (f"<button onclick=\"go('{href(nxt)}')\">Next →</button>" if nxt else "")
                    + "<div id='reasonbox'><textarea id='note' rows='2'></textarea></div></div></div>"
                )
        body = (
            f"{crumbs}<h1>{esc(target.stem)}</h1>"
            f"<div class='meta'>{chip(platform)}<span class='status {status}'>{status}</span>{dest}<span>edited {ago(target.stat().st_mtime)}</span></div>"
            "<div id='changed' class='banner'>This draft changed since you opened it. <a href='javascript:go()'>Reload</a></div>"
            f"{reason}<div id='view'>{view}{decide_card if dec is not None else ''}{hist_html}</div><div id='edit'>{editor}</div>"
        )
        body += ("<div id='goconfirm' class='goconfirm'>\u26a0 <b>Confirm prod go.</b> This authorizes: <code class='gl'></code>"
            "<button class='ok' onclick='confirmGo()'>Confirm prod go</button><button onclick='cancelGo()'>Cancel</button></div>")
        body += decision_bar if dec is not None else (
            "<div class='bar' id='vbar'><div class='in'>"
            "<button class='ok' onclick=\"decide('accepted')\">Accept</button>"
            "<button class='no' onclick=\"decide('rejected')\">Reject</button>"
            "<button onclick='edit(true)'>Edit</button>"
            "<button onclick=\"decide('refresh')\" title='Ask the agent to re-check the data and rewrite this draft'>↻<span class='lbl'> Update</span></button><button onclick=\"decide('asked')\" title='Ask a question or add an instruction (does not decide)'>Ask</button>"
            "<span class='sp'></span>"
            + (f"<button onclick=\"go('{href(prv)}')\">← Prev</button>" if prv else "")
            + (f"<button onclick=\"go('{href(nxt)}')\">Next pending →</button>" if nxt else "")
            + "<div id='reasonbox'><textarea id='note' rows='2' placeholder='Why? (optional) Then press Reject again'></textarea></div>"
            "</div></div>"
        )
        attrs = (
            f"data-path='{esc(relp)}' data-sha='{sha(data)}' data-kind='{esc(platform)}' "
            f"data-isgo='{'1' if rel.name.lower().startswith('[go]') else '0'}' data-goline='{esc(go_line(text, rel.stem))}' "
            f"data-next='{esc(href(nxt) if nxt else '')}' data-prev='{esc(href(prv) if prv else '')}' "
            f"data-mentions='{esc(json.dumps(mentions))}' data-fmt='{esc(platform_table().get(platform, {}).get('format', 'text'))}' "
            f"data-sender='{esc(load_settings()['voice']['sender'] or 'You')}' "
            f"data-rec='{esc(json.dumps(dec['recommended'] if dec else []))}' data-hasopts='{'1' if dec and dec['options'] else '0'}' data-multi='{'1' if dec and dec['multi'] else '0'}' data-qs='{esc(json.dumps([g['q'] for g in dec['groups']] if dec and dec['multi'] else []))}'"
        )
        edit_bar = (
            "<style>body.editing #vbar{display:none}body:not(.editing) .eb{display:none}</style>"
            "<div class='bar eb'><div class='in'><button class='pri' onclick='save()'>Save</button>"
            "<button onclick='edit(false)'>Cancel</button><span class='meta' style='margin:0'>⌘↵ to save. Saving resets it to pending.</span></div></div>"
        )
        return page(target.stem, body + edit_bar, relp, attrs, items)

    def listing(self, rel: Path, show: str) -> bytes:
        items = drafts()
        plat = rel.parts[0] if rel.parts else ""
        mine = [d for d in items if not plat or d["platform"] == plat]
        order = ("pending", "updating", "decided", "accepted", "dismissed", "rejected")
        counts = {s: sum(1 for d in mine if d["status"] == s) for s in order}
        shown = mine if show == "all" else [d for d in mine if d["status"] == show]
        base = href(plat) if plat else "/"
        tabs = "".join(
            f"<a class='{'on' if show == s else ''}' href='{base}?show={s}'>{s.title()} {counts.get(s, len(mine))}</a>"
            for s in [x for x in order if x == "pending" or counts[x] or show == x] + ["all"]
        )
        title = pinfo(plat)[0] if plat else "Inbox"
        rows = "".join(row(d) for d in shown) or "<div class='empty'>Nothing here. All caught up.</div>"
        body = f"<h1>{esc(title)}</h1><div class='tabs'>{tabs}</div><div class='inbox'>{rows}</div>"
        return page(title, body, plat, "", items)

    def send(self, code: int, data: bytes, ctype: str = "text/html; charset=utf-8", headers: dict | None = None):
        headers = dict(headers or {})
        # Clickjacking + injection defence on the inbox's own HTML. Agent-written files under the
        # drafts folder pass their own stricter sandbox CSP, which setdefault leaves in place.
        if ctype.startswith("text/html"):
            if getattr(_req, "refresh", ""):
                headers.setdefault("Set-Cookie", self.session_cookie(_req.refresh))
            headers.setdefault("Content-Security-Policy", HTML_CSP)
            headers.setdefault("X-Frame-Options", "DENY")
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        sys.stderr.write(f"{self.client_ip()} mac={getattr(self, 'mac', '-') or '?'} {fmt % args}\n")


def wider_than_host(addr: str, host: str) -> bool:
    """Whether a socket on `addr` listens more widely than the configured host allows. Any address
    is fine when host is 0.0.0.0 or ::; otherwise it must be host itself (a name: one it resolves to)."""
    try:
        if ipaddress.ip_address(host).is_unspecified:
            return False
        allowed = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            allowed = {ipaddress.ip_address(ai[4][0]) for ai in socket.getaddrinfo(host, None)}
        except (OSError, ValueError):
            return True
    try:
        return ipaddress.ip_address(addr) not in allowed
    except ValueError:
        return True


def handed_socket():
    """The listening socket systemd hands over (hiroba.socket), or None. systemd keeps it open
    across restarts of the service, so connections that arrive while one process gives way to the
    next wait in its queue instead of being refused."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        return None
    for k in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(k, None)
    return socket.socket(fileno=3)


def main() -> None:
    _load_versions()
    start_migration()
    sock = handed_socket()
    if sock and wider_than_host(sock.getsockname()[0], HOST):
        # Never serve on a wider address than configured: a host of 127.0.0.1 behind a socket unit
        # left on 0.0.0.0 would put the inbox on the LAN. Re-running install.sh rewrites the unit.
        sys.exit(f"refusing to start: systemd's socket listens on {sock.getsockname()[0]}, but host is {HOST}. "
                 "Re-run install.sh so hiroba.socket matches.")
    if sock:
        srv = ThreadingHTTPServer(sock.getsockname()[:2], Handler, bind_and_activate=False)
        srv.socket.close()
        srv.socket = sock
        srv.server_name, srv.server_port = socket.getfqdn(), sock.getsockname()[1]
        print(f"Serving {ROOT} on the socket systemd handed over, port {srv.server_port}", flush=True)
    else:
        srv = ThreadingHTTPServer((HOST, PORT), Handler)
        print(f"Serving {ROOT} on http://{HOST}:{PORT}", flush=True)

    def stop(signum, frame):
        # Graceful: stop accepting, answer the long-polls now (their clients reconnect to the next
        # process), and give requests in flight a moment to finish.
        STOPPING.set()
        for cond in (CLICK, MSG, PAIR, WAKE):
            with cond:
                cond.notify_all()
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if webpush.available():
        threading.Thread(target=push_watcher, daemon=True).start()
    srv.serve_forever()
    end = time.time() + 3
    while ACTIVE[0] and time.time() < end:
        time.sleep(0.05)
    print("Stopped", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["set-passcode"]:
        cli_set_passcode()
    else:
        main()
