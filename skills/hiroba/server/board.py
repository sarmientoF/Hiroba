#!/usr/bin/env python3
"""Session board CLI: what each agent session works on, and leases on cards/tasks.

  board.py status --as NAME --task "..." [--card PATH] [--point "..."]... [--blocker "..."] [--clear-blocker]
  board.py claim CARD --as NAME [--ttl 2h] [--note "..."]   # exit 1 if someone else holds it
  board.py release CARD --as NAME
  board.py list
  board.py send --as NAME --to NAME|* "text" [--re ID] [--urgent]   # message another session, or everyone
  board.py signal --as NAME                                 # counts only: what waits for you (pending, urgent, waking)
  board.py inbox --as NAME [--wait [SECONDS]] [--json]      # your new messages; --wait blocks until one lands
  board.py wait --as NAME [--timeout S] [--clicks-only]    # block until a click on your card or a message for you
  board.py outcome APPROVAL_ID --sent URL [--as ID]        # report the result of an approved Slack draft
  board.py pair --url http://HOST:8790 [--name NAME]        # get this machine its own key: enter the PIN on /settings

Files live under <root>/.sessions (status) and <root>/.claims (leases); the inbox's /board page
reads them together with the heartbeats hooks/session-heartbeat.sh writes. <root> comes from
HIROBA_ROOT or ~/.config/hiroba/config.json, as serve.py reads it.

Remote mode: with a url (HIROBA_URL, or "url" in config.json) and a token (HIROBA_TOKEN,
or "token"), every command goes to that inbox over HTTP instead, so agents on other machines share
the same board. The core functions take the root explicitly so serve.py serves them too: one
implementation for local agents (files) and remote ones (HTTP).
"""
from __future__ import annotations  # "str | None" hints on Python 3.9, the oldest macOS ships

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

import ids  # ids.py next to this file: session ids, resolved on the files when there is no hub URL


def _config() -> dict:
    try:
        return json.loads(Path(os.environ.get("HIROBA_CONFIG", "~/.config/hiroba/config.json")).expanduser().read_text())
    except (OSError, ValueError):
        return {}


def _root() -> Path:
    return Path(os.environ.get("HIROBA_ROOT") or _config().get("root") or "~/Documents/drafts").expanduser()


# ---------- shared core (also used by serve.py) ----------

def card_id(root: Path, card: str, from_cwd: bool = True) -> str:
    """A card as a path relative to root. The CLI resolves it against the cwd; the server
    gets root-relative strings from remote agents and must not resolve against its own cwd."""
    card = card.strip()
    p = Path(card).expanduser()
    if from_cwd or p.is_absolute():
        try:
            return str(p.resolve().relative_to(root.resolve()))
        except ValueError:
            pass
    return card.lstrip("/")


def claim_file(root: Path, rel: str) -> Path:
    # Hashed name: a card string never becomes a path, so it can't escape .claims.
    return root / ".claims" / (hashlib.sha1(rel.encode()).hexdigest()[:16] + ".json")


def ttl_seconds(s: str) -> int:
    m = re.fullmatch(r"(\d+)([mh]?)", str(s))
    if not m:
        raise ValueError(f"bad ttl {s!r}, use e.g. 30m or 2h")
    return int(m[1]) * (3600 if m[2] in ("h", "") else 60)


def read(p: Path) -> dict:
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def write(p: Path, d: dict) -> None:
    # pid + thread id: the server writes from several threads of one process.
    tmp = p.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(d, ensure_ascii=False, indent=1))
    tmp.replace(p)


def set_status(root: Path, who: str, task: str | None = None, card: str | None = None, points=(),
               blocker: str | None = None, clear_blocker: bool = False, from_cwd: bool = True,
               sid: str | None = None, label: str | None = None) -> dict:
    """Save a session's status. `who` is its hub id: the file is .sessions/by-id/<who>.json."""
    d_ = root / ".sessions" / "by-id"
    d_.mkdir(parents=True, exist_ok=True)
    f = d_ / (re.sub(r"[^\w.-]", "_", who) + ".json")
    d = read(f)
    now = int(time.time())
    if task and task != d.get("task"):
        d["task"], d["task_since"], d["points"] = task, now, []
    if card is not None:
        d["card"] = card_id(root, card, from_cwd) if card else ""
    pts = d.setdefault("points", [])
    for p in points or []:
        pts.append({"ts": now, "text": p[:300]})
    d["points"] = pts[-5:]
    if blocker:
        if blocker[:300] != d.get("blocker"):
            d["blocker_since"] = now  # when this blocker was first reported, not the last status call
        d["blocker"] = blocker[:300]
    if clear_blocker:
        d.pop("blocker", None)
        d.pop("blocker_since", None)
    if sid:  # ties the status to the session's heartbeat
        d["sid"] = sid
    d.update(id=who, name=label or who, ts=now)
    write(f, d)
    return d


def claim(root: Path, card: str, who: str, ttl: int = 7200, note: str = "", from_cwd: bool = True,
          label: str | None = None, aka=()) -> tuple:
    """(True, claim) if the session `who` (its hub id) holds the card now; (False, current claim) if
    someone else does. A claim is mine when its owner_id is `who`, or, for one written before ids
    (no owner_id), when its owner is a name in `aka`."""
    (root / ".claims").mkdir(parents=True, exist_ok=True)
    rel = card_id(root, card, from_cwd)
    f = claim_file(root, rel)
    now = int(time.time())
    new = {"card": rel, "owner": label or who, "owner_id": who, "since": now, "expires": now + ttl, "note": note or ""}
    # Read, decide and write under the registry's file lock (shared by the hub and every CLI on this
    # machine), and write by rename: two sessions claiming at once can't both be told they hold it.
    with ids._lock(root):
        cur = read(f) if f.exists() else {}
        if f.exists() and not cur:
            return False, {"card": rel, "owner": "?", "note": "unreadable claim file"}
        mine = bool(cur) and (cur.get("owner_id") == who if cur.get("owner_id") else cur.get("owner") in aka)
        if cur and not mine and cur.get("expires", 0) >= now:
            return False, cur
        if mine:
            new["since"] = cur.get("since", now)
        write(f, new)
        return True, new


def release(root: Path, card: str, who: str, from_cwd: bool = True, aka=()) -> tuple:
    """("released" | "not_claimed" | "held", claim)."""
    rel = card_id(root, card, from_cwd)
    f = claim_file(root, rel)
    with ids._lock(root):
        cur = read(f)
        if not cur:
            return "not_claimed", {}
        if not (cur.get("owner_id") == who if cur.get("owner_id") else cur.get("owner") in aka):
            return "held", cur
        f.unlink()
        return "released", cur


def snapshot(root: Path) -> dict:
    """Raw board data, the shape /api/board returns: `sessions` (a flat list with ids), `beats` and
    `stats` keyed by name (the id when there is none), and live claims. Built from the files; it
    registers nothing and moves nothing, so a heartbeat or a name-keyed status the hub has not synced
    yet shows up under its name, with no id."""
    now = time.time()
    beats, stats, flat = {}, {}, []
    seen_sids = set()
    for rec in ids.load(root)["sessions"].values():
        if rec.get("merged"):
            continue
        b, s = ids.beat_of(root, rec), read(root / ".sessions" / "by-id" / f"{rec['id']}.json")
        if not b and not s:
            continue
        key = rec.get("name") or rec["id"]
        if b:
            seen_sids.add(b.get("sid"))
            if b.get("ts", 0) >= beats.get(key, {}).get("ts", 0):
                beats[key] = {**b, "id": rec["id"]}
        if s and s.get("ts", 0) >= stats.get(key, {}).get("ts", 0):
            stats[key] = {**s, "id": rec["id"]}
        pub = ids.public(root, rec, now)
        flat.append({"id": rec["id"], "name": rec.get("name", ""), "names": pub["names"], "host": rec.get("host", ""),
                     "kind": rec.get("kind", ""), "state": pub["state"], "was": pub["was"], "aka": pub["aka"],
                     "listening": None, "task": s.get("task", ""), "card": s.get("card", ""),
                     "blocker": s.get("blocker", ""), "ts": b.get("ts") or s.get("ts") or 0, "beat_ts": b.get("ts") or 0})
    for f in (root / ".sessions").glob("*.json"):  # a heartbeat the hub has not given an id yet
        d = read(f)
        key = d.get("name") or d.get("sid", "")[:8]
        if key and d.get("ts", 0) > beats.get(key, {}).get("ts", 0) and d.get("sid") not in seen_sids:
            beats[key] = d
    for f in (root / ".sessions" / "by-name").glob("*.json"):  # a status an old board.py wrote by name
        d = read(f)
        if d.get("name") and d["name"] not in stats:
            stats[d["name"]] = d
    claims = [c for c in (read(f) for f in (root / ".claims").glob("*.json")) if c.get("expires", 0) > now]
    return {"sessions": flat, "beats": beats, "stats": stats, "claims": claims, "now": now}


def format_list(data: dict) -> str:
    """One line per session, then the claims. An answer with `sessions` (a hub with ids) lists them by
    id; an answer without (a 0.13 hub) prints as 0.13 did."""
    now = time.time()
    lines = []
    if "sessions" in data:
        for x in sorted(data["sessions"], key=lambda x: (x.get("name") or x["id"], x["id"])):
            ts = x.get("ts") or 0
            if x.get("state") == "ended" or now - ts >= 86400:
                continue
            who = f"{x['id']} {x['name']}" if x.get("name") else x["id"]
            # No heartbeat (a session registered by hand or by name): its state is unknown, as in 0.13.
            beating = x.get("beat_ts") or ("beat_ts" not in x and x.get("state"))
            state = f"{x.get('state') or '?'} {int((now - ts) / 60)}m" if beating else "?"
            lines.append(f"{who}: {state} | {x.get('task') or '-'}"
                         + (f" | card {x['card']}" if x.get("card") else "")
                         + (f" | BLOCKED: {x['blocker']}" if x.get("blocker") else "")
                         + (f" | was {x['was']}" if x.get("was") else ""))
        # whatever the hub holds with no id yet prints as it always did
        data = {**data, "beats": {n: b for n, b in data.get("beats", {}).items() if not b.get("id")},
                "stats": {n: s for n, s in data.get("stats", {}).items() if not s.get("id")}}
    beats = {n: b for n, b in data.get("beats", {}).items()
             if b.get("state") != "ended" and now - b.get("ts", 0) < 86400}
    stats = data.get("stats", {})
    for n in sorted(set(beats) | set(stats)):
        b, s = beats.get(n, {}), stats.get(n, {})
        age = int((now - b["ts"]) / 60) if b else None
        lines.append(f"{n}: {b.get('state', '?')}" + (f" {age}m" if age is not None else "") + f" | {s.get('task', '-')}"
                     + (f" | card {s['card']}" if s.get("card") else "") + (f" | BLOCKED: {s['blocker']}" if s.get("blocker") else ""))
    for c in data.get("claims", []):
        if c.get("expires", 0) > now:
            lines.append(f"claim: {c['card']} -> {c['owner']}" + (f" ({c['owner_id']})" if c.get("owner_id") else "")
                         + f" until {_hhmm(c['expires'])}")
    return "\n".join(lines)


def _hhmm(ts) -> str:
    return time.strftime("%H:%M", time.localtime(ts))


def held_msg(cur: dict) -> str:
    return (f"held by {cur.get('owner')}" + (f" ({cur['owner_id']})" if cur.get("owner_id") else "")
            + f" until {_hhmm(cur.get('expires', 0))}"
            + (f" ({cur['note']})" if cur.get("note") else "") + ". Team up with them instead.")


# ---------- remote mode: the same commands over the inbox's HTTP API ----------

def remote() -> tuple:
    """(url, token). A url (HIROBA_URL, or "url" in config.json) means the inbox runs on
    another machine: every command goes over HTTP instead of touching local files."""
    cfg = _config()
    url = (os.environ.get("HIROBA_URL") or cfg.get("url") or "").rstrip("/")
    return url, os.environ.get("HIROBA_TOKEN") or cfg.get("token") or ""


RETRY_FOR = 5.0
# Safe to send twice: the same answer, no second side effect. A message or a new draft isn't.
SAFE_TO_REPEAT = {"/api/ref", "/api/ref/index", "/api/status", "/api/claim", "/api/release", "/api/beat",
                  "/api/board", "/api/inbox", "/api/pair/poll", "/api/outcome"}


def may_retry(path: str, reason) -> bool:
    """Whether a failed request can be sent again. Refused means it never reached the server, so
    always. Dropped mid-way (reset) means it may have been handled already, so only if repeating it
    is harmless. Timeouts aren't retried: they already waited."""
    if isinstance(reason, ConnectionRefusedError):
        return True
    return isinstance(reason, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)) \
        and path.split("?")[0] in SAFE_TO_REPEAT


def http(method: str, path: str, body: dict | None = None, timeout: float = 15, fatal: bool = True,
         url: str | None = None, token: str | None = None) -> tuple:
    import urllib.error
    import urllib.request
    cfg_url, cfg_token = remote()
    url = url or cfg_url or f"http://127.0.0.1:{os.environ.get('HIROBA_PORT') or _config().get('port') or 8790}"
    token = cfg_token if token is None else token
    req = urllib.request.Request(url + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    # A server restart is a second or two without an answer: keep trying for ~5 s (see may_retry).
    deadline, delay = time.time() + (RETRY_FOR if fatal else 0), 0.25
    while True:
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                code, raw = r.status, r.read()
            break
        except urllib.error.HTTPError as e:
            code, raw = e.code, e.read()
            break
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            if time.time() < deadline and may_retry(path, reason):
                time.sleep(delay)
                delay = min(delay * 2, 1.0)
                continue
            if not fatal:
                return None, str(reason)
            sys.exit(f"can't reach the inbox at {url}: {reason}")
    try:
        data = json.loads(raw)
    except ValueError:
        data = raw.decode(errors="replace")
    if code == 401:
        sys.exit("the inbox refused the token: set \"token\" in ~/.config/hiroba/config.json or HIROBA_TOKEN")
    if code == 403 and data == "forbidden":  # the address check; other 403s explain themselves
        sys.exit("this machine isn't allowed by the inbox: add its IP or MAC to allowed_ips / allowed_macs on the server")
    return code, data


def _fail(code: int, data) -> None:
    # The hub explains a refusal ({"error", "message", "candidates"}): say that, and only that.
    if 400 <= code < 500 and isinstance(data, dict) and "error" in data and isinstance(data.get("message"), str):
        sys.exit(data["message"])
    sys.exit(f"inbox error {code}: {data}")


# ---------- doctor: check this machine's setup and say what to fix ----------

def _probe(url: str, path: str, token: str, timeout: float = 5) -> tuple:
    """(status, body) or (None, reason): one request, no retries, never exits."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url + path, headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError) as e:
        return None, str(getattr(e, "reason", e))


def _plugin_version() -> str:
    try:
        return json.loads((Path(__file__).resolve().parents[3] / ".claude-plugin" / "plugin.json").read_text()).get("version", "")
    except (OSError, ValueError, IndexError):
        return ""


def cmd_doctor(a, root: Path) -> None:
    """Each check prints ok / warn / fail and, when it isn't ok, the fix. Never prints a key."""
    fails = warns = 0

    def say(level: str, what: str, fix: str = "") -> None:
        nonlocal fails, warns
        fails += level == "fail"
        warns += level == "warn"
        print(f"{level:4}  {what}" + (f"\n      -> {fix}" if fix else ""))

    v = sys.version_info
    say("ok" if v >= (3, 9) else "fail", f"python {v.major}.{v.minor}", "" if v >= (3, 9) else "Hiroba needs Python 3.9 or newer")
    cfg_path = Path(os.environ.get("HIROBA_CONFIG", "~/.config/hiroba/config.json")).expanduser()
    cfg = _config()
    if not cfg_path.exists():
        say("ok", f"no config file at {cfg_path}: defaults (this machine only)")
    elif not cfg and cfg_path.read_text().strip():
        say("fail", f"{cfg_path} isn't valid JSON", "fix the file; until then every setting is ignored")
    else:
        mode = cfg_path.stat().st_mode & 0o777
        secret = any(cfg.get(k) for k in ("token", "key", "database_url"))
        if secret and mode & 0o077:
            say("warn", f"{cfg_path} holds a key and is mode {mode:o}", f"chmod 600 {cfg_path}")
        else:
            say("ok", f"config {cfg_path}" + (f" (mode {mode:o})" if secret else ""))
    url, token = remote()
    local = not url
    if local:
        url = f"http://127.0.0.1:{os.environ.get('HIROBA_PORT') or cfg.get('port') or 8790}"
        say("ok", f"local mode: the hub on this machine, drafts in {root}")
        if not root.is_dir():
            say("warn", f"the drafts folder {root} doesn't exist yet", "it's created when the server starts")
    else:
        say("ok", f"remote mode: hub at {url}")
    code, body = _probe(url, "/login", "")
    if code is None:
        say("fail", f"can't reach the hub at {url}: {body}",
            "start it: install.sh (ADMIN.md, \"Installing the server\"), or python3 serve.py" if local else
            "check the hub is up and this machine can reach it (firewall, VPN, macOS Local Network permission)")
        print(f"\n{fails} problem(s)")
        sys.exit(1)
    say("ok" if code == 200 else "warn", f"hub answers ({code})")
    # /api/session checks the key and never writes; an unknown sid is a 404 behind a good key.
    # (/api/board won't do: the board is readable on the allowlist alone, key or not.)
    code, body = _probe(url, "/api/session?sid=hiroba-doctor-probe", token)
    if code in (401,):
        say("fail", "the hub refused this machine's key" if token else "no key for the hub",
            f"pair this machine: python3 {Path(__file__).resolve()} pair --url {url}  (the user types the PIN in Settings -> Machines)")
    elif code == 403 and body.strip() == b"forbidden":
        say("fail", "the hub doesn't allow this machine's address", "pair it (board.py pair), or add its IP to allowed_ips on the hub")
    elif code in (200, 404):
        say("ok", "agent API accepts this machine's key")
    else:
        say("warn", f"agent API answered {code}: {body[:120].decode(errors='replace')}")
    code, body = _probe(url, "/api/ref/index", token)
    if code == 200:
        try:
            n = sum(json.loads(body).get("counts", {}).values())
        except (ValueError, AttributeError):
            n = 0
        say("ok", f"reference store: {n} entries")
    elif code == 503:
        say("warn", f"reference store: {body.decode(errors='replace')[:120]}", "ADMIN.md, \"Reference store setup\"")
    mine = _plugin_version()
    code, body = _probe(url, "/api/update", token)
    if code == 200 and mine:
        try:
            st = json.loads(body)
        except ValueError:
            st = {}
        m = re.search(r"\b(\d+\.\d+\.\d+)\b", (st.get("running") or {}).get("subject", ""))
        if m and m.group(1) != mine:
            say("warn", f"hub runs {m.group(1)}, this plugin is {mine}",
                "update the older one: the hub from Settings -> Hub version, the plugin with /plugin marketplace update hiroba")
        elif m:
            say("ok", f"hub and plugin both {mine}")
    print(f"\n{fails} problem(s)" if fails else "\nall good" + (f" ({warns} warning(s))" if warns else ""))
    if fails:
        sys.exit(1)


# ---------- CLI ----------

def session_id() -> str | None:
    """The Claude Code session running this command: the same id its heartbeat hook reports,
    which lets the board put a status and a heartbeat under other names on one card."""
    sid = os.environ.get("CLAUDE_CODE_SESSION_ID", "")
    return sid if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", sid) else None


def local_actor(root: Path, name: str) -> dict:
    """The session record `--as` names, found or registered on the files (no hub involved)."""
    try:
        return ids.actor(root, name, sid=session_id(), caller="local")
    except ids.IdError as e:
        sys.exit(e.message)


NO_WHO = "pass --as <your session id> (board.py list shows them, board.py join makes one)"


def _hint(a) -> str | None:
    """Who the command says it is without asking anyone: --as, else HIROBA_SESSION when it is an id."""
    raw = getattr(a, "name", None)
    if raw:
        return raw
    env = os.environ.get("HIROBA_SESSION", "").strip()
    return env if ids.is_id(env) else None


def _is_bounce(d) -> bool:
    return isinstance(d, dict) and isinstance(d.get("message"), str) and "candidates" in d


def me(a, root: Path, files: bool = False) -> dict:
    """The caller as {"id", "name", ...}: asked of the hub once per command (POST /api/session), or of
    the files when there is no hub (or `files` is set: the command writes files itself). A 0.13 hub
    has no /api/session: the answer is {"id": --as, "name": --as, "legacy": True} and everything goes by name."""
    raw, sid = _hint(a), session_id()
    if not raw and not sid:
        sys.exit(NO_WHO)
    if not files:
        if raw:
            code, d = http("POST", "/api/session", {k: v for k, v in (("as", raw), ("sid", sid)) if v}, timeout=5, fatal=False)
        else:  # only the host's session id: look it up, never register a stranger
            import urllib.parse
            code, d = http("GET", "/api/session?sid=" + urllib.parse.quote(sid), timeout=5, fatal=False)
        if code == 200 and isinstance(d, dict) and d.get("id"):
            return d
        if code is not None and _is_bounce(d):
            sys.exit(d["message"])
    if files or (code is None and not remote()[0]):
        try:
            rec = ids.actor(root, raw, sid=sid, caller="local") if raw else ids.by_sid(root, sid)
        except ids.IdError as e:
            sys.exit(e.message)
        if rec is None:
            sys.exit("this Claude Code session has no id yet: " + NO_WHO)
        return ids.public(root, rec)
    if not raw:
        sys.exit("pass --as <name>: this hub has no session ids")
    return {"id": raw, "name": raw, "legacy": True}


def _label(who: dict) -> str:
    """`alpha (k7q2)`, or the bare name when the hub has no ids."""
    if who.get("legacy") or not who.get("name") or who["name"] == who["id"]:
        return who["name"] or who["id"]
    return f"{who['name']} ({who['id']})"


def _short_host() -> str:
    import socket
    return re.sub(r"[^\w.-]", "-", socket.gethostname().split(".")[0]).strip("-._") or "machine"


def cmd_whoami(a, root: Path) -> None:
    who = me(a, root)
    if who.get("legacy"):
        sys.exit("this hub has no session ids (it runs an older version); use your name")
    if a.json:
        return print(json.dumps(who, ensure_ascii=False))
    print(f"{who['id']} {who['name']}".rstrip())


def cmd_join(a, root: Path) -> None:
    import secrets
    body = {"sid": "cli-" + secrets.token_hex(6), "kind": "cli", "host": _short_host()}
    if a.name:
        body["name"] = a.name
    code, d = http("POST", "/api/session", body, timeout=5, fatal=False)
    if code == 200 and isinstance(d, dict) and d.get("id"):
        who = d
    elif code is None and not remote()[0]:
        try:
            rec, _ = ids.ensure(root, body["sid"], host=body["host"], kind="cli", name=a.name or "", caller="local")
        except ids.IdError as e:
            sys.exit(e.message)
        who = ids.public(root, rec)
    elif code is None:
        sys.exit(f"can't reach the inbox: {d}")
    elif isinstance(d, dict) and "error" in d:
        _fail(code, d)
    else:
        sys.exit("this hub has no session ids (it runs an older version); pass --as NAME to the other commands")
    if a.json:
        return print(json.dumps(who, ensure_ascii=False))
    print(f"You are {who['id']}" + (f" ({who['name']})" if who.get("name") else "") + f". Use --as {who['id']}.")


def cmd_leave(a, root: Path) -> None:
    code, d = http("POST", "/api/session", {"as": a.name, "end": True}, timeout=5, fatal=False)
    if code == 200 and isinstance(d, dict) and d.get("id"):
        return print(f"left {d['id']}")
    if code is None and not remote()[0]:
        try:
            rec = ids.actor(root, a.name, caller="local", mint=False)
            if rec.get("kind") not in ("cli", "name"):
                sys.exit(f"{ids.label(rec)} is a {rec.get('kind')} session: it ends with its last heartbeat")
            ids.end(root, rec["id"])
        except ids.IdError as e:
            sys.exit(e.message)
        return print(f"left {rec['id']}")
    if code is None:
        sys.exit(f"can't reach the inbox: {d}")
    if isinstance(d, dict) and "error" in d:
        _fail(code, d)
    sys.exit("this hub has no session ids (it runs an older version): nothing to leave")


def cmd_status(a, root: Path) -> None:
    who = me(a, root, files=not remote()[0])
    if remote()[0]:
        code, d = http("POST", "/api/status", {"as": who["id"], "task": a.task, "card": a.card, "points": a.point or [],
                                               "blocker": a.blocker, "clear_blocker": a.clear_blocker,
                                               "sid": session_id()})
        if code != 200:
            _fail(code, d)
    else:
        set_status(root, who["id"], a.task, a.card, a.point, a.blocker, a.clear_blocker, sid=session_id(),
                   label=who["name"] or who["id"])
    print(f"status saved for {_label(who)}")


def cmd_claim(a, root: Path) -> None:
    try:
        ttl = ttl_seconds(a.ttl)
    except ValueError as e:
        sys.exit(str(e))
    who = me(a, root, files=not remote()[0])
    if remote()[0]:
        code, d = http("POST", "/api/claim", {"as": who["id"], "sid": session_id(), "card": a.card, "ttl": a.ttl,
                                              "note": a.note or ""})
        if code not in (200, 409):
            _fail(code, d)
        ok, c = code == 200, d["claim"]
    else:
        ok, c = claim(root, a.card, who["id"], ttl, a.note or "", label=who["name"] or who["id"],
                      aka=tuple(who.get("names") or ()))
    if ok:
        print(f"claimed {c['card']} until {_hhmm(c['expires'])}")
        return
    print(held_msg(c))
    sys.exit(1)


def cmd_release(a, root: Path) -> None:
    who = me(a, root, files=not remote()[0])
    if remote()[0]:
        code, d = http("POST", "/api/release", {"as": who["id"], "sid": session_id(), "card": a.card})
        if code not in (200, 409):
            _fail(code, d)
        res, c = d["result"], d["claim"]
    else:
        res, c = release(root, a.card, who["id"], aka=tuple(who.get("names") or ()))
    if res == "not_claimed":
        print("not claimed")
    elif res == "held":
        sys.exit(f"held by {c.get('owner')}" + (f" ({c['owner_id']})" if c.get("owner_id") else "")
                 + f", not {_label(who)}")
    else:
        print(f"released {c['card']}")


def cmd_list(a, root: Path) -> None:
    if remote()[0]:
        code, d = http("GET", "/api/board")
        if code == 404:
            sys.exit("the Sessions board is off on the inbox (Settings → Sessions board)")
        if code != 200:
            _fail(code, d)
    else:
        d = snapshot(root)
    out = format_list(d)
    if out:
        print(out)


def _cursor_file(name: str, kind: str = "inbox") -> Path:
    # On the agent's own machine, so each machine/agent keeps its own place in the log:
    # inbox-<name>.cursor for messages, clicks-<name>.cursor for clicks.
    state = Path(os.environ.get("XDG_STATE_HOME") or "~/.local/state").expanduser() / "hiroba"
    return state / (f"{kind}-" + re.sub(r"[^\w.-]", "_", name) + ".cursor")


def _cursors(who: dict, raw: str | None = None) -> tuple:
    """(clicks file, inbox file) for a session: keyed by its id (by the name on a hub without ids).
    The first time an id's file is missing, the place kept under the name is adopted: the file for
    --as as given, then the session's current name, then its other names."""
    out = []
    for kind in ("clicks", "inbox"):
        f = _cursor_file(who["id"], kind)
        if not who.get("legacy") and not f.exists():
            for old in [raw, who.get("name"), *(who.get("names") or [])]:
                src = _cursor_file(old, kind) if old and old != who["id"] else None
                if src is not None and src.exists():
                    try:
                        _save_int(f, int(src.read_text().strip()))
                    except (OSError, ValueError):
                        continue
                    break
        out.append(f)
    return tuple(out)


def cmd_send(a, root: Path) -> None:
    if not a.to and not a.re:
        sys.exit("pass --to or --re: --to is a session id, a name or *; --re is the message you answer")
    who = me(a, root)
    text = sys.stdin.read() if a.text == "-" else a.text
    body = {"from": who["id"], "sid": session_id(), "body": text}
    if a.to:
        body["to"] = a.to
    if a.re:
        body["re"] = a.re
    if a.urgent:
        body["urgent"] = True
    code, d = http("POST", "/api/message", body)
    if code != 201:
        _fail(code, d)
    to = d.get("to")
    if isinstance(to, dict) and to.get("id"):
        line = f"sent #{d['id']} to " + (f"{to['name']} ({to['id']})" if to.get("name") else to["id"])
        if d.get("note"):
            line += f", {d['note']}"
        if to.get("listening") is False:
            line += ", not listening"
        print(line)
    else:
        print(f"sent #{d['id']} to {to if isinstance(to, str) else a.to}")


def cmd_outcome(a, root: Path) -> None:
    name, sid = _hint(a), session_id()
    if not name and not sid:
        sys.exit(NO_WHO)
    if a.sent is not None:
        status, detail = "sent", a.sent
    elif a.failed is not None:
        status, detail = "failed", a.failed
    else:
        status, detail = "unconfirmed", a.unconfirmed
    code, d = http("POST", "/api/outcome", {"approval_id": a.approval_id, "as": name, "sid": sid,
                                           "status": status, "detail": detail})
    if code != 200:
        _fail(code, d)
    print(f"Recorded {status} for approval {a.approval_id}")


def _msg_text(m: dict) -> str:
    who = m["from"] + (" (verified)" if m.get("verified") is True and m["from"] == "user" else "")
    if m["from"] != "user" and ids.is_id(m.get("from_id")):  # an id shaped value only: nothing else can pose as a mark
        who += f" ({m['from_id']})"
    head = f"#{m['id']} from {who}" + (" to everyone" if m["to"] == "*" else "") + f" at {m['ts'][11:16]}"
    head += f" (re #{m['re']})" if m.get("re") else ""
    head += " [urgent]" if m.get("urgent") is True else ""
    # Indent every line of the body so nothing inside it can pose as a new "#N from user (verified)"
    # header at column zero. Collapse every line-separator variant, not just \n (\r, vertical tab,
    # form feed, the C0 file/group/record separators, NEL, U+2028/9), then drop the remaining control
    # chars that could move the cursor or smuggle a terminal escape. The real trust signal is the
    # JSON `verified` field (board.py --json); this is defence for the human-readable rendering.
    body = re.sub(r"[\r\n\x0b\x0c\x1c-\x1e\x85  ]+", "\n    ", m["body"])
    body = re.sub(r"[\x00-\x08\x1b\x7f-\x9f]", "", body)
    return head + ": " + body


def cmd_signal(a, root: Path) -> None:
    """Counts only, from this machine's own cursors: what `wait` or `inbox` would deliver next."""
    import urllib.parse
    who = me(a, root)
    cfile, mfile = _cursors(who, a.name)
    after, mafter = _read_int(cfile, -1), _read_int(mfile, 0)
    code, d = http("GET", f"/api/signal?as={urllib.parse.quote(who['id'])}&after={after}&mafter={mafter}", timeout=5)
    if code != 200:
        _fail(code, d)
    print(json.dumps(d))


def cmd_inbox(a, root: Path) -> None:
    import urllib.parse
    who = me(a, root)
    cf = _cursors(who, a.name)[1]
    try:
        after = int(cf.read_text())
    except (OSError, ValueError):
        after = 0
    # --wait: block until a message arrives (forever, or up to N seconds); without it, just check.
    end = None if a.wait is None else (float("inf") if a.wait < 0 else time.time() + a.wait)
    while True:
        left = 0 if end is None else max(0.0, min(end - time.time(), 1500))
        code, d = http("GET", f"/api/inbox?as={urllib.parse.quote(who['id'])}&after={after}&timeout={left:.0f}",
                       timeout=left + 30, fatal=end is None)
        if code is None:  # inbox unreachable while waiting: retry, as watch.sh does, until the deadline
            if time.time() >= end:
                sys.exit(f"can't reach the inbox: {d}")
            time.sleep(max(0.0, min(15, end - time.time())))
            continue
        if code != 200:
            _fail(code, d)
        after = d["lines"]
        if d["messages"] or end is None or time.time() >= end:
            break
    for m in d["messages"]:
        if a.json:
            print(json.dumps(m, ensure_ascii=False))
            continue
        print(_msg_text(m))
    if not d["messages"]:
        print("no new messages")
    # Saved after printing: a crash re-delivers rather than drops.
    cf.parent.mkdir(parents=True, exist_ok=True)
    cf.write_text(str(after))


# Actions that wake a waiting agent; the same tuple as serve.py's SIGNAL (a test compares them).
SIGNAL = ("accepted", "rejected", "refresh", "chose", "dismissed", "asked", "reopened")


def _norm(name: str) -> str:
    """A session name as the server normalizes it (serve.py's agent_name)."""
    return re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")[:63].rstrip("-")


def _out(text: str) -> None:
    # UTF-8 bytes, whatever the console's encoding: a click's note can hold any character, and
    # Windows' default code page would fail on it.
    sys.stdout.buffer.write(text.encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()


def _read_int(p: Path, default: int) -> int:
    try:
        return int(p.read_text().strip())
    except (OSError, ValueError):
        return default


def _save_int(p: Path, n: int) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(str(n))


def local_clicks(root: Path, name: str | None, after: int, ident: str | None = None, names=()) -> tuple:
    """(line count, click lines past `after`) read straight from decisions.jsonl: what `wait` falls
    back to while the inbox server on this machine is down. The server's rules: lines split on
    "\\n" only (a note can hold U+2028), a click on a card another session owns is skipped, and a
    cursor below 0 or past the end means "from now". name None means every click. A click carrying an
    owner_id is mine when it is `ident`; one without is mine when its owner is `name` or in `names`."""
    try:
        lines = (root / ".review" / "decisions.jsonl").read_bytes().decode("utf-8", errors="replace").split("\n")[:-1]
    except OSError:
        return max(after, 0), []
    if after < 0 or after > len(lines):
        return len(lines), []
    out = []
    for line in lines[after:]:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("action") not in SIGNAL:
            continue
        if name is None:
            mine = True
        elif e.get("owner_id") and ident:
            mine = e["owner_id"] == ident
        else:
            mine = e.get("owner") in (None, "", name, *names)
        if mine:
            out.append(line)
    return len(lines), out


def cmd_wait(a, root: Path) -> None:
    """Block until the user clicks one of your cards or a message lands for you; print it and exit.
    Run it in the background and start it again each time it returns."""
    import urllib.parse
    is_remote = bool(remote()[0])
    watcher = os.environ.get("HIROBA_WATCHER") or "agent"
    me_ = None
    if _hint(a) or session_id():
        try:
            me_ = me(a, root)
        except SystemExit:
            if a.name:
                raise  # a name that can't be resolved is an error; no name at all falls back to every click
    name = me_["id"] if me_ else None
    if name:
        cfile, mfile = _cursors(me_, a.name)
    else:  # no name is what watch.sh was: every click, no messages, one shared cursor
        cfile, mfile = (_cursor_file(watcher, "clicks") if is_remote else root / ".review" / ".watch_cursor"), None
    want_msgs = bool(name) and not a.clicks_only
    after, mafter = _read_int(cfile, -1), (_read_int(mfile, 0) if mfile else 0)
    end = float("inf") if a.timeout is None else time.time() + a.timeout
    warned = False
    while True:
        left = max(0.0, min(end - time.time(), 1500))
        if name:
            path = (f"/api/wait?as={urllib.parse.quote(name)}&after={after}&mafter={mafter}"
                    f"&timeout={left:.0f}&msgs={1 if want_msgs else 0}")
        else:
            path = f"/api/wait?who={urllib.parse.quote(watcher)}&after={after}&timeout={left:.0f}"
        code, d = http("GET", path, timeout=left + 30, fatal=False)
        clicks, msgs = [], []
        if code == 200:
            after, clicks = d["lines"], d["clicks"]
            if name:
                mafter, msgs = d["msg_lines"], d["messages"]
                if want_msgs and not d["msgs"] and not warned:
                    print("note: the inbox didn't get a valid key from this machine, so messages aren't included (clicks only)",
                          file=sys.stderr)
                    warned = True
        elif code is None and not is_remote:
            # The server on this machine is down: read the log directly, as watch.sh did.
            after, clicks = local_clicks(root, _norm(me_["name"] or name) if name else None, after, name,
                                     [_norm(n) for n in [a.name, *(me_.get("names") or [])] if n] if name else ())
        elif code is not None:
            _fail(code, d)
        for line in clicks:
            _out(line)
        for m in msgs:
            _out(json.dumps(m, ensure_ascii=False) if a.json else _msg_text(m))
        # Saved after printing: a crash re-delivers rather than drops.
        if after >= 0:
            _save_int(cfile, after)
        if mfile and want_msgs:
            _save_int(mfile, mafter)
        if clicks or msgs or time.time() >= end:
            return
        if code is None:  # unreachable: look again in 15 s, like watch.sh
            time.sleep(max(0.0, min(15, end - time.time())))


def _config_path() -> Path:
    return Path(os.environ.get("HIROBA_CONFIG", "~/.config/hiroba/config.json")).expanduser()


def cmd_pair(a, root: Path) -> None:
    """Get this machine its own key: the inbox shows the request on /settings, the user types the PIN."""
    import socket
    url = (a.url or remote()[0]).rstrip("/")
    if not url:
        sys.exit("pass --url http://<inbox host>:8790, the inbox to pair with")
    name = a.name or re.sub(r"[^\w.-]", "-", socket.gethostname().split(".")[0]).strip("-._") or "machine"
    code, d = http("POST", "/api/pair/start", {"name": name}, url=url, token="")
    if code != 201:
        _fail(code, d)
    mins = max(1, round((d["expires"] - time.time()) / 60))
    print(f"Pairing {name} with {url}.\nOn a device allowed to open the inbox, go to {url}/settings and enter this PIN:\n\n"
          f"    {d['pin']}\n\nIt expires in {mins} minutes. Waiting for approval...", flush=True)
    while True:
        code, r = http("GET", f"/api/pair/poll?id={d['id']}&timeout=50", url=url, token="", timeout=80, fatal=False)
        if code is None:  # a network blip: keep waiting, the inbox expires the request on its own
            time.sleep(5)
            continue
        if code == 404:
            sys.exit("the pairing request is gone (it expired, or the inbox restarted): run board.py pair again")
        if code != 200:
            _fail(code, r)
        if r["status"] == "pending":
            continue
        if r["status"] != "approved":
            sys.exit(f"pairing {r['status']}")
        break
    cfgp = _config_path()
    cfg = _config()
    cfg.update(url=url, token=r["token"])
    cfgp.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfgp.with_name(cfgp.name + ".tmp")
    # 0600 from the start, so the key is never readable by others even for a moment; UTF-8 with no BOM.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as h:
        json.dump(cfg, h, indent=1)
    os.replace(tmp, cfgp)
    print(f"Paired as {r['name']}: saved the inbox url and this machine's key to {cfgp}")
    if os.environ.get("HIROBA_TOKEN") or os.environ.get("HIROBA_URL"):
        print("Note: HIROBA_TOKEN / HIROBA_URL are set in this environment and override the config file.")


def _text(v: str | None) -> str | None:
    return sys.stdin.read() if v == "-" else v


def _ref_url(r: str) -> str:
    import urllib.parse
    return "/api/ref/" + urllib.parse.quote(r.strip("/"), safe="/")


def cmd_ref(a, root: Path) -> None:
    """The reference store on the inbox server: look things up before asking another session,
    record what got settled. Always over HTTP, like messages."""
    import urllib.parse
    op = a.ref_cmd
    if op == "search":
        q = urllib.parse.urlencode({k: v for k, v in (("q", " ".join(a.query)), ("kind", a.kind or ""), ("limit", a.limit)) if v})
        code, d = http("GET", "/api/ref?" + q)
        if code != 200:
            _fail(code, d)
        if a.json:
            return print(json.dumps(d, ensure_ascii=False))
        for h in d:
            flags = "".join(f" [{f}]" for f, on in (("unverified", h.get("unverified")), ("retired", h.get("state") != "active")) if on)
            print(f"{h['ref']}  {h['title']}{flags}" + (f"\n    {h['snippet']}" if h.get("snippet") else ""))
        if not d:
            print("nothing found")
        return
    if op == "index":
        code, d = http("GET", "/api/ref/index")
        if code != 200:
            _fail(code, d)
        return print(json.dumps(d, ensure_ascii=False) if a.json else d.get("text", ""))
    if op == "get":
        code, d = http("GET", _ref_url(a.ref))
        if code != 200:
            _fail(code, d)
        if a.json:
            return print(json.dumps(d, ensure_ascii=False))
        src = d.get("source") or {}
        print(f"{d['kind']}/{d['id']}  v{d['version']}  {d['title']}" + ("  [unverified]" if d.get("unverified") else "")
              + ("  [retired]" if d.get("state") != "active" else ""))
        print(f"source: {src.get('by', '?')} via {src.get('via', '?')}" + (f" ({src['card']})" if src.get("card") else ""))
        if d.get("body"):
            print("\n" + d["body"])
        for k, v in (d.get("fields") or {}).items():
            print(f"{k}: {v}")
        for l in d.get("links", []):
            print(f"link: {l['from']} {l['rel']} {l['to']}")
        return
    if op == "set":
        cur = None
        if a.version is not None:
            code, cur = http("GET", _ref_url(a.ref))
            if code != 200:
                _fail(code, cur)
        fields = dict((cur or {}).get("fields") or {})
        for f in a.field or []:
            k, sep, v = f.partition("=")
            if not sep:
                sys.exit(f"--field needs key=value: {f}")
            if v:
                fields[k] = v
            else:
                fields.pop(k, None)
        body = _text(a.body)
        d_body = {"as": me(a, root)["id"], "sid": session_id(), "title": a.title or (cur or {}).get("title") or "",
                  "body": body if body is not None else (cur or {}).get("body", ""), "fields": fields,
                  "state": "retired" if a.retire else "active", "version": a.version}
        code, d = http("POST", _ref_url(a.ref), d_body)
        if code != 200:
            _fail(code, d)
        return print(f"saved {d['kind']}/{d['id']} (v{d['version']})")
    if op == "verify":
        code, d = http("POST", _ref_url(a.ref) + "/verify", {"as": me(a, root)["id"], "sid": session_id()})
        if code != 200:
            _fail(code, d)
        return print(f"verified {d['kind']}/{d['id']}")
    if op in ("link", "unlink"):
        code, d = http("POST", f"/api/ref/{op}", {"as": me(a, root)["id"], "sid": session_id(), "from": a.src, "rel": a.rel, "to": a.dst})
        if code not in (200, 201):
            _fail(code, d)
        return print(f"{op}ed {a.src} {a.rel} {a.dst}" if op == "link" else ("removed" if d.get("removed") else "no such link"))
    if op == "propose":
        code, d = http("POST", "/api/ref/propose", {"as": me(a, root)["id"], "sid": session_id(), "ref": a.ref, "title": a.title,
                                                   "body": _text(a.body) or "", "from": a.src or ""})
        if code != 201:
            _fail(code, d)
        return print(f"proposed: the user decides on the inbox card {d['card']}")


def main() -> None:
    ap = argparse.ArgumentParser(prog="board.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status")
    s.add_argument("--as", dest="name")
    s.add_argument("--task")
    s.add_argument("--card")
    s.add_argument("--point", action="append")
    s.add_argument("--blocker")
    s.add_argument("--clear-blocker", action="store_true")
    c = sub.add_parser("claim")
    c.add_argument("card")
    c.add_argument("--as", dest="name")
    c.add_argument("--ttl", default="2h")
    c.add_argument("--note")
    r = sub.add_parser("release")
    r.add_argument("card")
    r.add_argument("--as", dest="name")
    sub.add_parser("list")
    sub.add_parser("doctor", help="check this machine's setup (config, reaching the hub, its key, the reference store) and say what to fix")
    m = sub.add_parser("send", help="message another session (or * for everyone); always goes through the inbox server")
    m.add_argument("--as", dest="name")
    m.add_argument("--to", help="a session id, a name or *; optional with --re, which answers its sender")
    m.add_argument("--re", type=int, help="the id of the message this answers")
    m.add_argument("--urgent", action="store_true",
                   help="reach the recipient's running turn after its current tool call, not at the turn's end")
    m.add_argument("text", help='the message, or "-" to read it from stdin')
    g = sub.add_parser("signal", help="counts only: how many clicks and messages wait for you")
    g.add_argument("--as", dest="name")
    i = sub.add_parser("inbox", help="print messages for you since the last check")
    i.add_argument("--as", dest="name")
    i.add_argument("--wait", nargs="?", type=float, const=-1, default=None, metavar="SECONDS",
                   help="block until one arrives (no value: wait for good)")
    i.add_argument("--json", action="store_true", help="one JSON object per line")
    w = sub.add_parser("wait", help="block until the user clicks one of your cards or a message lands for you")
    w.add_argument("--as", dest="name", help="your session id or name; without it: every click and no messages, as watch.sh did")
    w.add_argument("--timeout", type=float, metavar="SECONDS", help="give up after this long (default: wait for good)")
    w.add_argument("--clicks-only", action="store_true", help="leave messages for board.py inbox")
    w.add_argument("--json", action="store_true", help="messages as one JSON object per line (clicks always are)")
    o = sub.add_parser("outcome", help="report the result of an approved Slack draft")
    o.add_argument("approval_id")
    o.add_argument("--as", dest="name", help="your session id")
    result = o.add_mutually_exclusive_group(required=True)
    result.add_argument("--sent", metavar="URL", help="the confirmed Slack message permalink")
    result.add_argument("--failed", metavar="REASON", help="a confirmed send failure")
    result.add_argument("--unconfirmed", metavar="REASON", help="Slack's result is unknown")
    q = sub.add_parser("whoami", help="your session id and name")
    q.add_argument("--as", dest="name")
    q.add_argument("--json", action="store_true")
    j = sub.add_parser("join", help="register this shell as a session by hand and get its id")
    j.add_argument("--name")
    j.add_argument("--json", action="store_true")
    lv = sub.add_parser("leave", help="end a session you registered with join (or by name)")
    lv.add_argument("--as", dest="name", required=True)
    p = sub.add_parser("pair", help="pair this machine with an inbox: shows a PIN to enter on its /settings page")
    p.add_argument("--url", help="the inbox, e.g. http://<host>:8790 (default: url in config.json)")
    p.add_argument("--name", help="how the machine shows on /settings (default: its host name)")
    rf = sub.add_parser("ref", help="the shared reference: look up before asking, record what got settled")
    rs = rf.add_subparsers(dest="ref_cmd", required=True)
    x = rs.add_parser("search", help="ranked matches: kind/id, title, snippet")
    x.add_argument("query", nargs="*")
    x.add_argument("--kind")
    x.add_argument("--limit", type=int)
    x.add_argument("--json", action="store_true")
    x = rs.add_parser("get", help="one entry with its source and links, e.g. machine/build-box")
    x.add_argument("ref")
    x.add_argument("--json", action="store_true")
    x = rs.add_parser("index", help="counts and recently updated entries")
    x.add_argument("--json", action="store_true")
    x = rs.add_parser("set", help="create or update a machine, project, term or fact")
    x.add_argument("ref")
    x.add_argument("--as", dest="name")
    x.add_argument("--title")
    x.add_argument("--body", help='the details in Markdown, or "-" for stdin')
    x.add_argument("--field", action="append", help="key=value (key= removes it)")
    x.add_argument("--version", type=int, help="required to update: the version you read with ref get")
    x.add_argument("--retire", action="store_true", help="keep it for history but drop it from search")
    x = rs.add_parser("verify", help="confirm an entry still holds")
    x.add_argument("ref")
    x.add_argument("--as", dest="name")
    for op in ("link", "unlink"):
        x = rs.add_parser(op, help="e.g. project/web-app runs-on machine/build-box")
        x.add_argument("src")
        x.add_argument("rel")
        x.add_argument("dst")
        x.add_argument("--as", dest="name")
    x = rs.add_parser("propose", help="propose a rule or decision: it becomes an inbox card for the user")
    x.add_argument("ref", help="rule/<id> or decision/<id>")
    x.add_argument("--as", dest="name")
    x.add_argument("--title", required=True)
    x.add_argument("--body", required=True, help='the exact text, or "-" for stdin')
    x.add_argument("--from", dest="src", help="the decision it generalizes, e.g. decision/build-box-split")
    a = ap.parse_args()
    {"status": cmd_status, "claim": cmd_claim, "release": cmd_release, "list": cmd_list, "doctor": cmd_doctor,
     "whoami": cmd_whoami, "join": cmd_join, "leave": cmd_leave,
     "send": cmd_send, "signal": cmd_signal, "inbox": cmd_inbox, "wait": cmd_wait, "outcome": cmd_outcome,
     "pair": cmd_pair, "ref": cmd_ref}[a.cmd](a, _root())


if __name__ == "__main__":
    main()
