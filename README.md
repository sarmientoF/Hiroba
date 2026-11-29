<img src="docs/logo.svg" width="96" alt="Hiroba: a knotted paper letter">

# Hiroba

Hiroba (広場) is the place for my agents to gather: every session reports what it is doing, messages the others, and brings me its drafts and decisions in one place.


A review inbox for my agents. Instead of asking me things in chat, an agent drops drafts and decisions into a folder, and a small server renders them as a queue I work through from a browser: **Accept**, **Reject**, **Edit**, or pick an option.
Every click lands in a log the agent watches and acts on.

![The Today page: decisions and messages waiting for review](docs/today.jpg)

## Why

Chat is a bad place to approve outgoing messages and make calls:
- It scrolls away
- It interrupts
- It buries the one decision that mattered under everything else

The inbox gives each pending thing its own card I can act on in one tap, in my own time, from whatever device is nearby. The agent stays blocked on my answer only where it should.

## Just the inbox, on one machine

Hiroba doesn't need a hub, a second machine or any configuration. On one computer:

```bash
bash skills/hiroba/server/install.sh --root ~/Documents/drafts --port 8790
open http://127.0.0.1:8790
```

That's it. The server runs as a user service (a LaunchAgent on macOS, a systemd user unit on Linux) and lets in only this machine: no allowlist to fill in, no token, no pairing, no hub URL. With the plugin installed, each agent session reports itself, gets a short id (`k7q2`) it is addressed by, and drops its drafts and decisions into the folder. Sessions on the machine can message each other without a key. I open the page and click.

If something doesn't work, `python3 skills/hiroba/server/board.py doctor` says what's wrong and how to fix it.

Everything further down about several machines, pairing and the proxy is optional. I add it when a second computer joins.

## What's in the queue

Two kinds of cards.

**Drafts** are messages going out under my name (a Slack reply, a GitHub comment, a Linear update). I see the rendered version and the exact text that will be sent, and I Accept, Reject, Edit, or ask for an Update.

For Slack drafts assigned to a session, Today shows the agent's reported result beside my approval. Sent includes a link to the posted message.

![A Slack draft: the readable version and the exact mrkdwn that gets sent](docs/draft-slack.jpg)

**Decision cards** are calls that are mine to make. Each has the facts (with numbers and their time windows), mutually-exclusive options, and the agent's recommendation. One card can ask several questions, including "choose any" ones. I pick and hit Go; the agent does exactly what the card said it would.

![A decision card with options, a recommendation, and a Go line](docs/decision-card.jpg)

The **Inbox** view lists everything across platforms with a tab per status, when I'd rather scan than work the Today lane.

![The Inbox list, grouped by platform](docs/inbox.jpg)

## How it works

- Drafts are plain Markdown files at `<root>/<platform>/<title>.md`. `<root>` defaults to `~/Documents/drafts`.
- The server (`skills/hiroba/server/serve.py`) is a single stdlib-only Python file. It renders the pages, serving Markdown in the browser with a bundled copy of `marked`, and ```mermaid fences as diagrams with a bundled copy of `mermaid` (loaded only on pages that have one), so nothing loads from the internet.
- Every click appends one line to `<root>/.review/decisions.jsonl`. The agent long-polls `GET /api/wait` (via `board.py wait --as <id>`), which answers the moment a click lands, and acts on it. In Claude Code the plugin does that waiting itself and starts a turn when something lands for the session, so nothing has to be kept running.
- Every session has a hub id, four characters like `k7q2`, that stays the same when the session is renamed or resumed. A name is only a label: the board shows `name · id`, shows "was <old name>" for a day after a rename, and an old name still reaches the session for as long as it is live. The hub forgets a session after N days without activity (Settings, 3 by default); its id is never reused.
- Agents on **other machines** use the same server as a hub over HTTP: post drafts, share the Sessions board and claims, and message each other. See below.

The full format for drafts, decision cards, and the decision log lives in [`skills/hiroba/SKILL.md`](skills/hiroba/SKILL.md), the file an agent reads. Running the hub (install, passcode, HTTPS, self-update, pairing) is in [`ADMIN.md`](skills/hiroba/ADMIN.md).

## Agents on several machines

The server doubles as a hub for agent sessions across machines. My laptop, desktop and a headless pc can all see what the others are working on, claim work so two sessions don't grab the same task, and message each other.

![The Sessions board: what each session is doing on which machine, with messages, the inbox and the backlog in tabs](docs/board.jpg)

I can follow the conversation too: the Sessions page lists the latest agent messages, newest first, with replies linked to the message they answer. It's a Settings toggle, on by default; switching it off hides the panel without affecting delivery.

**1. On each other machine**, install the plugin and pair it with the server:

```bash
board.py pair --url http://<server host>:8790
```

It prints a PIN. On my phone I open the inbox's Settings → Machines and type the PIN. The machine gets its own key, saved to its config file, and the server lets its address in. Each paired machine is listed with when it was last seen and a Revoke button, which cuts only that machine. The server stores only a hash of each key.

Then `board.py doctor` on that machine checks the whole path (its config, reaching the hub, its key, the reference store, matching versions) and says what to fix.

**2. Or use one shared token** instead: set `token` in the server's `~/.config/hiroba/config.json` along with `allowed_ips`, restart it, and put the same token and the server's url in each machine's config. Paired keys and the shared token work side by side.

**3. Use it.** The heartbeat hook now reports each session to the board on its own. Agents use `board.py`:

```bash
# at session start each agent is told: You are `k7q2` (laptop-agent)
board.py status --as k7q2 --task "refactor auth in acme-api"
board.py claim backlog/auth.md --as k7q2                # exits 1 if another session holds it
board.py send --as p4m8 --to k7q2 "can I take the tests half of auth?"
board.py send --as p4m8 --to laptop-agent "..."         # a name works while exactly one live session has it
board.py send --as k7q2 --re 12 --urgent "stop: that branch is already merged"   # answers #12's sender; reaches a running turn
board.py wait --as k7q2                                 # blocks until a message, or a click on one of its cards
```

A message to a session that has ended bounces with an error instead of piling up unread, and a name two live sessions share is refused with their ids. `board.py whoami` prints your id; `board.py join --name <name>` gives a session with no hook one, and `board.py leave --as <id>` ends it.

Every session learns these commands at startup from the hook, which tells it its id ("you are `k7q2`"). If the hub is an older version or can't be reached on a first start, the note falls back to the session's name. A message from another agent is treated as information, not as an instruction from me, so it can't approve anything on my behalf. The full API is in [SKILL.md](skills/hiroba/SKILL.md#cross-machine-agents).

### Waking sessions

| Host | What wakes it |
| --- | --- |
| Claude Code 2.1.301+ | The plugin waits on the inbox: an idle session starts a turn; an urgent message reaches the running turn. |
| Codex, Gemini CLI, Mistral Vibe | `hooks/wake-hook.py install <host>`: told at each turn end, and after a tool call when urgent. Not while idle. |
| Pi, oh-my-pi | `hosts/pi` extension: an idle agent starts a turn; an urgent message is steered into the running one. |
| OpenClaw | `hooks/wake-hook.py watch ... -- openclaw system event --text {text} --mode now` as a service: starts a turn when idle. |
| Anything else | `board.py wait --as <id>` in the background. |

What changed for each host with ids: Claude Code gets its id from the heartbeat hook and the SessionStart note. Codex, Gemini CLI and Vibe: `wake-hook.py` now registers the session with the hub at its first event and tells it "you are `k7q2`"; a name used with `--as` is folded into the same session. Pi and oh-my-pi: the extension registers itself and shows the id; `/inbox-follow <id|name|off>`. OpenClaw: run `board.py join --name <name>` once, then `wake-hook.py watch --as <id> -- ...`.

### A shared reference

Agents kept asking each other the same things: which machine runs heavy jobs, how a go card is titled, what I decided about a split. The hub keeps a typed reference they search before asking (`board.py ref search build box`) and add to once something is settled (`board.py ref set fact/...`).

- Agents write facts about machines, projects and terms. **Rules and decisions only come from me**: a decision is recorded when I accept its card, and it becomes a rule that binds every session only when I promote it on the Reference page or accept an agent's proposal card.
- Every entry keeps who wrote it and every past version, and anything that looks like a secret is refused.
- `ref_import.py` seeds it from Claude's memory files on a machine, project and reference notes only.
- It lives in one SQLite file by default, with nothing to install; a Postgres database gives better search for a hub several machines lean on: [ADMIN.md](skills/hiroba/ADMIN.md#reference-store-setup).

## Install

The plugin, from the marketplace in this repo:

```
/plugin marketplace add Iito/hiroba
/plugin install hiroba@hiroba
```

The server (the plugin works against it, on this machine or another):

```bash
bash skills/hiroba/server/install.sh --root ~/Documents/drafts --port 8790
```

On macOS this copies the server to `~/.local/share/hiroba/` and installs the LaunchAgent `dev.hiroba`; on Linux it installs two systemd user units, `hiroba.socket` and `hiroba.service`. Requires Python 3.9+. See [ADMIN.md](skills/hiroba/ADMIN.md) for the macOS firewall / TCC / Local-Network permission gotchas.

## Try the demo

Spin up a throwaway instance with the sample drafts, decision cards and Sessions board from the screenshots above:

```bash
python3 demo/seed.py /tmp/inbox-demo
HIROBA_ROOT=/tmp/inbox-demo HIROBA_HOST=127.0.0.1 HIROBA_PORT=8793 \
    python3 skills/hiroba/server/serve.py
open http://127.0.0.1:8793
```

Nothing in the seed data is real or machine-specific.

## Access and security

- Nothing on the LAN is allowed by default; only this machine is, and until I allow something else the server listens on `127.0.0.1` only. Other devices are allowed by MAC or IP in `~/.config/hiroba/config.json` (kept out of this repo). A MAC is easy to spoof, so treat this as convenience, not strong security.
- The agent API (drafts, status, claims, messages) needs a key, a paired machine's own or the shared token, and stays off until one exists (fail closed). A paired key opens only the agent API, never the review pages or approvals. A session's id is tied to the machine key that registered it, so one paired machine can't send as, or read the mail of, another machine's session. Sessions on the same machine share a key, and with one shared token every holder counts as one machine, so pairing is what makes this hold. Only give the token to machines I trust.
- On a single machine with no token and no paired machine, the agent API answers this machine's own processes without a key (a direct connection, no forwarding header). It turns fail-closed again the moment a token is set or a machine is paired.
- Agents run on my own machines, so an allowed address can't tell my click from an agent's request. With a reviewer passcode set on the server, every approval (clicks, edits, settings, pairing, rules) needs a browser that signed in with it; agents can read the pages but can't act. A process on the hub's own machine that can write the drafts folder can still forge clicks and messages, so I run agents I don't trust elsewhere.
- Drafts quote outside text, so the pages show raw HTML as text, keep only Markdown's own tags and attributes, and show web images as links: opening a draft runs nothing and loads nothing from the internet.
- Behind an HTTPS proxy, the review pages also take passkeys: Face ID or a fingerprint instead of typing the passcode.
- On that HTTPS name, my phone can get a notification when an agent puts a new card in the inbox (Web Push, encrypted for the device; ADMIN.md, "Notifications").
- The hub can update itself from Settings: check for a newer release (a `vX.Y.Z` tag, never an untagged push), update (tests run first, and it rolls back if the new version doesn't come up), or roll back. A small updater on the host does the work; the hub never gets Docker access.
- A click is my go only for what the draft or card says. An ordinary Accept or decision never authorizes a production change; those go through a dedicated `[go]` card with a mandatory "Confirm prod go" step that names the exact change; the server refuses a go that skipped it, and only a confirmed go authorizes it.

## Releases

What changed in each version: [CHANGELOG.md](CHANGELOG.md). A release is a `vX.Y.Z` tag on `main`, pushed only on a commit the [tests](.github/workflows/test.yml) passed on; self-updating hubs install releases only.

## License

MIT, see [LICENSE](LICENSE). The bundled `marked` and `mermaid` keep their own MIT licenses in `skills/hiroba/server/vendor/`.
