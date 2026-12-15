# cu-guard

A gated, verified computer-use MCP server for Hermes. Wraps `cua-driver` (same binary Hermes already runs) and adds freefall's control loop and safety gate as tool-level behavior: dry-run plans, server-enforced gates (no password fields, confirmation for destructive actions/key combos, snapshot freshness), mandatory verification from a fresh snapshot, fast instant commands, and change-gated observation.

## Why a wrapper

cua-driver is a solid executor but a raw one: it does not decide whether an action is allowed, does not default to dry-run, and reports the driver's view of effect rather than verifying. cu-guard puts the policy and the verify step in front, so the agent cannot accidentally post an unverified or forbidden action.

## Requirements

- macOS, with cua-driver installed and TCC grants (Accessibility + Screen Recording) — the same grants the existing `cua-driver` MCP server uses.
- Python 3.13 with Pillow (for `watch` change detection). The server pins the driver binary to `/Applications/CuaDriver.app/Contents/MacOS/cua-driver` (0.28.1) — do not rely on PATH resolution (a stale 0.21.0 build exists in Hermes' tools PATH and daemons of different contracts fail). Override with `CU_GUARD_DRIVER`.

## Hermes setup

```
hermes mcp add cu --command /opt/homebrew/bin/python3.13 --args /Users/danielkliewer/Projects/cu-guard/server.py
hermes config set mcp_servers.cu.enabled true
hermes mcp test cu        # expect: connected, 7 tools
```

Restart Hermes so the tools (`mcp_cu_*`) load into a session.

## Tools

| Tool | Mode | Notes |
|---|---|---|
| `observe` | read | Fresh AX snapshot (elements: index/token/role/label/value/actions/frame) + optional screenshot. Refreshes the server snapshot. |
| `plan` | dry-run | Resolves the target, returns intended action + risk + `requires_confirmation`. Posts nothing. |
| `act` | live, gated, verified | Executes (default background), then verifies from a fresh snapshot. `ok` only when verified; `unverifiable` is reported honestly; one foreground escalation for click/press/set_value. `confirm=true` after user consent for destructive classes. |
| `fast` | live, instant | scroll/tab/zoom/key/open. Destructive key combos refused (use act+confirm). |
| `verify` | read | Explicit assertion: exists/equals/contains on a fresh snapshot. |
| `watch` | read, change-gated | Returns only on a real change (>300 px differing) with bbox/scope/downscaled shot; desktop fallback when the window isn't on the current Space; refuses stale frames. |
| `doctor` | read | cua-driver health/permissions. |

## Gate policy (server-side)

- **Refuse:** password/secure fields (cua-driver never lists them; the server also refuses passwordish targets). Ask the user to type credentials.
- **Confirm required:** destructive target labels (`\b(delete|remove|send|pay|purchase|discard|quit|sign out|empty|erase|wipe|clear all)\b`) and destructive key combos (`cmd+q`, `cmd+opt+esc`). `plan` exposes this before acting.
- **Freshness:** act/verify use the current snapshot; stale tokens/snapshot_ids are re-resolved by element index or refused with a clear error.
- **Verification:** act returns `ok` only on verified; unverifiable is truthful. Escalates once to foreground when a click/press/set_value is unverifiable.

## Run the tests

```
/opt/homebrew/bin/python3.13 test_guarded.py
```

19 checks end-to-end: dry-run posts nothing; gated typing + read-back; stale snapshot refused; cmd+q refused without confirm / quit with confirm (the server only counts a quit as verified when the window actually disappears — a Save dialog is not a quit); fast scroll/key (select-all is honestly reported unverifiable: it changes the selection, not the AX tree); watch change detection with bbox+shot; doctor proxy. The test drives a real TextEdit document, normalizes TextEdit's restored leftovers (refusing any foreign document), saves its doc before quitting, and verifies the window AND the process are gone. Run it with TextEdit otherwise idle: `python3 test_guarded.py` (Python 3.13 + Pillow).

## Design notes

- **Proxy, not reimplementation:** the server spawns `cua-driver` as a child MCP client and relays observe/act calls, inheriting its TCC identity and tested AX/CGEvent code. Policy lives here, not in the driver.
- **Freshness is structural:** the server tracks the current snapshot per (pid, window_id) and re-resolves or refuses stale targets, so the driver's own stale-fail-closed and the server's policy agree.
- **Verification is structural:** every act is followed by a fresh snapshot; `ok` requires a verified read-back or a tree change — except quit, which is verified only by the window actually disappearing (a Save dialog or any other tree change is not a quit). No silent success.
- **`watch` avoids stale frames:** it captures the window when it is on the current Space, else the desktop, and refuses to diff a screenshot file that wasn't freshly written (this bug was caught by the tests).
- **Stdlib MCP:** newline-delimited JSON-RPC; logs to stderr only; driver logs to `/tmp/cu-guard/driver.log`.

## Known limits

- Text-entry verification for web content is inherently limited (AX is not proof for rendered DOM); the server reports `unverifiable` rather than guessing — use the browser's own tooling/DOM access for web forms when it matters.
- The destructive-label heuristic is a heuristic: it catches common destructive labels, not every possible one. When unsure, `plan` and ask.
- Voice-triggered actuation is not part of this server (Hermes STT/TTS are configured separately).
## Blog

The write-up, with the full harness embedded and replication steps: [Gating the Agent: Verified Computer Use for Hermes](https://danielkliewer.com/blog/2026-12-15-cu-guard-gated-computer-use) (published 2026-12-15).
