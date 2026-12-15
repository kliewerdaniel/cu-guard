#!/usr/bin/env python3
"""
cu-guard — a gated, verified computer-use MCP server for Hermes.

Wraps the `cua-driver` MCP server (same binary Hermes already runs, so it
inherits its TCC grants and tested AX/CGEvent implementations) and adds:

  plan   dry-run: resolves the target and returns the intended action, the
         risk class, and whether confirmation is required. Posts NOTHING.
  act    live: enforces the gate (password hard-refuse, destructive-action
         confirmation, snapshot freshness) and VERIFIES every action from a
         fresh snapshot before reporting success. Never claims unverified.
  fast   instant commands (scroll/tab/zoom/open/key) with no planning step.
  verify explicit read-back assertion on a fresh snapshot.
  watch  change-gated observation (FrameGate style): returns only when the
          screen changed, with a bounding box and a downscaled shot.
  doctor driver health/permissions proxy.

Stdio MCP (JSON-RPC 2.0, newline-delimited). Logs go to stderr only.
"""

from __future__ import annotations

import base64
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
from queue import Empty, Queue
from pathlib import Path

from PIL import Image, ImageChops, ImageStat

_DRIVER_BIN = os.environ.get("CU_GUARD_DRIVER", "/Applications/CuaDriver.app/Contents/MacOS/cua-driver")
if not os.path.exists(_DRIVER_BIN):
    _DRIVER_BIN = "cua-driver"  # fall back to PATH
DRIVER_CMD = [_DRIVER_BIN]
SNAPSHOT_TTL_S = 120.0
WORKDIR = Path(os.environ.get("CU_GUARD_TMPDIR") or "/tmp/cu-guard")

PASSWORD_RE = re.compile(r"password|passcode|pass word|secure", re.I)
DESTRUCTIVE_RE = re.compile(
    r"\b(delete|delete\s+permanently|remove|send|mail|pay|purchase|buy|discard|quit|sign\s?out|empty|erase|wipe|clear\s+all)\b", re.I
)
# Key combos that must never fire through `fast`; they need confirmation via act.
DESTRUCTIVE_KEYS = {
    ("cmd", "q"),
    ("cmd", "option", "esc"),
}


def log(*args) -> None:
    print(*args, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Minimal MCP client for the child driver (newline-delimited JSON-RPC)
# ---------------------------------------------------------------------------

class DriverClient:
    def __init__(self, cmd: list[str]) -> None:
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=open(WORKDIR / "driver.log", "a"),
            text=True,
            bufsize=1,
        )
        self._q: Queue = Queue()
        self._id = 0
        self._lock = threading.Lock()
        threading.Thread(target=self._reader, daemon=True).start()
        self._initialize()

    def _reader(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            self._q.put(msg)

    def _send(self, method: str, params: dict | None, req_id: int | None) -> None:
        assert self.proc.stdin is not None
        msg = {"jsonrpc": "2.0", "method": method}
        if req_id is not None:
            msg["id"] = req_id
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def _initialize(self) -> None:
        with self._lock:
            self._id += 1
            self._send(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "cu-guard", "version": "1.0.0"},
                },
                self._id,
            )
            deadline = time.time() + 30
            while time.time() < deadline:
                msg = self._q.get(timeout=5)
                if msg.get("id") == self._id:
                    if "error" in msg:
                        raise RuntimeError(f"driver initialize failed: {msg['error']}")
                    break
            else:
                raise RuntimeError("driver initialize timed out")
        self._send("notifications/initialized", None, None)

    def call(self, tool: str, args: dict, timeout: float = 120.0) -> dict:
        with self._lock:
            self._id += 1
            req_id = self._id
        self._send("tools/call", {"name": tool, "arguments": args or {}}, req_id)
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = max(0.1, deadline - time.time())
            try:
                msg = self._q.get(timeout=remaining)
            except Empty:
                raise RuntimeError(f"driver '{tool}' timed out after {timeout}s")
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"driver '{tool}' error: {msg['error']}")
                return msg.get("result", {})
            # ignore notifications / unrelated ids
        raise RuntimeError(f"driver '{tool}' timed out")

    def close(self) -> None:
        try:
            self.proc.stdin.close()  # type: ignore[union-attr]
        except Exception:
            pass
        try:
            self.proc.terminate()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Gate + verification
# ---------------------------------------------------------------------------

class Target:
    """Resolved target inside a observed tree."""

    def __init__(self, elements: list[dict], snapshot_id: str, index: int | None = None,
                 token: str | None = None, x: float | None = None, y: float | None = None):
        self.elements = elements
        self.snapshot_id = snapshot_id
        self.index = index
        self.token = token
        self.x = x
        self.y = y
        self.el: dict | None = None
        if token:
            # tokens look like "s00000003:1" -> snapshot prefix and element index
            if ":" in token:
                snap, _, idx = token.rpartition(":")
                if snap == snapshot_id:
                    self.el = next((e for e in elements if e.get("element_index") == int(idx)), None)
        elif index is not None:
            self.el = next((e for e in elements if e.get("element_index") == index), None)

    @property
    def label(self) -> str:
        return str((self.el or {}).get("label") or (self.el or {}).get("value") or "")

    @property
    def role(self) -> str:
        return str((self.el or {}).get("role") or "")

    def passwordish(self) -> bool:
        blob = f"{self.role} {self.label}".lower()
        return bool(PASSWORD_RE.search(blob))

    def destructive_label(self) -> bool:
        return bool(DESTRUCTIVE_RE.search(self.label))


class Guard:
    def __init__(self) -> None:
        self.driver = DriverClient(DRIVER_CMD)
        # (pid, window_id) -> {"snapshot_id": str, "sig": str, "elements": list, "ts": float}
        self.targets: dict[tuple[int, int], dict] = {}

    # -- observation ------------------------------------------------------

    def observe(self, pid: int, window_id: int, include_screenshot: bool = False) -> dict:
        res = self.driver.call(
            "get_window_state",
            {"pid": pid, "window_id": window_id, "include_screenshot": include_screenshot},
        )
        structured = res.get("structuredContent") or {}
        elements = structured.get("elements") or []
        snapshot_id = structured.get("snapshot_id") or ""
        sig = json.dumps(
            sorted(
                (e.get("element_index"), e.get("role"), e.get("label"), e.get("value"), e.get("enabled"))
                for e in elements
            ),
            default=str,
        )
        self.targets[(pid, window_id)] = {
            "snapshot_id": snapshot_id,
            "sig": sig,
            "elements": elements,
            "ts": time.time(),
        }
        out = {
            "snapshot_id": snapshot_id,
            "app": structured.get("app_name"),
            "window_title": structured.get("window_title"),
            "element_count": len(elements),
            "elements": [
                {k: e.get(k) for k in ("element_index", "element_token", "role", "label", "value", "actions", "frame")}
                for e in elements
            ],
        }
        if res.get("screenshot_file_path"):
            out["screenshot_file"] = res["screenshot_file_path"]
        return out

    def _current(self, pid: int, window_id: int) -> dict | None:
        t = self.targets.get((pid, window_id))
        if not t:
            return None
        if time.time() - t["ts"] > SNAPSHOT_TTL_S:
            return None
        return t

    def _resolve(self, pid: int, window_id: int, args: dict, allow_requery: bool = True) -> tuple[Target | None, str | None, str | None, dict]:
        """Returns (target, error, note, effective_args). Targets the current
        snapshot; re-resolves a stale element index/token against a fresh
        observe and returns the corrected args to execute with."""
        cur = self._current(pid, window_id)
        token = args.get("element_token")
        index = args.get("element_index")
        snapshot_id = args.get("snapshot_id")
        eff = dict(args)

        if token is None and index is None and args.get("x") is not None:
            return Target([], ""), None, "pixel target (no snapshot needed)", eff

        if cur is None:
            if not allow_requery:
                return None, "no fresh snapshot — call observe first", None, eff
            cur = self._observe_and_store(pid, window_id)
            if cur is None:
                return None, "observe failed for this window", None, eff

        if token:
            tok_snap, _, tok_idx = token.rpartition(":")
            if snapshot_id and snapshot_id != cur["snapshot_id"]:
                return None, "snapshot_id does not match the current snapshot", None
            if tok_snap and tok_snap != cur["snapshot_id"]:
                # stale token: try to re-resolve by element index in the fresh tree
                if allow_requery and tok_idx.isdigit():
                    idx = int(tok_idx)
                    fresh = next((e for e in cur["elements"] if e.get("element_index") == idx), None)
                    if fresh is not None and fresh.get("role"):
                        eff["element_token"] = f"{cur['snapshot_id']}:{idx}"
                        eff.pop("element_index", None)
                        eff["snapshot_id"] = cur["snapshot_id"]
                        return Target(cur["elements"], cur["snapshot_id"], index=idx), None, (
                            f"token superseded by snapshot {cur['snapshot_id']}; re-resolved to element {idx}"
                        ), eff
                return None, "stale element token — re-observe and use the current token", None, eff
            return Target(cur["elements"], cur["snapshot_id"], index=int(tok_idx) if tok_idx.isdigit() else None, token=token), None, None, eff

        if index is not None:
            if snapshot_id and snapshot_id != cur["snapshot_id"]:
                return None, "snapshot_id does not match the current snapshot", None, eff
            eff["snapshot_id"] = snapshot_id or cur["snapshot_id"]
            return Target(cur["elements"], cur["snapshot_id"], index=int(index)), None, None, eff

        if args.get("action") == "press_key" and args.get("key"):
            # keyboard-only: the window itself is the target
            return Target([], cur["snapshot_id"]), None, "keyboard target (window focus)", eff

        return None, "no target (need element_token, element_index+snapshot_id, or x+y)", None, eff

    def _observe_and_store(self, pid: int, window_id: int) -> dict | None:
        try:
            obs = self.observe(pid, window_id)
        except Exception as exc:  # noqa: BLE001
            log("observe error:", exc)
            return None
        return self.targets.get((pid, window_id))

    # -- classification ----------------------------------------------------

    @staticmethod
    def classify(action: str, target: Target | None, key: str | None = None,
                 modifiers: list[str] | None = None) -> tuple[str, list[str]]:
        """Returns (verdict, reasons). verdict: ok | confirm | refuse."""
        reasons: list[str] = []
        if action == "press_key":
            combo = tuple((modifiers or []) + ([key] if key else []))
            if combo in DESTRUCTIVE_KEYS:
                return "confirm", [f"key combo {'+'.join(combo)} quits/force-quits"]
        if target is not None and target.el is not None:
            if target.passwordish():
                return "refuse", ["target is a password/secure field — never type or read it"]
            if target.destructive_label():
                reasons.append(f"target looks destructive: '{target.label}'")
        if reasons:
            return "confirm", reasons
        return "ok", []

    # -- execution ---------------------------------------------------------

    def _execute(self, action: str, args: dict, delivery: str) -> dict:
        base = {"pid": args["pid"], "window_id": args["window_id"], "delivery_mode": delivery}
        if action == "click":
            payload = dict(base)
            for k in ("element_token", "element_index", "snapshot_id", "x", "y", "button", "count", "modifier", "action"):
                if k in args:
                    payload[k] = args[k]
            return self.driver.call("click", payload)
        if action == "type_text":
            payload = dict(base)
            for k in ("element_token", "element_index", "snapshot_id", "x", "y", "text"):
                if k in args:
                    payload[k] = args[k]
            return self.driver.call("type_text", payload)
        if action == "press_key":
            payload = dict(base)
            for k in ("element_token", "element_index", "snapshot_id", "x", "y", "key", "modifiers"):
                if k in args:
                    payload[k] = args[k]
            return self.driver.call("press_key", payload)
        if action == "set_value":
            payload = dict(base)
            for k in ("element_token", "element_index", "snapshot_id", "value"):
                if k in args:
                    payload[k] = args[k]
            return self.driver.call("set_value", payload)
        if action == "scroll":
            payload = {"pid": args["pid"], "window_id": args["window_id"], "delivery_mode": delivery}
            for k in ("element_token", "element_index", "snapshot_id", "x", "y", "direction", "amount", "by"):
                if k in args:
                    payload[k] = args[k]
            return self.driver.call("scroll", payload)
        raise ValueError(f"unknown action: {action}")

    def _verify(self, pid: int, window_id: int, action: str, args: dict, pre_sig: str, escalate: bool) -> dict:
        """Fresh-snapshot verification. Returns {status, evidence, snapshot_id}."""
        # Quit (cmd+q) is verified only by the window actually disappearing.
        # A Save dialog or any other tree change must not count as a quit.
        if (action == "press_key"
                and str(args.get("key") or "").lower() == "q"
                and "cmd" in [str(m).lower() for m in (args.get("modifiers") or [])]):
            gone = False
            for _ in range(6):
                try:
                    wins = self.driver.call("list_windows", {"pid": pid})
                    wl = wins.get("windows") or (wins.get("structuredContent") or {}).get("windows") or []
                    alive = any(w.get("pid") == pid for w in wl)
                except Exception:  # noqa: BLE001
                    alive = True
                if not alive:
                    gone = True
                    break
                time.sleep(0.5)
            if gone:
                return {"status": "verified", "evidence": "window gone after cmd+q", "snapshot_id": None}
            return {"status": "unverifiable",
                    "evidence": "app still running after cmd+q (save prompt or window present)",
                    "snapshot_id": None}
        for attempt in range(2 if escalate else 1):
            try:
                obs = self.observe(pid, window_id)
            except Exception as exc:  # noqa: BLE001
                return {"status": "error", "evidence": str(exc)}
            cur = self.targets[(pid, window_id)]
            changed = cur["sig"] != pre_sig
            if action == "type_text":
                text = str(args.get("text") or "")
                hit = any(text in str(e.get("value") or "") for e in cur["elements"])
                if hit or changed:
                    return {
                        "status": "verified",
                        "evidence": "element value contains typed text" if hit else "tree changed after type",
                        "snapshot_id": cur["snapshot_id"],
                    }
            else:
                if changed:
                    return {
                        "status": "verified",
                        "evidence": "UI tree changed after action",
                        "snapshot_id": cur["snapshot_id"],
                    }
            # driver-reported effect may carry its own evidence
            # (caller passes it via attrs) — fall through to retry/escalate
            if attempt == 0 and escalate and action in ("click", "press_key", "set_value"):
                # one foreground retry for focus-sensitive surfaces
                retry_args = dict(args)
                retry_args["delivery_mode"] = "foreground"
                try:
                    self._execute(action, retry_args, "foreground")
                except Exception:  # noqa: BLE001
                    pass
                continue
            break
        return {"status": "unverifiable", "evidence": "no observable read-back after action", "snapshot_id": None}

    # -- tools -------------------------------------------------------------

    def tool_observe(self, args: dict) -> dict:
        pid, window_id = int(args["pid"]), int(args["window_id"])
        obs = self.observe(pid, window_id, include_screenshot=bool(args.get("include_screenshot", False)))
        return {"ok": True, **obs}

    def tool_plan(self, args: dict) -> dict:
        pid, window_id = int(args["pid"]), int(args["window_id"])
        action = args["action"]
        target, err, note, eff = self._resolve(pid, window_id, args)
        if err:
            return {"ok": False, "dry_run": True, "error": err}
        args = eff
        if action == "press_key":
            verdict, reasons = self.classify(action, None, args.get("key"), args.get("modifiers"))
        elif target is not None and target.el is not None:
            verdict, reasons = self.classify(action, target, args.get("key"), args.get("modifiers"))
        else:
            verdict, reasons = "ok", []
        plan = {
            "ok": True,
            "dry_run": True,
            "action": action,
            "target": {
                "role": target.role if target else None,
                "label": target.label if target else None,
                "frame": (target.el or {}).get("frame") if target and target.el else None,
                "mode": "pixel" if target and target.el is None and args.get("x") is not None else ("element" if target and target.el else "pixel"),
            },
            "risk": {"verdict": verdict, "reasons": reasons},
            "requires_confirmation": verdict == "confirm",
            "note": note,
            "expected_effect": self._expected_effect(action, args),
            "posted": False,
        }
        if verdict == "refuse":
            plan["ok"] = False
            plan["error"] = "refused by policy: " + "; ".join(reasons)
        return plan

    def _expected_effect(self, action: str, args: dict) -> str:
        if action == "type_text":
            return f"insert text into target: {args.get('text')!r}"
        if action == "press_key":
            return f"press {args.get('key')} with modifiers {args.get('modifiers') or []}"
        if action == "click":
            return f"click target (button={args.get('button', 'left')}, count={args.get('count', 1)})"
        if action == "set_value":
            return f"set value to {args.get('value')!r}"
        if action == "scroll":
            return f"scroll {args.get('direction')} ({args.get('amount', 3)} notches)"
        return action

    def tool_act(self, args: dict) -> dict:
        pid, window_id = int(args["pid"]), int(args["window_id"])
        action = args["action"]
        confirm = bool(args.get("confirm", False))
        escalate = bool(args.get("escalate", True))
        delivery = args.get("delivery_mode") or "background"

        # 1. resolve target against current snapshot (re-observe if stale/missing)
        target, err, note, eff = self._resolve(pid, window_id, args)
        if err:
            return {"ok": False, "error": err, "posted": False}
        args = eff
        if action == "press_key":
            verdict, reasons = self.classify(action, None, args.get("key"), args.get("modifiers"))
        elif target is not None and target.el is not None:
            verdict, reasons = self.classify(action, target, args.get("key"), args.get("modifiers"))
        else:
            verdict, reasons = "ok", []
        if verdict == "refuse":
            return {"ok": False, "error": "refused by policy: " + "; ".join(reasons), "posted": False}
        if verdict == "confirm" and not confirm:
            return {
                "ok": False,
                "error": "requires confirmation: " + "; ".join(reasons) + " — ask the user, then retry with confirm=true",
                "risk": {"verdict": verdict, "reasons": reasons},
                "posted": False,
            }
        elif args.get("x") is not None:
            if self._current(pid, window_id) is None:
                return {"ok": False, "error": "no recent snapshot for this window — call observe first", "posted": False}

        # 2. pre-action signature for verification
        cur = self._current(pid, window_id)
        pre_sig = cur["sig"] if cur else ""

        # 3. execute
        try:
            result = self._execute(action, args, delivery)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"driver error: {exc}", "posted": True}

        # 4. verify from a fresh snapshot
        verification = self._verify(pid, window_id, action, args, pre_sig, escalate)
        return {
            "ok": verification["status"] == "verified",
            "action": action,
            "delivery": delivery,
            "driver_result": {
                "effect": (result or {}).get("effect"),
                "route": (result or {}).get("route"),
                "evidence": (result or {}).get("evidence"),
            },
            "verification": verification,
            "note": note,
            "posted": True,
        }

    def tool_fast(self, args: dict) -> dict:
        pid, window_id = int(args["pid"]), int(args["window_id"])
        cmd = args["command"]
        cur = self._current(pid, window_id)
        if cur is None:
            return {"ok": False, "error": "no recent snapshot — call observe first"}
        pre_sig = cur["sig"]

        delivery = "background"
        if cmd in ("tab_next", "tab_prev"):
            key, mods = "tab", ["ctrl"]
        elif cmd == "zoom_in":
            key, mods = "=", ["cmd"]
        elif cmd == "zoom_out":
            key, mods = "-", ["cmd"]
        elif cmd.startswith("scroll_"):
            direction = cmd.replace("scroll_", "")
            direction = {"up": "up", "down": "down", "page_up": "up", "page_down": "down", "left": "left", "right": "right"}.get(direction, direction)
            by = "page" if cmd.startswith("scroll_page") else "line"
            try:
                result = self.driver.call(
                    "scroll",
                    {"pid": pid, "window_id": window_id, "direction": direction, "amount": int(args.get("amount", 3)), "by": by, "delivery_mode": delivery},
                )
                return {"ok": True, "command": cmd, "posted": True, "driver_result": {"effect": (result or {}).get("effect")}}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "command": cmd, "error": str(exc)}
        elif cmd == "open_app":
            import subprocess as sp

            try:
                sp.run(["open", "-a", str(args.get("app"))], check=True, capture_output=True)
                return {"ok": True, "command": cmd, "app": args.get("app"), "posted": False}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "command": cmd, "error": str(exc)}
        elif cmd == "key":
            key, mods = args.get("key"), list(args.get("modifiers") or [])
            if tuple(mods + [key]) in DESTRUCTIVE_KEYS or (tuple(mods) in DESTRUCTIVE_KEYS):
                return {"ok": False, "error": "destructive key combo — use act with confirmation"}
            try:
                result = self.driver.call(
                    "press_key",
                    {"pid": pid, "window_id": window_id, "key": key, "modifiers": mods, "delivery_mode": delivery},
                )
                verification = self._verify(pid, window_id, "press_key", args, pre_sig, escalate=False)
                return {"ok": verification["status"] == "verified", "command": cmd, "verification": verification, "posted": True}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "command": cmd, "error": str(exc)}
        else:
            return {"ok": False, "error": f"unknown fast command: {cmd}"}

    def tool_verify(self, args: dict) -> dict:
        pid, window_id = int(args["pid"]), int(args["window_id"])
        obs = self.observe(pid, window_id)
        elements = obs["elements"]
        check = args.get("check", "exists")
        if check == "exists":
            passed = bool(elements)
            actual = f"{len(elements)} elements"
        else:
            idx = args.get("element_index")
            value = str(args.get("value") or "")
            el = next((e for e in elements if e.get("element_index") == idx), None) if idx is not None else None
            if el is None:
                passed, actual = False, "element not found"
            else:
                actual = str(el.get("value") or el.get("label") or "")
                if check == "equals":
                    passed = actual == value
                elif check == "contains":
                    passed = value in actual
                else:
                    passed, actual = False, f"unknown check {check}"
        return {"ok": passed, "check": check, "expected": args.get("value"), "actual": actual, "snapshot_id": obs["snapshot_id"]}

    def _capture(self, pid: int, window_id: int | None, path: Path) -> str:
        """Capture a FRESH screenshot: window when it is on the current Space,
        else the full desktop. Returns the scope used."""
        if window_id is not None:
            try:
                wins = self.driver.call("list_windows", {"pid": pid})
                w = next((x for x in (wins.get("windows") or []) if x.get("window_id") == window_id), None)
                cur = wins.get("current_space_id")
                if w and w.get("is_on_screen") and (cur is None or w.get("current_space_id") in (cur, None)):
                    self.driver.call("get_window_state", {"pid": pid, "window_id": window_id, "include_screenshot": True, "screenshot_out_file": str(path)})
                    if path.exists() and path.stat().st_size > 0:
                        return "window"
            except Exception:  # noqa: BLE001
                pass
        self.driver.call("get_desktop_state", {"screenshot_out_file": str(path)})
        return "desktop"

    def tool_watch(self, args: dict) -> dict:
        pid = int(args["pid"])
        window_id = int(args["window_id"]) if args.get("window_id") else None
        interval = float(args.get("interval_s", 1.0))
        max_seconds = float(args.get("max_seconds", 20.0))
        until_change = bool(args.get("until_change", True))
        WORKDIR.mkdir(parents=True, exist_ok=True)
        shot_path = WORKDIR / "watch_shot.png"
        prev: Image.Image | None = None
        start = time.time()
        last_change: dict | None = None
        while time.time() - start < max_seconds:
            t0 = time.time()
            try:
                scope = self._capture(pid, window_id, shot_path)
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)}
            try:
                fresh = shot_path.exists() and shot_path.stat().st_mtime >= t0 - 1.0 and shot_path.stat().st_size > 0
            except OSError:
                fresh = False
            if not fresh:
                return {"ok": False, "error": "capture produced no fresh screenshot (target unavailable?)", "scope": scope}
            try:
                img = Image.open(shot_path).convert("RGB")
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"screenshot unreadable: {exc}"}
            if prev is None:
                prev = img  # baseline frame, not a change
                time.sleep(interval)
                continue
            diff = ImageChops.difference(prev, img)
            mask = diff.convert("L").point(lambda v: 255 if v > 40 else 0)
            hist = mask.histogram()
            changed_px = hist[255]
            # >300 changed pixels: a caret blink (~40px) is ignored, real edits are not
            changed = changed_px > 300
            bbox = mask.getbbox() if changed else None
            prev = img
            if changed:
                small = img.copy()
                small.thumbnail((900, 900))
                buf = io.BytesIO()
                small.save(buf, format="PNG")
                last_change = {
                    "ok": True,
                    "changed": True,
                    "bbox": list(bbox) if bbox else None,
                    "scope": scope,
                    "screenshot_b64": base64.b64encode(buf.getvalue()).decode(),
                    "elapsed_s": round(time.time() - start, 2),
                }
                if until_change:
                    return last_change
            time.sleep(interval)
        return {
            "ok": True,
            "changed": last_change is not None,
            "last_change": last_change,
            "elapsed_s": round(time.time() - start, 2),
        }

    def tool_doctor(self, args: dict) -> dict:
        try:
            return {"ok": True, **self.driver.call("health_report", {})}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# MCP server (stdio)
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "name": "observe",
        "description": "Fresh AX snapshot of a window: elements (index/token/role/label/value/actions/frame) and optional screenshot. Refreshes the server's snapshot for the target; act/verify require a current snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer"},
                "window_id": {"type": "integer"},
                "include_screenshot": {"type": "boolean", "default": False},
            },
            "required": ["pid", "window_id"],
        },
    },
    {
        "name": "plan",
        "description": "DRY RUN: resolve the target and return the intended action, risk class, and whether confirmation is required. Posts nothing. Use before act, or for a preview.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["click", "type_text", "press_key", "set_value", "scroll"]},
                "pid": {"type": "integer"},
                "window_id": {"type": "integer"},
                "element_token": {"type": "string"},
                "element_index": {"type": "integer"},
                "snapshot_id": {"type": "string"},
                "x": {"type": "number"},
                "y": {"type": "number"},
                "text": {"type": "string"},
                "key": {"type": "string"},
                "modifiers": {"type": "array", "items": {"type": "string"}},
                "button": {"type": "string"},
                "count": {"type": "integer"},
                "value": {"type": "string"},
                "direction": {"type": "string"},
                "amount": {"type": "integer"},
                "by": {"type": "string"},
            },
            "required": ["action", "pid", "window_id"],
        },
    },
    {
        "name": "act",
        "description": "LIVE, gated, verified execution. Enforces: no password fields, confirmation for destructive targets/key combos (pass confirm=true after asking the user), snapshot freshness. Verifies from a fresh snapshot and reports verified/unverifiable honestly. Escalates once to foreground if unverifiable.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["click", "type_text", "press_key", "set_value", "scroll"]},
                "pid": {"type": "integer"},
                "window_id": {"type": "integer"},
                "element_token": {"type": "string"},
                "element_index": {"type": "integer"},
                "snapshot_id": {"type": "string"},
                "x": {"type": "number"},
                "y": {"type": "number"},
                "text": {"type": "string"},
                "key": {"type": "string"},
                "modifiers": {"type": "array", "items": {"type": "string"}},
                "button": {"type": "string"},
                "count": {"type": "integer"},
                "value": {"type": "string"},
                "direction": {"type": "string"},
                "amount": {"type": "integer"},
                "by": {"type": "string"},
                "delivery_mode": {"type": "string", "enum": ["background", "foreground"]},
                "confirm": {"type": "boolean", "default": False},
                "escalate": {"type": "boolean", "default": True},
            },
            "required": ["action", "pid", "window_id"],
        },
    },
    {
        "name": "fast",
        "description": "Instant commands without a planning step: scroll_up/down/page_up/page_down/left/right, tab_next, tab_prev, zoom_in, zoom_out, key (key+modifiers; destructive combos refused), open_app.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "pid": {"type": "integer"},
                "window_id": {"type": "integer"},
                "key": {"type": "string"},
                "modifiers": {"type": "array", "items": {"type": "string"}},
                "app": {"type": "string"},
                "amount": {"type": "integer"},
            },
            "required": ["command", "pid", "window_id"],
        },
    },
    {
        "name": "verify",
        "description": "Explicit read-back assertion on a fresh snapshot: check exists | element_index equals/contains a value.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer"},
                "window_id": {"type": "integer"},
                "check": {"type": "string", "enum": ["exists", "equals", "contains"]},
                "element_index": {"type": "integer"},
                "value": {"type": "string"},
            },
            "required": ["pid", "window_id", "check"],
        },
    },
    {
        "name": "watch",
        "description": "Change-gated observation (FrameGate style): polls the window/desktop and returns only when the screen changed (with bbox + downscaled screenshot) or on timeout. until_change=true returns on the first change.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer"},
                "window_id": {"type": "integer"},
                "interval_s": {"type": "number", "default": 1.0},
                "max_seconds": {"type": "number", "default": 20.0},
                "until_change": {"type": "boolean", "default": True},
            },
            "required": ["pid"],
        },
    },
    {
        "name": "doctor",
        "description": "cua-driver health/permissions report.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

TOOL_MAP = {
    "observe": lambda g, a: g.tool_observe(a),
    "plan": lambda g, a: g.tool_plan(a),
    "act": lambda g, a: g.tool_act(a),
    "fast": lambda g, a: g.tool_fast(a),
    "verify": lambda g, a: g.tool_verify(a),
    "watch": lambda g, a: g.tool_watch(a),
    "doctor": lambda g, a: g.tool_doctor(a),
}


def result_text(payload: dict) -> str:
    return json.dumps(payload, indent=2, default=str)


def main() -> None:
    WORKDIR.mkdir(parents=True, exist_ok=True)
    guard = Guard()
    send_lock = threading.Lock()

    def send(req: dict) -> None:
        with send_lock:
            sys.stdout.write(json.dumps(req) + "\n")
            sys.stdout.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = msg.get("method")
        req_id = msg.get("id")
        if method == "initialize":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "cu-guard", "version": "1.0.0"},
                },
            })
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            name = (msg.get("params") or {}).get("name")
            args = (msg.get("params") or {}).get("arguments") or {}
            try:
                if name not in TOOL_MAP:
                    raise ValueError(f"unknown tool: {name}")
                payload = TOOL_MAP[name](guard, args)
                send({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": result_text(payload)}]}})
            except Exception as exc:  # noqa: BLE001
                log("tool error:", name, exc)
                send({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)})}]}})
        else:
            if req_id is not None:
                send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"method not found: {method}"}})


if __name__ == "__main__":
    main()