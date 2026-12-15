#!/usr/bin/env python3
"""End-to-end tests for cu-guard: exercises the gate, dry-run, verification,
stale snapshots, the confirm path, fast commands, and change-gated watch
against a real TextEdit window."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from server import DriverClient, Guard, Target  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = [sys.executable, os.path.join(HERE, "server.py")]

results: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    results.append((name, cond, detail))
    print(("PASS" if cond else "FAIL"), "-", name, ("" if cond else f"  [{detail}]"))


class Client:
    def __init__(self) -> None:
        self.p = subprocess.Popen(SERVER, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0
        self._send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}})
        self._read_id(0)
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

    def _send(self, msg: dict) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()

    def _read_id(self, want: int) -> dict:
        assert self.p.stdout is not None
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("server closed stdout: " + (self.p.stderr.read() if self.p.stderr else ""))
            msg = json.loads(line)
            if msg.get("id") == want:
                if "error" in msg:
                    raise RuntimeError(f"rpc error: {msg['error']}")
                return msg.get("result", {})

    def call(self, tool: str, args: dict) -> dict:
        self._id += 1
        self._send({"jsonrpc": "2.0", "id": self._id, "method": "tools/call",
                    "params": {"name": tool, "arguments": args}})
        res = self._read_id(self._id)
        content = res.get("content") or []
        text = "".join(c.get("text", "") for c in content if c.get("type") == "text")
        return json.loads(text)


def _textedit_windows(raw: DriverClient) -> list[dict]:
        wins = raw.call("list_windows", {})
        windows = wins.get("windows") or wins.get("structuredContent", {}).get("windows") or []
        return [w for w in windows if w.get("app_name") == "TextEdit" and w.get("is_on_screen")]


def _doc_window(raw: DriverClient, w: dict) -> dict | None:
    obs = raw.call("get_window_state", {"pid": w["pid"], "window_id": w["window_id"], "include_screenshot": False})
    els = (obs.get("structuredContent") or {}).get("elements") or []
    if any(e.get("role") == "AXTextArea" for e in els):
        return w
    return None


def setup_editor() -> tuple[int, int]:
    """Open TextEdit and return (pid, document window_id) for exactly one document.

    The suite starts only when TextEdit is not running with windows (precondition
    in main), so a fresh launch yields exactly one document; anything else is a
    setup error rather than a guess.
    """
    subprocess.run(["open", "-a", "TextEdit"], check=False)
    time.sleep(2.5)
    # create a fresh document so the suite never drives a restored window
    subprocess.run(["osascript", "-e", 'tell application "TextEdit" to make new document'], check=False)
    time.sleep(2.5)
    raw = DriverClient(["cua-driver"])
    try:
        docs = [w for w in _textedit_windows(raw) if _doc_window(raw, w) is not None]
        if not docs:
            raise RuntimeError("no TextEdit document window found after launch")
        # the document created by this launch has the newest window id
        doc = max(docs, key=lambda w: w.get("window_id") or 0)
        try:
            raw.call("click", {"pid": doc["pid"], "window_id": doc["window_id"],
                               "x": doc["bounds"]["width"] / 2, "y": doc["bounds"]["height"] / 2,
                               "delivery_mode": "foreground"})
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)
        return doc["pid"], doc["window_id"]
    finally:
        raw.close()


def find_text_area(obs: dict) -> dict:
    for e in obs["elements"]:
        if e.get("role") == "AXTextArea":
            return e
    raise RuntimeError("no AXTextArea in snapshot")


def _textedit_windows(raw: DriverClient) -> list[dict]:
    wins = raw.call("list_windows", {})["structuredContent"]["windows"]
    return [w for w in wins if w.get("app_name") == "TextEdit"]


def _windows_for(raw: DriverClient, pid: int) -> list[dict]:
    wins = raw.call("list_windows", {})
    windows = wins.get("windows") or wins.get("structuredContent", {}).get("windows") or []
    return [w for w in windows if w.get("pid") == pid]


def _close_doc_without_saving(raw: DriverClient, pid: int) -> bool:
    """Close the frontmost document window; answer any save prompt with Don't Save.

    The save panel may belong to a separate helper process (Open and Save Panel
    Service), so search every on-screen window for the button rather than the
    document's pid.
    """
    try:
        raw.call("press_key", {"pid": pid, "key": "w", "modifiers": ["cmd"], "delivery_mode": "foreground"})
    except Exception:  # noqa: BLE001
        pass
    time.sleep(1.5)
    wins = raw.call("list_windows", {})["structuredContent"]["windows"]
    for w in wins:
        if not w.get("is_on_screen", True):
            continue
        obs = raw.call("get_window_state", {"pid": w["pid"], "window_id": w["window_id"], "include_screenshot": False})
        els = (obs.get("structuredContent") or {}).get("elements") or []
        btn = next((e for e in els if e.get("role") == "AXButton" and "don't save" in str(e.get("label") or "").lower()), None)
        if btn is not None:
            raw.call("click", {"element_token": btn["element_token"], "pid": w["pid"], "window_id": w["window_id"], "delivery_mode": "foreground"})
            time.sleep(1.0)
            return True
    return False


def _close_window(raw: DriverClient, w: dict) -> bool:
    """Close one window without saving, bringing it on-screen first if needed."""
    if not w.get("is_on_screen", True):
        b = w.get("bounds") or {}
        try:
            raw.call("set_window_frame", {"pid": w["pid"], "window_id": w["window_id"],
                                         "x": 100, "y": 100,
                                         "width": b.get("width") or 800, "height": b.get("height") or 600})
            time.sleep(0.4)
        except Exception:  # noqa: BLE001
            pass
    try:
        raw.call("click", {"pid": w["pid"], "window_id": w["window_id"],
                           "x": (w.get("bounds") or {}).get("width", 800) / 2,
                           "y": (w.get("bounds") or {}).get("height", 600) / 2,
                           "delivery_mode": "foreground"})
    except Exception:  # noqa: BLE001
        pass
    time.sleep(0.3)
    try:
        raw.call("press_key", {"pid": w["pid"], "key": "w", "modifiers": ["cmd"], "delivery_mode": "foreground"})
    except Exception:  # noqa: BLE001
        pass
    time.sleep(0.7)
    # answer a save prompt if one appeared
    for ww in raw.call("list_windows", {})["structuredContent"]["windows"]:
        if not ww.get("is_on_screen", True):
            continue
        obs = raw.call("get_window_state", {"pid": ww["pid"], "window_id": ww["window_id"], "include_screenshot": False})
        els = (obs.get("structuredContent") or {}).get("elements") or []
        btn = next((e for e in els if e.get("role") == "AXButton" and "don't save" in str(e.get("label") or "").lower()), None)
        if btn is not None:
            raw.call("click", {"element_token": btn["element_token"], "pid": ww["pid"], "window_id": ww["window_id"], "delivery_mode": "foreground"})
            time.sleep(1.0)
            break
    return not any(x["window_id"] == w["window_id"] for x in _textedit_windows(raw))


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def main() -> int:
    # 0. syntax/unit: password classifier refuses
    g = Guard.__new__(Guard)  # no driver spawn; pure classify test
    fake = Target([], "s00000000:0", index=0)
    fake.el = {"element_index": 0, "role": "AXTextField", "label": "Password", "value": ""}
    verdict, reasons = Guard.classify("type_text", fake)
    check("unit: password field refused", verdict == "refuse" and reasons, f"verdict={verdict}")

    # 1. handshake + tool discovery
    c = Client()
    tools = c.call("observe", {}) if False else None  # placeholder to keep typing quiet
    # tools/list via raw rpc
    c._id += 1
    c._send({"jsonrpc": "2.0", "id": c._id, "method": "tools/list", "params": {}})
    listing = c._read_id(c._id)
    names = sorted(t["name"] for t in listing.get("tools", []))
    check("unit: server exposes 7 tools", len(names) == 7, str(names))

    # 2. setup a real document
    pid, window_id = setup_editor()
    print(f"    editor: pid={pid} window={window_id}")

    # 2b. normalize leftovers: TextEdit restores its window set on launch, so
    #     empty windows and windows holding this suite's own markers are closed
    #     without saving; any foreign document is refused so the suite never
    #     touches user work. The suite keeps driving its one document.
    raw = DriverClient(["cua-driver"])
    try:
        markers = ("Hello from cu-guard", "dry run check", "should not appear", "ZXHello")

        def _val(w):
            obs = raw.call("get_window_state", {"pid": w["pid"], "window_id": w["window_id"], "include_screenshot": False})
            els = (obs.get("structuredContent") or {}).get("elements") or []
            ta = next((e for e in els if e.get("role") == "AXTextArea"), None)
            return str((ta or {}).get("value") or "")

        def _is_leftover(w):
            v = _val(w)
            if not v.strip():
                return True
            if any(m in v for m in markers):
                return True
            # this suite's own chaos artifact from earlier runs ("ZXHello.rtf")
            return "zxhello" in str(w.get("title") or "").lower()

        extras = [w for w in _textedit_windows(raw) if w["window_id"] != window_id]
        foreign = [(w.get("window_id"), w.get("title"), len(_val(w))) for w in extras if not _is_leftover(w)]
        if foreign:
            print("ERROR: foreign TextEdit documents:", foreign)
            print("Close or save them, then re-run (the suite quits TextEdit at the end).")
            c.p.terminate()
            return 2
        for w in extras:
            if not _is_leftover(w):
                continue
            _close_window(raw, w)
            time.sleep(0.4)
    finally:
        raw.close()

    obs = c.call("observe", {"pid": pid, "window_id": window_id})
    check("observe returns snapshot + elements", obs.get("ok") and obs.get("element_count", 0) > 0, str(list(obs.keys()))[:80])
    ta = find_text_area(obs)
    print(f"    text area: index={ta['element_index']} token={ta.get('element_token')}")

    # 3. dry-run plan: must not post
    plan = c.call("plan", {"action": "type_text", "pid": pid, "window_id": window_id,
                          "element_token": ta["element_token"], "text": "dry run check"})
    check("plan is dry-run and posts nothing", plan.get("ok") and plan.get("dry_run") and plan.get("posted") is False, json.dumps(plan)[:200])
    check("plan risk ok for benign text", plan.get("risk", {}).get("verdict") == "ok", json.dumps(plan.get("risk")))

    # 4. live act + verification
    act = c.call("act", {"action": "type_text", "pid": pid, "window_id": window_id,
                        "element_token": ta["element_token"], "text": "Hello from cu-guard."})
    check("act types and verifies", act.get("ok") is True and act.get("verification", {}).get("status") == "verified",
          json.dumps(act.get("verification")) + " " + json.dumps(act.get("driver_result")))

    # 5. independent read-back via verify tool
    ver = c.call("verify", {"pid": pid, "window_id": window_id, "check": "contains",
                          "element_index": ta["element_index"], "value": "Hello from cu-guard."})
    check("verify tool reads back typed text", ver.get("ok") is True, json.dumps(ver))

    # 6. stale snapshot_id is refused
    stale = c.call("act", {"action": "type_text", "pid": pid, "window_id": window_id,
                          "element_index": ta["element_index"], "snapshot_id": "s00000000",
                          "text": "should not appear"})
    check("stale snapshot_id refused", stale.get("ok") is False and "snapshot" in stale.get("error", "").lower(), stale.get("error", ""))

    # 7. confirm gate: destructive key combo without confirm is refused
    plan_q = c.call("plan", {"action": "press_key", "pid": pid, "window_id": window_id,
                           "key": "q", "modifiers": ["cmd"]})
    check("plan flags cmd+q as confirmation-required",
          plan_q.get("requires_confirmation") is True and plan_q.get("risk", {}).get("verdict") == "confirm",
          json.dumps(plan_q.get("risk")))
    blocked = c.call("act", {"action": "press_key", "pid": pid, "window_id": window_id,
                           "key": "q", "modifiers": ["cmd"]})
    check("act refuses cmd+q without confirm", blocked.get("ok") is False and "onfirmation" in blocked.get("error", "").lower(),
          blocked.get("error", ""))
    # and the app must still be alive (not quit)
    alive = c.call("observe", {"pid": pid, "window_id": window_id})
    check("TextEdit still alive after refused cmd+q", alive.get("ok") is True, "")

    # 8. fast commands
    fast = c.call("fast", {"command": "scroll_down", "pid": pid, "window_id": window_id, "amount": 2})
    check("fast scroll_down works", fast.get("ok") is True, json.dumps(fast)[:200])
    fast_key = c.call("fast", {"command": "key", "pid": pid, "window_id": window_id, "key": "a", "modifiers": ["cmd"]})
    # select-all changes the selection, not the AX tree, so verification is
    # honestly unverifiable; the contract is "posted, and verified or unverifiable"
    check("fast key cmd+a posted (select-all; no AX read-back)",
          fast_key.get("posted") is True
          and (fast_key.get("ok") is True or fast_key.get("verification", {}).get("status") == "unverifiable"),
          json.dumps(fast_key)[:160])

    # 9. watch: change-gated, with a world change made outside the gate
    got = {}
    def run_watch():
        got.update(c.call("watch", {"pid": pid, "window_id": window_id, "interval_s": 0.5, "max_seconds": 12, "until_change": True}))
    t = threading.Thread(target=run_watch, daemon=True)
    t.start()
    time.sleep(3)
    # chaos: type directly via the raw driver (bypasses the gate on purpose)
    raw = DriverClient(["cua-driver"])
    try:
        obs2 = raw.call("get_window_state", {"pid": pid, "window_id": window_id, "include_screenshot": False})
        els = (obs2.get("structuredContent") or {}).get("elements") or []
        ta2 = next((e for e in els if e.get("role") == "AXTextArea"), None)
        if ta2 is not None:
            raw.call("type_text", {"element_index": ta2["element_index"], "snapshot_id": (obs2.get("structuredContent") or {}).get("snapshot_id"),
                                 "text": "ZX", "window_id": window_id, "pid": pid})
    finally:
        raw.close()
    t.join(timeout=15)
    check("watch returns on change with bbox + shot",
          got.get("changed") is True and got.get("bbox") is not None and got.get("screenshot_b64"),
          json.dumps(got)[:240])
    # confirm the chaos type actually landed (separately from the watch)
    after = c.call("verify", {"pid": pid, "window_id": window_id, "check": "contains",
                             "element_index": ta["element_index"], "value": "ZX"})
    check("chaos type landed (test sanity)", after.get("ok") is True, json.dumps(after)[:160])

    # 10. doctor proxy
    doc = c.call("doctor", {})
    check("doctor proxy ok", doc.get("ok") is True, str(doc)[:120])

    # cleanup: save the test's document to /tmp (so the quit has no save prompt),
    # close every leftover window (the suite's own, normalized in 2b), then quit
    # the app via the gated act WITH confirmation (proves the confirm path live)
    # and verify the window AND the process are actually gone.
    raw = DriverClient(["cua-driver"])
    try:
        def _save_and_verify() -> bool:
            doc = next((w for w in _windows_for(raw, pid) if w.get("window_id") == window_id), None)
            if doc is None:
                return False
            try:
                raw.call("click", {"pid": pid, "window_id": window_id,
                                   "x": doc["bounds"]["width"] / 2, "y": doc["bounds"]["height"] / 2,
                                   "delivery_mode": "foreground"})
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.8)
            subprocess.run(["osascript", "-e",
                            'tell application "TextEdit" to save front document in POSIX file "/tmp/cu-guard-clean.rtf"'],
                           capture_output=True)
            try:
                with open("/tmp/cu-guard-clean.rtf", "rb") as fh:
                    return b"cu-guard" in fh.read()
            except OSError:
                return False

        if not _save_and_verify():
            # front wasn't our doc: close leftovers, then try once more
            for w in [w for w in _windows_for(raw, pid) if w["window_id"] != window_id]:
                _close_window(raw, w)
            time.sleep(1.0)
            _save_and_verify()
        for w in [w for w in _windows_for(raw, pid) if w["window_id"] != window_id]:
            _close_window(raw, w)
        time.sleep(1.0)
        q = c.call("act", {"action": "press_key", "pid": pid, "window_id": window_id,
                           "key": "q", "modifiers": ["cmd"], "confirm": True})
        if not q.get("ok"):
            q = c.call("act", {"action": "press_key", "pid": pid, "window_id": window_id,
                               "key": "q", "modifiers": ["cmd"], "confirm": True})
        check("act with confirmed cmd+q quits app", q.get("ok") is True,
              json.dumps(q.get("verification")) + " " + str(q.get("error"))[:120])
        time.sleep(1.5)
        left = _windows_for(raw, pid)
        check("TextEdit gone after confirmed quit", not left, f"windows left: {[w.get('window_id') for w in left]}")
        check("TextEdit process gone after confirmed quit", not _pid_alive(pid), f"pid {pid} still alive")
        if left or _pid_alive(pid):
            # last resort: close whatever remains (all leftovers/our saved doc), re-check
            for w in list(_windows_for(raw, pid)):
                _close_window(raw, w)
            time.sleep(1.5)
            check("TextEdit gone after closing remaining windows", not _windows_for(raw, pid),
                  f"windows left: {[w.get('window_id') for w in _windows_for(raw, pid)]}")
    finally:
        raw.close()

    c.p.terminate()
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())