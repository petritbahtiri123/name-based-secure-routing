"""Desktop presentation for the isolated split-host NBSR rehearsal only."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import queue
import re
import threading
import time
import webbrowser


def lab_url(root: str, phase: str) -> str:
    match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})/[0-9a-f]{32}/private-index", root)
    if not match or int(match[1]) > 65535 or phase not in ("before", "allowed", "revoked"):
        raise ValueError("Not an owned lab URL")
    return f"{root}?step={phase}"


@dataclass
class ViewState:
    status: str = "No access verified"
    code: str = ""
    may_open: bool = False
    code_until: float = 0.0
    checked_at: str | None = None
    connected: bool = True

    def pair_result(self, code: str | None, *, now: float | None = None) -> None:
        if not self.connected:
            return
        self.may_open = False
        self.checked_at = None
        if isinstance(code, str) and re.fullmatch(r"[0-9]{8}", code):
            self.code = code
            self.code_until = (time.monotonic() if now is None else now) + 120
            self.status = "Pending IT approval (no access)"
        else:
            self.code = ""
            self.code_until = 0.0
            self.status = "Pairing not verified"

    def expire_code(self, *, now: float | None = None) -> None:
        if self.code and (time.monotonic() if now is None else now) >= self.code_until:
            self.code = ""

    def checked(self, status: int | None) -> None:
        if not self.connected:
            return
        self.checked_at = datetime.now(timezone.utc).isoformat()
        self.may_open = type(status) is int and status == 200
        if self.may_open:
            self.code = ""
            self.status = "Access verified (last check)"
        elif type(status) is int and status == 403:
            self.status = "Access denied (last check)"
        else:
            self.status = "Access not verified"

    def disconnect(self) -> None:
        self.connected = False
        self.may_open = False
        self.code = ""
        self.status = "Disconnected"

    def diagnostics(self) -> dict:
        return {
            "mode": "isolated-lab-desktop-view",
            "status": self.status,
            "last_check_utc": self.checked_at,
            "ready": False,
            "pilot_authorized": False,
        }


def run_desktop(home, pair, check):
    """Use only callbacks from the existing owned lab controller."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    service = lab_url(home, "allowed")
    root = tk.Tk()
    root.title("NBSR Client — isolated lab")
    root.geometry("480x385")
    root.minsize(380, 340)
    root.columnconfigure(0, weight=1)
    state = ViewState()
    completed = queue.Queue()
    busy = False
    closing = False
    attempted = False
    pair_started = None
    frame = ttk.Frame(root, padding=20)
    frame.grid(sticky="nsew")
    frame.columnconfigure(0, weight=1)
    ttk.Label(frame, text="NBSR Client", font=("TkDefaultFont", 17, "bold")).grid(sticky="w")
    ttk.Label(frame, text="Isolated private-service rehearsal only").grid(sticky="w", pady=(2, 12))
    status = tk.StringVar()
    code = tk.StringVar()
    checked = tk.StringVar()
    ttk.Label(frame, textvariable=status, wraplength=405).grid(sticky="w")
    ttk.Label(frame, textvariable=checked).grid(sticky="w")
    ttk.Label(frame, text="Pairing code — share only with IT").grid(sticky="w", pady=(12, 2))
    ttk.Entry(frame, textvariable=code, state="readonly").grid(sticky="ew")
    def render():
        status.set("Working…" if busy else state.status)
        code.set(state.code)
        checked.set("" if state.checked_at is None else "Last checked: " + state.checked_at[:19] + " UTC")
        request.configure(state="disabled" if busy or attempted or closing else "normal")
        verify.configure(state="disabled" if busy or closing else "normal")
        browser.configure(state="normal" if state.may_open and not busy and not closing else "disabled")
        export.configure(state="disabled" if busy or closing else "normal")

    def launch(action, fn):
        nonlocal busy, attempted, pair_started
        if busy or closing:
            return
        if action == "pair":
            if attempted:
                return
            attempted = True
            pair_started = time.monotonic()
        busy = True
        state.may_open = False
        render()
        def work():
            try:
                value = fn()
            except Exception:
                value = None
            completed.put((action, value))
        threading.Thread(target=work, daemon=True).start()

    def save():
        chosen = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")],
                                              initialfile="nbsr-client-diagnostics.json")
        if chosen:
            try:
                with Path(chosen).open("x", encoding="utf-8") as output:
                    json.dump(state.diagnostics(), output, indent=2)
            except OSError:
                status.set("Diagnostics not saved; use a new filename.")

    def finish():
        nonlocal closing
        closing = True
        state.disconnect()
        render()
        if not busy:
            root.destroy()

    def tick():
        nonlocal busy
        try:
            action, value = completed.get_nowait()
        except queue.Empty:
            pass
        else:
            busy = False
            if closing:
                root.destroy()
                return
            if action == "pair":
                state.pair_result(value, now=pair_started)
            else:
                state.checked(value)
            render()
        previous = state.code
        state.expire_code()
        if state.code != previous:
            render()
        root.after(100, tick)

    request = ttk.Button(frame, text="Request access", command=lambda: launch("pair", pair))
    request.grid(sticky="ew", pady=(12, 3))
    verify = ttk.Button(frame, text="Check access", command=lambda: launch("check", check))
    verify.grid(sticky="ew", pady=3)
    browser = ttk.Button(frame, text="Open test service", command=lambda: webbrowser.open(service))
    browser.grid(sticky="ew", pady=3)
    export = ttk.Button(frame, text="Export diagnostics", command=save)
    export.grid(sticky="ew", pady=3)
    ttk.Button(frame, text="Disconnect", command=finish).grid(sticky="ew", pady=3)
    root.protocol("WM_DELETE_WINDOW", finish)
    render()
    root.after(100, tick)
    root.mainloop()
