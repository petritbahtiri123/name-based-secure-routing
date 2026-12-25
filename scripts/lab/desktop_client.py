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

from pairing_https import multi_device_number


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
    require_fingerprint: bool = False
    fingerprint: str = ""
    control_only: bool = False
    can_prove: bool = False
    proof_attempted: bool = False
    application_receipt: dict | None = None
    multi_client: bool = False
    device: str = ""
    stream_active: bool = False
    stream_proof: str = ""
    stream_request_id: str = ""
    stream_digest: str = ""
    stream_status: str = "No held stream"
    check_generation: int = 0

    def pair_result(self, code: str | dict | None, *, now: float | None = None) -> None:
        if not self.connected:
            return
        self.may_open = False
        self.checked_at = None
        self.fingerprint = ""
        self.device = ""
        ttl = 120
        if self.require_fingerprint:
            fields = {"code", "fingerprint", "ttl_seconds"} | ({"label"} if self.multi_client else set())
            if (type(code) is dict and set(code) == fields
                    and (not self.multi_client or (multi_device_number(code["label"])))
                    and type(code["code"]) is str and re.fullmatch(r"[0-9]{8}", code["code"])
                    and type(code["fingerprint"]) is str and re.fullmatch(r"[0-9a-f]{64}", code["fingerprint"])
                    and type(code["ttl_seconds"]) is int and 1 <= code["ttl_seconds"] <= 120):
                self.device = code["label"] if self.multi_client else ""
                self.fingerprint, ttl, code = code["fingerprint"], code["ttl_seconds"], code["code"]
            else:
                code = None
        if type(code) is str and re.fullmatch(r"[0-9]{8}", code):
            self.code = code
            self.code_until = (time.monotonic() if now is None else now) + ttl
            self.status = "Pending IT approval (no access)"
        else:
            self.code = ""
            self.code_until = 0.0
            self.status = "Pairing not verified"

    def expire_code(self, *, now: float | None = None) -> None:
        if self.code and (time.monotonic() if now is None else now) >= self.code_until:
            self.code = ""
            if not self.multi_client:
                self.fingerprint = ""

    def begin_check(self) -> int:
        self.check_generation += 1
        self.may_open = False
        return self.check_generation

    def checked(self, status: int | None, *, generation: int | None = None) -> None:
        if not self.connected or (generation is not None and generation != self.check_generation):
            return
        self.checked_at = datetime.now(timezone.utc).isoformat()
        if self.control_only:
            self.may_open = False
            labels = {"not_enrolled": "Not enrolled", "pending": "Pending IT approval (no access)",
                      "policy_denied": "Access denied by authority", "grant_verified": "Grant verified; application not verified",
                      "enrolled_no_access": "Enrolled; application access not verified", "grant_verified_control_only": "Signed grant verified; application not verified",
                      "revoked": "New access denied; gateway not verified", "unverified": "Access not verified",
                      "application_proved": "Historical application proof completed; no live browser session",
                      "application_unverified": "Application proof not verified"}
            state = status.get("state") if type(status) is dict and set(status) == {"state"} else None
            self.status = labels.get(state, "Access not verified") if type(state) is str else "Access not verified"
            self.can_prove = state == "grant_verified" and not self.proof_attempted
            if state in ("policy_denied", "grant_verified", "revoked", "enrolled_no_access", "grant_verified_control_only"):
                self.code = self.fingerprint = ""
            return
        self.may_open = type(status) is int and status == 200
        if self.may_open:
            self.code = ""
            if not self.multi_client:
                self.fingerprint = ""
            self.status = "Access verified (last check)"
        elif type(status) is int and status == 403:
            self.status = "Access denied (last check)"
        else:
            self.status = "Access not verified"

    def application_result(self, receipt):
        self.proof_attempted = True
        self.can_prove = False
        self.may_open = False
        self.application_receipt = None
        if not self.connected:
            return
        if (type(receipt) is dict and set(receipt) == {"http_status", "origin_hits", "body_sha256", "cleanup_confirmed"}
                and type(receipt["http_status"]) is int and receipt["http_status"] == 200
                and type(receipt["origin_hits"]) is int and receipt["origin_hits"] == 1
                and type(receipt["body_sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", receipt["body_sha256"])
                and receipt["cleanup_confirmed"] is True):
            self.application_receipt = dict(receipt)
            self.status = "Verified application: HTTP 200; one origin request; cleanup confirmed"
        else:
            self.status = "Application proof not verified"

    def stream_result(self, action, value):
        if not self.connected or not self.multi_client:
            return
        self.may_open = False  # A stream receipt is not a general authorization.
        if action == "reset":
            self.check_generation += 1
        proof = value.get("stream_proof") if type(value) is dict else None
        if action == "hold":
            req = value.get("request_id") if type(value) is dict else None
            if type(req) is str and re.fullmatch(r"0[0-9a-f]{31}",req) and type(proof) is str and re.fullmatch(r"[0-9a-f]{64}",proof):
                self.stream_active = True
                self.stream_request_id, self.stream_proof = req, proof
                self.stream_digest = ""
                self.stream_status = "Held stream; share request ID with IT for synthetic pulse"
                return
        elif self.stream_active and proof == self.stream_proof:
            self.stream_active = False
            digest = value.get("digest")
            if action == "progress" and type(digest) is str and re.fullmatch(r"[0-9a-f]{64}",digest):
                self.stream_digest = digest
                self.stream_status = "Verified progress on original stream"
                return
            if action == "reset" and value.get("reset") is True:
                self.stream_status = "Verified remote stream reset"
                return
        self.stream_active = False
        self.stream_status = "Stream result not verified"

    def disconnect(self) -> None:
        self.check_generation += 1
        self.connected = False
        self.may_open = False
        self.code = ""
        self.fingerprint = ""
        self.can_prove = False
        self.stream_active = False
        self.device = ""
        self.stream_request_id = self.stream_proof = self.stream_digest = ""
        self.stream_status = "Disconnected"
        self.status = "Disconnected"

    def diagnostics(self) -> dict:
        result = {
            "mode": "isolated-lab-desktop-view",
            "status": self.status,
            "last_check_utc": self.checked_at,
            "ready": False,
            "pilot_authorized": False,
            "application_receipt": self.application_receipt,
        }
        if self.multi_client:
            result.update(device=self.device, fingerprint=self.fingerprint[:16], stream_status=self.stream_status,
                          synthetic_request_id=self.stream_request_id, stream_proof=self.stream_proof, stream_digest=self.stream_digest)
        return result


def run_desktop(home, pair, check, *, require_fingerprint=False, control_only=False, stop_requested=None, prove=None, multi_client=False, stream_hold=None, stream_progress=None, stream_reset=None):
    """Use only callbacks from the existing owned lab controller."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    if control_only and (home is not None or not require_fingerprint):
        raise ValueError("control-only mode has no application URL")
    if multi_client and (control_only or not require_fingerprint or not all(callable(fn) for fn in (stream_hold,stream_progress,stream_reset))):
        raise ValueError("explicit multi-client lab stream callbacks required")
    service = None if control_only else lab_url(home, "allowed")
    root = tk.Tk()
    root.title("NBSR Client — isolated lab")
    root.geometry("580x750" if multi_client else "560x475" if prove else "560x435" if require_fingerprint else "480x385")
    root.minsize(380, 340)
    root.columnconfigure(0, weight=1)
    state = ViewState(require_fingerprint=require_fingerprint, control_only=control_only, multi_client=multi_client)
    completed = queue.Queue()
    busy = False
    closing = False
    attempted = False
    pair_started = None
    frame = ttk.Frame(root, padding=20)
    frame.grid(sticky="nsew")
    frame.columnconfigure(0, weight=1)
    ttk.Label(frame, text="NBSR Client", font=("TkDefaultFont", 17, "bold")).grid(sticky="w")
    ttk.Label(frame, text=("One-shot signed gateway application rehearsal" if prove else "Control-plane rehearsal; application not connected") if control_only else "Isolated private-service rehearsal only").grid(sticky="w", pady=(2, 12))
    status = tk.StringVar()
    code = tk.StringVar()
    checked = tk.StringVar()
    fingerprint = tk.StringVar()
    device = tk.StringVar()
    stream_text = tk.StringVar()
    stream_id = tk.StringVar()
    ttk.Label(frame, textvariable=status, wraplength=405).grid(sticky="w")
    ttk.Label(frame, textvariable=checked).grid(sticky="w")
    ttk.Label(frame, text="Pairing code — share only with IT").grid(sticky="w", pady=(12, 2))
    ttk.Entry(frame, textvariable=code, state="readonly").grid(sticky="ew")
    if require_fingerprint:
        ttk.Label(frame, text="Client fingerprint - confirm independently with IT").grid(sticky="w", pady=(8, 2))
        ttk.Entry(frame, textvariable=fingerprint, state="readonly").grid(sticky="ew")
    if multi_client:
        claimed_device = tk.StringVar()
        claimed_user = tk.StringVar()
        ttk.Label(frame, text="Device name (declared, IT verifies)").grid(sticky="w", pady=(6, 2))
        device_input = ttk.Entry(frame, textvariable=claimed_device)
        device_input.grid(sticky="ew")
        ttk.Label(frame, text="Requesting user (declared, IT verifies)").grid(sticky="w", pady=(6, 2))
        user_input = ttk.Entry(frame, textvariable=claimed_user)
        user_input.grid(sticky="ew")
        ttk.Label(frame,textvariable=device).grid(sticky="w",pady=(8,2))
        ttk.Label(frame,textvariable=stream_text,wraplength=500).grid(sticky="w",pady=(8,2))
        ttk.Entry(frame,textvariable=stream_id,state="readonly").grid(sticky="ew")
    def render():
        status.set("Working…" if busy else state.status)
        code.set(state.code)
        fingerprint.set(state.fingerprint)
        device.set("Device: "+(state.device or "not assigned"))
        stream_text.set(state.stream_status+("; digest "+state.stream_digest[:16] if state.stream_digest else ""))
        stream_id.set(state.stream_request_id)
        checked.set("" if state.checked_at is None else "Last checked: " + state.checked_at[:19] + " UTC")
        request.configure(state="disabled" if busy or attempted or closing else "normal")
        verify.configure(state="disabled" if busy or closing else "normal")
        browser.configure(state="normal" if state.may_open and not busy and not closing else "disabled")
        if prove is not None:
            application.configure(state="normal" if state.can_prove and not busy and not closing else "disabled")
        if multi_client:
            device_input.configure(state="disabled" if attempted or busy or closing else "normal")
            user_input.configure(state="disabled" if attempted or busy or closing else "normal")
            hold_button.configure(state="normal" if state.may_open and not state.stream_active and not busy and not closing else "disabled")
            progress_button.configure(state="normal" if state.stream_active and not busy and not closing else "disabled")
            reset_button.configure(state="normal" if state.stream_active and not busy and not closing else "disabled")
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
        generation = state.begin_check() if action == "check" else None
        busy = True
        state.may_open = False
        render()
        def work():
            try:
                value = fn()
            except Exception:
                value = None
            completed.put((action, value, generation))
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
        if not closing and stop_requested is not None and stop_requested():
            finish()
            if not busy:
                return
        try:
            action, value, generation = completed.get_nowait()
        except queue.Empty:
            pass
        else:
            busy = False
            if closing:
                root.destroy()
                return
            if action == "pair":
                state.pair_result(value, now=pair_started)
            elif action == "application":
                state.application_result(value)
            elif action in ("hold", "progress", "reset"):
                state.stream_result(action,value)
            else:
                state.checked(value, generation=generation)
            render()
        previous = state.code
        state.expire_code()
        if state.code != previous:
            render()
        root.after(100, tick)

    def request_access():
        if not multi_client:
            launch("pair", pair)
            return
        # Read Tk values only on the UI thread and validate before consuming pairing.
        from pairing_https import pairing_metadata
        try:
            info = pairing_metadata({"device": claimed_device.get(), "user": claimed_user.get()})
        except ValueError:
            status.set("Enter device and user labels (1-32 printable ASCII characters).")
            return
        launch("pair", lambda: pair(info["device"], info["user"]))

    request = ttk.Button(frame, text="Request access", command=request_access)
    request.grid(sticky="ew", pady=(12, 3))
    verify = ttk.Button(frame, text="Check access", command=lambda: launch("check", check))
    verify.grid(sticky="ew", pady=3)
    browser = ttk.Button(frame, text="Open test service", command=lambda: webbrowser.open(service) if service and state.may_open else None)
    browser.grid(sticky="ew", pady=3)
    if prove is not None:
        application = ttk.Button(frame, text="Prove application (once)", command=lambda: launch("application", prove))
        application.grid(sticky="ew", pady=3)
    if multi_client:
        hold_button=ttk.Button(frame,text="Hold synthetic stream",command=lambda:launch("hold",stream_hold))
        hold_button.grid(sticky="ew",pady=3)
        progress_button=ttk.Button(frame,text="Read IT pulse (original stream)",command=lambda:launch("progress",stream_progress))
        progress_button.grid(sticky="ew",pady=3)
        reset_button=ttk.Button(frame,text="Verify stream reset",command=lambda:launch("reset",stream_reset))
        reset_button.grid(sticky="ew",pady=3)
    export = ttk.Button(frame, text="Export diagnostics", command=save)
    export.grid(sticky="ew", pady=3)
    ttk.Button(frame, text="Disconnect", command=finish).grid(sticky="ew", pady=3)
    root.protocol("WM_DELETE_WINDOW", finish)
    render()
    root.after(100, tick)
    root.mainloop()
