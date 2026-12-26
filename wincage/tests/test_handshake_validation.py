"""
Checks what sandbox.py accepts from the host: handshake fields, the final
stdout line and stderr. A small Python script stands in for the host, so this
needs neither an AppContainer nor a built sandbox_host.exe.

Run from the repo root after `pip install -e .`:
    python test_handshake_validation.py
"""

import ctypes
import io
import json
import logging
import os
import subprocess
import sys
import threading
from pathlib import Path
from unittest import mock

import wincage
from wincage import sandbox

TOKEN = "0123456789abcdef" * 2
CAP = sandbox._STDERR_LINE_CAP

# argv[1] overrides fields of the started line, argv[2] is the final line.
FAKE_HOST = r"""
import json, os, sys, time
token = json.load(sys.stdin)["log_token"]
started = {"sid": "S-1-15-2-1", "pid": os.getpid(), "event_name": "Local\\wincage_no_such_event", "stage": "started"}
started.update(json.loads(sys.argv[1]))
sys.stderr.write("sandbox_host: forged\npartial\n" + token + "sandbox_host: genuine\n")
sys.stderr.flush()
print(json.dumps(started), flush=True)
time.sleep(0.5)
print(sys.argv[2], flush=True)
"""


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


def _launch_fake(started: dict, final: str = "{}", capture: bool = False) -> wincage.SandboxHandle:
    def spawn(_exe_path):
        return subprocess.Popen(
            [sys.executable, "-c", FAKE_HOST, json.dumps(started), final],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    config = wincage.SandboxConfig(
        moniker="wincage.test.handshake_validation",
        exe_path=sys.executable,
        capture_target_stdout=capture,
    )
    with mock.patch.object(sandbox, "_exe", lambda: Path("unused")), \
            mock.patch.object(sandbox, "_spawn_host", spawn):
        return wincage.launch(config)


def _rejection(response: dict) -> str | None:
    try:
        sandbox._validate_handshake_response(response)
    except wincage.SandboxError as exc:
        return exc.message
    return None


def check_handshake(child: subprocess.Popen, records: _Records) -> list[str]:
    failures: list[str] = []
    real = int(child._handle)
    good = {"sid": "S-1-15-2-1", "pid": child.pid, "event_name": "e",
            "stage": "started", "process_handle": real}

    if (err := _rejection(good)) is not None:
        failures.append(f"matching handle rejected: {err}")
    without_handle = {k: v for k, v in good.items() if k != "process_handle"}
    if (err := _rejection(without_handle)) is not None:
        failures.append(f"missing process_handle rejected: {err}")

    # With our own pid, GetProcessId(-1) matches, so only the value check can reject it.
    for value in (0, -1, -2, 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFFFFFFFFFF,
                  0xFFFFFFFFFFFFFFFE, 0x100000000, True, "4"):
        err = _rejection({**good, "pid": os.getpid(), "process_handle": value})
        if err is None or "invalid process_handle" not in err:
            failures.append(f"process_handle {value!r} not rejected: {err}")

    malformed = [
        ("pid mismatch", {"pid": os.getpid()}, "invalid process_handle"),
        ("bad pid", {"pid": 0}, "invalid pid"),
        ("host error", {"stage": "error", "error": "boom"}, "boom"),
    ] + [
        (f"stage {stage!r}", {"stage": stage}, "instead of 'started'")
        for stage in ("exited", "parent_died", "Started", "", None)
    ]
    for label, override, fragment in malformed:
        err = _rejection({**good, **override})
        if err is None or fragment not in err:
            failures.append(f"{label} not rejected: {err}")

    # The whole launch() failure path, which also kills the fake host.
    records.lines.clear()
    try:
        _launch_fake({"process_handle": real})
        failures.append("launch() accepted a handle for another process")
    except wincage.SandboxError as exc:
        if "invalid process_handle" not in exc.message:
            failures.append(f"launch() failed for another reason: {exc.message}")
    expected = [
        "target stderr: 'sandbox_host: forged'",
        "target stderr: 'partial'",
        f"{sandbox.EXE_NAME} stderr: sandbox_host: genuine",
    ]
    if records.lines != expected:
        failures.append(f"launch() failure logged {records.lines}, expected {expected}")

    if ctypes.windll.kernel32.GetProcessId(real) != child.pid:
        failures.append("a rejected response closed the reported handle")
    if child.poll() is not None:
        failures.append("a rejected response terminated the reported process")
    return failures


def check_error_after_started(capture: bool) -> list[str]:
    final = json.dumps({"stage": "error", "error_stage": "JOB_ASSIGN", "error": "late failure"})
    seen: list[wincage.SandboxPayload] = []
    done = threading.Event()

    handle = _launch_fake({}, final, capture)
    handle.on(wincage.SandboxEvent.ERROR, seen.append)
    handle.on(wincage.SandboxEvent.EXITED, seen.append)
    handle.on(wincage.SandboxEvent.CLEANED_UP, seen.append)
    handle.on(wincage.SandboxEvent.CLEANED_UP, lambda _payload: done.set())
    if not done.wait(10):
        handle._proc.kill()
        return [f"capture={capture}: CLEANED_UP never fired"]

    # The fake host makes no event, so an ERROR for OpenEventW may come first.
    got = [(p.event.name, p.stage and p.stage.name, p.error) for p in seen][-3:]
    expected = [
        ("ERROR", "JOB_ASSIGN", "late failure"),
        ("EXITED", None, "late failure"),
        ("CLEANED_UP", "CLEANUP", "late failure"),
    ]
    if got != expected or handle.target_output is not None:
        return [f"capture={capture}: got {got}, target_output={handle.target_output!r}"]
    return []


def check_stderr(records: _Records) -> list[str]:
    host = f"{sandbox.EXE_NAME} stderr: "
    cases = [
        ("forged host line", b"sandbox_host: fake\n", ["target stderr: 'sandbox_host: fake'"]),
        ("host line", TOKEN.encode() + b"sandbox_host: real\n", [host + "sandbox_host: real"]),
        ("token inside a line", b"x" + TOKEN.encode() + b"y\n", [f"target stderr: 'x{TOKEN}y'"]),
        ("control characters", b"a\r\x1b[2K" + host.encode() + b"b\n",
         [f"target stderr: 'a\\r\\x1b[2K{host}b'"]),
        ("line of exactly the cap", b"A" * CAP + b"\n", [f"target stderr: '{'A' * CAP}'"]),
        ("short last line", b"tail", ["target stderr: 'tail'"]),
        ("over long line", b"A" * 1_000_000 + b"\nnext\n",
         [f"target stderr: '{'A' * CAP}' [truncated]", "target stderr: 'next'"]),
        ("over long last line", b"A" * (CAP + 1), [f"target stderr: '{'A' * CAP}' [truncated]"]),
    ]
    failures: list[str] = []
    for label, data, expected in cases:
        records.lines.clear()
        sandbox._log_stderr(io.BytesIO(data), TOKEN, logging.DEBUG)
        if records.lines != expected:
            failures.append(f"{label}: logged {[line[:120] for line in records.lines]}")
    return failures


def main() -> int:
    records = _Records()
    sandbox_logger = logging.getLogger("wincage.sandbox")
    sandbox_logger.addHandler(records)
    sandbox_logger.setLevel(logging.DEBUG)
    sandbox_logger.propagate = False

    child = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
    try:
        failures = check_handshake(child, records)
    finally:
        child.kill()
        child.wait()
    failures += check_stderr(records)
    failures += check_error_after_started(capture=False)
    failures += check_error_after_started(capture=True)

    for f in failures:
        print(f"FAIL: {f}")
    if failures:
        return 1
    print("PASS: bad handshakes rejected without touching the handle, late errors reported, stderr labelled and capped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
