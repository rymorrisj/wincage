"""
Checks that launch()'s config validation rejects bad broker_files entries and
accepts "rwx". Calls _validate directly, so it never spawns the host and does
not need a rebuilt sandbox_host.exe.

Run from the repo root after `pip install -e .`:
    python test_broker_files_validation.py
"""

import shutil
import sys
import tempfile
from pathlib import Path

import wincage
from wincage.sandbox import _validate


def _config(entry: wincage.BrokerFile) -> wincage.SandboxConfig:
    return wincage.SandboxConfig(
        moniker="wincage.test.broker_validation",
        exe_path=sys.executable,
        broker_files=[entry],
    )


def _error_for(entry: wincage.BrokerFile) -> str | None:
    try:
        _validate(_config(entry))
    except wincage.SandboxError as e:
        return e.message
    return None


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="wincage_broker_validation_"))
    a_file = root / "file.txt"
    a_file.write_text("x")
    failures: list[str] = []

    def expect_ok(label: str, entry: wincage.BrokerFile) -> None:
        err = _error_for(entry)
        if err is not None:
            failures.append(f"{label}: expected accepted, got: {err}")

    def expect_rejected(label: str, entry: wincage.BrokerFile, *fragments: str) -> None:
        err = _error_for(entry)
        if err is None:
            failures.append(f"{label}: expected rejection, was accepted")
        elif not all(f in err for f in fragments):
            failures.append(f"{label}: error missing {fragments}: {err}")

    try:
        for access in ("r", "rw", "x", "rx", "rwx"):
            expect_ok(f"access {access!r}", wincage.BrokerFile(str(a_file), access, "secure"))
        for mode in ("secure", "inherit", "grant"):
            expect_ok(f"mode {mode!r} on a file", wincage.BrokerFile(str(a_file), "r", mode))

        expect_rejected(
            "bad access", wincage.BrokerFile(str(a_file), "wx", "secure"),
            "broker_files[0]", str(a_file), "access", "'wx'",
        )
        expect_rejected(
            "bad mode", wincage.BrokerFile(str(a_file), "r", "share"),
            "broker_files[0]", str(a_file), "mode", "'share'",
        )
        expect_rejected(
            "inherit on directory", wincage.BrokerFile(str(root), "r", "inherit"),
            "broker_files[0]", str(root), "inherit", "directory",
        )
        expect_ok("grant on directory", wincage.BrokerFile(str(root), "rwx", "grant"))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    for f in failures:
        print(f"FAIL: {f}")
    if failures:
        return 1
    print("PASS: bad access, bad mode and inherit-on-directory rejected; rwx accepted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
