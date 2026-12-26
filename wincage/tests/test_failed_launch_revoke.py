"""
Checks that no AppContainer SID is left behind in a DACL:

- launch() that raises after granting revokes when should_revert_grants=True,
  leaves the grant when it is False, and always raises the original error.
- run_gpu_checks() and run_checks() revoke leftover grants of probes that did
  not run. This part plants its ACEs on a temp directory.

Needs a built sandbox_host.exe, but no GPU and no built probes.

Run from the repo root after `pip install -e .`:
    python wincage/tests/test_failed_launch_revoke.py
"""

import ctypes
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

import wincage
from wincage import sandbox
from wincage.checker import checker
from wincage.checker.results import CheckResult, CheckStatus

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
# The pid keeps these apart from fixed monikers whose profiles must survive.
MONIKER_PREFIX = f"wincage.test.failed_launch.{os.getpid()}"

_userenv = ctypes.WinDLL("userenv")
_userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
    ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p),
]
_userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
_advapi32 = ctypes.WinDLL("advapi32")
_advapi32.ConvertSidToStringSidW.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
]
_advapi32.FreeSid.argtypes = [ctypes.c_void_p]
_kernel32 = ctypes.WinDLL("kernel32")
_kernel32.LocalFree.argtypes = [ctypes.c_void_p]


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


def sid_of(moniker: str) -> str:
    sid = ctypes.c_void_p()
    hr = _userenv.DeriveAppContainerSidFromAppContainerName(moniker, ctypes.byref(sid))
    if hr != 0:
        raise OSError(f"DeriveAppContainerSidFromAppContainerName failed ({hr & 0xFFFFFFFF:#x})")
    try:
        text = ctypes.c_void_p()
        if not _advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise OSError("ConvertSidToStringSidW failed")
        try:
            return ctypes.wstring_at(text.value)
        finally:
            _kernel32.LocalFree(text)
    finally:
        _advapi32.FreeSid(sid)


def paths_with_sid(sid: str, paths: list[Path]) -> list[str]:
    found = []
    for path in paths:
        result = subprocess.run(
            ["icacls", str(path)], capture_output=True, text=True, errors="replace", check=True
        )
        if sid in result.stdout:
            found.append(path.name)
    return found


class _Case:
    """A granted directory holding one file, and the moniker it is granted to."""

    def __init__(self, root: Path, name: str):
        self.moniker = f"{MONIKER_PREFIX}.{name}"
        self.sid = sid_of(self.moniker)
        self.granted_dir = root / name
        self.granted_dir.mkdir()
        self.file = self.granted_dir / "file.txt"
        self.file.write_text("grant target")
        self.broker_files = [
            wincage.BrokerFile(path=str(self.granted_dir), access="rw", mode="grant")
        ]

    def granted(self) -> list[str]:
        return paths_with_sid(self.sid, [self.granted_dir, self.file])

    def launch_error(self, exe: str, args: list[str], revert: bool) -> wincage.SandboxError | None:
        """Launch and return the SandboxError, or None if the launch succeeded."""
        config = wincage.SandboxConfig(
            moniker=self.moniker,
            exe_path=exe,
            args=args,
            broker_files=self.broker_files,
            should_revert_grants=revert,
        )
        try:
            handle = wincage.launch(config)
        except wincage.SandboxError as exc:
            return exc
        handle._terminate_blocking(timeout=10)
        return None

    def delete_profile(self) -> list[str]:
        try:
            wincage.reset_container(self.moniker)
        except wincage.SandboxError as exc:
            return [f"cleanup: {exc}"]
        return []


def _expect_create_failure(error: wincage.SandboxError | None) -> list[str]:
    if error is None:
        return ["launch() of a text file succeeded"]
    if error.stage != wincage.SandboxStage.PROCESS_CREATE or "CreateProcessW" not in error.message:
        return [f"expected a CreateProcessW failure, got {error.stage}: {error.message}"]
    return []


def check_revert_on(case: _Case, not_a_program: str, _records: _Records) -> list[str]:
    failures = _expect_create_failure(case.launch_error(not_a_program, [], revert=True))
    if left := case.granted():
        failures.append(f"SID still on {left}")
    return failures


def check_revert_off(case: _Case, not_a_program: str, _records: _Records) -> list[str]:
    failures = _expect_create_failure(case.launch_error(not_a_program, [], revert=False))
    if len(case.granted()) != 2:
        failures.append(f"expected the SID on the directory and its file, found it on {case.granted()}")
    if wincage.revoke_grants(case.moniker, case.broker_files) != 1 or case.granted():
        failures.append(f"revoke_grants() left the SID on {case.granted()}")
    return failures


def check_failure_after_started(case: _Case, _not_a_program: str, _records: _Records) -> list[str]:
    seen: dict = {}

    def reject(response: dict) -> int:
        seen["stage"] = response.get("stage")
        seen["granted"] = case.granted()
        raise wincage.SandboxError("injected", wincage.SandboxStage.WATCHDOG)

    with mock.patch.object(sandbox, "_validate_handshake_response", reject):
        error = case.launch_error(
            PS, ["-NoProfile", "-Command", "Start-Sleep -Seconds 10"], revert=True
        )

    failures = []
    if seen.get("stage") != "started" or len(seen.get("granted", [])) != 2:
        failures.append(f"the host did not start a target with the grant in place: {seen}")
    if error is None or error.message != "injected":
        failures.append(f"original error not raised, got {error!r}")
    if left := case.granted():
        failures.append(f"SID still on {left}")
    return failures


def check_revoke_failure_not_masking(case: _Case, not_a_program: str, records: _Records) -> list[str]:
    records.lines.clear()
    with mock.patch.object(sandbox, "revoke_grants", side_effect=RuntimeError("injected")):
        failures = _expect_create_failure(case.launch_error(not_a_program, [], revert=True))
    expected = f"revoke_grants failed during cleanup for moniker={case.moniker}"
    if expected not in records.lines:
        failures.append(f"failed revoke not logged, got {records.lines}")
    if wincage.revoke_grants(case.moniker, case.broker_files) != 1 or case.granted():
        failures.append(f"revoke_grants() left the SID on {case.granted()}")
    return failures


def check_checker_sweep(root: Path, records: _Records) -> list[str]:
    failures: list[str] = []
    src = root / "checker_src"
    src.mkdir()
    file = src / "file.txt"
    file.write_text("grant target")
    prefix = f"{MONIKER_PREFIX}.sweep"
    sids = {name: sid_of(f"{prefix}.{name}") for name, _, _ in checker._CHECKS}

    def plant() -> None:
        for name, sid in sids.items():
            subprocess.run(
                ["icacls", str(src), "/grant", f"*{sid}:(OI)(CI)(RX)"],
                capture_output=True, check=True,
            )
            if len(paths_with_sid(sid, [src, file])) != 2:
                failures.append(f"could not plant the {name} SID")

    def expect_swept(label: str) -> None:
        for name, sid in sids.items():
            if left := paths_with_sid(sid, [src, file]):
                failures.append(f"{label}: {name} SID still on {left}")
        if records.lines:
            failures.append(f"{label}: logged {records.lines}")

    baseline_fail = [CheckResult("baseline", CheckStatus.FAIL, "injected", [])]
    records.lines.clear()
    with mock.patch.object(checker, "_SRC", src), \
            mock.patch.object(checker, "run_baseline_checks", return_value=baseline_fail), \
            mock.patch.object(checker, "reset_container") as reset:
        plant()
        results = checker.run_gpu_checks(prefix)
        if any(r.status != CheckStatus.SKIP for r in results) or len(results) != len(sids):
            failures.append(f"expected every probe to be skipped, got {results}")
        expect_swept("run_gpu_checks")

        checker.run_gpu_checks(prefix)
        expect_swept("run_gpu_checks with nothing to revoke")

        plant()
        if checker.run_checks(prefix, include_gpu_checks=True) != baseline_fail:
            failures.append("run_checks did not return just the failed baseline")
        expect_swept("run_checks after a failed baseline")

        if reset.called:
            failures.append(f"touched profiles of probes that did not run: {reset.call_args_list}")
    return failures


CASES = [
    ("revert_on", check_revert_on, "failed launch revoked its grant"),
    ("revert_off", check_revert_off, "failed launch kept its grant with should_revert_grants=False"),
    ("after_started", check_failure_after_started, "failure after the host reported started revoked the grant"),
    ("revoke_fails", check_revoke_failure_not_masking, "failing revoke was logged and did not mask the launch error"),
]


def main() -> int:
    records = _Records()
    logging.getLogger("wincage").addHandler(records)
    failed = False

    def report(description: str, failures: list[str]) -> None:
        nonlocal failed
        failed = failed or bool(failures)
        for failure in failures:
            print(f"FAIL: {description}: {failure}")
        if not failures:
            print(f"PASS: {description}")

    root = Path(tempfile.mkdtemp(prefix="wincage_failed_launch_"))
    try:
        not_a_program = root / "not_a_program.exe"
        not_a_program.write_text("This is a text file, not an executable.\n" * 20)

        for name, check, description in CASES:
            case = _Case(root, name)
            try:
                failures = check(case, str(not_a_program), records)
            finally:
                cleanup = case.delete_profile()
            report(description, failures + cleanup)

        report("checker revoked leftover grants of probes that did not run",
               check_checker_sweep(root, records))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
