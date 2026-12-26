"""
Checks that run_under_job()'s breakaway retry relaunches only after the first
target's CLEANED_UP, and raises instead when that never comes.

The first job assignment is made to fail and the AppContainer handle is a stand-in
around a native process, so no sandbox_host.exe or AppContainer profile is needed.

Run from the repo root after `pip install -e .`:
    python wincage/tests/test_breakaway_retry.py
"""

import sys
import threading
import time
from unittest import mock

import wincage
from helpers import PS
from wincage import process as process_module
from wincage import sandbox

ARGS = ["-NoProfile", "-Command", "Start-Sleep -Seconds 30"]
# Longer than a plain host exit takes, as a slow revoke would be.
SLOW_CLEANUP_SECONDS = 6


class _Host:
    """Stands in for the sandbox_host.exe process. terminate() starts the cleanup."""

    def __init__(self, cleanup):
        self._cleanup = cleanup

    def poll(self):
        return None

    def terminate(self):
        threading.Thread(target=self._cleanup, daemon=True).start()


def run_retry(cleanup) -> dict:
    """Run the retry with cleanup(handle) as the first target's cleanup."""
    seen = {"relaunched": False, "error": None, "torn_down": False}
    first = wincage.launch_suspended(PS, ARGS, flags=0)
    handle = wincage.SandboxHandle(moniker="unused", container_sid="", pid=first.pid)
    handle._proc = _Host(lambda: cleanup(handle))
    first.sandbox_handle = handle
    first_pid = first.pid
    second = job = None

    real_add = wincage.WindowsJobObject.add_process
    real_teardown = wincage.WindowsJobObject.teardown

    def add_process(self, process):
        if process.pid == first_pid:
            raise RuntimeError("injected retry_with_breakaway")
        real_add(self, process)

    def teardown(self):
        seen["torn_down"] = True
        real_teardown(self)

    def relaunch(exe, args, _flags, cwd, _config):
        seen["relaunched"] = True
        seen["cleaned_up_first"] = handle._cleaned_up
        return wincage.launch_suspended(exe, args, 0, cwd)

    try:
        with mock.patch.object(wincage.WindowsJobObject, "add_process", add_process), \
                mock.patch.object(wincage.WindowsJobObject, "teardown", teardown), \
                mock.patch.object(process_module, "launch_suspended", relaunch):
            second, job = wincage.run_under_job(
                executable_path=PS, args=ARGS, base_flags=0, cwd=None, process=first,
                job_name=f"wincage_test_breakaway_{first_pid}", memory_limit_mb=200,
                cpu_limit_percent=80, apply_limits=False,
                sandbox_config=wincage.SandboxConfig(moniker="unused", exe_path=PS),
            )
    except Exception as exc:
        seen["error"] = exc
    finally:
        seen["first_dead"] = first.poll() is not None
        for process in (first, second):
            if process is not None:
                process.sandbox_handle = None
                process.kill()
                process.wait()
        if job is not None:
            job.teardown()
    return seen


def fire_cleaned_up(handle) -> None:
    event = wincage.SandboxEvent.CLEANED_UP
    sandbox._fire(handle, event, wincage.SandboxPayload(
        event=event, moniker=handle.moniker, pid=handle.pid,
        exit_code=1, error=None, stage=wincage.SandboxStage.CLEANUP,
    ))


def check_slow_cleanup() -> list[str]:
    def cleanup(handle):
        time.sleep(SLOW_CLEANUP_SECONDS)
        fire_cleaned_up(handle)

    seen = run_retry(cleanup)
    failures = []
    if seen["error"] is not None or not seen["relaunched"]:
        failures.append(f"expected a relaunch, got error {seen['error']!r}")
    elif not seen["cleaned_up_first"]:
        failures.append("relaunched before the first target's CLEANED_UP")
    return failures


def check_no_relaunch(cleanup) -> list[str]:
    seen = run_retry(cleanup)
    failures = []
    if seen["relaunched"]:
        failures.append("relaunched although the cleanup never finished")
    error = seen["error"]
    if not isinstance(error, wincage.SandboxError) or error.stage != wincage.SandboxStage.CLEANUP:
        failures.append(f"expected a SandboxError at stage CLEANUP, got {error!r}")
    if not seen["first_dead"]:
        failures.append("the first target is still running")
    if not seen["torn_down"]:
        failures.append("the job object was not torn down")
    return failures


def main() -> int:
    results = {"slow cleanup is waited for": check_slow_cleanup()}

    with mock.patch.object(process_module, "_CLEANUP_TIMEOUT_SECONDS", 1, create=True):
        results["cleanup that never finishes raises"] = check_no_relaunch(lambda handle: None)

    with mock.patch.object(_Host, "terminate", side_effect=OSError("injected")):
        results["host that cannot be killed raises"] = check_no_relaunch(lambda handle: None)

    if process_module._CLEANUP_TIMEOUT_SECONDS <= sandbox._REVOKE_TIMEOUT_SECONDS:
        results["timeout"] = ["the cleanup wait does not outlast a revoke"]

    for description, failures in results.items():
        for failure in failures:
            print(f"FAIL: {description}: {failure}")
        if not failures:
            print(f"PASS: {description}")
    return 1 if any(results.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
