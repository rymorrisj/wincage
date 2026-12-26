"""
Memory cap on the native path: launch_suspended() and run_under_job() assign the
Job Object with no AppContainer. If the cap holds here but not in
test_job_limits.py, AppContainer confinement is implicated. If it fails in both,
the Job Object limit itself is the shared cause.

Run from the repo root after `pip install -e .`:
    python wincage/tests/test_memory_native.py
"""

import ctypes
import os
import sys
import tempfile
from pathlib import Path

from helpers import (
    CHUNK_MB,
    CHUNKS,
    LIMIT_MB,
    PS,
    memory_verdict,
    memory_workload,
    open_for_peak,
    peak_commit_mb,
)
from wincage.process import launch_suspended, run_under_job

# The ceiling shows the cap held, with slack for this path.
PEAK_CEILING_MB = LIMIT_MB + 5


def main() -> int:
    print("==== Native (non-AppContainer) memory cap test ====")
    print(f"Launching via launch_suspended() + run_under_job(), memory_limit_mb={LIMIT_MB},")
    print(f"holding up to {CHUNKS} chunks of {CHUNK_MB} MB until an allocation fails.")

    fd, name = tempfile.mkstemp(prefix="wincage_memory_native_", suffix=".log")
    os.close(fd)
    log = Path(name)
    try:
        return run_check(log)
    finally:
        log.unlink(missing_ok=True)


def run_check(log: Path) -> int:
    path = str(log).replace("'", "''")
    command = memory_workload(lambda word: f"[IO.File]::AppendAllText('{path}', '{word} ')")
    args = ["-NoProfile", "-Command", command]

    # sandbox_config=None selects the native CreateProcessW path, not the
    # AppContainer path
    process = launch_suspended(PS, args, flags=0, cwd=None, sandbox_config=None)

    job_object = None
    peak_handle = None
    try:
        # Opened while still suspended, so the peak stays readable after the exit.
        pid = process.pid
        peak_handle = open_for_peak(pid)
        # apply_limits=True because no sandbox_host.exe set the caps here.
        process, job_object = run_under_job(
            executable_path=PS,
            args=args,
            base_flags=0,
            cwd=None,
            process=process,
            job_name="wincage.test.memory_native",
            memory_limit_mb=LIMIT_MB,
            cpu_limit_percent=80,
            apply_limits=True,
            cpu_min_rate_percent=5,
            skip_cpu_limit=False,
            skip_memory_limit=False,
            sandbox_config=None,
        )
        # A breakaway retry inside run_under_job replaces the process.
        if process.pid != pid:
            ctypes.windll.kernel32.CloseHandle(peak_handle)
            peak_handle = None
            peak_handle = open_for_peak(process.pid)
        exit_code = process.wait(timeout_ms=15_000)
        peak_mb = peak_commit_mb(peak_handle)
    except Exception as exc:
        print(f"    FAIL: launch, wait or query raised: {exc}")
        return 1
    finally:
        # Both calls do nothing once wait() has seen the exit.
        process.kill()
        process.wait()
        if job_object is not None:
            job_object.teardown()
        if peak_handle:
            ctypes.windll.kernel32.CloseHandle(peak_handle)

    failures = memory_verdict(log.read_text(), exit_code, peak_mb, PEAK_CEILING_MB)

    if failures:
        print(f"    FAIL: {'; '.join(failures)}.")
        return 1
    print("    PASS: the memory limit was enforced on the native path.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
