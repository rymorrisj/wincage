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

from wincage.process import launch_suspended, run_under_job
from wincage.win32_types import (
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    _JobObjectExtendedLimitInformation,
)

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

# PowerShell alone uses a good part of 100 MB, so the cap leaves it room.
LIMIT_MB = 200
CHUNK_MB = 10
CHUNKS = 100
# The peak must land in this band: the floor shows the workload reached the cap, the
# ceiling shows the cap held.
PEAK_FLOOR_MB = LIMIT_MB - 30
PEAK_CEILING_MB = LIMIT_MB + 5

# At the cap PowerShell may be too short of memory to run any handler, so the
# verdict comes from the job object and not from the workload.
PS_TEMPLATE = (
    "$ErrorActionPreference = 'Stop'; "
    "$log = '{log}'; "
    "$held = New-Object 'byte[][]' {chunks}; "
    "[IO.File]::AppendAllText($log, 'ready '); "
    "for ($i=0; $i -lt {chunks}; $i++) {{ "
    "$held[$i] = New-Object byte[] ({chunk_mb}MB); "
    "[IO.File]::AppendAllText($log, 'chunk ') }}"
)


def peak_process_mb(job_object) -> float:
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    if not ctypes.windll.kernel32.QueryInformationJobObject(
        job_object.job_handle, _JobObjectExtendedLimitInformation,
        ctypes.byref(info), ctypes.sizeof(info), None,
    ):
        raise ctypes.WinError(ctypes.windll.kernel32.GetLastError())
    return info.PeakProcessMemoryUsed / 2**20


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
    command = PS_TEMPLATE.format(
        log=str(log).replace("'", "''"),
        chunks=CHUNKS,
        chunk_mb=CHUNK_MB,
    )
    args = ["-NoProfile", "-Command", command]

    # sandbox_config=None selects the native CreateProcessW path, not the
    # AppContainer path
    process = launch_suspended(PS, args, flags=0, cwd=None, sandbox_config=None)

    job_object = None
    try:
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
        exit_code = process.wait(timeout_ms=15_000)
        peak_mb = peak_process_mb(job_object)
    except Exception as exc:
        print(f"    FAIL: launch, wait or query raised: {exc}")
        return 1
    finally:
        # Both calls do nothing once wait() has seen the exit.
        process.kill()
        process.wait()
        if job_object is not None:
            job_object.teardown()

    entries = log.read_text().split()
    held = entries.count("chunk")
    print(f"    Exit code: {exit_code}")
    print(f"    Chunks held: {held} of {CHUNKS}")
    print(f"    Peak memory: {peak_mb:.1f} MB (accepted: {PEAK_FLOOR_MB} to {PEAK_CEILING_MB})")

    missing = []
    if "ready" not in entries:
        missing.append("no ready marker, the workload never started")
    if held == 0:
        missing.append("no chunk was ever held")
    if held >= CHUNKS:
        missing.append("every chunk was held, the cap did not apply")
    if peak_mb < PEAK_FLOOR_MB:
        missing.append("the peak never came near the cap, so it was not tested")
    if peak_mb > PEAK_CEILING_MB:
        missing.append("the peak went past the cap, so it was not enforced")
    if exit_code in (0, -1):
        missing.append(f"exit code was {exit_code}, expected a failure exit")

    if missing:
        print(f"    FAIL: {'; '.join(missing)}.")
        return 1
    print("    PASS: the memory limit was enforced on the native path.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
