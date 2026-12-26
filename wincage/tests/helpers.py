"""Shared by the test scripts in this directory. Not a test itself."""

import contextlib
import ctypes
import ctypes.wintypes as wt
import os
import re

import wincage
from wincage.win32_types import _PROCESS_QUERY_LIMITED_INFORMATION

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

# PowerShell alone uses a good part of 100 MB, so the cap leaves it room.
LIMIT_MB = 200
CHUNK_MB = 10
CHUNKS = 100
# A peak below this means the workload never reached the cap.
PEAK_FLOOR_MB = LIMIT_MB - 30

ALL_HELD = "every chunk was held, the cap did not apply"
PAST_CEILING = "the peak went past the cap, so it was not enforced"


def unique_moniker(name: str) -> str:
    """Per run, so cleanup never deletes a profile this run did not create."""
    return f"{name}.{os.getpid()}"


@contextlib.contextmanager
def removed_profile(moniker: str):
    """Delete moniker's AppContainer profile on exit, keeping the body's own outcome."""
    try:
        yield
    finally:
        try:
            wincage.reset_container(moniker)
        except Exception as exc:
            print(f"WARNING: could not delete AppContainer profile {moniker!r}: {exc}")


def memory_workload(emit) -> str:
    """PowerShell that holds chunks until an allocation fails.

    emit(word) returns the statement that reports progress.
    """
    return (
        "$ErrorActionPreference = 'Stop'; "
        f"$held = New-Object 'byte[][]' {CHUNKS}; "
        f"{emit('ready')}; "
        f"for ($i=0; $i -lt {CHUNKS}; $i++) {{ "
        f"$held[$i] = New-Object byte[] ({CHUNK_MB}MB); "
        f"{emit('chunk')} }}"
    )


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("PageFaultCount", wt.DWORD)] + [
        (name, ctypes.c_size_t)
        for name in (
            "PeakWorkingSetSize", "WorkingSetSize",
            "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
            "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
            "PagefileUsage", "PeakPagefileUsage",
        )
    ]


# wincage.win32_types already declares OpenProcess and CloseHandle.
_kernel32 = ctypes.windll.kernel32
_kernel32.K32GetProcessMemoryInfo.argtypes = [
    wt.HANDLE, ctypes.POINTER(_ProcessMemoryCounters), wt.DWORD,
]
_kernel32.K32GetProcessMemoryInfo.restype = wt.BOOL


def open_for_peak(pid: int) -> int:
    """Handle that keeps pid's memory counters readable after it exits."""
    handle = _kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        raise ctypes.WinError(_kernel32.GetLastError())
    return handle


def peak_commit_mb(handle: int) -> float:
    counters = _ProcessMemoryCounters(cb=ctypes.sizeof(_ProcessMemoryCounters))
    if not _kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(_kernel32.GetLastError())
    return counters.PeakPagefileUsage / 2**20


def memory_verdict(output: str, exit_code, peak_mb: float, ceiling_mb: float) -> list[str]:
    """Print the readings and return why they do not show an enforced cap, if so.

    exit_code is None if never reported and -1 on timeout. At the cap PowerShell
    may be too short of memory to report anything, so it cannot judge itself.
    """
    # Only the unbroken run counts: an error message can quote the script after it.
    progress = re.search(r"(?<!\S)ready ((?:chunk )*)", output)
    held = progress.group(1).count("chunk") if progress else 0
    print(f"    Exit code: {exit_code}")
    print(f"    Chunks held: {held} of {CHUNKS}")
    print(f"    Peak memory: {peak_mb:.1f} MB (accepted: {PEAK_FLOOR_MB} to {ceiling_mb})")

    failures = []
    if not progress:
        failures.append("no ready marker, the workload never started")
    if held == 0:
        failures.append("no chunk was ever held")
    if held >= CHUNKS:
        failures.append(ALL_HELD)
    if peak_mb < PEAK_FLOOR_MB:
        failures.append("the peak never came near the cap, so it was not tested")
    if peak_mb > ceiling_mb:
        failures.append(PAST_CEILING)
    if exit_code in (None, 0, -1):
        failures.append(f"exit code was {exit_code}, expected a failure exit")
    return failures
