from __future__ import annotations

import ctypes
import ctypes.wintypes as _wt
import logging
import subprocess
import sys
import threading
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..sandbox import (
    SandboxConfig,
    SandboxError,
    SandboxEvent,
    SandboxHandle,
    SandboxStage,
    _run_revoke,
    launch,
    reset_container,
)
from ..sandbox_config import BrokerFile
from .results import CheckResult, CheckStatus

logger = logging.getLogger(__name__)

_SRC = Path(__file__).parent / "src"

_TOKEN_QUERY = 0x0008
_TOKEN_APP_CONTAINER_SID = 31

_advapi32 = ctypes.windll.advapi32
_advapi32.OpenProcessToken.argtypes = [_wt.HANDLE, _wt.DWORD, ctypes.POINTER(_wt.HANDLE)]
_advapi32.OpenProcessToken.restype = _wt.BOOL
_advapi32.GetTokenInformation.argtypes = [
    _wt.HANDLE, ctypes.c_int, ctypes.c_void_p, _wt.DWORD, ctypes.POINTER(_wt.DWORD),
]
_advapi32.GetTokenInformation.restype = _wt.BOOL
_advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
_advapi32.ConvertSidToStringSidW.restype = _wt.BOOL

_kernel32 = ctypes.windll.kernel32


def _verify_confinement(handle: SandboxHandle) -> str | None:
    """Return None if the target's token carries handle.container_sid, else why not."""
    token = _wt.HANDLE()
    with handle._process_handle_lock:
        if handle.process_handle is None:
            return "no process handle available: the process already exited, or the host reported none"
        if not _advapi32.OpenProcessToken(handle.process_handle, _TOKEN_QUERY, ctypes.byref(token)):
            return f"OpenProcessToken failed (error {_kernel32.GetLastError()})"

    try:
        required = _wt.DWORD(0)
        _advapi32.GetTokenInformation(
            token, _TOKEN_APP_CONTAINER_SID, None, 0, ctypes.byref(required)
        )
        if required.value == 0:
            return f"GetTokenInformation size probe failed (error {_kernel32.GetLastError()})"

        buf = ctypes.create_string_buffer(required.value)
        actual = _wt.DWORD(0)
        if not _advapi32.GetTokenInformation(
            token, _TOKEN_APP_CONTAINER_SID, buf, required.value, ctypes.byref(actual)
        ):
            return f"GetTokenInformation failed (error {_kernel32.GetLastError()})"

        # TOKEN_APPCONTAINER_INFORMATION is one PSID field, null when unconfined.
        sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        if not sid_ptr:
            return "process token has no AppContainer SID, not confined"

        str_ptr = ctypes.c_wchar_p()
        if not _advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
            return f"ConvertSidToStringSidW failed (error {_kernel32.GetLastError()})"
        try:
            actual_sid = str_ptr.value
        finally:
            _kernel32.LocalFree(str_ptr)

        if actual_sid != handle.container_sid:
            return f"confined under a different SID ({actual_sid}, expected {handle.container_sid})"
        return None
    except Exception as exc:
        return f"token query raised {exc!r}"
    finally:
        _kernel32.CloseHandle(token)


DEFAULT_MONIKER_PREFIX: str = "SandboxChecker"

_PROBE_WAIT_TIMEOUT_SECONDS = 30.0

# A killed host should exit at once; this only stops a stuck one hanging the caller.
_KILL_WAIT_TIMEOUT_SECONDS = 5.0

# Check name to SKIP message. build_tests.sh does not build these either.
_DISABLED_CHECKS: dict[str, str] = {
    "qt_qpa": (
        "disabled: test_qt_qpa.exe has an unresolved runtime DLL dependency "
        "(STATUS_DLL_NOT_FOUND) that survived manual DLL copying and "
        "windeployqt-qt5.exe; see README.md Known Limitations"
    ),
}

# Must match the exit codes in src/test_*.cpp. They start at 10 because
# sandbox_host.exe itself exits with 1 or 2 on its own failures.
_PROBE_EXIT_MESSAGES: dict[str, dict[int, str]] = {
    "sdl2_d3d11": {
        10: "SDL_Init failed for video and audio",
        11: "SDL_CreateWindow failed",
        12: "SDL_OpenAudioDevice failed, no usable audio output",
        13: "D3D11CreateDevice failed for a hardware device",
        14: "D3D11 only offered a software (WARP) adapter",
        15: "the D3D11 adapter could not be classified as hardware or software",
    },
    "sdl2_opengl": {
        10: "SDL_Init failed for video",
        11: "SDL_CreateWindow failed for an OpenGL window",
        12: "an OpenGL 4.5 core context could not be created",
    },
    "qt_qpa": {
        10: "the Qt QPA platform plugin did not load",
    },
}
_STATUS_DLL_NOT_FOUND = 0xC0000135

# (name, exe_name, pass_message)
_CHECKS: list[tuple[str, str, str]] = [
    (
        "sdl2_d3d11",
        "test_sdl2_d3d11.exe",
        "SDL2 init, WASAPI audio, and D3D11 hardware device all accessible in AppContainer",
    ),
    (
        "sdl2_opengl",
        "test_sdl2_opengl.exe",
        "OpenGL 4.5 core context created via WGL inside AppContainer",
    ),
    (
        "qt_qpa",
        "test_qt_qpa.exe",
        "Qt 5.15 QPA platform plugin loaded and window displayed inside AppContainer",
    ),
]


def _stop_host(handle: SandboxHandle) -> None:
    """Kill the host if it is still running, which closes its job and kills the target."""
    if handle._proc.poll() is not None:
        return
    handle._proc.kill()
    try:
        handle._proc.wait(timeout=_KILL_WAIT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        logger.warning("sandbox host for '%s' did not exit after being killed", handle.moniker)


def _src_grant() -> list[BrokerFile]:
    # Probes load DLLs from their own directory and some list it, which "r" cannot.
    return [BrokerFile(path=str(_SRC), access="rx", mode="grant")]


def _revoke(moniker: str, broker_files: list[BrokerFile]) -> None:
    """revoke_grants() that never raises and does not warn when nothing matched."""
    try:
        _run_revoke(moniker, broker_files)
    except Exception as exc:
        logger.warning("could not revoke grants for '%s': %s", moniker, exc)


def _revoke_leftovers(moniker_prefix: str, names: Iterable[str]) -> None:
    """Revoke what an earlier, interrupted run granted to probes this run did not launch."""
    for name in names:
        _revoke(f"{moniker_prefix}.{name}", _src_grant())


def _clean_up_container(moniker: str, broker_files: list[BrokerFile]) -> None:
    """Revoke grants, then delete the profile. Never raises; one failing does not skip the other."""
    if broker_files:
        _revoke(moniker, broker_files)
    try:
        reset_container(moniker)
    except Exception as exc:
        logger.warning("could not delete the AppContainer profile '%s': %s", moniker, exc)


def _describe_probe_exit(name: str, exit_code: int) -> str:
    if exit_code == _STATUS_DLL_NOT_FOUND:
        return "a DLL the probe depends on was not found"
    return _PROBE_EXIT_MESSAGES.get(name, {}).get(exit_code, "unrecognised exit code")


def _launch_probe(name: str, config: SandboxConfig, pass_message: str) -> tuple[CheckStatus, str]:
    handle = launch(config)
    try:
        confinement_error = _verify_confinement(handle)
        try:
            exit_code = handle._proc.wait(timeout=_PROBE_WAIT_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            return (
                CheckStatus.FAIL,
                f"timeout: probe did not exit within {_PROBE_WAIT_TIMEOUT_SECONDS:.0f}s and was killed",
            )
    finally:
        _stop_host(handle)

    outcome = f"exit code {exit_code:#x}: {_describe_probe_exit(name, exit_code)}"
    if confinement_error is not None:
        detail = "probe passed" if exit_code == 0 else outcome
        return (
            CheckStatus.FAIL,
            f"could not confirm AppContainer confinement: {confinement_error} ({detail})",
        )
    if exit_code == 0:
        return CheckStatus.PASS, pass_message
    return CheckStatus.FAIL, f"confinement confirmed, but the probe failed ({outcome})"


def _run_one(
    name: str,
    exe_name: str,
    pass_message: str,
    affects: list[str],
    moniker_prefix: str,
) -> CheckResult:
    exe = _SRC / exe_name
    if not exe.exists():
        return CheckResult(
            name=name,
            status=CheckStatus.SKIP,
            message="not built, run build_tests.sh",
            affects=affects,
        )

    src = exe.with_suffix(".cpp")
    if src.exists() and src.stat().st_mtime > exe.stat().st_mtime:
        return CheckResult(
            name=name,
            status=CheckStatus.SKIP,
            message="stale binary, rebuild: source is newer than the compiled exe, run build_tests.sh",
            affects=affects,
        )

    config = SandboxConfig(
        moniker=f"{moniker_prefix}.{name}",
        exe_path=str(exe),
        broker_files=_src_grant(),
        cpu_max_rate=50,
        cpu_min_rate=5,
    )

    # should_revert_grants stays off: the watcher thread's revoke would race the
    # one below. launch() is inside the try because it can fail after granting.
    try:
        status, message = _launch_probe(name, config, pass_message)
    except SandboxError as exc:
        status, message = CheckStatus.FAIL, str(exc)
    except Exception as exc:
        status, message = CheckStatus.FAIL, f"unexpected error running check: {exc!r}"
    finally:
        _clean_up_container(config.moniker, config.broker_files)

    return CheckResult(name=name, status=status, message=message, affects=affects)


def run_gpu_checks(
    moniker_prefix: str = DEFAULT_MONIKER_PREFIX,
    affects: Mapping[str, list[str]] | None = None,
) -> list[CheckResult]:
    """Run the GPU/UI capability probes.

    - Never raises for a probe failure.
    - Blocks until every probe finishes; from async code use asyncio.to_thread().
    - The D3D11 probe briefly shows a window.
    - Revokes grants an interrupted earlier run left for a probe skipped here.

    Args:
        moniker_prefix: namespaces the per-user AppContainer
            profiles this provisions, as f"{moniker_prefix}.{check_name}".
        affects: caller's impacted-components list per check name, copied
            onto the matching CheckResult; names absent get an empty list.
    """
    affects_map: Mapping[str, list[str]] = affects or {}

    results: list[CheckResult] = []
    for name, exe_name, pass_message in _CHECKS:
        if name in _DISABLED_CHECKS:
            results.append(
                CheckResult(
                    name=name,
                    status=CheckStatus.SKIP,
                    message=_DISABLED_CHECKS[name],
                    affects=list(affects_map.get(name, [])),
                )
            )
            continue
        results.append(
            _run_one(
                name,
                exe_name,
                pass_message,
                list(affects_map.get(name, [])),
                moniker_prefix,
            )
        )
    # SKIP always means the probe was not launched, so _run_one() revoked nothing.
    _revoke_leftovers(moniker_prefix, [r.name for r in results if r.status == CheckStatus.SKIP])
    return results


_POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

# Short because the baseline process exits immediately on a healthy host.
_BASELINE_WAIT_TIMEOUT_SECONDS = 5.0

# AppContainer does not exist before Windows 8 (6.2).
_OS_VERSION_MIN_APPCONTAINER = (6, 2)
# Oldest version wincage is tested on.
_OS_VERSION_MIN_CONFIRMED = (10, 0)


def _check_os_version() -> CheckResult:
    win_version = sys.getwindowsversion()
    version = (win_version.major, win_version.minor)
    detail = f"Windows {win_version.major}.{win_version.minor} build {win_version.build}"

    if version >= _OS_VERSION_MIN_CONFIRMED:
        return CheckResult(
            name="os_version",
            status=CheckStatus.PASS,
            message=f"{detail} meets the Windows 10+ floor wincage is tested against",
            affects=[],
        )
    if version >= _OS_VERSION_MIN_APPCONTAINER:
        return CheckResult(
            name="os_version",
            status=CheckStatus.UNCONFIRMED,
            message=(
                f"{detail} is below the Windows 10 floor wincage is tested against. "
                "AppContainer and Job Object APIs are believed to exist back to "
                "Windows 8, so this may still work, but this project has never "
                "tested or run on this OS version."
            ),
            affects=[],
        )
    return CheckResult(
        name="os_version",
        status=CheckStatus.FAIL,
        message=f"{detail} predates Windows 8; AppContainer did not exist before Windows 8",
        affects=[],
    )


def _run_baseline_launch(moniker_prefix: str) -> list[CheckResult]:
    """Report confinement, launch/terminate and job limits from one trivial launch."""
    config = SandboxConfig(
        moniker=f"{moniker_prefix}.baseline",
        exe_path=_POWERSHELL,
        args=["-NoProfile", "-Command", "exit 0"],
        cpu_max_rate=80,
        cpu_min_rate=5,
        memory_limit_mb=256,
    )

    try:
        confinement_error, exit_code = _launch_baseline(config)
    except Exception as exc:
        # Any stage other than JOB_ASSIGN leaves the job limits untested.
        job_failed = isinstance(exc, SandboxError) and exc.stage == SandboxStage.JOB_ASSIGN
        message = str(exc) if isinstance(exc, SandboxError) else f"unexpected error: {exc!r}"
        return [
            CheckResult(name="appcontainer_confinement", status=CheckStatus.FAIL, message=message, affects=[]),
            CheckResult(name="launch_terminate", status=CheckStatus.FAIL, message=message, affects=[]),
            CheckResult(
                name="job_limits",
                status=CheckStatus.FAIL if job_failed else CheckStatus.SKIP,
                message=message if job_failed
                else f"job limits could not be evaluated: {message}",
                affects=[],
            ),
        ]
    finally:
        _clean_up_container(config.moniker, config.broker_files)

    if exit_code is None:
        terminate_message = f"timeout: process did not reach CLEANED_UP within {_BASELINE_WAIT_TIMEOUT_SECONDS:.0f}s and was killed"
    elif exit_code != 0:
        terminate_message = f"expected exit code 0, got {exit_code:#x} from the target or a sandbox host failure"
    else:
        terminate_message = "launched and cleanly terminated a trivial CPU-only process"

    return [
        CheckResult(
            name="appcontainer_confinement",
            status=CheckStatus.PASS if confinement_error is None else CheckStatus.FAIL,
            message="AppContainer confinement confirmed via process token" if confinement_error is None
            else f"could not confirm AppContainer confinement: {confinement_error}",
            affects=[],
        ),
        CheckResult(
            name="launch_terminate",
            status=CheckStatus.PASS if exit_code == 0 else CheckStatus.FAIL,
            message=terminate_message,
            affects=[],
        ),
        # The host aborts the launch if a limit cannot be set, so launching at all
        # proves they were accepted. Throttling itself is not measured.
        CheckResult(
            name="job_limits",
            status=CheckStatus.PASS,
            message="cpu_max_rate/memory_limit_mb applied and the process launched under the job without error",
            affects=[],
        ),
    ]


def _launch_baseline(config: SandboxConfig) -> tuple[str | None, int | None]:
    """Return (confinement error or None, host exit code or None on timeout)."""
    handle = launch(config)
    try:
        confinement_error = _verify_confinement(handle)
        done = threading.Event()
        handle.on(SandboxEvent.CLEANED_UP, lambda _payload: done.set())
        # CLEANED_UP is not replayed to listeners registered after it fired.
        cleaned_up = handle._cleaned_up or done.wait(_BASELINE_WAIT_TIMEOUT_SECONDS)
        # The watcher waits on the host before CLEANED_UP, so returncode is final.
        return confinement_error, handle._proc.returncode if cleaned_up else None
    finally:
        _stop_host(handle)


def run_baseline_checks(moniker_prefix: str = DEFAULT_MONIKER_PREFIX) -> list[CheckResult]:
    """Check the OS version, AppContainer, Job Object limits and launch/terminate.

    - Never raises for a check failure.
    - Blocks until done; from async code use asyncio.to_thread().

    Args:
        moniker_prefix: namespaces the per-user AppContainer
            profile this provisions, as f"{moniker_prefix}.baseline".
    """
    return [_check_os_version(), *_run_baseline_launch(moniker_prefix)]


def run_checks(
    moniker_prefix: str = DEFAULT_MONIKER_PREFIX,
    affects: Mapping[str, list[str]] | None = None,
    include_gpu_checks: bool = False,
) -> list[CheckResult]:
    """Run the baseline checks, then the GPU/UI checks if requested.

    Experimental: a failure cannot yet tell AppContainer blocking from an incapable machine.

    - A baseline FAIL skips the GPU/UI checks; SKIP and UNCONFIRMED do not.
    - Never raises for a check failure.
    - Blocks until done; from async code use asyncio.to_thread().

    Args:
        moniker_prefix: namespaces the per-user AppContainer
            profiles this provisions, shared across baseline and GPU checks.
        affects: caller's impacted-components list per GPU check name; see
            run_gpu_checks(). Not used by baseline checks.
        include_gpu_checks: also run run_gpu_checks().
    """
    baseline_results = run_baseline_checks(moniker_prefix)

    if not include_gpu_checks:
        return baseline_results
    if any(r.status == CheckStatus.FAIL for r in baseline_results):
        _revoke_leftovers(moniker_prefix, [name for name, _, _ in _CHECKS])
        return baseline_results

    return baseline_results + run_gpu_checks(moniker_prefix, affects)
