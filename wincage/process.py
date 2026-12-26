"""
Suspended process launch and Job Object assignment. wincage's two public
entry points for the native, non-AppContainer launch path.

- ``launch_suspended`` starts a target process: natively via CreateProcessW
  with its main thread suspended, or inside an AppContainer, where
  sandbox_host.exe resumes it.
- ``run_under_job`` creates a Windows Job Object, optionally applies
  CPU/memory limits to it, and assigns the suspended process. Retries
  once with CREATE_BREAKAWAY_FROM_JOB if the first assignment hits
  ERROR_ACCESS_DENIED (Windows 11's default job nesting refusing a
  second assignment). Resumes the process's main thread once assignment
  has succeeded.

Both functions take already-resolved values rather than reading any
configuration themselves.
"""

import ctypes
import ctypes.wintypes
import dataclasses
import logging
import os
import subprocess
from pathlib import Path

from .win32_types import (
    _CREATE_BREAKAWAY_FROM_JOB,
    _CREATE_SUSPENDED,
    _STARTF_USESHOWWINDOW,
    _SW_SHOWNORMAL,
    STARTUPINFOW,
    PROCESS_INFORMATION,
)
from . import sandbox as _sandbox
from .sandbox_config import SandboxConfig
from .sandbox_error import SandboxError
from .sandbox_event import SandboxStage
from .sandbox_process import SandboxProcess
from .job import WindowsJobObject

logger = logging.getLogger(__name__)

# A host's cleanup can include one full revoke. The rest is margin.
_CLEANUP_TIMEOUT_SECONDS = _sandbox._REVOKE_TIMEOUT_SECONDS + 15


def _launch_native(
    executable_path: str,
    args: list[str],
    creation_flags: int,
    cwd: str | None = None,
) -> SandboxProcess:
    """Launch a suspended process under the current user account via CreateProcessW.

    Caller MUST call ``process.resume()`` exactly once after Job Object
    assignment, or terminate it instead; otherwise it stays suspended
    forever and its thread handle leaks.
    """
    cmd_line = subprocess.list2cmdline([executable_path] + args)
    cmd_buf = ctypes.create_unicode_buffer(cmd_line)

    cwd = cwd if cwd is not None else str(Path(executable_path).parent)

    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    si.dwFlags = _STARTF_USESHOWWINDOW
    si.wShowWindow = _SW_SHOWNORMAL
    pi = PROCESS_INFORMATION()

    # Suspended so it can never run before the Job Object limits apply.
    suspended_flags = creation_flags | _CREATE_SUSPENDED

    logger.debug(
        "launch_suspended (native): exe=%s cwd=%s flags=%#x args=%s cmd=%s",
        executable_path, cwd, suspended_flags, args, cmd_line,
    )

    result = ctypes.windll.kernel32.CreateProcessW(
        ctypes.c_wchar_p(executable_path),
        cmd_buf,
        None,
        None,
        False,
        ctypes.wintypes.DWORD(suspended_flags),
        None,
        ctypes.c_wchar_p(cwd) if cwd else None,
        ctypes.byref(si),
        ctypes.byref(pi),
    )

    if not result:
        error_code = ctypes.windll.kernel32.GetLastError()
        raise RuntimeError(
            f"Failed to launch '{os.path.basename(executable_path)}'. "
            f"Error code: {error_code}."
        )

    return SandboxProcess(
        pid=pi.dwProcessId,
        process_handle=pi.hProcess,
        thread_handle=pi.hThread,
        args=[executable_path] + args,
    )


def _launch_in_container(
    executable_path: str,
    args: list[str],
    creation_flags: int,
    sandbox_config: SandboxConfig,
    cwd: str | None = None,
) -> SandboxProcess:
    logger.debug(
        "launch_suspended (container): exe=%s cwd=%s flags=%#x args=%s",
        executable_path, cwd, creation_flags, args,
    )

    config = dataclasses.replace(
        sandbox_config,
        exe_path=executable_path,
        args=list(args),
        working_dir=sandbox_config.working_dir if cwd is None else cwd,
        breakaway=sandbox_config.breakaway or bool(creation_flags & _CREATE_BREAKAWAY_FROM_JOB),
    )
    sandbox_handle = _sandbox.launch(config)

    # Claims ownership: once this is None, SandboxHandle will not close it. Never
    # wait for CLEANED_UP under this lock, since firing CLEANED_UP takes it too.
    with sandbox_handle._process_handle_lock:
        win32_handle = sandbox_handle.process_handle
        sandbox_handle.process_handle = None

    if win32_handle is None:
        try:
            sandbox_handle._terminate_blocking()
        except Exception as te:
            logger.warning(
                "Failed to terminate container pid %d after missing "
                "process_handle: %s",
                sandbox_handle.pid, te,
            )
        raise RuntimeError(
            f"No process_handle for container pid {sandbox_handle.pid}: the process "
            "exited before it could be claimed, or sandbox_host.exe is an older build."
        )

    return SandboxProcess(
        pid=sandbox_handle.pid,
        process_handle=win32_handle,
        thread_handle=None,
        args=[executable_path] + args,
        sandbox_handle=sandbox_handle,
    )


def launch_suspended(
    exe: str,
    args: list[str],
    flags: int,
    cwd: str | None = None,
    sandbox_config: SandboxConfig | None = None,
) -> SandboxProcess:
    """Launch exe suspended, natively or inside an AppContainer.

    With sandbox_config=None, launches natively via CreateProcessW
    (CREATE_SUSPENDED). With a SandboxConfig, launches inside an
    AppContainer, which resumes the process itself inside sandbox_host.exe
    after applying its own Job Object limits. There exe, args and a non-None cwd
    replace those fields in a copy of the config, and the only flag honored is
    CREATE_BREAKAWAY_FROM_JOB.
    """
    if sandbox_config is not None:
        return _launch_in_container(exe, args, flags, sandbox_config, cwd=cwd)
    return _launch_native(exe, args, flags, cwd=cwd)


def run_under_job(
    executable_path: str,
    args: list[str],
    base_flags: int,
    cwd: str | None,
    process: SandboxProcess,
    job_name: str,
    memory_limit_mb: int,
    cpu_limit_percent: int,
    apply_limits: bool,
    cpu_min_rate_percent: int = 5,
    skip_cpu_limit: bool = False,
    skip_memory_limit: bool = False,
    sandbox_config: SandboxConfig | None = None,
) -> tuple[SandboxProcess, WindowsJobObject]:
    """Create a Job Object, assign *process* to it, and resume it.

    *process* must already be suspended and not yet assigned to any job.
    memory_limit_mb, cpu_limit_percent, and the cpu/skip flags are all
    pre-resolved by the caller; this function does not fetch them itself.

    apply_limits=True numerically enforces the limits (native path).
    apply_limits=False only sets kill-on-close, since sandbox_host.exe's own
    Job Object already enforced the limits before this process was resumed.

    sandbox_config not None marks a container launch: the breakaway retry
    re-launches through the container path, and the final resume() is
    skipped since the process was already resumed inside sandbox_host.exe.

    On Job Object assignment failure, *process* is terminated and the
    launch is aborted; there is no unsandboxed fallback.

    The breakaway retry first waits for a container target's cleanup, up to
    45 seconds, and raises SandboxError at stage CLEANUP if it does not finish.
    """
    container_enabled = sandbox_config is not None

    job_object = WindowsJobObject(
        job_name, memory_limit_mb, cpu_limit_percent, cpu_min_rate_percent
    )
    try:
        job_object.create()

        if apply_limits:
            if not skip_cpu_limit:
                job_object.set_cpu_limit(job_object.cpu_limit_percent)

            if skip_memory_limit:
                job_object.set_kill_on_close()
            else:
                job_object.set_memory_limit(job_object.memory_limit_mb)
        else:
            job_object.set_kill_on_close()
    except Exception as e:
        # TerminateProcess works on a suspended process, so there is no need
        # to resume it first, which would let this doomed process run uncapped.
        cleanup_errors = []
        try:
            process.kill()
            process.wait()
        except Exception as exc:
            logger.error("kill failed for pid=%s during job setup cleanup: %s", process.pid, exc)
        try:
            job_object.teardown()
        except Exception as ce:
            cleanup_errors.append(str(ce))
        msg = f"Failed to set up job object for {executable_path}: {str(e)}"
        if cleanup_errors:
            msg += f" (Cleanup errors: {'; '.join(cleanup_errors)})"
        raise RuntimeError(msg)

    _needs_breakaway_retry = False
    try:
        job_object.add_process(process)
    except RuntimeError as exc:
        if "retry_with_breakaway" not in str(exc):
            try:
                process.kill()
                process.wait()
            except Exception as exc2:
                logger.error("kill failed for pid=%s during job assignment cleanup: %s", process.pid, exc2)
            try:
                job_object.teardown()
            except Exception:
                pass
            raise RuntimeError(f"Failed to assign process to job object: {exc}")
        _needs_breakaway_retry = True

    if _needs_breakaway_retry:
        cleaned_up = True
        if process.sandbox_handle is not None:
            stub = process.sandbox_handle
            try:
                cleaned_up = stub._terminate_blocking(timeout=_CLEANUP_TIMEOUT_SECONDS)
            except Exception as exc:
                cleaned_up = False
                logger.error(
                    "stub termination failed for pid=%s during breakaway retry teardown: %s",
                    process.pid, exc,
                )
            finally:
                process.sandbox_handle = None
        try:
            process.kill()
            process.wait()
        except Exception as exc:
            logger.error("kill failed for pid=%s during breakaway retry teardown: %s", process.pid, exc)
        try:
            if not cleaned_up:
                # The relaunch shares the moniker, so a late revoke would strip its grants.
                raise SandboxError(
                    f"Breakaway retry abandoned for {executable_path}: cleanup of the "
                    f"first target (pid {process.pid}) did not finish",
                    SandboxStage.CLEANUP,
                )
            process = launch_suspended(
                executable_path, args,
                base_flags | _CREATE_BREAKAWAY_FROM_JOB,
                cwd, sandbox_config,
            )
        except SandboxError:
            try:
                job_object.teardown()
            except Exception:
                pass
            raise
        except Exception as exc2:
            try:
                job_object.teardown()
            except Exception:
                pass
            raise RuntimeError(
                f"Cannot launch '{os.path.basename(executable_path)}': "
                f"CREATE_BREAKAWAY_FROM_JOB failed after assignment error 5 ({exc2})."
            )
        try:
            job_object.add_process(process)
        except Exception as exc3:
            try:
                process.kill()
                process.wait()
            except Exception as exc4:
                logger.error("kill failed for pid=%s during post-breakaway assignment cleanup: %s", process.pid, exc4)
            try:
                job_object.teardown()
            except Exception:
                pass
            raise RuntimeError(
                f"Failed to assign breakaway process to job object: {exc3}"
            )

    # Only the native path resumes here; container launches were already resumed
    # inside sandbox_host.exe. Abort on failure rather than return a hung process.
    if not container_enabled:
        try:
            process.resume()
        except Exception as exc:
            try:
                process.kill()
                process.wait()
            except Exception as exc2:
                logger.error(
                    "kill failed for pid=%s after resume failure: %s", process.pid, exc2
                )
            try:
                job_object.teardown()
            except Exception:
                pass
            raise RuntimeError(
                f"Failed to resume process {process.pid} after job assignment: {exc}"
            )

    # The caller must also retain job_object: it holds the only handle to a
    # KILL_ON_JOB_CLOSE job, so dropping it terminates the target.
    return (process, job_object)
