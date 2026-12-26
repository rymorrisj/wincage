from __future__ import annotations

import asyncio
import ctypes
import io
import json
import logging
import os
import re
import secrets
import subprocess
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable, get_args

# Also declares the kernel32 argtypes used below.
from . import win32_types as _win32_types
from .sandbox_config import Access, BrokerFile, Mode, SandboxConfig
from .sandbox_error import SandboxError
from .sandbox_event import (
    SandboxEvent,
    SandboxPayload,
    SandboxStage,
)

logger = logging.getLogger(__name__)

EXE_NAME: str = "sandbox_host.exe"

def _exe() -> Path:
    p = Path(__file__).parent / EXE_NAME
    if not p.exists():
        raise SandboxError(
            message=(
                f"{EXE_NAME} not found at {p}. wincage cannot launch anything without "
                "this compiled C++ helper, and a source checkout does not include it. "
                "From an MSYS2 UCRT64 shell (not cmd, PowerShell or WSL bash), in the "
                "repo or sdist root, run: bash wincage/build.sh"
            ),
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=["If you built with OUT_NAME, call wincage.set_exe_name() first"],
        )
    return p


def _build_stdin_payload(config: SandboxConfig, log_token: str) -> dict:
    return {
        "moniker": config.moniker,
        "exe_path": config.exe_path,
        "args": config.args,
        "working_dir": config.working_dir or "",
        "broker_files": [
            {"path": bf.path, "access": bf.access, "mode": bf.mode}
            for bf in config.broker_files
        ],
        "job_config": {
            "cpu_max_rate": config.cpu_max_rate,
            "cpu_min_rate": config.cpu_min_rate,
            "skip_cpu_limit": config.skip_cpu_limit,
            "memory_limit_mb": config.memory_limit_mb or 0,
            "skip_memory_limit": config.memory_limit_mb is None,
        },
        "parent_pid": os.getpid(),
        "breakaway": config.breakaway,
        "capture_target_stdout": config.capture_target_stdout,
        "log_token": log_token,
    }

def _kill_and_drain(proc: subprocess.Popen) -> bytes:
    """Kill *proc* and return its stderr, or nothing if it cannot be read."""
    proc.kill()
    try:
        return proc.communicate(timeout=5)[1]
    except Exception:
        return b""


# Bytes kept per line, so a target that never writes a newline cannot grow memory.
_STDERR_LINE_CAP = 4096


def _log_stderr(stream: BinaryIO, log_token: str, level: int) -> None:
    """Log *stream* to EOF. Left unread, the pipe fills and blocks its writers.

    The target can write here too, so only lines carrying *log_token* are the host's.
    """
    try:
        while line := stream.readline(_STDERR_LINE_CAP):
            rest, marker = line, ""
            while rest and not rest.endswith(b"\n"):
                rest = stream.readline(_STDERR_LINE_CAP)
                if rest.strip(b"\r\n"):
                    marker = " [truncated]"
            text = line.decode(errors="replace").rstrip()
            if text.startswith(log_token):
                logger.log(level, "%s stderr: %s%s", EXE_NAME, text.removeprefix(log_token), marker)
            elif text:
                # %r, so control characters cannot fake another log line.
                logger.log(level, "target stderr: %r%s", text, marker)
    except (OSError, ValueError):
        pass


# Rejects corrupted values only; Windows never assigns PIDs near this bound.
_MAX_SANE_PID = 0x7FFFFFFF

# x64 pointer width.
_MAX_SANE_HANDLE = 0xFFFFFFFFFFFFFFFF

# The documented CreateAppContainerProfile name limits.
_MONIKER_PATTERN = re.compile(r"[-_. A-Za-z0-9]{1,64}")

_REVOKE_TIMEOUT_SECONDS = 30


def _validate(config: SandboxConfig) -> None:
    errors: list[str] = []

    if not config.moniker:
        errors.append("moniker must not be empty")
    elif not _MONIKER_PATTERN.fullmatch(config.moniker):
        errors.append(
            f"moniker {config.moniker!r} must be at most 64 characters, using only "
            "ASCII letters, digits, space, '-', '_' and '.' (no backslash)"
        )
    if not config.exe_path:
        errors.append("exe_path must not be empty")
    if not Path(config.exe_path).is_file():
        errors.append(f"exe_path does not exist: {config.exe_path}")
    if not (1 <= config.cpu_max_rate <= 100):
        errors.append("cpu_max_rate must be 1 to 100")
    if not (1 <= config.cpu_min_rate <= 100):
        errors.append("cpu_min_rate must be 1 to 100")
    if config.cpu_min_rate > config.cpu_max_rate:
        errors.append("cpu_min_rate must not exceed cpu_max_rate")
    max_mb = _win32_types._MAX_MEMORY_LIMIT_MB
    if config.memory_limit_mb is not None and not 0 < config.memory_limit_mb <= max_mb:
        errors.append(f"memory_limit_mb must be None or 1 to {max_mb}")
    timeout = config.handshake_timeout_seconds
    # The range test also rejects NaN and inf. Above TIMEOUT_MAX, Timer overflows.
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0 < timeout <= threading.TIMEOUT_MAX
    ):
        errors.append(
            "handshake_timeout_seconds must be a positive finite int or float, "
            f"at most {threading.TIMEOUT_MAX:.0f}"
        )
    for i, bf in enumerate(config.broker_files):
        where = f"broker_files[{i}] ({bf.path})"
        if bf.access not in get_args(Access):
            errors.append(f"{where}: access {bf.access!r} must be one of {get_args(Access)}")
        if bf.mode not in get_args(Mode):
            errors.append(f"{where}: mode {bf.mode!r} must be one of {get_args(Mode)}")
        elif bf.mode == "inherit" and Path(bf.path).is_dir():
            errors.append(f"{where}: mode 'inherit' opens one file handle and fails on a directory (0x5), use 'grant' or 'secure'")

    if errors:
        raise SandboxError(
            message="; ".join(errors),
            stage=SandboxStage.CONFIG_VALIDATION,
            suggestions=["Check SandboxConfig fields before calling launch()"],
        )


@dataclass
class SandboxHandle:
    moniker: str
    container_sid: str
    pid: int
    # Owned by this object until _close_process_handle() runs or process.py claims
    # it (reads it and sets None). Touch only under _process_handle_lock.
    process_handle: int | None = None
    broker_files: list[BrokerFile] = field(default_factory=list)
    should_revert_grants: bool = False
    capture_target_stdout: bool = False
    # Set just before EXITED fires, only with capture_target_stdout. Stays None if
    # reading or parsing fails.
    target_output: str | None = field(default=None, compare=False, hash=False)
    _callbacks: dict[SandboxEvent, list[Callable[[SandboxPayload], None]]] = field(
        default_factory=lambda: defaultdict(list),
        compare=False,
        hash=False,
    )
    _callbacks_lock: threading.Lock = field(
        default_factory=threading.Lock, compare=False, hash=False, repr=False
    )
    _proc: subprocess.Popen = field(compare=False, hash=False, repr=False,
                                    default=None)  # type: ignore[assignment]
    _cleaned_up: bool = field(default=False, compare=False, hash=False)
    _process_handle_lock: threading.Lock = field(
        default_factory=threading.Lock, compare=False, hash=False, repr=False
    )
    # STARTED precedes the caller having a handle, so on() replays it.
    _started_payload: SandboxPayload | None = field(default=None, compare=False, hash=False)

    def on(
        self,
        event: SandboxEvent,
        callback: Callable[[SandboxPayload], None],
    ) -> None:
        with self._callbacks_lock:
            self._callbacks[event].append(callback)
        if event == SandboxEvent.STARTED and self._started_payload is not None:
            callback(self._started_payload)

    def _off(
        self,
        event: SandboxEvent,
        callback: Callable[[SandboxPayload], None],
    ) -> None:
        with self._callbacks_lock:
            self._callbacks[event].remove(callback)

    def _close_process_handle(self) -> None:
        with self._process_handle_lock:
            if self.process_handle is not None:
                ctypes.windll.kernel32.CloseHandle(self.process_handle)
                self.process_handle = None

    async def terminate(self) -> None:
        """Kill the target and return once CLEANED_UP has fired."""
        loop = asyncio.get_running_loop()
        cleaned_up: asyncio.Future[None] = loop.create_future()

        def _resolve() -> None:
            if not cleaned_up.done():
                cleaned_up.set_result(None)

        def _on_cleaned_up(_payload: SandboxPayload) -> None:
            loop.call_soon_threadsafe(_resolve)

        # Register before reading _cleaned_up. _fire() sets the flag before it
        # copies the listeners, so one of the two always sees the event.
        self.on(SandboxEvent.CLEANED_UP, _on_cleaned_up)
        try:
            if self._cleaned_up:
                return
            if self._proc.poll() is None:
                self._proc.terminate()
            await cleaned_up
        finally:
            self._off(SandboxEvent.CLEANED_UP, _on_cleaned_up)

    def _terminate_blocking(self, timeout: float | None = None) -> bool:
        """terminate() for synchronous callers, including on a thread with a running loop.

        Returns False if CLEANED_UP did not fire within *timeout* seconds.
        """
        cleaned_up = threading.Event()

        def _on_cleaned_up(_payload: SandboxPayload) -> None:
            cleaned_up.set()

        self.on(SandboxEvent.CLEANED_UP, _on_cleaned_up)
        try:
            if self._cleaned_up:
                return True
            if self._proc.poll() is None:
                self._proc.terminate()
            return cleaned_up.wait(timeout)
        finally:
            self._off(SandboxEvent.CLEANED_UP, _on_cleaned_up)


async def _watch_event(
    event_name: str,
    handle: SandboxHandle,
    proc: subprocess.Popen,
) -> None:
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

    SYNCHRONIZE = 0x00100000
    EVENT_MODIFY_STATE = 0x0002
    WAIT_OBJECT_0 = 0x00000000
    WAIT_TIMEOUT = 0x00000102

    loop = asyncio.get_event_loop()

    # Must start before any wait below: the final "exited" line can exceed the pipe
    # buffer, and with no reader the host blocks before it signals completion.
    final_line_future = loop.run_in_executor(None, proc.stdout.readline)

    def _fire_event(
        event: SandboxEvent,
        stage: SandboxStage | None,
        error: str | None,
        exit_code: int | None = None,
    ) -> None:
        _fire(handle, event, SandboxPayload(
            event=event,
            moniker=handle.moniker,
            pid=handle.pid,
            exit_code=exit_code,
            error=error,
            stage=stage,
        ))

    async def _handle_final_line() -> str | None:
        """Set target_output. If the host reported an error, fire ERROR and return its text."""
        try:
            line = await final_line_future
            if not line:  # The host was killed.
                return None
            final = json.loads(line)
            if handle.capture_target_stdout:
                handle.target_output = final.get("target_output")
            if final.get("stage") != "error":
                return None
            error = str(final.get("error"))
        except Exception:
            logger.error(
                "Failed to read %s for moniker=%s",
                "target_output" if handle.capture_target_stdout else "the host's final line",
                handle.moniker,
                exc_info=True,
            )
            return None
        _fire_event(SandboxEvent.ERROR, _error_stage(final, SandboxStage.PROCESS_CREATE), error)
        return error

    h_event = kernel32.OpenEventW(
        SYNCHRONIZE | EVENT_MODIFY_STATE,
        False,
        event_name,
    )
    error: str | None = None
    if h_event:
        try:
            while True:
                result = await loop.run_in_executor(
                    None,
                    lambda: kernel32.WaitForSingleObject(h_event, 500),
                )
                if result == WAIT_OBJECT_0:
                    break
                if result != WAIT_TIMEOUT:
                    break
                if proc.poll() is not None:
                    # A crashed or killed host never signals h_event.
                    break
        finally:
            kernel32.CloseHandle(h_event)
    else:
        error = f"OpenEventW failed for {event_name}: {ctypes.GetLastError()}"
        _fire_event(SandboxEvent.ERROR, SandboxStage.WATCHDOG, error)

    # CLEANED_UP must fire on every path, or terminate() would never return.
    rc = await loop.run_in_executor(None, proc.wait)
    error = await _handle_final_line() or error
    _fire_event(SandboxEvent.EXITED, None, error, rc)
    _revert_grants_if_configured(handle)
    _fire_event(SandboxEvent.CLEANED_UP, SandboxStage.CLEANUP, error, rc)


def _revert_grants_if_configured(source: SandboxHandle | SandboxConfig) -> None:
    """Never raises: that would hang terminate(), or mask the error launch() is raising."""
    if not (source.should_revert_grants and source.broker_files):
        return
    try:
        revoke_grants(source.moniker, source.broker_files)
    except Exception:
        logger.error(
            "revoke_grants failed during cleanup for moniker=%s",
            source.moniker,
            exc_info=True,
        )


def _fire(
    handle: SandboxHandle,
    event: SandboxEvent,
    payload: SandboxPayload,
) -> None:
    if event == SandboxEvent.CLEANED_UP:
        handle._cleaned_up = True
        handle._close_process_handle()
    # Copied so no lock is held while caller-supplied code runs.
    with handle._callbacks_lock:
        callbacks = list(handle._callbacks[event])
    for cb in callbacks:
        try:
            cb(payload)
        except Exception:
            logger.error(
                "Callback raised an unhandled exception [event=%s, callback=%r]",
                event,
                cb,
                exc_info=True,
            )


def _spawn_host(exe_path: Path) -> subprocess.Popen:
    try:
        return subprocess.Popen(
            [str(exe_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise SandboxError(
            message=f"Failed to spawn {EXE_NAME}: {exc}",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[f"Ensure {EXE_NAME} is built and accessible"],
        ) from exc


def _write_handshake(proc: subprocess.Popen, config: SandboxConfig, log_token: str) -> None:
    stdin_data = json.dumps(_build_stdin_payload(config, log_token), ensure_ascii=False).encode()
    try:
        proc.stdin.write(stdin_data)
        proc.stdin.flush()
        proc.stdin.close()  # The host reads stdin to EOF.
    except OSError as exc:
        raise SandboxError(
            message=f"Failed to write to {EXE_NAME} stdin: {exc}",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[],
        ) from exc


def _read_handshake_response(proc: subprocess.Popen, timeout: float) -> dict:
    """Parse the host's handshake line, killing *proc* if none arrives in time."""
    _timed_out = threading.Event()

    def _kill_on_timeout() -> None:
        _timed_out.set()
        proc.kill()

    _timer = threading.Timer(timeout, _kill_on_timeout)
    _timer.start()
    try:
        stdout_line = proc.stdout.readline()
    except OSError as exc:
        raise SandboxError(
            message=f"Communication with {EXE_NAME} failed: {exc}",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[],
        ) from exc
    finally:
        _timer.cancel()

    if _timed_out.is_set():
        raise SandboxError(
            message=f"{EXE_NAME} did not respond within {timeout:g} seconds",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[
                "Check for AppContainer provisioning delays or permission issues",
                "Raise SandboxConfig.handshake_timeout_seconds for large broker_files trees",
            ],
        )

    if not stdout_line:
        raise SandboxError(
            message=f"{EXE_NAME} produced no output",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[f"Run {EXE_NAME} manually to debug startup"],
        )

    first_line = stdout_line.strip()
    try:
        return json.loads(first_line)
    except json.JSONDecodeError as exc:
        raise SandboxError(
            message=f"Invalid JSON from {EXE_NAME}: {exc}",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[],
        ) from exc


def _error_stage(response: dict, default: SandboxStage) -> SandboxStage:
    return SandboxStage.__members__.get(str(response.get("error_stage")).upper(), default)


def _validate_handshake_response(response: dict) -> int:
    """Return the child's pid, or raise SandboxError for an error or malformed response."""
    required = {"sid", "pid", "event_name", "stage"}
    missing = required - response.keys()
    if missing:
        raise SandboxError(
            message=f"{EXE_NAME} response missing fields: {missing}",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[],
        )

    if response.get("stage") == "error":
        raise SandboxError(
            message=response.get("error", f"Unknown error from {EXE_NAME}"),
            stage=_error_stage(response, SandboxStage.PROCESS_CREATE),
            suggestions=response.get("suggestions", []),
        )

    if response["stage"] != "started":
        raise SandboxError(
            message=f"{EXE_NAME} reported stage {response['stage']!r} instead of 'started'",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[],
        )

    # job.py can open this pid and assign it to a kill-on-close job, so garbage
    # must not get through.
    pid = response["pid"]
    if isinstance(pid, bool) or not isinstance(pid, int) or not (0 < pid <= _MAX_SANE_PID):
        raise SandboxError(
            message=f"{EXE_NAME} reported an invalid pid: {pid!r}",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[],
        )

    # Windows reads only the low 32 bits of a handle, where -1 and -2 are this process
    # and thread. A rejected value may name an unrelated handle, so never close it.
    process_handle = response.get("process_handle")
    if process_handle is not None and (
        isinstance(process_handle, bool)
        or not isinstance(process_handle, int)
        or not (0 < process_handle <= _MAX_SANE_HANDLE)
        or process_handle & 0xFFFFFFFF in (0, 0xFFFFFFFF, 0xFFFFFFFE)
        or ctypes.windll.kernel32.GetProcessId(process_handle) != pid
    ):
        raise SandboxError(
            message=f"{EXE_NAME} reported an invalid process_handle for pid {pid}: {process_handle!r}",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[],
        )

    return pid


def _build_sandbox_handle(
    config: SandboxConfig,
    response: dict,
    pid: int,
    proc: subprocess.Popen,
) -> SandboxHandle:
    handle = SandboxHandle(
        moniker=config.moniker,
        container_sid=response["sid"],
        pid=pid,
        process_handle=response.get("process_handle"),
        broker_files=config.broker_files,
        should_revert_grants=config.should_revert_grants,
        capture_target_stdout=config.capture_target_stdout,
        _callbacks=defaultdict(list),
        _proc=proc,
    )

    handle._started_payload = SandboxPayload(
        event=SandboxEvent.STARTED,
        moniker=handle.moniker,
        pid=handle.pid,
        exit_code=None,
        error=None,
        stage=None,
    )

    def _log_sandbox_error(payload: SandboxPayload) -> None:
        logger.error(
            "Sandbox ERROR event: moniker=%s pid=%s stage=%s error=%s",
            payload.moniker, payload.pid, payload.stage, payload.error,
        )
    handle.on(SandboxEvent.ERROR, _log_sandbox_error)

    return handle


def _start_background_threads(
    handle: SandboxHandle,
    proc: subprocess.Popen,
    response: dict,
    log_token: str,
) -> None:
    threading.Thread(
        target=_log_stderr, args=(proc.stderr, log_token, logging.DEBUG), daemon=True
    ).start()

    loop = asyncio.new_event_loop()

    def _run_watcher() -> None:
        try:
            loop.run_until_complete(
                _watch_event(response["event_name"], handle, proc)
            )
        finally:
            # Already done on the normal path; covers a watcher that raised.
            handle._close_process_handle()
            # loop.close() alone leaks the default executor's worker thread.
            loop.run_until_complete(loop.shutdown_default_executor())
            loop.close()

    threading.Thread(target=_run_watcher, daemon=True).start()


def launch(config: SandboxConfig) -> SandboxHandle:
    """Create *config*'s target confined and return as the host starts it.

    - Synchronous, with or without a running event loop.
    - Raises SandboxError if anything fails before the host reports the target
      started. A later host failure fires ERROR and is repeated in EXITED.
    - With should_revert_grants, revokes broker_files grants before that raise,
      which can delay it by up to 30 seconds. A failed revoke is only logged.
    """
    _validate(config)

    log_token = secrets.token_hex(16)
    proc = _spawn_host(_exe())

    handle: SandboxHandle | None = None
    success = False
    try:
        _write_handshake(proc, config, log_token)
        response = _read_handshake_response(proc, config.handshake_timeout_seconds)
        pid = _validate_handshake_response(response)
        handle = _build_sandbox_handle(config, response, pid, proc)
        _start_background_threads(handle, proc, response, log_token)

        success = True
        return handle
    finally:
        if not success:
            if handle is not None:
                handle._close_process_handle()
            _log_stderr(io.BytesIO(_kill_and_drain(proc)), log_token, logging.ERROR)
            # Only after the host is dead, or its grant walk could add ACEs back.
            _revert_grants_if_configured(config)


def reset_container(moniker: str, broker_files: list[BrokerFile] | None = None) -> None:
    """Delete the AppContainer profile for *moniker*.

    Deleting the profile does not remove ACEs granted to its SID. Pass the same
    broker_files used at launch to revoke them first.
    """
    if not moniker:
        raise SandboxError(
            message="moniker must not be empty",
            stage=SandboxStage.CONTAINER_PROVISION,
            suggestions=[
                "Pass the same non-empty moniker string that was used to launch "
                "the sandbox, i.e. SandboxConfig.moniker",
            ],
        )

    if broker_files:
        revoke_grants(moniker, broker_files)

    try:
        proc = subprocess.run(
            [str(_exe()), "--reset", moniker],
            capture_output=True,
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        raise SandboxError(
            message=f"reset_container timed out for moniker '{moniker}'",
            stage=SandboxStage.CONTAINER_PROVISION,
            suggestions=["Check if AppContainer delete is stuck"],
        )
    except OSError as exc:
        raise SandboxError(
            message=f"Failed to invoke {EXE_NAME} --reset: {exc}",
            stage=SandboxStage.CONTAINER_PROVISION,
            suggestions=[],
        ) from exc

    if proc.returncode != 0:
        stderr_text = proc.stderr.decode(errors="replace").strip()
        raise SandboxError(
            message=f"reset_container failed for '{moniker}': {stderr_text}",
            stage=SandboxStage.CONTAINER_PROVISION,
            suggestions=["Moniker may not exist; this is safe to ignore on first run"],
        )


def _parse_error_response(stdout_bytes: bytes) -> dict | None:
    try:
        return json.loads(stdout_bytes.decode(errors="replace").strip())
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def revoke_grants(moniker: str, broker_files: list[BrokerFile]) -> int:
    """Remove the ACEs launch() granted for *broker_files*.

    - Returns how many entries carried an ACE for *moniker*. 0 means nothing
      matched: a mistyped moniker, or grants already revoked.
    - mode="inherit" entries never touched a DACL and are skipped.
    - Independent of the container profile and of any running process.
    """
    checked, revoked = _run_revoke(moniker, broker_files)
    if checked > 0 and revoked == 0:
        logger.warning(
            "revoke_grants for moniker '%s' matched no ACEs on any broker_files "
            "entry; the moniker may be mistyped or the grant already revoked",
            moniker,
        )
    return revoked


def _run_revoke(moniker: str, broker_files: list[BrokerFile]) -> tuple[int, int]:
    """Return how many entries were checked and how many carried an ACE."""
    if not moniker:
        raise SandboxError(
            message="moniker must not be empty",
            stage=SandboxStage.CONTAINER_PROVISION,
            suggestions=[
                "Pass the same moniker string that was used to grant "
                "broker_files, i.e. SandboxConfig.moniker",
            ],
        )

    stdin_data = json.dumps(
        {
            "broker_files": [
                {"path": bf.path, "access": bf.access, "mode": bf.mode}
                for bf in broker_files
            ],
        },
        ensure_ascii=False,
    ).encode()

    try:
        proc = subprocess.run(
            [str(_exe()), "--revoke", moniker],
            input=stdin_data,
            capture_output=True,
            timeout=_REVOKE_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise SandboxError(
            message=f"revoke_grants timed out for moniker '{moniker}'",
            stage=SandboxStage.DACL_REVOKE,
            suggestions=["Check if a DACL revoke walk is stuck on a large tree"],
        )
    except OSError as exc:
        raise SandboxError(
            message=f"Failed to invoke {EXE_NAME} --revoke: {exc}",
            stage=SandboxStage.PROCESS_CREATE,
            suggestions=[],
        ) from exc

    if proc.returncode != 0:
        response = _parse_error_response(proc.stdout)
        if response is not None and response.get("stage") == "error":
            raise SandboxError(
                message=response.get("error", f"revoke_grants failed for '{moniker}'"),
                stage=_error_stage(response, SandboxStage.DACL_REVOKE),
                suggestions=response.get("suggestions", []),
            )

        stderr_text = proc.stderr.decode(errors="replace").strip()
        raise SandboxError(
            message=f"revoke_grants failed for '{moniker}': {stderr_text or 'unknown error'}",
            stage=SandboxStage.DACL_REVOKE,
            suggestions=[],
        )

    counts = _parse_error_response(proc.stdout) or {}
    return counts.get("checked_count", 0), counts.get("revoked_count", 0)
