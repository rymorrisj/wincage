"""
Process handle returned by ``launch_suspended``.

It owns the process handle it is given: from CreateProcessW on the native path,
or duplicated by sandbox_host.exe on the container path.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import logging
from typing import TYPE_CHECKING

from .win32_types import (
    _RESUME_THREAD_FAILED,
    _STILL_ACTIVE,
    _WAIT_OBJECT_0,
    _WAIT_TIMEOUT,
)

if TYPE_CHECKING:
    from .sandbox import SandboxHandle

_log = logging.getLogger(__name__)


class SandboxProcess:
    """Process handle returned by ``process.launch_suspended``.

    Attributes:
        pid: Process ID.
        args: Command-line as a list; ``args[0]`` is the executable path.
        returncode: Exit code once the process has exited, ``None`` while running.
    """

    def __init__(
        self,
        pid: int,
        process_handle,
        thread_handle,
        args: list,
        sandbox_handle: SandboxHandle | None = None,
    ):
        self.pid = pid
        self._process_handle = process_handle
        self._thread_handle = thread_handle
        self.args = args
        self.returncode = None
        self.handle: int | None = process_handle
        self.sandbox_handle: SandboxHandle | None = sandbox_handle

    def poll(self):
        """Return the exit code, or ``None`` while running or if the state is unknown."""
        if self._process_handle is None:
            return self.returncode
        exit_code = ctypes.wintypes.DWORD(_STILL_ACTIVE)
        ok = ctypes.windll.kernel32.GetExitCodeProcess(
            self._process_handle, ctypes.byref(exit_code)
        )
        if not ok:
            _log.error(
                "GetExitCodeProcess failed for pid=%s (GetLastError=%s); "
                "process exit state unknown.",
                self.pid, ctypes.windll.kernel32.GetLastError(),
            )
            return None
        if exit_code.value == _STILL_ACTIVE:
            # 259 is also a legal exit code; only a signaled handle proves an exit.
            wait_result = ctypes.windll.kernel32.WaitForSingleObject(
                self._process_handle, ctypes.wintypes.DWORD(0)
            )
            if wait_result != _WAIT_OBJECT_0:
                return None
        self.returncode = exit_code.value
        self._close_handles()
        return self.returncode

    def terminate(self) -> None:
        """Kill the process and, for a container launch, wait for its cleanup."""
        if self._process_handle:
            ctypes.windll.kernel32.TerminateProcess(self._process_handle, 1)
        if self.sandbox_handle is not None:
            self.sandbox_handle._terminate_blocking()

    def kill(self) -> None:
        """Same as terminate(); Windows has no gentler option."""
        self.terminate()

    def wait(self, timeout_ms: int = 10_000) -> int:
        """Wait up to *timeout_ms* milliseconds for the process to exit.

        Returns the exit code, or -1 on timeout, in which case the handle
        stays open for a later poll(), wait(), or terminate() call. Callers
        that need to guarantee termination should call kill() first. Raises
        RuntimeError, also leaving the handle open, if the wait itself fails.
        """
        if self._process_handle:
            result = ctypes.windll.kernel32.WaitForSingleObject(
                self._process_handle,
                ctypes.wintypes.DWORD(timeout_ms),
            )
            if result == _WAIT_TIMEOUT:
                return -1
            if result != _WAIT_OBJECT_0:
                # WAIT_FAILED or WAIT_ABANDONED says nothing about the process.
                error_code = ctypes.windll.kernel32.GetLastError()
                raise RuntimeError(
                    f"WaitForSingleObject returned {result:#x} for pid={self.pid}. "
                    f"Error code: {error_code}"
                )
            exit_code = ctypes.wintypes.DWORD(0)
            ok = ctypes.windll.kernel32.GetExitCodeProcess(
                self._process_handle, ctypes.byref(exit_code)
            )
            if not ok:
                error_code = ctypes.windll.kernel32.GetLastError()
                raise RuntimeError(
                    f"GetExitCodeProcess failed for pid={self.pid}. Error code: {error_code}"
                )
            self.returncode = exit_code.value
            self._close_handles()
            return self.returncode
        return self.returncode if self.returncode is not None else -1

    def resume(self) -> None:
        """Resume the suspended main thread. Works once; raises RuntimeError on failure."""
        if not self._thread_handle:
            raise RuntimeError(
                f"Thread handle is not open for process {self.pid}. "
                "resume() must be called exactly once after process creation."
            )
        result = ctypes.windll.kernel32.ResumeThread(self._thread_handle)
        error_code = ctypes.windll.kernel32.GetLastError()
        ctypes.windll.kernel32.CloseHandle(self._thread_handle)
        self._thread_handle = None
        if result == _RESUME_THREAD_FAILED:
            raise RuntimeError(
                f"ResumeThread failed for process {self.pid}. Error code: {error_code}"
            )

    def _close_handles(self) -> None:
        if self._thread_handle:
            ctypes.windll.kernel32.CloseHandle(self._thread_handle)
            self._thread_handle = None
        if self._process_handle:
            ctypes.windll.kernel32.CloseHandle(self._process_handle)
            self._process_handle = None
            self.handle = None  # alias of _process_handle
        self.sandbox_handle = None
