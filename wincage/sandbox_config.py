from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


Access = Literal["r", "rw", "x", "rx", "rwx"]
Mode = Literal["secure", "inherit", "grant"]

_HANDSHAKE_TIMEOUT_SECONDS = 15.0


@dataclass
class BrokerFile:
    """One file or directory the target may reach.

    - access "r", "rw", "x", "rx" or "rwx". Listing a directory needs "rx".
    - mode "secure": ACE on one existing path, not propagated.
    - mode "grant": ACE on a directory and its whole existing tree.
    - mode "inherit": no ACE. The host opens the file and passes the handle value
      in SANDBOX_HANDLE_<i>, where i is this entry's index in broker_files.

    "secure" and "grant" ACEs outlive the process; see should_revert_grants.
    """
    path: str
    access: Access
    mode: Mode


@dataclass
class SandboxConfig:
    """Launch parameters for wincage.launch().

    - moniker: names the AppContainer profile and is reused across launches. At
      most 64 ASCII letters, digits, spaces, "-", "_" or ".".
    - cpu_max_rate, cpu_min_rate: percent of total CPU across all cores.
    - skip_cpu_limit: applies no CPU limit; memory_limit_mb still applies.
    - memory_limit_mb: cap per process, not for the whole job. None means no cap.
    - breakaway: starts the target outside the job it would inherit from the
      caller. Without it the host still retries this way if job assignment is
      denied.
    - should_revert_grants: revokes broker_files grants just before CLEANED_UP, or
      before a failed launch() raises.
    - capture_target_stdout: collects stdout and stderr together in
      SandboxHandle.target_output, held in memory until the target exits. Off,
      stdout is discarded and stderr is logged at DEBUG on the wincage.sandbox
      logger. stdin is empty either way.
    - handshake_timeout_seconds: how long launch() waits for the host to report
      the target started. The broker_files grant walk counts against it. On
      timeout the host is killed. ACEs already granted stay unless
      should_revert_grants is set.
    """
    moniker: str
    exe_path: str
    args: list[str] = field(default_factory=list)
    working_dir: str | None = None
    broker_files: list[BrokerFile] = field(default_factory=list)
    cpu_max_rate: int = 50
    cpu_min_rate: int = 5
    skip_cpu_limit: bool = False
    memory_limit_mb: int | None = None
    breakaway: bool = False
    should_revert_grants: bool = False
    capture_target_stdout: bool = False
    handshake_timeout_seconds: float = _HANDSHAKE_TIMEOUT_SECONDS
