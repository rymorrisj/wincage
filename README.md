# wincage

[![Windows Only](https://img.shields.io/badge/platform-Windows--10%20%2F%2011-blue.svg)](https://microsoft.com/windows)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Runtime Dependencies: Zero](https://img.shields.io/badge/runtime%20deps-zero-brightgreen.svg)]()
[![Native build: MSYS2 UCRT64](https://img.shields.io/badge/native%20build-MSYS2%20UCRT64-purple.svg)](https://github.com/msys2)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

wincage runs a Windows executable with hard resource limits and process isolation, while GPU and audio access stay intact. It is for programs you did not write and cannot patch, where hangs, memory leaks and runaway CPU usage are the common failures.

Windows process sandboxing. Runs an executable inside an AppContainer with a Job Object applying CPU/memory limits. Includes a diagnostic package: a baseline check that core confinement works at all, plus optional probes for whether a machine's AppContainer allows the graphics/audio API stacks a sandboxed process needs.

| Package | Purpose |
|---|---|
| `wincage` | Core sandbox. `launch(config)` provisions a per-moniker AppContainer, grants `broker_files` access, starts the target suspended under a Job Object, and returns a `SandboxHandle` as the host resumes it, with event callbacks (`STARTED`/`EXITED`/`ERROR`/`CLEANED_UP`). `reset_container(moniker)` deletes a provisioned profile. `revoke_grants(moniker, broker_files)` reverses a prior grant. No GPU or windowing dependency. |
| `wincage.checker` | Nested diagnostic subpackage, experimental: a failure cannot yet tell AppContainer blocking from an incapable machine. `run_baseline_checks()` confirms core confinement (AppContainer, Job Object limits, launch/terminate, OS version) works on the host. `run_gpu_checks()` runs disposable D3D11 and OpenGL probes inside a throwaway AppContainer, only relevant if your own workload does GPU rendering or opens windows. `run_checks()` always runs the baseline first, then the GPU probes too if `include_gpu_checks=True`. Launches its probes through `wincage.launch()` itself, so it ships nested rather than standalone. |

## Requirements

`wincage` core has no GPU or hardware dependency. It needs Python 3.10 or later on 64-bit x64 Windows. A build toolchain (MSYS2 UCRT64/GCC) is only needed if you're building from source; `pip install wincage` ships prebuilt binaries and needs nothing beyond Python. See [Install / build](#install--build) for both paths.

Confirmed on Windows 10 and 11. Windows 8/8.1 is untested, and `sandbox_host.exe` sets the CPU limit
with `MIN_MAX_RATE` with no fallback, so `launch()` may fail there.

CI builds the wheel, installs it and imports it on Python 3.10 and 3.14. It does not run the live test
suite in `wincage/tests/`. Development and live testing use 3.14.

## Two isolation modes

- **AppContainer + Job Object** (`launch()`), the default. AppContainer confinement plus resource limits. Use this unless a target process needs raw device I/O.
- **Job Object only** (`launch_suspended()` / `run_under_job()`), a fallback. Resource limits without AppContainer confinement. Use it for processes that call `DeviceIoControl` against a raw device handle, which fails under AppContainer, or whenever you cannot use AppContainer but still need resource limits.

## Architecture

AppContainer and Job Object solve different problems, both needed:

- **Job Object**, resource limits only (CPU rate, memory cap, kill-on-close). No security containment.
- **AppContainer**, confines the process to a derived SID without changing identity. Audio session, GPU adapter, and window station access keep working. Under a separate low-privilege account, all three would fail silently instead. This is regular AppContainer, not LPAC. LPAC strips `ALL APPLICATION PACKAGES`, which breaks OpenGL ICD loading from DriverStore.

Provisioning runs in a separate native process, `sandbox_host.exe`, not in-process via `ctypes`. This is a crash-fault boundary, not a style choice. A hard fault in native AppContainer/Job Object code crashes whatever process runs it. Windows 11 places nearly every process in a job by default, so an in-process crash would take the host down and cascade-kill everything else it launched via `KILL_ON_JOB_CLOSE`. As a separate child process, the same crash costs one failed launch instead.

## Install / build

Two ways to get wincage, for two different purposes.

### Install with pip (prebuilt binaries)

```sh
pip install wincage
```

The wheel ships `sandbox_host.exe`, the checker's GPU probe binaries and DLLs
(`test_sdl2_d3d11.exe`, `test_sdl2_opengl.exe`, `SDL2.dll`,
`libwinpthread-1.dll`), the `scripts/*.ps1` diagnostics, and the third-party license texts in `wincage/licenses/` (see [License](#license)). No
MSYS2, no GCC, nothing beyond Python is needed if you just need wincage as is.

The wheel is tagged `py3-none-win_amd64`, so it installs on any Python 3.10 or later on 64-bit x64 Windows.
The 0.1.0 and 0.2.0 releases on PyPI carry the `cp314` tag and no sdist, so they install only on Python 3.14.

### Build from source (MSYS2 UCRT64)

Only needed if you're modifying the C++ source, or installing from a git checkout or sdist instead of a wheel.

Requires GCC from MSYS2 UCRT64. SDL2 and pkg-config are for the checker's probes:

```sh
pacman -S mingw-w64-ucrt-x86_64-gcc \
          mingw-w64-ucrt-x86_64-SDL2 \
          mingw-w64-ucrt-x86_64-pkg-config
```

From an MSYS2 UCRT64 shell in the repo root, build the host first, then the probes:

```sh
bash wincage/build.sh                       # generates wincage/sandbox_host.exe
bash wincage/checker/src/build_tests.sh     # generates the GPU probes
```

The probe script writes `test_sdl2_d3d11.exe`, `test_sdl2_opengl.exe`, `SDL2.dll` and `libwinpthread-1.dll` into `wincage/checker/src/`. `test_qt_qpa.exe` is not built (see Known limitations). None of these binaries are committed to git. A wheel built without the probes ships without them, with no warning.

For a custom host name, run `OUT_NAME=myhost.exe bash wincage/build.sh`, then call `wincage.set_exe_name("myhost.exe")`. This works only with an editable install, since the wheel packages `sandbox_host.exe` alone.

For development, install from the checkout. This works before the host is built, but `launch()` needs it:

```sh
pip install -e .
```

To build distributions, use a Windows Python with the `build` package (CI does this step outside MSYS2), and run the two builds separately:

```sh
python -m build --sdist
python -m build --wheel
```

- The sdist carries no exe or DLLs by design.
- Plain `python -m build` fails, because it builds the wheel from the sdist.
- The wheel build fails if `sandbox_host.exe` is missing.

To install from an sdist, unpack it, run `bash wincage/build.sh` in its root (and `build_tests.sh` if you want the probes), then `pip install .`.

`wincage` itself uses only the standard library.

## Verifying a release

```sh
gh attestation verify wincage-X.Y.Z-py3-none-win_amd64.whl --repo rymorrisj/wincage --signer-workflow rymorrisj/wincage/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
```
This proves the file was built by that workflow from that tag, not that the code is safe. Only releases made by `release.yml` have one, so 0.2.0 and earlier have no attestation.

## Usage

```python
import wincage

config = wincage.SandboxConfig(
    moniker="myapp.worker",       # stable identifier, reused across launches
    exe_path="C:/apps/worker.exe",
    args=["--headless"],
    working_dir="C:/data/jobs",
    broker_files=[
        wincage.BrokerFile(path="C:/data/jobs", access="rw", mode="grant"),
    ],
    cpu_max_rate=60,
    cpu_min_rate=5,
    skip_cpu_limit=False,          # True skips the CPU rate limit entirely; memory_limit_mb still applies
    memory_limit_mb=512,
    breakaway=False,                # True starts the target outside the caller's job; a denied job assignment retries this way regardless
    should_revert_grants=False,     # True revokes broker_files grants before CLEANED_UP, or before a failed launch() raises
    capture_target_stdout=False,    # True collects the target's stdout and stderr in handle.target_output
    handshake_timeout_seconds=15.0, # default; how long launch() waits for the target to start
)

handle = wincage.launch(config)   # synchronous; raises SandboxError on failure

handle.on(wincage.SandboxEvent.EXITED, lambda p: print(f"exited: {p.exit_code}"))
handle.on(wincage.SandboxEvent.ERROR,  lambda p: print(f"error: {p.error}"))

await handle.terminate()  # kills the target, resolves when CLEANED_UP fires

wincage.reset_container("myapp.worker")  # delete a container profile later
```

A revoke removes every ACE for that moniker on those paths, so it also cuts off another target
running under the same moniker. With `should_revert_grants=True`, this applies when a target exits
and when a `launch()` fails.

`revoke_grants()` reverses a prior grant. It's an independent, stateless call:
pass it the same `broker_files` list you originally granted with, whenever
you decide the access is no longer needed. It doesn't wait for or care about
`terminate()`/`reset_container()`, and it's fine to call while a process is
still running under that moniker; whether that's safe to do is on the
caller to judge, not wincage.

It returns how many entries actually carried a grant for that moniker. `0` means nothing matched, so
the moniker may be mistyped or the grants already revoked.

```python
revoked = wincage.revoke_grants(
    "myapp.worker",
    broker_files=[
        wincage.BrokerFile(path="C:/data/jobs", access="rw", mode="grant"),
    ],
)
```

`launch()` returns a `SandboxHandle` once the target is created and about to run.

- `STARTED` has already happened by then, so registering a `STARTED` callback replays it immediately and synchronously.
- `EXITED`, `ERROR`, and `CLEANED_UP` fire later on a background thread, so callbacks must be thread-safe. They are not replayed: a callback registered after the event has fired is never called.
- A host failure after the target is reported started fires `ERROR`. Its text is repeated in the `EXITED` payload's `error`.
- `launch()` accepts only a started response from the host. A reported process handle must belong to the reported pid. Otherwise `launch()` raises `SandboxError` and leaves that handle untouched.

`launch()` is synchronous and does not need an event loop. `terminate()` is a coroutine and does.

`handshake_timeout_seconds` must be positive and finite:

- The `broker_files` grant walk counts against it, so raise it for large trees. On timeout the host is killed.
- With `should_revert_grants=True`, a `launch()` that raises first revokes the `broker_files` grants. This can delay the error by up to 30 seconds. A failed revoke is logged, not raised.
- Without it, grants already made stay. Remove them with `revoke_grants()`, which has its own fixed 30 second timeout.

`capture_target_stdout` sets the target's stdio. stdin is empty in both modes (immediate end of file), so a target that needs input gets nothing.

With capture off, the default:

- stdout is discarded.
- stderr is logged at DEBUG on the `wincage.sandbox` logger.
- Each logged line is labelled `target stderr` and escaped, so it cannot pass for a host log line.
- Each line is capped at 4096 bytes. A longer line is cut and marked `[truncated]`.

With `capture_target_stdout=True`:

- stdout and stderr are collected together in `handle.target_output`, filled in just before `EXITED` fires.
- The output is held in memory without a size limit.
- `target_output` stays `None` if the output is not valid UTF-8.
- A grandchild that keeps the target's stdout or stderr open delays `EXITED` until it exits.

Run the baseline checker to confirm core confinement works on this host, no GPU/UI probes involved:

```python
from wincage.checker import run_baseline_checks, CheckStatus

for r in run_baseline_checks():
    print(f"{r.name}: {r.status.value} - {r.message}")
```

Add the GPU/audio capability probes too, before relying on the sandbox for a specific graphics/audio API:

```python
from wincage.checker import run_checks, CheckStatus

for r in run_checks(include_gpu_checks=True):
    print(f"{r.name}: {r.status.value} - {r.message}")
    if r.status == CheckStatus.FAIL:
        print(f"  affects: {', '.join(r.affects)}")
```

`run_checks()` always runs `run_baseline_checks()` first. `run_gpu_checks()` only follows if
`include_gpu_checks=True` (default `False`) and no baseline result is a `FAIL`. Call
`run_gpu_checks()` directly if you want the GPU/UI probes. Each returns `list[CheckResult]` with `status` one of `PASS`, `FAIL`, `SKIP`, or `UNCONFIRMED`. `SKIP` means a probe binary is missing, older than its source, or disabled, or that a failed launch left the job limits untested.

`run_gpu_checks()` revokes its grants on `wincage/checker/src` for every probe, including disabled,
unbuilt and stale ones, so a skipped probe keeps no grant from an interrupted run with the same
`moniker_prefix`. `run_checks(include_gpu_checks=True)` does the same when the baseline fails.

These functions report a failed check as a `CheckResult` instead of raising. A probe that runs past 30 seconds is killed and reported as `FAIL` with a timeout message. They block until finished and work with or without a running event loop. From async code, use `await asyncio.to_thread(run_checks)` so the loop is not blocked.

The D3D11 probe briefly shows a small window. The OpenGL probe's window stays hidden.

- The `sdl2_d3d11` check also fails if the adapter cannot be classified as hardware or software.
- The baseline `launch_terminate` check fails on a nonzero exit code as well as on a timeout.

`UNCONFIRMED` means a baseline check (currently just the OS version floor) passed on a configuration this project hasn't verified, not a failure. `affects` is empty by default for GPU checks and always empty for baseline checks, since a baseline failure affects everything downstream. Pass your own `affects={"sdl2_d3d11": [...], ...}` mapping to `run_checks()`/`run_gpu_checks()` if you want each GPU result to carry which of your components a failure impacts.

### Runtime diagnostic scripts

`wincage/scripts/` checks live instances of wincage running on a host. `Test-AppContainerStatus.ps1` and `Test-JobObjectStatus.ps1` both take `-Moniker`, matching `SandboxConfig.moniker`, and an optional `-ProcessId` to check one process. `Test-JobObjectStatus.ps1` accepts `-ProcessId` on its own. Both need PowerShell 5.1 or later in Full Language Mode, because they use `Add-Type`. See `Get-Help .\Test-AppContainerStatus.ps1 -Full` for what each check can and can't prove.

Use these to confirm that your use of wincage is working as expected.

**`Test-AppContainerStatus.ps1`**

<details>
<summary><b>Click to view example output</b></summary>

```
PS> .\Test-AppContainerStatus.ps1 -Moniker "MyApp.worker"
Searching running processes for moniker 'MyApp.worker' (expected SID S-1-15-2-...)...

Found 1 process(es) confirmed under moniker 'MyApp.worker' (skipped 120 inaccessible process(es)):

  PID Name   Path
  --- ----   ----
18432 worker C:\apps\worker.exe

PS> .\Test-AppContainerStatus.ps1 -Moniker "MyApp.other"
Searching running processes for moniker 'MyApp.other' (expected SID S-1-15-2-...)...

No running process is confined under moniker 'MyApp.other' (skipped 121 inaccessible process(es)).
If the target process runs under another user session, re-run this script elevated to include it in the search.
```
</details>

**`Test-JobObjectStatus.ps1`**

`True` only means the process is in some Job Object, not necessarily wincage's. The script prints a
warning saying so. To see the actual limits, open the process in Sysinternals Process Explorer and
check Properties > Job.

<details>
<summary><b>Click to view example output</b></summary>

```
PS> .\Test-JobObjectStatus.ps1 -Moniker "MyApp.worker"
Searching running processes for moniker 'MyApp.worker' (expected SID S-1-15-2-...)...

Found 1 process(es) confirmed under moniker 'MyApp.worker' (skipped 120 inaccessible process(es)). Checking Job Object status for each:

  PID Name   InJob
  --- ----   -----
18432 worker  True

WARNING: 'InJob = True' only confirms membership in SOME job, [...]

PS> .\Test-JobObjectStatus.ps1 -ProcessId 18432
Process worker (PID 18432) IS assigned to a Job Object.

WARNING: [same caveat as above]
```
</details>

## Public API

### `wincage`

| Export | What it is |
|---|---|
| `launch(config)` | Provisions the AppContainer, starts the process, returns a `SandboxHandle`. Synchronous, needs no event loop. |
| `reset_container(moniker, broker_files=None)` | Deletes a provisioned AppContainer profile. Pass the same `broker_files` list you granted with to also revoke its DACL ACEs before deletion. |
| `revoke_grants(moniker, broker_files)` | Removes the container SID's DACL ACEs for `broker_files`, the mirror of what `launch()` grants. Returns the number of entries that had one. Stateless and independent of container/process lifecycle. |
| `SandboxConfig` | Launch parameters: moniker, exe_path, broker_files, resource limits, output capture, `handshake_timeout_seconds`. |
| `BrokerFile` | One file/directory grant entry for `SandboxConfig.broker_files`. |
| `SandboxHandle` | Returned by `launch()`; `.on(event, callback)`, `.terminate()`, `.target_output`. |
| `SandboxEvent` | `STARTED`, `EXITED`, `ERROR`, `CLEANED_UP`. |
| `SandboxPayload` | Passed to event callbacks. |
| `SandboxStage` | Identifies which launch/teardown stage an error or payload refers to. |
| `SandboxError` | Raised by `launch()`/`reset_container()`/`revoke_grants()`; carries `.stage` and `.suggestions`. |
| `EXE_NAME` | Host executable name `launch()` spawns (default `"sandbox_host.exe"`). Read only: assigning to it has no effect. |
| `set_exe_name(value)` | Changes `EXE_NAME` for later calls, e.g. `wincage.set_exe_name("myhost.exe")`. |
| `launch_suspended(exe, args, flags, ...)` | Starts a process natively, suspended. With `sandbox_config` it launches `exe` in an AppContainer instead, already running. It uses a copy of the config, so yours is not modified. Returns a `SandboxProcess`. |
| `run_under_job(executable_path, ..., process, job_name, ...)` | Assigns a `SandboxProcess` to a new Job Object, resumes it on the native path, returns `(SandboxProcess, WindowsJobObject)`. |
| `SandboxProcess` | Process handle from `launch_suspended()`/`run_under_job()`; `.poll()`, `.terminate()`, `.kill()`, `.wait()`, `.resume()`. |
| `WindowsJobObject` | Job Object wrapper from `run_under_job()`; `.set_memory_limit()`, `.set_cpu_limit()`, `.teardown()`, `.close()`. |

`BrokerFile.access` values:

| Access | Grants | Use for |
|---|---|---|
| `"r"` | `FILE_GENERIC_READ` | Opening specific files whose names you already know. |
| `"rw"` | `FILE_GENERIC_READ` + `FILE_GENERIC_WRITE` | Same, plus writing those files. |
| `"x"` | `FILE_TRAVERSE` + `FILE_READ_ATTRIBUTES` | Passing through a directory to reach a path below it, without listing its contents. |
| `"rx"` | `FILE_GENERIC_READ` + `FILE_TRAVERSE` | Listing a directory's contents. `"r"` alone can't: Windows denies a directory enumeration request unless traverse is granted too. |
| `"rwx"` | `FILE_GENERIC_READ` + `FILE_GENERIC_WRITE` + `FILE_GENERIC_EXECUTE` | Reading, writing and running files. With `"grant"` on a directory, the target can run anything it can write there, so grant it narrowly. |

Any other access string is rejected by `launch()` with a `SandboxError` at `CONFIG_VALIDATION`.

`BrokerFile.mode` values:

| Mode | Effect | Use for |
|---|---|---|
| `"secure"` | Sets a DACL ACE on the existing file/directory for the container SID, no propagation. | A single existing file. |
| `"grant"` | Sets a DACL ACE and propagates it across the existing tree under `path`, skipping junctions and symlinks. | A directory the target needs to browse or write into. |
| `"inherit"` | Never touches the DACL. The host opens `path` with an inheritable handle and passes its value to the child as the environment variable `SANDBOX_HANDLE_<i>`, where `<i>` is that entry's index in the whole `broker_files` list, so the numbering has gaps when other modes are mixed in. The child reads `SANDBOX_HANDLE_<i>` and casts it back to a `HANDLE` to use the file the host already opened. | A single file, when you'd rather not touch the filesystem ACL at all. Files only: `launch()` rejects `"inherit"` on a directory, since the host opens a single file handle. |

Any other mode string is rejected by `launch()` with a `SandboxError` at `CONFIG_VALIDATION`.

### `wincage.checker`

| Export | What it is |
|---|---|
| `run_checks(moniker_prefix=..., affects=..., include_gpu_checks=False)` | Runs `run_baseline_checks()`, then `run_gpu_checks()` too if `include_gpu_checks=True` and the baseline didn't `FAIL`. Blocks. Never raises for a per-check failure. |
| `run_baseline_checks(moniker_prefix=...)` | Runs the OS version, AppContainer, Job Object, and launch/terminate baseline checks. No GPU/windowing dependency. Never raises for a per-check failure. |
| `run_gpu_checks(moniker_prefix=..., affects=...)` | Runs the D3D11 and OpenGL capability probes and reports `qt_qpa` as `SKIP`. Revokes every probe's grants, skipped ones included. Never raises for a per-probe failure. |
| `CheckResult` | `name`, `status`, `message`, `affects`. |
| `CheckStatus` | `PASS`, `FAIL`, `SKIP`, `UNCONFIRMED`. |
| `DEFAULT_MONIKER_PREFIX` | Default AppContainer moniker prefix used when `moniker_prefix` isn't passed. |

## Package layout

```
wincage/                  # sandbox core
├── __init__.py           # public exports
├── sandbox.py            # launch() / reset_container() / revoke_grants(), talks to sandbox_host.exe
├── sandbox_config.py     # SandboxConfig, BrokerFile
├── sandbox_error.py      # SandboxError
├── sandbox_event.py      # SandboxEvent, SandboxStage, SandboxPayload
├── job.py                # WindowsJobObject (native launch path)
├── process.py            # launch_suspended() / run_under_job() (native launch path)
├── sandbox_process.py    # SandboxProcess handle (native launch path)
├── win32_types.py        # ctypes structures/constants, Win32 interop only
├── build.sh              # builds sandbox_host.exe
├── src/                  # sandbox_host.exe C++ source
├── scripts/              # runtime diagnostic PowerShell scripts
├── licenses/             # third-party license texts for the shipped binaries
├── tests/                # regression test suite (run_tests.py)
└── checker/              # nested diagnostic subpackage
    ├── __init__.py       # public exports
    ├── checker.py        # run_checks() / run_baseline_checks() / run_gpu_checks()
    ├── results.py        # CheckResult, CheckStatus
    └── src/              # capability-probe test programs + build_tests.sh
```

## Tests, diagnostics, and checks

This repo has several separate things that look like "tests":

- `wincage/tests/`: the regression suite. Run `python wincage/tests/run_tests.py`
  after touching `sandbox.py`, `sandbox_config.py`, `main.cpp`, or `checker.py`; it runs every
  `test_*.py` script in the directory and prints a pass/fail/skip line for each.
  `test_job_inspect.py` runs separately by hand (use Process Explorer or similar to inspect the Job).
- `wincage/scripts/*.ps1`: diagnostic tools for a live process, not a test suite. Use them to check
  AppContainer/Job Object isolation on something already running. See [Runtime diagnostic
  scripts](#runtime-diagnostic-scripts).
- `wincage.checker.run_baseline_checks()`: checks whether core confinement (AppContainer, Job Object
  limits, launch/terminate) and the OS version work on this host at all. No GPU dependency.
- `wincage.checker.run_gpu_checks()`: checks whether D3D11 and OpenGL survive confinement on your
  machine. Run it (or `run_checks(include_gpu_checks=True)`) before shipping something that needs
  GPU/UI access under wincage.

## Known limitations

- **DACL grants persist on the path.** `mode="grant"`/`"secure"` modify the filesystem ACL and don't revert on exit. `grant` also propagates its ACE across the existing tree. Broker only what's needed, and prefer `secure`/`inherit` over `grant` for a single file. Set `should_revert_grants=True` on `SandboxConfig` to have grants revoked automatically at cleanup and when `launch()` fails, call `revoke_grants(moniker, broker_files)` yourself with the same list you granted with, or pass that same list to `reset_container(moniker, broker_files)` since deleting the profile alone doesn't revoke its ACEs either.
- **A crash mid-grant can leave a marker behind.** `grant_directory`/`revoke_directory` write an empty `:wincage.pending` marker on the folder before walking its tree, and remove it when the walk succeeds. While it is there, the next grant or revoke on that folder walks the whole tree again. It records no moniker, so it cannot list or recover grants. If Python is killed, or the host is killed and `should_revert_grants` is off, call `revoke_grants()` with the same `broker_files`. A completed walk for a different moniker on the same folder also clears the marker, so the interrupted moniker's leftover entries on child files can be missed.
- **That marker doesn't work on FAT32/exFAT drives.** It relies on an NTFS/ReFS-only feature. On FAT32 or exFAT, the marker silently fails to write, so a crash mid-grant won't be detected or corrected automatically. NTFS/ReFS are the filesystems Windows uses for its main C drive
- **`broker_files` paths are capped at MAX_PATH (260 characters).** Grant/secure/inherit all reach the file through the plain Win32 file APIs, no `\\?\` long-path prefix. A longer path fails the grant outright.
- **Low level device I/O does not work under AppContainer.** AppContainer blocks `DeviceIoControl` by default, and wincage doesn't currently do the extra work needed to allow it. Use `launch_suspended()`/`run_under_job()`, the native path, instead for these processes.
- **AppContainer confinement grants zero capabilities.** wincage never populates `SECURITY_CAPABILITIES.Capabilities`/`CapabilityCount`, so every confined process gets Windows default/deny result for named capabilities: 
  - no network access (no `internetClient`)
  - no device/sensor access (camera, microphone, GPS, cellular)
  
  Any target process that needs these will fail under confinement, this is Windows' own AppContainer default/deny behavior, not a wincage bug. There's currently no `SandboxConfig` option to request specific capabilities. If your workload needs network or device access, don't enable AppContainer confinement for it, Job Object limits alone remain available without this restriction. Looking into adding support for this in the backlog below
- **The Qt/QPA confinement probe (`qt_qpa`) is currently disabled.** `build_tests.sh` does not build `test_qt_qpa.exe`, the wheel does not ship it, and `run_gpu_checks()` reports it as `SKIP`. The probe fails with an unresolved runtime DLL dependency (`STATUS_DLL_NOT_FOUND`), including with manually copied DLLs and `windeployqt-qt5.exe`. This does not affect wincage's core functionality or the SDL2-based checks (`sdl2_d3d11`, `sdl2_opengl`). Tracked as a backlog item below.

## Backlog

- Capability requests: AppContainer grants zero capabilities by default (no network, no device/sensor access), and there is currently no `SandboxConfig` option to request specific capabilities for a confined process.
- `qt_qpa` probe: re-enable once `test_qt_qpa.exe`'s unresolved runtime DLL dependency (`STATUS_DLL_NOT_FOUND`) is fixed, rebuild it into `wincage/checker/src/` so the wheel ships it. See Known Limitations above.

## Security disclaimer

Read this before relying on `wincage` as a hard security control layer

- AppContainer plus a Job Object reduces what a launched process can reach. **It does not eliminate risk.**
- A process started through `launch()` still runs as the launching user's identity. It still has whatever `broker_files` paths you granted it. It still shares the desktop, window station, audio session, and GPU with everything else that user runs. Its access to that shared desktop and window station is narrowed to creating and drawing its own window and receiving its own input, not the hooks, clipboard, or screen-capture access that would let it interfere with other apps on it.
- **This is not a complete sandbox against malicious or untrusted code.** It's built for code you already trust: your own executables, a plugin or worker whose failure mode is a bug rather than an attack, or a third-party tool you're limiting for robustness. It has had an internal logic/pattern review (ACL over-grant paths, desktop/window-station access scope, PID reuse, JSON parser input handling), not a penetration test or formal security assessment. It also was never designed as a containment boundary for hostile code: no adversarial threat model, no fuzzing.
- `run_baseline_checks()` tells you whether core confinement works at all; `run_gpu_checks()` tells you whether a specific API stack survives confinement on a given machine. Neither tells you confinement is sufficient for your threat model.
- For a hard security boundary against actively distrusted code, use a VM or dedicated hardware isolation instead.

## Contributing

Open an issue for bugs or platform-compatibility gaps. Changes to the AppContainer/Job Object provisioning code (`sandbox_host.exe`, `src/`) should include the reasoning behind any new native Win32 call.

I will support this package for a time. Would love any help or consideration others would like to give if they find this useful.

## License

MIT covers wincage's own code. See [LICENSE](LICENSE).

The wheel and sdist ship every file in `wincage/licenses/`, for the third-party code in the shipped binaries:

- `SDL2-LICENSE.txt` covers `SDL2.dll`.
- `libwinpthread-COPYING.txt` covers `libwinpthread-1.dll`.
- `MinGW-w64-runtime-COPYING.txt` covers the MinGW-w64 runtime code linked into the shipped exes.