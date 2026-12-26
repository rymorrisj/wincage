"""
Test for wincage's Job Object resource limits: CPU rate cap, memory cap,
and kill-on-close.

Uses powershell.exe as the driver since it's present on every
Windows machine, no extra dependencies needed.

Run from the repo root after `pip install -e .`:
    python test_job_limits.py
"""

import asyncio
import ctypes
import os
import subprocess
import sys
import time

import wincage
from helpers import (
    ALL_HELD,
    CHUNK_MB,
    CHUNKS,
    LIMIT_MB,
    PAST_CEILING,
    PS,
    memory_verdict,
    memory_workload,
    open_for_peak,
    peak_commit_mb,
    removed_profile,
    unique_moniker,
)


CPU_MONIKER = unique_moniker("wincage.test.cpu_cap")
MEMORY_MONIKER = unique_moniker("wincage.test.memory_cap")
KILL_MONIKER = unique_moniker("wincage.test.kill_on_close")


def get_cpu_ticks(pid: int) -> int | None:
    """TotalProcessorTime in 100ns ticks for pid, or None if it's gone."""
    result = subprocess.run(
        [PS, "-NoProfile", "-Command",
         f"(Get-Process -Id {pid} -ErrorAction SilentlyContinue).TotalProcessorTime.Ticks"],
        capture_output=True, text=True, check=False,
    )
    out = result.stdout.strip()
    return int(out) if out.isdigit() else None


def is_running(pid: int) -> bool:
    result = subprocess.run(
        ["tasklist", "/FI", f"PID eq {pid}"],
        capture_output=True, text=True, check=False,
    )
    return str(pid) in result.stdout


async def launch_tracked(config: wincage.SandboxConfig):
    pid_box = {}
    done = asyncio.Event()
    main_loop = asyncio.get_running_loop()

    def on_started(payload):
        pid_box["pid"] = payload.pid

    def on_cleaned_up(payload):
        main_loop.call_soon_threadsafe(done.set)

    handle = wincage.launch(config)
    handle.on(wincage.SandboxEvent.STARTED, on_started)
    handle.on(wincage.SandboxEvent.CLEANED_UP, on_cleaned_up)
    return handle, pid_box, done


async def sample_cpu(pid_box: dict) -> tuple[float, float] | None:
    """Wall and CPU seconds of the target over the sampling window, or None on failure."""
    await asyncio.sleep(2.0)  # let it actually start spinning
    if "pid" not in pid_box:
        print("    FAIL: never saw STARTED, no pid to sample.")
        return None

    pid = pid_box["pid"]
    t0 = time.monotonic()
    c0 = get_cpu_ticks(pid)
    if c0 is None:
        print("    FAIL: process gone before first sample.")
        return None

    await asyncio.sleep(4.0)

    t1 = time.monotonic()
    c1 = get_cpu_ticks(pid)
    if c1 is None:
        print("    FAIL: process exited before the second sample.")
        return None

    return t1 - t0, (c1 - c0) / 1e7


async def test_cpu_cap() -> bool:
    cores = os.cpu_count()
    print("\n==== CPU cap test ====")
    print("cpu_max_rate is a percentage of TOTAL system CPU capacity across")
    print("all cores, not per-core. A single thread can use at most one core,")
    print("which on 5 or more cores is already within a 20% cap, so a")
    print("single-threaded workload cannot test this.")
    print(f"Spawning {cores} parallel busy loops (one per core) to actually")
    print("attempt exceeding the cap, capped at cpu_max_rate=20...")

    config = wincage.SandboxConfig(
        moniker=CPU_MONIKER,
        exe_path=PS,
        args=["-NoProfile", "-Command",
              # Not Add-Type: it spawns a compiler and writes temp files,
              # which fails under this AppContainer.
              f"$n = {cores}; "
              "$pool = [runspacefactory]::CreateRunspacePool(1, $n); "
              "$pool.Open(); "
              "$work = { "
              "$sw = [Diagnostics.Stopwatch]::StartNew(); "
              "$x = 1.0000001; "
              "while ($sw.Elapsed.TotalSeconds -lt 60) { "
              "for ($i = 0; $i -lt 2000000; $i++) { $x = $x * 1.0000001 } } "
              "}; "
              "$handles = 1..$n | ForEach-Object { "
              "$ps = [powershell]::Create(); "
              "$ps.RunspacePool = $pool; "
              "$ps.AddScript($work) | Out-Null; "
              "[PSCustomObject]@{ Pipe = $ps; Async = $ps.BeginInvoke() } }; "
              "$handles | ForEach-Object { $_.Pipe.EndInvoke($_.Async); $_.Pipe.Dispose() }; "
              "$pool.Close()"],
        cpu_max_rate=20,
        cpu_min_rate=5,
        # Room for one runspace per core on machines with many cores.
        memory_limit_mb=1024,
    )

    handle, pid_box, _ = await launch_tracked(config)
    try:
        sample = await sample_cpu(pid_box)
    finally:
        # The busy loops far outlast the sampling, so end them here.
        await handle.terminate()
    if sample is None:
        return False

    wall_elapsed, cpu_elapsed_seconds = sample
    observed_pct = (cpu_elapsed_seconds / wall_elapsed) * 100 if wall_elapsed > 0 else 0

    print(f"    Wall time sampled:   {wall_elapsed:.2f}s")
    print(f"    CPU time consumed:   {cpu_elapsed_seconds:.2f}s (summed across all threads)")
    print(f"    Observed CPU usage:  {observed_pct:.1f}%  (cap is 20% of {cores} cores ~ {20 * cores}%; uncapped ~ {100 * cores}%)")

    # 100% is one core. A working cap lands near 20*cores, an ignored one near 100*cores.
    passed = observed_pct < 50 * cores
    print(f"    {'PASS' if passed else 'FAIL'}: {'usage lands near the expected capped value, cap appears to be limiting CPU usage' if passed else 'usage lands near the uncapped value, cap does not appear to be applying'}")
    return passed


async def run_memory_workload(limit_mb: int | None) -> tuple[str, int | None, float]:
    """Run the workload under limit_mb. Return its output, exit code and peak MB."""
    config = wincage.SandboxConfig(
        moniker=MEMORY_MONIKER,
        exe_path=PS,
        # No temp file is writable in the AppContainer, so progress goes to stdout.
        args=["-NoProfile", "-Command",
              memory_workload(lambda word: f"[Console]::Out.Write('{word} ')")],
        cpu_max_rate=80,
        cpu_min_rate=5,
        memory_limit_mb=limit_mb,
        capture_target_stdout=True,
    )

    exited = {}
    handle, _, done = await launch_tracked(config)
    peak_handle = None
    try:
        handle.on(wincage.SandboxEvent.EXITED, lambda p: exited.update(code=p.exit_code))
        # The host's job is unnamed and unreachable, so the peak is read per process.
        peak_handle = open_for_peak(handle.pid)
        try:
            await asyncio.wait_for(done.wait(), timeout=40)
            exit_code = exited.get("code")
        except asyncio.TimeoutError:
            exit_code = -1
        peak_mb = peak_commit_mb(peak_handle)
    finally:
        # Returns at once if CLEANED_UP already fired.
        await handle.terminate()
        if peak_handle:
            ctypes.windll.kernel32.CloseHandle(peak_handle)

    return handle.target_output or "", exit_code, peak_mb


async def test_memory_cap() -> bool:
    print("\n==== Memory cap test ====")
    print(f"Holding up to {CHUNKS} chunks of {CHUNK_MB} MB under memory_limit_mb={LIMIT_MB},")
    print("then the same workload uncapped as a control.")

    output, exit_code, peak_mb = await run_memory_workload(LIMIT_MB)
    failures = memory_verdict(output, exit_code, peak_mb, LIMIT_MB)
    if failures:
        print(f"    Captured output, last 2000 characters: {output[-2000:]!r}")

    print("    Uncapped control, which the same verdict must reject:")
    control = memory_verdict(*await run_memory_workload(None), LIMIT_MB)
    if not {ALL_HELD, PAST_CEILING} <= set(control):
        failures.append(
            "the uncapped control was not rejected for holding every chunk "
            f"above the cap, got: {control}"
        )

    if failures:
        print(f"    FAIL: {'; '.join(failures)}.")
        return False
    print("    PASS: the memory limit was enforced in the AppContainer.")
    return True


async def test_kill_on_close() -> bool:
    print("\n==== Kill-on-close test ====")
    print("Launching a 30-second sleep, then calling terminate() early...")

    config = wincage.SandboxConfig(
        moniker=KILL_MONIKER,
        exe_path=PS,
        args=["-NoProfile", "-Command", "Start-Sleep -Seconds 30"],
        cpu_max_rate=80,
        cpu_min_rate=5,
        memory_limit_mb=256,
    )

    handle, pid_box, done = await launch_tracked(config)
    await asyncio.sleep(1.0)

    if "pid" not in pid_box:
        print("    FAIL: never saw STARTED, no pid to check.")
        await handle.terminate()
        return False

    pid = pid_box["pid"]
    print(f"    Confirmed running, pid={pid}")

    t0 = time.monotonic()
    try:
        await asyncio.wait_for(handle.terminate(), timeout=10)
    except asyncio.TimeoutError:
        print("    FAIL: terminate() did not resolve within 10s.")
        return False
    terminate_elapsed = time.monotonic() - t0
    print(f"    terminate() resolved in {terminate_elapsed:.2f}s")

    await asyncio.sleep(0.5)
    still_running = is_running(pid)
    print(f"    Process still running after terminate(): {still_running}")

    passed = not still_running
    print(f"    {'PASS' if passed else 'FAIL'}: {'process actually died' if passed else 'process is still alive, kill-on-close did not work'}")
    return passed


async def main() -> int:
    results = {}
    with removed_profile(CPU_MONIKER):
        results["cpu_cap"] = await test_cpu_cap()
    with removed_profile(MEMORY_MONIKER):
        results["memory_cap"] = await test_memory_cap()
    with removed_profile(KILL_MONIKER):
        results["kill_on_close"] = await test_kill_on_close()

    print("\n---- Summary ----")
    for name, ok in results.items():
        print(f"  {name}: {'PASS' if ok else 'FAIL'}")

    if all(results.values()):
        print("\nAll Job Object limit tests passed.")
        return 0
    print("\nAt least one test failed, see output above.")
    return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
