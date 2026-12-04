"""Real Rust cdylib integration and metrics; prints only aggregate, non-identifying data."""
import argparse
import json
import math
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time

import psutil


def check(condition, label):
    if not condition:
        raise RuntimeError(label)


def stats(samples):
    ordered = sorted(samples)
    return {"min": ordered[0], "p50": statistics.median(ordered),
            "p95": ordered[math.ceil(.95 * len(ordered)) - 1], "max": ordered[-1]}


def cpu_seconds():
    t = psutil.Process().cpu_times()
    return t.user + t.system


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--runs', type=int, default=100)
    args = parser.parse_args()
    check(1 <= args.runs <= 10000, 'invalid sample count')
    project = args.project.resolve()
    release = project / 'native/device_profile/target/release'
    names = {'win32': ('jarvis_device_profile.dll', 'jarvis-device-profile.exe'),
             'darwin': ('libjarvis_device_profile.dylib', 'jarvis-device-profile')}
    libname, exename = names.get(sys.platform, ('libjarvis_device_profile.so', 'jarvis-device-profile'))
    lib, exe = release / libname, release / exename
    check(lib.is_file() and exe.is_file(), 'compiled outputs missing')
    sys.path.insert(0, str(project))
    from core.device_profile import DeviceProfile
    proc = psutil.Process()
    def rss(): return proc.memory_info().rss
    before = rss()
    samples = {'identity_us': [], 'startup_us': [], 'ffi_open_wall_us': [], 'folder_query_wall_us': []}
    statuses = {}
    profile = None
    # Python/FFI timings include host overhead; Rust internal timings are reported separately.
    with tempfile.TemporaryDirectory(prefix='jarvis-ci-') as state_str:
        state = Path(state_str).resolve()
        with_handle = DeviceProfile(state, lib, listen=False)
        try:
            cold = with_handle.query('snapshot')
            check(cold['profile']['schema'] == 1, 'schema mismatch')
            check(cold['profile']['identity']['os'] == {'win32':'windows', 'darwin':'macos'}.get(sys.platform,'linux'), 'OS mismatch')
            check(bool(cold['profile']['identity']['account']), 'account unavailable')
            check(with_handle.folder('home') is not None, 'native home unavailable')
            check(with_handle.folder('unknown-ci-folder') is None, 'unknown folder resolved')
            check(isinstance(with_handle.query('mounts')['mounts'], list), 'mount result malformed')
            check(isinstance(with_handle.query('hardware')['hardware'], dict), 'hardware result malformed')
            profile = state / 'device-v1/profile.json'
            check(profile.is_file(), 'local profile not persisted')
            # Never print the returned snapshot or paths.
            cold_metrics = {k: cold[k] for k in ('identity_us', 'startup_us', 'startup_status')}
            del cold
        finally:
            with_handle.close()
        started = time.perf_counter(); c0 = cpu_seconds(); peak = rss()
        for _ in range(args.runs):
            start = time.perf_counter_ns()
            handle = DeviceProfile(state, lib, listen=False)
            samples['ffi_open_wall_us'].append((time.perf_counter_ns()-start)/1000)
            try:
                s = handle.query('snapshot')
                status = s['startup_status']
                statuses[status] = statuses.get(status, 0) + 1
                samples['identity_us'].append(s['identity_us'])
                samples['startup_us'].append(s['startup_us'])
                start = time.perf_counter_ns()
                home = handle.folder('home')
                samples['folder_query_wall_us'].append((time.perf_counter_ns()-start)/1000)
                check(home is not None, 'home lookup failed')
                peak = max(peak, rss())
            finally:
                handle.close()
        active_cpu = cpu_seconds()-c0
        active_wall = time.perf_counter()-started
        # Event subscription lifecycle. No claim that a physical hot-plug occurred.
        handle = DeviceProfile(state, lib, listen=True)
        try:
            event_status = handle.query('snapshot')['event_status']
            handle.consume_events()
            idle_cpu0 = cpu_seconds(); idle_wall0 = time.perf_counter()
            time.sleep(2)
            idle_cpu = cpu_seconds()-idle_cpu0; idle_wall = time.perf_counter()-idle_wall0
            peak = max(peak, rss())
        finally:
            handle.close()
        result = {'platform': sys.platform, 'runs': args.runs, 'first_open': cold_metrics,
                  'warm_timings': {k: stats(v) for k, v in samples.items()}, 'warm_statuses': statuses,
                  'identity_p95_target_20ms_met': stats(samples['identity_us'])['p95'] <= 20000,
                  'active_host_cpu_seconds': active_cpu, 'active_wall_seconds': active_wall,
                  'idle_host_cpu_seconds': idle_cpu, 'idle_wall_seconds': idle_wall,
                  'host_baseline_rss_bytes': before, 'host_sampled_max_rss_bytes': peak,
                  'host_sampled_rss_delta_bytes': peak-before, 'host_final_rss_bytes': rss(),
                  'cdylib_bytes': lib.stat().st_size, 'cli_bytes': exe.stat().st_size,
                  'profile_bytes': profile.stat().st_size,
                  'event_subscription': 'subscribed' if event_status == 'subscribed' else 'unavailable',
                  'notes': ['RSS is sampled for the Python process including its Rust library; not isolated native peak.',
                            'CPU is process-wide; OS CPU accounting granularity applies.',
                            'Hosted runner metrics are not physical-device performance; no physical hot-plug tested.',
                            'Warm timings include rebuilds if identity is incomplete; see warm_statuses.']}
        print(json.dumps(result, indent=2))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Avoid traceback locals or machine-specific paths in public CI logs.
        print('Native CI probe failed: ' + (str(exc) if type(exc) is RuntimeError else type(exc).__name__), file=sys.stderr)
        raise SystemExit(1)
