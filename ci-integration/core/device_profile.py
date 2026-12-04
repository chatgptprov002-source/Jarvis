"""Optional in-process bridge to the Rust device-profile subsystem.

Feature stays off by default until the native library passes the target-OS test gate.
No discovery logic, subprocess, AI, network or polling loop is implemented here.
"""
from __future__ import annotations

import atexit
import asyncio
import ctypes
import json
import os
from pathlib import Path
import sys
import threading
from typing import Any

_LOCK = threading.RLock()
_instance: DeviceProfile | None = None
_WAKE_CB = ctypes.CFUNCTYPE(None)


class DeviceProfileError(RuntimeError):
    pass


def enabled() -> bool:
    return os.environ.get("JARVIS_DEVICE_PROFILE", "0").strip().lower() in {"1", "true", "on", "yes"}


def _library_path() -> Path:
    explicit = os.environ.get("JARVIS_DEVICE_PROFILE_LIB")
    if explicit:
        p = Path(explicit).expanduser()
        if not p.is_absolute():
            raise DeviceProfileError("JARVIS_DEVICE_PROFILE_LIB must be an absolute path")
        return p
    name = {"win32": "jarvis_device_profile.dll", "darwin": "libjarvis_device_profile.dylib"}.get(
        sys.platform, "libjarvis_device_profile.so"
    )
    base = Path(__file__).resolve().parent.parent / "native" / "device_profile"
    packaged = base / "bin" / name
    return packaged if packaged.is_file() else base / "target" / "release" / name


class DeviceProfile:
    def __init__(self, state: Path, library: Path | None = None, listen: bool = True):
        self._lock = threading.RLock()
        self._handle = None
        self._loop = None
        self._reader_fd = -1
        self._wake_callback = None
        self._pending = False
        self._rerun = False
        p = library if library is not None else _library_path()
        try:
            if not p.is_absolute() or not p.is_file():
                raise DeviceProfileError("Native library not built; run cargo build --release")
            self._lib = ctypes.CDLL(str(p))
            lib = self._lib
            lib.jarvis_dp_abi_version.argtypes = []
            lib.jarvis_dp_abi_version.restype = ctypes.c_uint32
            if lib.jarvis_dp_abi_version() != 1:
                raise DeviceProfileError("Native ABI mismatch")
            lib.jarvis_dp_open.argtypes = [ctypes.c_char_p, ctypes.c_uint8]
            lib.jarvis_dp_open.restype = ctypes.c_void_p
            lib.jarvis_dp_query.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
            lib.jarvis_dp_query.restype = ctypes.c_void_p
            lib.jarvis_dp_string_free.argtypes = [ctypes.c_void_p]
            lib.jarvis_dp_string_free.restype = None
            # Optional on ABI-1 test doubles / early native builds.
            if hasattr(lib, "jarvis_dp_set_wake"):
                lib.jarvis_dp_set_wake.argtypes = [ctypes.c_void_p, _WAKE_CB]
                lib.jarvis_dp_set_wake.restype = ctypes.c_uint8
            lib.jarvis_dp_event_fd.argtypes = [ctypes.c_void_p]
            lib.jarvis_dp_event_fd.restype = ctypes.c_int64
            lib.jarvis_dp_close.argtypes = [ctypes.c_void_p]
            lib.jarvis_dp_close.restype = None
            if not state.is_absolute():
                raise DeviceProfileError("State path must be absolute")
            # Do not allow a portable source tree to accidentally carry the local profile.
            project = Path(__file__).resolve().parent.parent
            state = state.resolve()
            if state == project or project in state.parents:
                raise DeviceProfileError("Device profile state must be outside portable project")
            self._handle = lib.jarvis_dp_open(str(state).encode("utf-8"), int(listen))
            if not self._handle:
                raise DeviceProfileError("Native initialization failed")
        except (OSError, AttributeError, UnicodeError) as exc:
            raise DeviceProfileError(f"Native library unavailable: {type(exc).__name__}") from exc

    def query(self, operation: str, argument: str = "") -> dict[str, Any]:
        if "\0" in operation or "\0" in argument:
            raise DeviceProfileError("NUL in argument")
        with self._lock:
            if not self._handle:
                raise DeviceProfileError("Device profile is closed")
            raw = self._lib.jarvis_dp_query(self._handle, operation.encode("utf-8"), argument.encode("utf-8"))
            if not raw:
                raise DeviceProfileError("Native query failed")
            try:
                response = json.loads(ctypes.string_at(raw).decode("utf-8"))
            finally:
                self._lib.jarvis_dp_string_free(raw)
            if not isinstance(response, dict) or not response.get("ok"):
                raise DeviceProfileError(str(response.get("error", "Native error")) if isinstance(response, dict) else "Invalid native response")
            result = response.get("result")
            if not isinstance(result, dict):
                raise DeviceProfileError("Invalid native result")
            return result

    def folder(self, name: str) -> Path | None:
        result = self.query("folder", name).get("folder")
        if not isinstance(result, dict) or result.get("authoritative") is not True:
            return None
        value = result.get("path")
        if not isinstance(value, str) or not value:
            return None
        path = Path(value)
        return path if path.is_absolute() else None

    def event_fd(self) -> int:
        with self._lock:
            return int(self._lib.jarvis_dp_event_fd(self._handle)) if self._handle else -1

    def consume_events(self) -> dict[str, Any]:
        return self.query("events")

    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Use the already-running host loop; no periodic timer or worker service."""
        with self._lock:
            if not self._handle or self._loop is not None:
                return
            self._loop = loop
            fd = self.event_fd()
            if fd >= 0:
                try:
                    loop.add_reader(fd, self._schedule_drain)
                    self._reader_fd = fd
                except (NotImplementedError, RuntimeError):
                    pass  # relevant requests still reconcile
            elif hasattr(self._lib, "jarvis_dp_set_wake"):
                def wake():
                    # Invoked on an OS-managed callback thread. Do not take the
                    # native lock or call the Rust handle from this callback.
                    try:
                        loop.call_soon_threadsafe(self._schedule_drain)
                    except RuntimeError:
                        pass
                self._wake_callback = _WAKE_CB(wake)
                self._lib.jarvis_dp_set_wake(self._handle, self._wake_callback)

    def _schedule_drain(self) -> None:
        if not self._handle:
            return
        if self._pending:
            self._rerun = True
            return
        self._pending = True
        self._rerun = False
        # A ready netlink fd remains ready until drained. Temporarily detach it
        # to prevent spinning in the host event loop while the worker runs.
        if self._reader_fd >= 0 and self._loop is not None:
            self._loop.remove_reader(self._reader_fd)
        async def drain():
            try:
                await asyncio.to_thread(self.consume_events)
            except (DeviceProfileError, OSError):
                pass
            finally:
                self._pending = False
                if self._handle and self._loop is not None:
                    if self._reader_fd >= 0:
                        self._loop.add_reader(self._reader_fd, self._schedule_drain)
                    elif self._rerun:
                        self._schedule_drain()
        asyncio.create_task(drain())

    def close(self) -> None:
        with self._lock:
            if self._handle:
                if self._reader_fd >= 0 and self._loop is not None:
                    try:
                        self._loop.call_soon_threadsafe(self._loop.remove_reader, self._reader_fd)
                    except RuntimeError:
                        pass
                    self._reader_fd = -1
                self._lib.jarvis_dp_close(self._handle)
                self._handle = None
                self._wake_callback = None


def get() -> DeviceProfile:
    global _instance
    with _LOCK:
        if _instance is None:
            from core.store import app_dir
            _instance = DeviceProfile(app_dir().absolute())
        return _instance


def start() -> dict[str, Any] | None:
    return get().query("snapshot") if enabled() else None


def attach_loop(loop: asyncio.AbstractEventLoop) -> None:
    if enabled():
        get().attach_loop(loop)


def resolve_folder(name: str) -> Path | None:
    return get().folder(name)


def close() -> None:
    global _instance
    with _LOCK:
        if _instance is not None:
            _instance.close()
            _instance = None


atexit.register(close)
