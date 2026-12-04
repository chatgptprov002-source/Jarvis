"""Bridge tests. They do not certify the uncompiled Rust code."""
import ctypes
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from core import device_profile as dp
from core.awareness import _known_folders as kf
from actions import file_controller as fc


def test_disabled_keeps_legacy_mode(monkeypatch, tmp_path):
    monkeypatch.delenv("JARVIS_DEVICE_PROFILE", raising=False)
    monkeypatch.setattr(kf, "_shget", lambda _: str(tmp_path))
    assert kf.folder("downloads") == tmp_path


def test_native_path_not_guessed(monkeypatch, tmp_path):
    monkeypatch.setenv("JARVIS_DEVICE_PROFILE", "1")
    relocated = tmp_path / "redirected" / "загрузки"
    monkeypatch.setattr(dp, "resolve_folder", lambda name: relocated if name == "downloads" else None)
    assert fc._resolve_path("downloads/hello.txt") == relocated / "hello.txt"
    with pytest.raises(FileNotFoundError):
        fc._resolve_path("desktop")
    assert fc._safe_roots() == [relocated]


def test_native_failure_is_unknown(monkeypatch):
    monkeypatch.setenv("JARVIS_DEVICE_PROFILE", "1")
    def bad(_):
        raise dp.DeviceProfileError("native failed")
    monkeypatch.setattr(dp, "resolve_folder", bad)
    assert kf.folder("documents") is None
    assert fc._safe_roots() == []


def test_missing_binary_is_not_a_guessed_path(tmp_path):
    with pytest.raises(dp.DeviceProfileError):
        dp.DeviceProfile(tmp_path, tmp_path / "does-not-exist.so")


def test_home_does_not_expand_mutation_scope(monkeypatch):
    monkeypatch.setenv("JARVIS_DEVICE_PROFILE", "1")
    monkeypatch.setattr(dp, "resolve_folder", lambda _: Path.home())
    assert fc._safe_roots() == []


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("cc"), reason="Linux C ABI test double")
def test_real_ctypes_call_and_memory_lifecycle(tmp_path):
    # This is a native C test double implementing the public ABI, not the Rust module.
    source = tmp_path / "double.c"
    source.write_text(r'''
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
uint32_t jarvis_dp_abi_version(void) { return 1; }
void *jarvis_dp_open(const char *state, uint8_t listen) { return state ? malloc(1) : NULL; }
char *jarvis_dp_query(void *h, const char *op, const char *arg) {
    if (!h) return NULL;
    if (!strcmp(op, "folder") && !strcmp(arg, "downloads"))
        return strdup("{\"ok\":true,\"result\":{\"folder\":{\"path\":\"/custom/Downloads\",\"authoritative\":true}}}");
    if (!strcmp(op, "folder")) return strdup("{\"ok\":true,\"result\":{\"folder\":null}}");
    if (!strcmp(op, "events")) return strdup("{\"ok\":true,\"result\":{\"event\":false}}");
    return strdup("{\"ok\":false,\"error\":\"unsupported\"}");
}
int64_t jarvis_dp_event_fd(void *h) { return -1; }
void jarvis_dp_string_free(char *p) { free(p); }
void jarvis_dp_close(void *h) { free(h); }
''', encoding="utf-8")
    lib = tmp_path / "double.so"
    subprocess.run(["cc", "-shared", "-fPIC", str(source), "-o", str(lib)], check=True)
    d = dp.DeviceProfile(tmp_path, lib)
    try:
        for _ in range(100):
            assert d.folder("downloads") == Path("/custom/Downloads")
        assert d.folder("desktop") is None
        assert d.event_fd() == -1
        assert d.consume_events() == {"event": False}
        with pytest.raises(dp.DeviceProfileError, match="unsupported"):
            d.query("unknown")
    finally:
        d.close()
        d.close()
    with pytest.raises(dp.DeviceProfileError, match="closed"):
        d.query("folder", "downloads")
