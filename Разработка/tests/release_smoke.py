"""Launch the frozen GUI with an empty isolated LOCALAPPDATA; no card write."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _windows() -> dict[int, int]:
    user32 = ctypes.windll.user32
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    found = {}
    callback = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)

    def inspect(handle, _param):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(handle, ctypes.byref(owner))
        length = user32.GetWindowTextLengthW(handle)
        title = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(handle, title, len(title))
        if title.value == "Dtel · Выдача домофонных ключей":
            found[int(handle)] = owner.value
        return True

    user32.EnumWindows(callback(inspect), 0)
    return found


def run(executable: Path, expect_port: str | None = None) -> None:
    if sys.platform != "win32":
        raise RuntimeError("Windows only")
    if not executable.is_file():
        raise FileNotFoundError(executable)
    existing = set(_windows())
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        state = Path(folder) / "Local"
        state.mkdir()
        environment = os.environ.copy()
        environment["LOCALAPPDATA"] = str(state)
        windows = Path(environment.get("SystemRoot", r"C:\Windows"))
        environment["PATH"] = os.pathsep.join((str(windows / "System32"), str(windows)))
        process = subprocess.Popen([str(executable)], cwd=executable.parent, env=environment,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 15
            handle = None
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise AssertionError(f"GUI exited unexpectedly: {process.returncode}")
                handles = set(_windows()) - existing
                handle = next(iter(handles), None)
                files_ready = all((state / "CardIssuer" / name).is_file() for name in (
                    "config.json", "production.dpapi", "issuance.sqlite3", "recovery.sqlite3"))
                if handle and files_ready:
                    log = state / "CardIssuer" / "issuer.log"
                    if expect_port and (not log.is_file() or
                                        f"Proxmark3 · {expect_port}" not in log.read_text(encoding="utf-8")):
                        time.sleep(0.1)
                        continue
                    break
                time.sleep(0.1)
            else:
                files = list((state / "CardIssuer").glob("*"))
                raise AssertionError(f"GUI or first-run state was not created: {files}")
            assert b"sl1" not in (state / "CardIssuer" / "production.dpapi").read_bytes()
            print(f"Frozen GUI opened without Python environment; PID {process.pid}; first-run state created." +
                  (f" Connected on {expect_port}." if expect_port else ""))
        finally:
            for handle in set(_windows()) - existing:
                ctypes.windll.user32.PostMessageW(wintypes.HWND(handle), 0x0010, 0, 0)  # WM_CLOSE
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else None)
