"""Trace native exceptions from a fresh offline model-diagnostic subprocess on Windows."""

from __future__ import annotations

import argparse
import ctypes as C
import json
import platform
import subprocess
import sys
import time
from ctypes import wintypes as W
from pathlib import Path

from scripts.diagnose_model_runtime import MODULE, PROFILES, ROOT, WINDOWS_AV, child_environment, observations
from scripts.windows_model_stack import snapshot

DEBUG_PROCESS = 0x00000001
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
STATUS_BREAKPOINT = 0x80000003
EXCEPTION, CREATE_PROCESS, EXIT_PROCESS, LOAD_DLL = 1, 3, 5, 6


class ExceptionRecord(C.Structure):
    _fields_ = [
        ("code", W.DWORD), ("flags", W.DWORD), ("nested", C.c_void_p),
        ("address", C.c_void_p), ("parameter_count", W.DWORD),
        ("parameters", C.c_size_t * 15),
    ]


class ExceptionInfo(C.Structure):
    _fields_ = [("record", ExceptionRecord), ("first_chance", W.DWORD)]


class CreateInfoPrefix(C.Structure):
    # Only the first two fields are needed; ExceptionInfo determines union size.
    _fields_ = [("image_file", W.HANDLE), ("process", W.HANDLE)]


class DebugInfo(C.Union):
    _fields_ = [
        ("exception", ExceptionInfo), ("create", CreateInfoPrefix),
        ("exit_code", W.DWORD), ("dll_file", W.HANDLE),
    ]


class DebugEvent(C.Structure):
    _fields_ = [("kind", W.DWORD), ("pid", W.DWORD), ("tid", W.DWORD), ("info", DebugInfo)]


class MemoryInfo(C.Structure):
    _fields_ = [
        ("base", C.c_void_p), ("allocation_base", C.c_void_p),
        ("allocation_protect", W.DWORD), ("partition", W.WORD),
        ("region_size", C.c_size_t), ("state", W.DWORD), ("protect", W.DWORD), ("type", W.DWORD),
    ]


def trace(device: str, profile: str, output: Path, repeats: int, timeout: int,
          stack_at: frozenset[int] = frozenset(), symbols: Path | None = None) -> int:
    if sys.platform != "win32" or C.sizeof(C.c_void_p) != 8:
        raise RuntimeError("The exception tracer requires 64-bit Windows Python")
    if C.sizeof(DebugEvent) != 176 or C.sizeof(MemoryInfo) != 48:
        raise RuntimeError("Unexpected Win32 debugger structure layout")

    win = C.WinDLL("kernel32", use_last_error=True)
    win.WaitForDebugEvent.argtypes = [C.POINTER(DebugEvent), W.DWORD]
    win.ContinueDebugEvent.argtypes = [W.DWORD, W.DWORD, W.DWORD]
    win.CloseHandle.argtypes = [W.HANDLE]
    win.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
    win.VirtualQueryEx.argtypes = [W.HANDLE, C.c_void_p, C.POINTER(MemoryInfo), C.c_size_t]
    win.VirtualQueryEx.restype = C.c_size_t
    win.K32GetMappedFileNameW.argtypes = [W.HANDLE, C.c_void_p, W.LPWSTR, W.DWORD]
    win.K32GetMappedFileNameW.restype = W.DWORD

    def location(process: int, address: int) -> dict:
        info = MemoryInfo()
        if not win.VirtualQueryEx(process, address, C.byref(info), C.sizeof(info)):
            return {"address": hex(address), "query_error": C.get_last_error()}
        name = C.create_unicode_buffer(32768)
        name_length = win.K32GetMappedFileNameW(process, address, name, len(name))
        return {
            "address": hex(address), "mapping": name.value if name_length else None,
            "allocation_offset": hex(address - info.allocation_base) if info.allocation_base else None,
            "state": hex(info.state), "protection": hex(info.protect), "type": hex(info.type),
        }

    output = output.resolve()
    local_symbols = symbols.resolve() if symbols else output
    path = str(local_symbols)
    if stack_at and (path.startswith("\\\\") or any(c in path for c in ";*")):
        raise ValueError("Stack symbol lookup requires a local directory")
    output.mkdir(parents=True, exist_ok=False)
    log_path = output / "process.log"
    command = [sys.executable, "-u", "-X", "faulthandler", "-m", MODULE,
               "--worker", device, "--repeats", str(repeats), "--output", str(output)]
    with log_path.open("wb") as process_log, (output / "native.jsonl").open("w", encoding="utf-8") as native:
        def emit(event: str, **fields: object) -> None:
            print(json.dumps({"event": event, **fields}), file=native, flush=True)

        child = subprocess.Popen(command, cwd=ROOT, env=child_environment(profile), stdout=process_log,
                                 stderr=subprocess.STDOUT, creationflags=DEBUG_PROCESS)
        emit("trace_start", pid=child.pid, device=device, profile=profile, repeats=repeats,
             stack_at=sorted(stack_at))
        # Also follow the Python process spawned by a Windows venv redirector.
        processes = {}
        initial_breakpoints = set()
        exits = {}
        av_events = {"first_chance_av": 0, "second_chance_av": 0}
        deadline = time.monotonic() + timeout
        try:
            while processes or child.poll() is None:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Native trace did not finish in {timeout} seconds")
                event = DebugEvent()
                if not win.WaitForDebugEvent(C.byref(event), 250):
                    error = C.get_last_error()
                    if error in (121, 258):
                        continue
                    raise C.WinError(error)
                kind, pid, tid = event.kind, event.pid, event.tid
                status = DBG_CONTINUE
                if kind == EXCEPTION:
                    status = DBG_EXCEPTION_NOT_HANDLED
                try:
                    if kind == CREATE_PROCESS:
                        processes[pid] = event.info.create.process
                        if event.info.create.image_file:
                            win.CloseHandle(event.info.create.image_file)
                        emit("process_start", pid=pid, tid=tid)
                    elif kind == LOAD_DLL and event.info.dll_file:
                        win.CloseHandle(event.info.dll_file)
                    elif kind == EXCEPTION:
                        exception = event.info.exception
                        record = exception.record
                        if record.code == STATUS_BREAKPOINT and exception.first_chance and pid not in initial_breakpoints:
                            initial_breakpoints.add(pid)
                            status = DBG_CONTINUE
                            emit("debugger_startup_breakpoint", pid=pid, tid=tid)
                        else:
                            fields = {}
                            if record.code == WINDOWS_AV:
                                key = "first_chance_av" if exception.first_chance else "second_chance_av"
                                av_events[key] += 1
                                fields["process_log_bytes"] = log_path.stat().st_size
                                if record.parameter_count >= 2:
                                    op, address = record.parameters[:2]
                                    fields["operation"] = {0: "read", 1: "write", 8: "execute"}.get(op, op)
                                    fields["operand"] = location(processes[pid], address)
                                if exception.first_chance and av_events[key] in stack_at and record.address:
                                    try:
                                        fields["stack"] = snapshot(
                                            processes[pid], tid, record.address, local_symbols, location,
                                        )
                                    except (OSError, RuntimeError) as error:
                                        fields["stack"] = {"error": str(error)}
                            emit("exception", pid=pid, tid=tid, code=f"0x{record.code:08X}",
                                 first_chance=bool(exception.first_chance),
                                 instruction=location(processes[pid], record.address or 0), **fields)
                    elif kind == EXIT_PROCESS:
                        processes.pop(pid)
                        exits[pid] = event.info.exit_code
                        emit("process_exit", pid=pid, exit_code=exits[pid])
                finally:
                    if not win.ContinueDebugEvent(pid, tid, status):
                        raise C.WinError(C.get_last_error())
        except BaseException:
            # Only terminate this invocation's debuggees; never attach to an existing process.
            for handle in processes.values():
                win.TerminateProcess(handle, 1)
            if child.poll() is None:
                child.kill()
            raise

        result = observations(log_path.read_text(encoding="utf-8", errors="replace"), child.returncode, False)
        emit("trace_end", **result, **av_events)
        if not exits or any(exits.values()) or result["exit_code"] != 0:
            return 1
        if not result["workload_completed"] or not result["atexit_seen"]:
            return 1
        return 2 if result["native_diagnostic"] or any(av_events.values()) else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", required=True, choices=("cpu", "cuda"))
    parser.add_argument("--profile", default="default", choices=PROFILES)
    parser.add_argument("--output", required=True, type=Path, help="new directory for trace and worker logs")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--stack-at", type=int, action="append", default=[],
                        help="capture a bounded x64 stack at this first-chance access violation ordinal")
    parser.add_argument("--symbols", type=Path, help="local directory for public PDBs; never a symbol-server path")
    args = parser.parse_args()
    if min(args.repeats, args.timeout) < 1:
        parser.error("--repeats and --timeout must be positive")
    if len(args.stack_at) > 4 or any(index < 1 for index in args.stack_at):
        parser.error("--stack-at accepts up to four positive ordinals")
    if args.stack_at and platform.machine().lower() not in {"amd64", "x86_64"}:
        parser.error("--stack-at requires x64")
    if args.symbols and (not args.stack_at or not args.symbols.is_dir()):
        parser.error("--symbols requires --stack-at and a local directory")
    return trace(args.device, args.profile, args.output, args.repeats, args.timeout,
                 frozenset(args.stack_at), args.symbols)


if __name__ == "__main__":
    raise SystemExit(main())
