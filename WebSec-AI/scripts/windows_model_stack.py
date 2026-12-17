"""Read a bounded DbgHelp stack from the model tracer's suspended x64 worker."""

from __future__ import annotations

import ctypes as C
import struct
from collections.abc import Callable
from ctypes import wintypes as W
from pathlib import Path
from uuid import UUID

U64 = C.c_uint64


class Address64(C.Structure):
    _fields_ = [("offset", U64), ("segment", W.WORD), ("mode", C.c_int)]


class KdHelp64(C.Structure):
    _fields_ = [
        ("thread", U64), ("callback", W.DWORD * 4), ("dispatch_and_bounds", U64 * 6),
        ("build_and_table_size", W.DWORD * 2), ("table", U64),
        ("stub_offset_and_size", W.DWORD * 2), ("reserved", U64 * 2),
    ]


class StackFrame64(C.Structure):
    _fields_ = [
        ("pc", Address64), ("return_address", Address64), ("frame", Address64),
        ("stack", Address64), ("backing_store", Address64), ("function_table", C.c_void_p),
        ("params", U64 * 4), ("far", W.BOOL), ("virtual", W.BOOL),
        ("reserved", U64 * 3), ("kdhelp", KdHelp64),
    ]


class SymbolInfo(C.Structure):
    _fields_ = [
        ("struct_size", W.DWORD), ("type_index", W.DWORD), ("reserved", U64 * 2),
        ("index", W.DWORD), ("size", W.DWORD), ("base", U64), ("flags", W.DWORD),
        ("value", U64), ("address", U64), ("register", W.DWORD), ("scope", W.DWORD),
        ("tag", W.DWORD), ("name_length", W.DWORD), ("max_name_length", W.DWORD),
        ("name", C.c_char * 1),
    ]


class ModuleInfo64(C.Structure):
    _fields_ = [
        ("struct_size", W.DWORD), ("base", U64), ("image_size", W.DWORD),
        ("timestamp", W.DWORD), ("checksum", W.DWORD), ("symbol_count", W.DWORD),
        ("symbol_type", C.c_int), ("module_name", C.c_char * 32),
        ("image_name", C.c_char * 256), ("loaded_image", C.c_char * 256),
        ("loaded_pdb", C.c_char * 256), ("cv_sig", W.DWORD), ("cv_data", C.c_char * 780),
        ("pdb_signature", W.DWORD), ("pdb_guid", C.c_ubyte * 16),
        ("pdb_age", W.DWORD), ("pdb_unmatched", W.BOOL), ("dbg_unmatched", W.BOOL),
        ("lines", W.BOOL), ("globals", W.BOOL), ("types", W.BOOL),
        ("source_indexed", W.BOOL), ("publics", W.BOOL),
        ("machine_type", W.DWORD), ("reserved", W.DWORD),
    ]


def snapshot(process: int, tid: int, exception_pc: int, local_symbols: Path,
             locate: Callable[[int, int], dict]) -> dict:
    """Unwind at most 16 frames; only log code addresses and symbol metadata."""
    layout = (C.sizeof(StackFrame64), C.sizeof(SymbolInfo), C.sizeof(ModuleInfo64))
    if layout != (264, 88, 1680):
        raise RuntimeError(f"Unexpected DbgHelp structure layout: {layout}")
    win = C.WinDLL("kernel32", use_last_error=True)
    win.OpenThread.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    win.OpenThread.restype = W.HANDLE
    win.GetThreadContext.argtypes = [W.HANDLE, C.c_void_p]
    win.CloseHandle.argtypes = [W.HANDLE]
    dbg = C.WinDLL("dbghelp.dll", use_last_error=True, winmode=0x800)  # System32 only
    dbg.SymSetOptions.argtypes = [W.DWORD]
    dbg.SymInitializeW.argtypes = [W.HANDLE, W.LPCWSTR, W.BOOL]
    dbg.SymCleanup.argtypes = [W.HANDLE]
    dbg.SymFromAddr.argtypes = [W.HANDLE, U64, C.POINTER(U64), C.POINTER(SymbolInfo)]
    dbg.SymGetModuleInfo64.argtypes = [W.HANDLE, U64, C.POINTER(ModuleInfo64)]
    dbg.StackWalk64.argtypes = [
        W.DWORD, W.HANDLE, W.HANDLE, C.POINTER(StackFrame64), C.c_void_p,
        C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p,
    ]
    function_table = C.cast(dbg.SymFunctionTableAccess64, C.c_void_p)
    module_base = C.cast(dbg.SymGetModuleBase64, C.c_void_p)
    # Deferred/exact symbol loading; ignore inherited symbol paths, prompts and symsrv.
    dbg.SymSetOptions(0x00000004 | 0x00000200 | 0x00000400 | 0x00001000 | 0x00080000 | 0x02000000)
    thread = win.OpenThread(0x0008 | 0x0040, False, tid)  # GET_CONTEXT | QUERY_INFORMATION
    if not thread:
        raise C.WinError(C.get_last_error())
    try:
        # SDK AMD64 CONTEXT: flags at 48, RSP/RBP at 152/160, RIP at 248,
        # total size 1232, aligned on a 16-byte boundary.
        storage = C.create_string_buffer(1232 + 15)
        context = (C.addressof(storage) + 15) & ~15
        C.c_uint32.from_address(context + 48).value = 0x0010000B  # CONTEXT_FULL
        if not win.GetThreadContext(thread, context):
            raise C.WinError(C.get_last_error())
        rsp, rbp = struct.unpack("<QQ", C.string_at(context + 152, 16))
        rip = C.c_uint64.from_address(context + 248).value
        if rip != exception_pc:
            return {"error": "Context RIP differs from ExceptionAddress", "context_ip": hex(rip)}
        if not dbg.SymInitializeW(process, str(local_symbols), True):
            raise C.WinError(C.get_last_error())
        try:
            modules = {}

            def describe(pc: int, is_return: bool) -> dict:
                # When possible, classify a return PC on the caller's side of a symbol boundary.
                lookup = pc - 1 if is_return else pc
                info = locate(process, lookup)
                data = {"pc": hex(pc), "lookup": info}
                if not info.get("mapping"):
                    return data
                buf = C.create_string_buffer(C.sizeof(SymbolInfo) + 1024)
                sym = C.cast(buf, C.POINTER(SymbolInfo))
                sym.contents.struct_size = C.sizeof(SymbolInfo)
                sym.contents.max_name_length = 1024
                displacement = U64()
                if dbg.SymFromAddr(process, lookup, C.byref(displacement), sym):
                    name = C.string_at(C.addressof(buf) + SymbolInfo.name.offset, sym.contents.name_length)
                    data.update(symbol=name.decode(errors="replace"), displacement=hex(displacement.value),
                                symbol_flags=hex(sym.contents.flags))
                mapping = info["mapping"]
                if mapping not in modules:
                    module = ModuleInfo64()
                    module.struct_size = C.sizeof(ModuleInfo64)
                    if dbg.SymGetModuleInfo64(process, lookup, C.byref(module)):
                        modules[mapping] = {
                            "symbol_type": module.symbol_type, "pdb": module.loaded_pdb.decode(errors="replace"),
                            "pdb_guid": str(UUID(bytes_le=bytes(module.pdb_guid))),
                            "pdb_age": module.pdb_age, "pdb_unmatched": bool(module.pdb_unmatched),
                        }
                return data

            frame = StackFrame64()
            for value, address in [(rip, frame.pc), (rsp, frame.stack), (rbp, frame.frame)]:
                address.offset = value
                address.mode = 3  # AddrModeFlat
            frames = [describe(rip, False)]
            seen = {(rip, rsp)}
            stop = "limit"
            for attempt in range(16):
                if not dbg.StackWalk64(0x8664, process, thread, C.byref(frame), context, None,
                                       function_table, module_base, None):
                    stop = "StackWalk64 stopped"
                    break
                pc, sp = frame.pc.offset, frame.stack.offset
                if not pc or (pc, sp) in seen:
                    # The first call can report the already-recorded context frame.
                    if attempt == 0 and (pc, sp) == (rip, rsp):
                        continue
                    stop = "null or repeated frame"
                    break
                caller = describe(pc, True)
                if not caller["lookup"].get("mapping"):
                    stop = "caller has no mapped image"
                    break
                frames.append(caller)
                seen.add((pc, sp))
                if len(frames) == 16:
                    break
            return {"frames": frames, "modules": modules, "stop": stop}
        finally:
            dbg.SymCleanup(process)
    finally:
        win.CloseHandle(thread)
