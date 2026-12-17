#!/usr/bin/env python3
"""Windows-safe multi-GPU launcher (avoids torchrun StaticTCPRendezvous/libuv).

Spawns N worker processes with RANK/LOCAL_RANK/WORLD_SIZE/MASTER_* so Hugging Face
Trainer can init DDP via the env:// rendezvous (defaults use_libuv=0 on Windows).
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def _free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def main() -> int:
    parser = argparse.ArgumentParser(description="Windows-safe DDP process launcher")
    parser.add_argument("--nproc-per-node", "--nproc_per_node", type=int, default=1)
    parser.add_argument("--master-addr", default="127.0.0.1")
    parser.add_argument("--master-port", type=int, default=0)
    parser.add_argument("script", help="Training script path")
    parser.add_argument("script_args", nargs=argparse.REMAINDER, help="Args after script")
    args = parser.parse_args()

    script = Path(args.script)
    if not script.is_file():
        print(f"Script not found: {script}", file=sys.stderr)
        return 2

    nproc = max(1, int(args.nproc_per_node))
    master_port = int(args.master_port) if args.master_port else _free_port()
    script_args = list(args.script_args)
    if script_args and script_args[0] == "--":
        script_args = script_args[1:]

    # Force non-libuv TCPStore for any code path that still checks the env var.
    os.environ["USE_LIBUV"] = "0"
    base_env = os.environ.copy()
    base_env["USE_LIBUV"] = "0"
    base_env["MASTER_ADDR"] = args.master_addr
    base_env["MASTER_PORT"] = str(master_port)
    base_env["WORLD_SIZE"] = str(nproc)
    base_env.setdefault("OMP_NUM_THREADS", "1")

    print(
        f"[ddp_launch] nproc={nproc} master={args.master_addr}:{master_port} script={script}",
        flush=True,
    )

    children: list[subprocess.Popen[str]] = []
    try:
        for rank in range(nproc):
            env = base_env.copy()
            env["RANK"] = str(rank)
            env["LOCAL_RANK"] = str(rank)
            env["LOCAL_WORLD_SIZE"] = str(nproc)
            cmd = [sys.executable, str(script), *script_args]
            proc = subprocess.Popen(cmd, env=env)
            children.append(proc)
            print(f"[ddp_launch] spawned rank={rank} pid={proc.pid}", flush=True)

        exit_codes = [proc.wait() for proc in children]
        failed = [code for code in exit_codes if code not in (0, None)]
        if failed:
            print(f"[ddp_launch] workers finished with codes={exit_codes}", flush=True)
            return int(failed[0] or 1)
        print(f"[ddp_launch] all workers ok codes={exit_codes}", flush=True)
        return 0
    except KeyboardInterrupt:
        for proc in children:
            if proc.poll() is None:
                proc.send_signal(signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGTERM)
        time.sleep(2)
        for proc in children:
            if proc.poll() is None:
                proc.kill()
        return 130
    finally:
        for proc in children:
            if proc.poll() is None:
                proc.terminate()


if __name__ == "__main__":
    raise SystemExit(main())
