# V12.3 Windows native model diagnostics — December 10, 2026

**Production acceptance: not passed.** Default CPU and CUDA inference completed on the tested Windows image, but each native trace captured 55 first-chance access violations. Do not enable production native Windows model scoring, on CPU or CUDA, on this image for V12.3. The serial profiles are diagnostic controls, not a supported workaround. Keep Windows native scoring unqualified pending a vendor-supported resolution or qualification of a supported image with clean, unsuppressed native diagnostics and representative workload evidence. This restriction does not imply a checkpoint defect or qualify any other host, OS, or deployment.

## Host and capture scope

- Windows 11 Pro x64 26H2, build `26300`, UBR `10248`; Intel Core i9-14900KF with 24 cores / 32 logical processors and 31.84 GiB usable RAM as reported by CIM. A hypervisor was present.
- Repository `.venv`: CPython `3.12.10` x64 (MSC `1943`), PyTorch `2.11.0+cu128`, Transformers `4.46.3`, Tokenizers `0.20.3`, Safetensors `0.4.5`, psutil `6.1.0`, pytest `8.3.4`. Default Torch used 24 intra-op and 24 inter-op threads, OpenMP `2019`, and MKL `2025.3`.
- NVIDIA GeForce RTX 5080, WDDM driver `610.88`, `16,303 MiB` device memory. `nvidia-smi` reported CUDA UMD `13.3`; the tested PyTorch CUDA build was `12.8` with cuDNN `91900`. The CUDA workers reported the actual GPU and completed device-synchronized work.
- Windows Security Center listed Windows Defender and Apex One Antivirus as registered products; registration is not a measurement of protection state. Local file-version queries identified `ntdll.dll` `10.0.26100.10248`, `kernel32.dll` `10.0.26100.10068`, `dbghelp.dll` `10.0.26100.9818`, Trend Micro User Mode Hooking `tmmon64.dll` `2.9.0.1289`, and Trend Micro Eyes `TmUmEvt64.dll` `8.55.0.1522`. The last two were also present in the sampled stacks.

From `16:13:07` to `16:16:14` local time (`UTC+06:30`), the existing standalone diagnostic and Win32 debugger helper launched eight sequential, fresh model workers; only one model worker ran at a time, with a 90-second limit per child. The debugger followed the virtual environment launcher into the Python worker; it acknowledged the startup breakpoint and passed every observed non-startup exception to Windows as not handled by the debugger. `faulthandler` stayed enabled and stdout/stderr were captured unfiltered. No debugger attached to an existing process, and no global debugger setting, endpoint-security configuration, or crash-dump policy changed. Only existing local symbols and the pinned model were used; no traffic or downloads were needed.

## Fresh results

Each of the six native traces ran two iterations of two single forwards and one two-item batch. Every trace reached completion and `atexit`; each launcher and worker exited `0x00000000`, with no timeout or second-chance access violation. The access-violation counts below are **first-chance debugger events**, each with a matching Python access-violation banner.

- CPU default: **55** (`23` during state-dict copy, `32` during first inference); tracer exit `2`.
- CUDA default: **55** (same `23` + `32`); tracer exit `2`. The CUDA worker also initializes the state dict on CPU before moving it to the GPU.
- CPU `omp1`: **32** during first inference only; tracer exit `2`. Child process sets `OMP_NUM_THREADS=1` and `MKL_NUM_THREADS=1`.
- CPU `tokenizers_serial`: **23** during state-dict copy only; tracer exit `2`. Child process sets `TOKENIZERS_PARALLELISM=false`.
- CPU `serial` and CUDA `serial`: **0** each; tracer exit `0` each. Both thread controls were set together, with diagnostics still enabled.

The two untraced default workers also completed three iterations each, exited 0, and logged **55** access-violation banners each; the standalone matrix exited `2`. Across all runs there were 36 single forwards and 18 two-item batch forwards. The standalone median two-item elapsed times were `123.694 ms` CPU and `12.230 ms` CUDA, with peak process working sets of `1,766,383,616` and `2,204,114,944` bytes respectively; CUDA's Torch allocator peaked at `528,870,912` bytes allocated. These are bounded observations on a shared host, not service performance or stability estimates.

## Native attribution and limits

All 165 traced access violations were first-chance `0xC0000005` reads on the Python worker's initial thread at `ntdll.dll+0x1ff2a`. Process-log byte offsets placed them between `load_start` and `load_end`, or between the first `infer_start` and `infer_end`. No access violations were observed during later iterations, release, or interpreter shutdown.

The tracer captured the first load exception (#1) and first inference exception (#24) on both default devices. Local matching `ntdll.pdb` and `kernel32.pdb` loaded as `SymPdb` (`PdbUnmatched=false`); the respective GUIDs were `803c635f-6be3-456c-1ff0-7a4d2e3df26e` and `0bf637b6-dece-1303-9ecf-6dbb56047e07`, both age 1. The four bounded stacks resolved the fault to `ntdll!RtlpUnwindPrologue+0x11a`. In the load samples the thread-start caller was `libiomp5md.dll`; in the inference samples it was `tokenizers.cp312-win_amd64.pyd`. In both phases, the frames included `kernel32!CreateThreadStub`, the two Trend Micro modules, and `RtlVirtualUnwind` on the way to the fault. The Trend Micro frames are identified by their mapped modules, not vendor symbols.

No Application log events `1000` or `1001` matched the run window. The readable WER ReportArchive and ReportQueue and the default per-user CrashDumps directory each showed zero entries modified during that window. This supports the observed normal exit; it does not negate the first-chance events. One host and a short workload cannot establish which component supplied the invalid unwind state, which handler let execution continue, or whether the behavior exists on another Windows image. No security bypass, component disablement, or exploit investigation was performed.

## Evidence and rerun

Local run root: `logs/v12.3-model-20261210-161307/`. The `native-{device}-{profile}/native.jsonl` files hold the debugger records; each adjoining `process.log` holds the worker evidence. The [machine-readable summary](../reports/v12_3/model_integrity.json) records their hashes. The local PDBs were reused from `logs/v12.2-ml-symbols-20261210-153025/`; no symbol server was contacted. The raw run and symbol directories are git-ignored.

From the repository root, run one fresh scenario at a time:

```powershell
$python = '.\.venv\Scripts\python.exe'
$run = "logs/v12.3-model-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$symbols = 'logs/v12.2-ml-symbols-20261210-153025'
foreach ($device in @('cpu', 'cuda')) {
    & $python -m scripts.trace_windows_model_exceptions --output "$run/native-$device-default" `
        --device $device --repeats 2 --timeout 90 --stack-at 1 --stack-at 24 --symbols $symbols
}
foreach ($profile in @('omp1', 'tokenizers_serial', 'serial')) {
    & $python -m scripts.trace_windows_model_exceptions --output "$run/native-cpu-$profile" `
        --device cpu --profile $profile --repeats 2 --timeout 90
}
& $python -m scripts.trace_windows_model_exceptions --output "$run/native-cuda-serial" `
    --device cuda --profile serial --repeats 2 --timeout 90
```

The tracer returns `2` for a completed run with native diagnostics, `0` for a completed run without them, and `1` for failed or incomplete child execution; tracer tooling errors also fail. An exit `2` is not a stability pass.
