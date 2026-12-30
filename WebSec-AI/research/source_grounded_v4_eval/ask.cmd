@echo off
rem Usage: ask.cmd v4   (or base, frozen, strategy_e)
cd /d D:\CKKO\WebSec-AI\WebSec-AI
set PYTHONPATH=
set PYTHONIOENCODING=utf-8
set PYTHONWARNINGS=ignore
set PYTHONDONTWRITEBYTECODE=1
set HF_HUB_OFFLINE=1
set HF_HUB_DISABLE_PROGRESS_BARS=1
set TRANSFORMERS_VERBOSITY=error
set OMP_NUM_THREADS=8
set MKL_NUM_THREADS=8
set CUDA_VISIBLE_DEVICES=GPU-bb4a7cc6-851c-4fb4-dfc8-37007ca13aa5
"C:\Users\Administrator\AppData\Local\Programs\Python\Python314\python.exe" research\source_grounded_v4_eval\ask.py %1