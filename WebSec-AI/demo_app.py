"""Demo app: mounts C8 hardening API + C15 model adapter + static panel.
Does NOT touch the main console (src/web/app.py). Lab/local demo only."""
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from src.web.hardening_api import include_hardening_routes
from research.model_provider_adapter_v1 import ChatCompletionAdapter
from research.model_provider_adapter_v1.server import include_model_provider_routes

app = FastAPI(title="WebSec-AI ARTEX-integration demo")
include_hardening_routes(app)
# Demo stub generate() -- a real deployment injects the frozen Qwen here.
include_model_provider_routes(app, ChatCompletionAdapter(generate=lambda p, **o: "[demo-model] ack: " + p[-60:]))
app.mount("/static", StaticFiles(directory="src/web/static"), name="static")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8766, log_level="warning")
