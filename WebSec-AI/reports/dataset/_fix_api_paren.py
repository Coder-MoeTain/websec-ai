from pathlib import Path

path = Path("src/web/api.py")
text = path.read_text(encoding="utf-8")
needle = None
for line in text.splitlines():
    if line.startswith("router = APIRouter"):
        needle = line
        break
if needle is None:
    raise SystemExit("missing")
replacement = 'API_PREFIX = "/api"\nrouter = APIRouter(prefix=API_PREFIX)'
text = text.replace(needle, replacement, 1)
path.write_text(text, encoding="utf-8")
print("replaced", repr(needle))
