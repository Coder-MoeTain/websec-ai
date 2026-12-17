import json
import zipfile
from pathlib import Path

archive = zipfile.ZipFile(r"E:\Projects\WebSec-AI\data\external\sard-cases\500477-v1.0.0.zip")
raw = archive.read("src/sample.php")
text = raw.decode("utf-8")
record = None
with Path(r"E:\Projects\WebSec-AI\data\raw_dataset.jsonl").open(encoding="utf-8") as handle:
    for line in handle:
        if "sard-500477-v1.0.0-sample" in line:
            record = json.loads(line)
            break
code = record["source_code"]
normalized = text.replace("\r\n", "\n")
lines = [
    f"zip_bytes={len(raw)} zip_chars={len(text)} record_chars={len(code)}",
    f"equal_normalized={normalized == code}",
    f"zip_nel={text.count(chr(0x85))} record_nel={code.count(chr(0x85))}",
    f"zip_formfeed={text.count(chr(12))} record_formfeed={code.count(chr(12))}",
]
Path(r"E:\Projects\WebSec-AI\reports\dataset\_cmp.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
