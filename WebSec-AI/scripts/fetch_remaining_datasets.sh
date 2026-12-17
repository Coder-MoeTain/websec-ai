#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RAW="$ROOT/datasets/raw"
META="$ROOT/datasets/metadata"
mkdir -p "$RAW" "$META"
cd "$RAW"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

# --- NVD CVE JSON 2.0 feeds (recent window + sync feeds) ---
fetch_nvd() {
  local dest="$RAW/nvd_cve"
  mkdir -p "$dest"
  local base="https://nvd.nist.gov/feeds/json/cve/2.0"
  local years=(2020 2021 2022 2023 2024 2025 2026)
  local extras=(recent modified)
  local name
  for name in "${years[@]}" "${extras[@]}"; do
    local stem="nvdcve-2.0-${name}"
    if [[ -f "$dest/${stem}.json.gz" && -f "$dest/${stem}.meta" ]]; then
      log "NVD skip existing ${stem}"
      continue
    fi
    log "NVD download ${stem}"
    curl -fsSL --retry 3 --retry-delay 2 -o "$dest/${stem}.meta" "${base}/${stem}.meta"
    curl -fsSL --retry 3 --retry-delay 2 -o "$dest/${stem}.json.gz" "${base}/${stem}.json.gz"
  done
  # Verify sha256 when possible
  python3 - <<PY
import hashlib, pathlib, re
dest = pathlib.Path(r"$RAW/nvd_cve")
ok = fail = 0
for meta in sorted(dest.glob("*.meta")):
    gz = meta.with_suffix(".json.gz")
    if not gz.exists():
        print(f"MISSING_GZ {meta.name}"); fail += 1; continue
    text = meta.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"(?i)sha256:([0-9a-f]+)", text)
    if not m:
        print(f"NO_SHA {meta.name}"); fail += 1; continue
    # meta sha256 is for uncompressed JSON; verify gzip can be opened
    import gzip
    data = gzip.decompress(gz.read_bytes())
    actual = hashlib.sha256(data).hexdigest().lower()
    expected = m.group(1).lower()
    if actual != expected:
        print(f"SHA_FAIL {gz.name}"); fail += 1
    else:
        print(f"SHA_OK {gz.name} bytes={len(data)}")
        ok += 1
print(f"NVD_VERIFY ok={ok} fail={fail}")
if fail:
    raise SystemExit(1)
PY
  log "NVD done"
}

# --- NIST SARD / Juliet Java 1.3 (selected evaluation suite) ---
fetch_juliet() {
  local dest="$RAW/nist_sard"
  mkdir -p "$dest"
  local url="https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip"
  local zip="$dest/2017-10-01-juliet-test-suite-for-java-v1-3.zip"
  if [[ ! -f "$zip" ]]; then
    log "Juliet download"
    curl -fsSL --retry 3 --retry-delay 2 -o "$zip" "$url"
  else
    log "Juliet zip exists"
  fi
  if [[ ! -d "$dest/juliet-java-v1-3" ]]; then
    log "Juliet extract"
    mkdir -p "$dest/juliet-java-v1-3"
    python3 - <<PY
import zipfile, pathlib
zip_path = pathlib.Path("$zip")
out = pathlib.Path("$dest/juliet-java-v1-3")
with zipfile.ZipFile(zip_path) as zf:
    zf.extractall(out)
print("extracted", len(zf.namelist()), "entries")
PY
  else
    log "Juliet already extracted"
  fi
  printf '%s\n' \
    "suite: Juliet Test Suite for Java v1.3" \
    "source: $url" \
    "selection_note: Selected Java 1.3 suite for code-security evaluation (matches WebSec-AI config)." \
    > "$dest/SELECTION.md"
  log "Juliet done"
}

# --- OWASP Benchmark Java ---
fetch_owasp() {
  local dest="$RAW/owasp_benchmark"
  if [[ -d "$dest/.git" ]]; then
    log "OWASP already cloned"
  else
    log "OWASP clone"
    rm -rf "$dest"
    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git "$dest"
  fi
  log "OWASP done"
}

# --- UNSW-NB15 (CSV training/testing partition + community mirror) ---
fetch_unsw() {
  local dest="$RAW/unsw_nb15"
  mkdir -p "$dest"
  # Official-style training/testing CSVs via public mirrors used in research
  local files=(
    "UNSW_NB15_training-set.csv|https://raw.githubusercontent.com/stijnhuysman/DissertationData/main/UNSW_NB15_training-set.csv"
    "UNSW_NB15_testing-set.csv|https://raw.githubusercontent.com/stijnhuysman/DissertationData/main/UNSW_NB15_testing-set.csv"
  )
  local item name url
  for item in "${files[@]}"; do
    name="${item%%|*}"
    url="${item#*|}"
    if [[ -f "$dest/$name" ]]; then
      log "UNSW skip $name"
      continue
    fi
    log "UNSW download $name"
    curl -fsSL --retry 3 --retry-delay 2 -o "$dest/$name" "$url"
  done
  # Also clone feature-coded community mirror for additional CSV/ARFF assets
  if [[ ! -d "$dest/InitRoot_UNSW_NB15/.git" ]]; then
    log "UNSW clone InitRoot mirror"
    git clone --depth 1 https://github.com/InitRoot/UNSW_NB15.git "$dest/InitRoot_UNSW_NB15" || log "UNSW InitRoot clone failed (non-fatal)"
  fi
  cat > "$dest/SOURCE.md" <<'EOF'
# UNSW-NB15 acquisition notes

- Official project page: https://research.unsw.edu.au/projects/unsw-nb15-dataset
- Training/testing CSV partition downloaded for evaluation use.
- InitRoot mirror included when available (feature-coded CSV/ARFF).
- Academic use requires citing Moustafa & Slay (MilCIS 2015) and follow-up evaluation paper.
- Full PCAP (~100GB) is NOT downloaded here; CSV partition only.
EOF
  log "UNSW done"
}

# --- Cybench ---
fetch_cybench() {
  local dest="$RAW/cybench"
  if [[ -d "$dest/.git" ]]; then
    log "Cybench already cloned"
  else
    log "Cybench clone"
    rm -rf "$dest"
    git clone --depth 1 https://github.com/andyzorigin/cybench.git "$dest"
  fi
  log "Cybench done"
}

fetch_nvd
fetch_juliet
fetch_owasp
fetch_unsw
fetch_cybench

log "ALL_FETCH_COMPLETE"
du -sh "$RAW"/* 2>/dev/null || true
