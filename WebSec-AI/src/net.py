"""HTTP download helper. Dataset preparation does not import PyTorch."""

from __future__ import annotations

import urllib.error
import urllib.request
from pathlib import Path


USER_AGENT = "WebSec-AI-research/1.0 (dataset preparation; academic use)"


class DownloadError(RuntimeError):
    pass


def fetch_bytes(url: str, timeout: int = 60, max_bytes: int | None = None) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json, */*"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if max_bytes is None:
                return response.read()
            data = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise DownloadError(f"HTTP {exc.code} for {url}") from exc
    except urllib.error.URLError as exc:
        raise DownloadError(f"Could not fetch {url}: {exc.reason}") from exc
    if max_bytes is not None and len(data) > max_bytes:
        raise DownloadError(f"Response from {url} exceeds {max_bytes} bytes")
    return data


def download_file(url: str, destination: Path, timeout: int = 120, max_bytes: int | None = None) -> int:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".partial")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    written = 0
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, temporary.open("wb") as handle:
            while True:
                chunk = response.read(1024 * 256)
                if not chunk:
                    break
                written += len(chunk)
                if max_bytes is not None and written > max_bytes:
                    raise DownloadError(f"{url} exceeds the size limit of {max_bytes} bytes")
                handle.write(chunk)
    except DownloadError:
        temporary.unlink(missing_ok=True)
        raise
    except urllib.error.HTTPError as exc:
        temporary.unlink(missing_ok=True)
        raise DownloadError(f"HTTP {exc.code} for {url}") from exc
    except urllib.error.URLError as exc:
        temporary.unlink(missing_ok=True)
        raise DownloadError(f"Could not download {url}: {exc.reason}") from exc
    temporary.replace(destination)
    return written
