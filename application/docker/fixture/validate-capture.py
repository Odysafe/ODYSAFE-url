import asyncio
import json
import tempfile
from pathlib import Path
from app.capture import capture
from app.config import load_profiles, select_profile

_, profile = select_profile(load_profiles(), "desktop")
profile = dict(profile, headless=True, timeout_ms=9000,
               _allowed_origins=["http://fixture-server:8000"])
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    result = asyncio.run(capture("http://fixture-server:8000/stage9.html", root, profile))
    if result["status"] != "completed" or result["errors"]:
        raise RuntimeError(result)
    for name in ("dom.html", "screenshot.png", "cookies.json", "network.har"):
        if not (root / name).stat().st_size:
            raise RuntimeError(f"Empty capture artifact: {name}")
    if not json.loads((root / "network.har").read_text())["log"]["entries"]:
        raise RuntimeError("Empty HAR")
print("Capture validation passed")
