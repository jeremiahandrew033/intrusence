"""Verify a trusted training manifest before deserializing joblib bytes."""
import hashlib
from io import BytesIO
import json
from pathlib import Path

import joblib


def write_manifest(directory: Path) -> None:
    hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
              for path in sorted(directory.glob("*.joblib"))}
    temporary = directory / "MANIFEST.json.tmp"
    temporary.write_text(json.dumps(hashes, indent=2), encoding="utf-8")
    temporary.replace(directory / "MANIFEST.json")


def load_verified(*paths: Path) -> tuple:
    manifest = paths[0].parent / "MANIFEST.json"
    if not manifest.is_file():
        raise ValueError("Missing models/MANIFEST.json. Restore a trusted bundle or retrain the models.")
    hashes = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(hashes, dict):
        raise ValueError("Invalid MANIFEST.json")
    buffers = []
    for path in paths:
        data = path.read_bytes()
        if path.parent != manifest.parent or hashes.get(path.name) != hashlib.sha256(data).hexdigest():
            raise ValueError(f"SHA-256 mismatch or missing manifest entry for {path.name}")
        buffers.append(BytesIO(data))
    # Deserialize exactly the checked bytes, only after the whole set passes.
    return tuple(joblib.load(buffer) for buffer in buffers)
