"""Clean locally supplied CIC-IDS2017 CSVs into a canonical training CSV.

No downloads, model training, or application database access. Raw data are never
modified. Stream chunks; use a temporary SQLite hash index for cross-file dedup.
Usage: python -m backend.scripts.import_cicids [--input-dir datasets/raw]
"""
import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import unicodedata

import numpy as np
import pandas as pd

from backend.services.ml_pipeline import ATTACK_SEVERITY_MAP, FEATURE_COLS, LABEL_COL

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = ROOT / "datasets" / "raw"
DEFAULT_OUTPUT = ROOT / "datasets" / "processed" / "cicids2017_clean.csv"


def normalize_label(value: object) -> str | None:
    """Normalize known CIC-IDS2017 spelling, whitespace, and dash variants."""
    if value is None or pd.isna(value):
        return None
    name = unicodedata.normalize("NFKC", str(value)).casefold()
    key = re.sub(r"[^a-z0-9]", "", name)
    # Build the table from supported labels; never make an unknown label BENIGN.
    supported = {
        re.sub(r"[^a-z0-9]", "", label.casefold()): label
        for label in ATTACK_SEVERITY_MAP
    }
    return supported.get(key)


def _digest(row: tuple) -> bytes:
    # JSON numeric representation is deterministic across input CSV chunks.
    raw = json.dumps(row, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).digest()


def import_cicids(
    input_dir: Path = DEFAULT_INPUT,
    output: Path = DEFAULT_OUTPUT,
    *,
    force: bool = False,
    chunk_size: int = 25000,
) -> dict:
    """Import supported classes, removing invalid rows and exact duplicates.

    Returns class-count and rejection summaries. Does not touch the app DB,
    model artifacts, or raw files. Writes the output atomically on success.
    """
    input_dir = Path(input_dir).resolve()
    output = Path(output).resolve()
    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")
    if not input_dir.is_dir():
        raise FileNotFoundError(f"Raw CIC-IDS2017 directory missing: {input_dir}")
    files = sorted(input_dir.rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files in {input_dir}")
    if output == input_dir or input_dir in output.parents:
        raise ValueError("Output must be outside the raw input directory")
    if output.exists() and not force:
        raise FileExistsError(f"{output} exists; choose another --output or use --force")
    if output in files:
        raise ValueError("Refusing to overwrite an input CSV")

    before, after, excluded = Counter(), Counter(), Counter()
    invalid_rows = duplicate_rows = total_rows = 0
    output.parent.mkdir(parents=True, exist_ok=True)
    # Keep all temporary files separate from the app database.
    # Put the temporary export on the same volume as its final destination
    # so os.replace() remains atomic on Windows (C: temp vs D: project).
    with tempfile.TemporaryDirectory(prefix=".intrusence-import-", dir=output.parent) as scratch:
        seen = sqlite3.connect(str(Path(scratch) / "dedup.sqlite"))
        temp_output = Path(scratch) / "processed.csv"
        try:
            seen.execute("CREATE TABLE hashes (digest BLOB PRIMARY KEY)")
            with temp_output.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow([*FEATURE_COLS, LABEL_COL])
                for path in files:
                    for frame in pd.read_csv(
                        path, chunksize=chunk_size, low_memory=False,
                        encoding="utf-8", encoding_errors="replace",
                    ):
                        frame.columns = frame.columns.str.strip()
                        missing = set(FEATURE_COLS + [LABEL_COL]) - set(frame.columns)
                        if missing:
                            raise ValueError(f"{path.name}: missing columns: {sorted(missing)}")
                        total_rows += len(frame)
                        before.update(frame[LABEL_COL].fillna("<missing>").astype(str).str.strip().value_counts().to_dict())
                        canonical = frame[LABEL_COL].map(normalize_label)
                        bad_label = canonical.isna()
                        excluded.update(frame.loc[bad_label, LABEL_COL].fillna("<missing>").astype(str).str.strip().value_counts().to_dict())
                        selected = frame.loc[~bad_label, FEATURE_COLS].copy()
                        if selected.empty:
                            continue
                        for col in FEATURE_COLS:
                            selected[col] = pd.to_numeric(selected[col], errors="coerce")
                        selected.replace([np.inf, -np.inf], np.nan, inplace=True)
                        valid = selected.notna().all(axis=1)
                        invalid_rows += int((~valid).sum())
                        selected = selected.loc[valid]
                        labels = canonical.loc[selected.index]
                        # Canonical float values and class labels define exact equality.
                        for values, label in zip(selected.itertuples(index=False, name=None), labels):
                            row = tuple(float(v) for v in values) + (str(label),)
                            fingerprint = _digest(row)
                            inserted = seen.execute(
                                "INSERT OR IGNORE INTO hashes (digest) VALUES (?)",
                                (fingerprint,),
                            ).rowcount
                            if inserted:
                                writer.writerow(row)
                                after[label] += 1
                            else:
                                duplicate_rows += 1
            if not sum(after.values()):
                raise ValueError("No supported, valid, unique CIC-IDS2017 rows found")
            # Atomic replace after full validation; no truncated final CSV.
            os.replace(temp_output, output)
        finally:
            seen.close()

    return {
        "files": len(files),
        "input_rows": total_rows,
        "before": dict(sorted(before.items())),
        "after": dict(sorted(after.items())),
        "excluded_labels": dict(sorted(excluded.items())),
        "invalid_feature_rows": invalid_rows,
        "duplicates_removed": duplicate_rows,
        "output_rows": sum(after.values()),
        "output": str(output),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Clean local CIC-IDS2017 CSVs without modifying originals")
    parser.add_argument("--input-dir", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--chunk-size", type=int, default=25000)
    parser.add_argument("--force", action="store_true", help="Replace an existing processed output (never raw inputs)")
    args = parser.parse_args()
    summary = import_cicids(args.input_dir, args.output, force=args.force, chunk_size=args.chunk_size)
    print(json.dumps(summary, indent=2))
    print("Train with --csv", summary["output"], "--dataset-label cicids2017")


if __name__ == "__main__":
    main()
