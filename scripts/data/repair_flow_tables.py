"""Repair CSE-CIC-IDS2018 and affected CICIoT2023 flow tables."""

import argparse
import csv
import gzip
import json
import re
from collections import Counter
from pathlib import Path

from profile_datasets import RAW, REPORT, ROOT, decode

OUTPUT = ROOT / "data/processed"
METRICS = ROOT / "reports/metrics/flow_table_repairs.json"
ABSENT = re.compile(rb"(?<=,)[+-]?(?:inf(?:inity)?|nan)(?=,)", re.IGNORECASE)
EXTRA_COLUMNS = ["Flow ID", "Src IP", "Src Port", "Dst IP"]


def has_nonfinite(source):
    with source.open("rb") as stream:
        tail = b""
        while block := stream.read(8 * 1024 * 1024):
            search = (tail + block).lower()
            if (b"inf," in search or b"infinity," in search or b"nan," in search) and ABSENT.search(search):
                return True
            tail = block[-16:]
    return False


def repair(record, catalog_columns):
    dataset = record["dataset"]
    filename = record["file"]
    source = RAW / dataset / filename
    folder = OUTPUT / dataset
    folder.mkdir(parents=True, exist_ok=True)
    destination = folder / f"{filename}.gz"
    temporary = destination.with_suffix(".part")
    columns = record["columns"]
    extra = 4 if dataset == "cse_cic_ids2018" and columns[:4] == EXTRA_COLUMNS else 0
    output_columns = columns[extra:]
    if columns[-1].casefold() != "label" or output_columns != catalog_columns:
        raise ValueError(f"Unexpected schema in {source.name}")
    rejected = Counter()
    written = 0
    masked = 0
    with source.open("rb") as stream, gzip.open(temporary, "wb", compresslevel=1) as output:
        header = next(stream)
        output.write(header.split(b",", extra)[-1])
        for raw in stream:
            line = raw.rstrip(b"\r\n")
            if b'"' in line:
                cells = next(csv.reader([decode(line)]))
                width = len(cells)
                target = cells[-1].strip().encode()
            else:
                width = line.count(b",") + 1 if line else 0
                target = line.rsplit(b",", 1)[-1].strip()
            if width != len(columns):
                rejected["wrong_column_count"] += 1
                continue
            if target.lower() == b"label":
                rejected["repeated_header"] += 1
                continue
            if target.lower() in {b"", b"nan", b"null", b"na", b"n/a", b"<na>"}:
                rejected["missing_primary_target"] += 1
                continue
            if dataset == "cic_iot2023" and not any(c.isalpha() for c in decode(target)):
                rejected["invalid_primary_target"] += 1
                continue

            line = line.split(b",", extra)[-1]
            lower = line.lower()
            if b"inf," in lower or b"infinity," in lower or b"nan," in lower:
                # Only bare numeric sentinels are masked. Leave quoted text as recorded.
                if b'"' not in line:
                    line, changed = ABSENT.subn(b"", line)
                    masked += changed
            output.write(line + b"\n")
            written += 1
    if dict(rejected) != record["rejected_records"] or written != record["valid_records"]:
        raise ValueError(f"Repair counts differ from the profile for {source.name}")
    temporary.replace(destination)
    return {
        "source": source.relative_to(ROOT).as_posix(),
        "output": destination.relative_to(ROOT).as_posix(),
        "output_rows": written,
        "rejected_rows": dict(rejected),
        "nonfinite_cells_set_missing": masked,
        "removed_columns": columns[:extra],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default=REPORT, type=Path)
    parser.add_argument("--dataset", choices=("cse_cic_ids2018", "cic_iot2023"))
    args = parser.parse_args()
    records = json.loads(args.profile.read_text(encoding="utf-8"))
    selected = {"cse_cic_ids2018", "cic_iot2023"} if args.dataset is None else {args.dataset}
    cse = [row for row in records if row["dataset"] == "cse_cic_ids2018" and row["dataset"] in selected]
    iot = [row for row in records if row["dataset"] == "cic_iot2023" and row["dataset"] in selected
           and (row["rejected_records"] or has_nonfinite(RAW / row["dataset"] / row["file"]))]
    common_cse = next((row["columns"] for row in cse if len(row["columns"]) == 80), None)
    results = []
    if args.dataset and METRICS.exists():
        results = [record for record in json.loads(METRICS.read_text(encoding="utf-8"))
                   if Path(record["source"]).parent.name not in selected]
    for record in cse + iot:
        columns = common_cse if record["dataset"] == "cse_cic_ids2018" else record["columns"]
        results.append(repair(record, columns))
        print(f"Repaired {record['dataset']}/{record['file']}", flush=True)
    METRICS.parent.mkdir(parents=True, exist_ok=True)
    METRICS.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
