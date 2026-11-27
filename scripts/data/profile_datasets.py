"""Profile the raw benchmark CSVs without loading entire collections into memory."""

import argparse
import csv
import json
import math
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data/raw"
REPORT = ROOT / "reports/metrics/dataset_profile.json"

TARGETS = {
    "cic_ddos2019_15c": ("label",),
    "cic_ids2017": ("label",),
    "cic_iot2023": ("label",),
    "cse_cic_ids2018": ("label",),
    "ctu_13": ("label",),
    "edge_iiotset": ("attack_label", "attack_type"),
    "hikari_2021": ("label", "traffic_category"),
    "loghub": ("eventid",),
    "rt_iot2022": ("attack_type",),
    "ton_iot": ("label", "type"),
    "unsw_nb15": ("label", "attack_cat"),
}
FAST_CSV = {"cic_ids2017", "cic_iot2023", "cse_cic_ids2018", "hikari_2021"}
MISSING = {"", "nan", "null", "na", "n/a", "<na>"}
INFINITE = {"inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}


def decode(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def csv_rows(path, headerless):
    with path.open(encoding="utf-8-sig", errors="surrogateescape", newline="") as stream:
        csv.field_size_limit(10_000_000)
        reader = csv.reader(stream)
        if not headerless:
            next(reader)
        yield from reader


def row_view(path, headerless, fast, sample_every, indices, width_expected):
    if fast:
        with path.open("rb") as stream:
            if not headerless:
                next(stream)
            for i, line in enumerate(stream, start=1):
                line = line.rstrip(b"\r\n")
                sampled = (i - 1) % sample_every == 0
                width = line.count(b",") + 1
                if b'"' in line:
                    cells = next(csv.reader([decode(line)]))
                    yield i, len(cells), [cells[j] for j in indices if j < len(cells)], cells if sampled else None
                elif line:
                    if width != width_expected:
                        yield i, width, [], None
                        continue
                    values = [decode(line.rsplit(b",", width - j)[1 if j else 0]) for j in indices]
                    yield i, width, values, decode(line).split(",") if sampled else None
                else:
                    yield i, 0, [], None
        return
    for i, cells in enumerate(csv_rows(path, headerless), start=1):
        yield i, len(cells), [cells[j] for j in indices if j < len(cells)], cells if (i - 1) % sample_every == 0 else None


def profile(path):
    dataset = path.parent.name
    is_dictionary = dataset == "unsw_nb15" and path.name in {
        "NUSW-NB15_features.csv", "UNSW-NB15_LIST_EVENTS.csv"
    }
    with path.open("rb") as stream:
        first = next(stream)
        headerless = dataset == "unsw_nb15" and re.fullmatch(r"UNSW-NB15_[1-4]\.csv", path.name)
        if headerless:
            dictionary = RAW / "unsw_nb15/NUSW-NB15_features.csv"
            columns = ["ct_dst_dport_ltm" if row[1].strip() == "ct_dst_" else row[1].strip()
                       for row in csv_rows(dictionary, False) if row and row[0].isdigit()]
        else:
            columns = [x.strip() for x in next(csv.reader([decode(first).lstrip("\ufeff")]))]
        lengths = [len(line) for _, line in zip(range(128), stream)]
    names = [x.strip().casefold() for x in columns]
    indices = [] if is_dictionary else [names.index(k) for k in TARGETS.get(dataset, ()) if k in names]
    width = len(columns)
    approximate_rows = path.stat().st_size * len(lengths) // max(sum(lengths), 1)
    sample_every = max(1, approximate_rows // 2500)
    samples = Counter()
    missing = Counter()
    infinite = Counter()
    numeric_ranges = {}
    label_counts = {names[j]: Counter() for j in indices}
    skipped = Counter()
    example_rows = {}
    sampled_rows = 0
    physical_rows = 0
    for number, row_width, targets, sample in row_view(path, headerless, dataset in FAST_CSV,
                                                       sample_every, indices, width):
        physical_rows = number
        values = [value.strip() for value in targets]
        if row_width != width:
            reason = "wrong_column_count"
        elif values and all(value.casefold() == names[j] for value, j in zip(values, indices)):
            reason = "repeated_header"
        elif values and values[0].casefold() in MISSING:
            reason = "missing_primary_target"
        elif dataset == "cic_iot2023" and not any(c.isalpha() for c in values[0]):
            reason = "invalid_primary_target"
        else:
            reason = None
        if reason:
            skipped[reason] += 1
            positions = example_rows.setdefault(reason, [])
            if len(positions) < 10:
                positions.append(number + (0 if headerless else 1))
            continue
        for value, j in zip(values, indices):
            label_counts[names[j]][value or "(blank)"] += 1
        if sample is None:
            continue
        sampled_rows += 1
        samples[tuple(sample)] += 1
        for j, field in enumerate(sample):
            token = field.strip().casefold()
            if token in MISSING:
                missing[j] += 1
            elif token in INFINITE:
                infinite[j] += 1
            elif j not in indices:
                try:
                    numeric = float(token)
                except ValueError:
                    continue
                if math.isfinite(numeric):
                    low, high = numeric_ranges.get(j, (numeric, numeric))
                    numeric_ranges[j] = min(low, numeric), max(high, numeric)
    return {
        "dataset": dataset,
        "file": path.name,
        "role": "reference" if is_dictionary else "log" if dataset == "loghub" else "data",
        "headerless": bool(headerless),
        "columns": columns,
        "duplicate_column_names": [key for key, count in Counter(names).items() if count > 1],
        "data_records": physical_rows,
        "valid_records": physical_rows - sum(skipped.values()),
        "rejected_records": dict(skipped),
        "example_record_numbers": example_rows,
        "targets": dict(label_counts),
        "sample": {
            "records": sampled_rows,
            "duplicate_rows": sampled_rows - len(samples),
            "missing_by_column": {f"{j + 1}:{columns[j]}": n for j, n in missing.items()},
            "infinite_by_column": {f"{j + 1}:{columns[j]}": n for j, n in infinite.items()},
            "numeric_ranges": {f"{j + 1}:{columns[j]}": value for j, value in numeric_ranges.items()},
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("datasets", nargs="*", help="Optional raw dataset folder names")
    parser.add_argument("--output", type=Path, default=REPORT)
    args = parser.parse_args()
    paths = sorted(path for path in RAW.glob("*/*.csv") if not args.datasets or path.parent.name in args.datasets)
    if not paths:
        parser.error("No matching CSV files")
    records = []
    for path in paths:
        result = profile(path)
        records.append(result)
        print(f"{path.parent.name}/{path.name}: {result['data_records']:,} records", flush=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(records, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
