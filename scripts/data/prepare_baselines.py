"""Prepare the CIC-IDS2017 captures and remove overlap from benchmark splits."""

import argparse
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd

from profile_datasets import RAW, ROOT

OUTPUT = ROOT / "data/processed"
METRICS = ROOT / "reports/metrics/baseline_preparation.json"
CIC_CLASSES = {
    "BENIGN", "DDoS", "PortScan", "Bot", "Infiltration", "FTP-Patator", "SSH-Patator",
    "DoS slowloris", "DoS Slowhttptest", "DoS Hulk", "DoS GoldenEye", "Heartbleed",
    "Web Attack - Brute Force", "Web Attack - XSS", "Web Attack - Sql Injection",
}


def save(frame, folder, name):
    folder.mkdir(parents=True, exist_ok=True)
    destination = folder / f"{name}.csv.gz"
    temporary = destination.with_suffix(".part")
    frame.to_csv(temporary, index=False, compression={"method": "gzip", "compresslevel": 1})
    temporary.replace(destination)
    return destination.relative_to(ROOT).as_posix()


def normalize(name):
    return re.sub(r"[^a-z0-9]+", "_", name.strip().casefold()).strip("_")


def cic_capture(path):
    df = pd.read_csv(path, low_memory=False, encoding="utf-8", encoding_errors="replace")
    df.columns = df.columns.str.strip()
    original = "Fwd Header Length"
    duplicate = f"{original}.1"
    if not df[original].equals(df[duplicate]):
        raise ValueError("The duplicate header columns differ and require review")
    df = df.drop(columns=duplicate)
    df.columns = [normalize(col) for col in df.columns]
    if df.columns.has_duplicates:
        raise ValueError("Normalized CIC-IDS2017 column names must be unique")
    source_target = df.pop("label").str.strip()
    target = source_target.str.replace(r"^Web Attack\s+[^a-zA-Z]+\s+", "Web Attack - ", regex=True)
    features = df.apply(pd.to_numeric, errors="coerce")
    infinite = np.isinf(features).any(axis=1)
    missing = features.isna().any(axis=1)
    valid = ~(infinite | missing) & target.isin(CIC_CLASSES)
    clean = features.loc[valid].assign(label=target[valid])
    feature_names = list(features.columns)
    conflicts = clean.groupby(feature_names, sort=False)["label"].transform("nunique").gt(1)
    unique = clean.loc[~conflicts].drop_duplicates()
    # The capture has no original flow IDs. Each distinct feature vector appears once.
    capture_name = normalize(path.name.removesuffix(".pcap_ISCX.csv"))
    if capture_name == "tuesday_workinghours":
        capture_name = "tuesday"
    destination = save(unique, OUTPUT / "cic_ids2017", f"{capture_name}_clean")
    return {
        "source": path.relative_to(ROOT).as_posix(),
        "output": destination,
        "input_rows": len(df),
        "removed_columns": [duplicate],
        "rows_with_infinity": int(infinite.sum()),
        "rows_with_missing_values": int(missing.sum()),
        "invalid_label_rows": int((~target.isin(CIC_CLASSES)).sum()),
        "web_labels_normalized": int(source_target.fillna("").ne(target.fillna("")).sum()),
        "conflicting_target_rows_removed": int(conflicts.sum()),
        "duplicate_rows_removed": int((~conflicts).sum()) - len(unique),
        "output_rows": len(unique),
        "class_counts": unique["label"].value_counts().to_dict(),
    }


def load_unsw(path):
    df = pd.read_csv(path, low_memory=False).drop(columns="id")
    for column in ("proto", "service", "state", "attack_cat"):
        df[column] = df[column].str.strip()
    if not df["label"].isin([0, 1]).all() or df["attack_cat"].isna().any():
        raise ValueError(f"Unexpected target values in {path.name}")
    if not df["attack_cat"].str.casefold().eq("normal").eq(df["label"].eq(0)).all():
        raise ValueError(f"The binary and category targets disagree in {path.name}")
    if df.isna().any().any() or not np.isfinite(df.select_dtypes("number")).all().all():
        raise ValueError(f"Missing or nonfinite values in {path.name}; inspect before training")
    return df


def unsw_partitions():
    folder = RAW / "unsw_nb15"
    # The source mirror reverses the publisher's partition filenames.
    source_train = folder / "test.csv"
    source_test = folder / "train.csv"
    train = load_unsw(source_train)
    test = load_unsw(source_test)
    if (len(train), len(test)) != (175341, 82332):
        raise ValueError("The UNSW mirror partition sizes do not match the documented release")
    return clean_partitions(train, test, source_train, source_test, "attack_cat", ["label", "attack_cat"])


def clean_partitions(train, test, source_train, source_test, category, targets):
    folder = OUTPUT / source_train.parent.name
    features = train.columns.drop(targets).tolist()
    if not train[features].dtypes.equals(test[features].dtypes):
        raise ValueError(f"Train and test feature dtypes differ in {source_train.parent.name}")
    train_hashes = pd.util.hash_pandas_object(train[features], index=False)
    test_hashes = pd.util.hash_pandas_object(test[features], index=False)
    # Check equality along with the hashes so a hash collision cannot discard data.
    candidates = train_hashes.isin(test_hashes)
    train_overlap = pd.Series(False, index=train.index)
    if candidates.any():
        holdout = test[features].drop_duplicates().set_index(features).index
        indexed = train.loc[candidates, features].set_index(features).index
        train_overlap.loc[candidates] = indexed.isin(holdout)
    train_without_overlap = train.loc[~train_overlap]
    conflicts = train_without_overlap.groupby(features, sort=False)[category].transform("nunique").gt(1)
    train_consistent = train_without_overlap.loc[~conflicts]
    final_train = train_consistent.drop_duplicates()
    final_test = test.drop_duplicates()
    test_conflicts = final_test.groupby(features, sort=False)[category].transform("nunique").gt(1)
    return {
        "train_source": source_train.relative_to(ROOT).as_posix(),
        "test_source": source_test.relative_to(ROOT).as_posix(),
        "train_input_rows": len(train),
        "test_input_rows": len(test),
        "train_test_overlap_rows_removed": int(train_overlap.sum()),
        "train_conflicting_target_rows_removed": int(conflicts.sum()),
        "train_duplicate_rows_removed": len(train_consistent) - len(final_train),
        "test_duplicate_rows_removed": len(test) - len(final_test),
        "test_rows_with_ambiguous_category": int(test_conflicts.sum()),
        "train_output": save(final_train, folder, "train_clean"),
        "test_output": save(final_test, folder, "test_clean"),
        "train_output_rows": len(final_train),
        "test_output_rows": len(final_test),
        "train_class_counts": final_train[category].value_counts().to_dict(),
        "test_class_counts": final_test[category].value_counts().to_dict(),
    }


def ddos_partitions():
    folder = RAW / "cic_ddos2019_15c"
    source_train, source_test = folder / "train.csv", folder / "test.csv"
    frames = []
    for source in (source_train, source_test):
        frame = pd.read_csv(source, low_memory=False)
        frame.columns = [normalize(column) for column in frame.columns]
        frame["label"] = frame["label"].str.strip()
        if frame.isna().any().any() or not np.isfinite(frame.select_dtypes("number")).all().all():
            raise ValueError(f"Missing or nonfinite values in {source}")
        frames.append(frame)
    return clean_partitions(*frames, source_train, source_test, "label", ["label"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", choices=("cic_ids2017", "unsw_nb15", "cic_ddos2019_15c"))
    args = parser.parse_args()
    report = json.loads(METRICS.read_text(encoding="utf-8")) if args.dataset and METRICS.exists() else {}
    if args.dataset in (None, "cic_ids2017"):
        captures = []
        for path in sorted((RAW / "cic_ids2017").glob("*.csv")):
            captures.append(cic_capture(path))
            print(f"Prepared CIC-IDS2017 capture {path.name}", flush=True)
        report["cic_ids2017"] = captures
    if args.dataset in (None, "unsw_nb15"):
        report["unsw_nb15"] = unsw_partitions()
    if args.dataset in (None, "cic_ddos2019_15c"):
        report["cic_ddos2019_15c"] = ddos_partitions()
    METRICS.parent.mkdir(parents=True, exist_ok=True)
    METRICS.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Preparation metrics saved to {METRICS}")
