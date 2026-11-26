"""Download labeled network flow tables and structured system log samples."""

import csv
import hashlib
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data/raw"
AWS = "https://cse-cic-ids2018.s3.amazonaws.com/"
CURL = ["curl", "--fail", "--silent", "--show-error", "--location",
        "--retry", "3", "--connect-timeout", "20", "--speed-limit", "1024",
        "--speed-time", "90", "--proto", "=https"]


def metadata(url):
    return subprocess.check_output([*CURL, "--max-time", "90", url])


def aws_files():
    prefix = "Processed Traffic Data for ML Algorithms/"
    listing = ET.fromstring(metadata(AWS + "?list-type=2&prefix=" + quote(prefix)))
    entries = []
    for item in listing.findall("{*}Contents"):
        key = item.findtext("{*}Key")
        if key.startswith(prefix) and key.endswith(".csv"):
            entries.append((key.split("/")[-1], AWS + quote(key),
                            int(item.findtext("{*}Size")), None))
    if len(entries) != 10:
        raise ValueError("Expected ten daily flow tables")
    return entries


def mirror_files(repo, count):
    base = "https://huggingface.co"
    info = json.loads(metadata(f"{base}/api/datasets/{repo}"))
    revision = info["sha"]
    tree = json.loads(metadata(f"{base}/api/datasets/{repo}/tree/{revision}?recursive=true"))
    entries = []
    for item in tree:
        path = item["path"]
        name = path.split("/")[-1]
        if not name.lower().endswith(".csv"):
            continue
        if count == 2 and name not in {"train.csv", "test.csv"}:
            continue
        entries.append((name, f"{base}/datasets/{repo}/resolve/{revision}/{quote(path)}",
                        item["size"], item.get("lfs", {}).get("oid")))
    if len(entries) != count:
        raise ValueError(f"Expected {count} tables in {repo}, found {[x[0] for x in entries]}")
    return entries


def log_files():
    entries = []
    for name in ("OpenSSH", "Linux", "Windows"):
        listing = json.loads(metadata(f"https://api.github.com/repos/logpai/loghub/contents/{name}"))
        item = next(x for x in listing if x["name"].endswith("2k.log_structured.csv"))
        entries.append((item["name"], item["download_url"], item["size"], None))
    return entries


def ctu_files():
    entries = []
    for capture in range(42, 55):
        base = (f"https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-{capture}"
                "/detailed-bidirectional-flow-labels/")
        names = re.findall(r'href="([a-zA-Z0-9_.-]+\.binetflow)"', metadata(base).decode())
        if len(names) != 1:
            raise ValueError(f"Expected one labeled flow table in capture {capture}")
        entries.append((f"scenario_{capture - 41:02d}.csv", base + names[0], None, None))
    return entries


def iot_files():
    info = json.loads(metadata("https://archive.ics.uci.edu/api/dataset?id=942"))
    return [("rt_iot2022.csv", info["data"]["data_url"], None, None)]


def download(group, entry):
    name, url, size, expected_hash = entry
    if Path(name).name != name or not re.fullmatch(r"[\w .()_-]+\.csv", name, re.I):
        raise ValueError(f"Invalid filename: {name}")
    dest = RAW / group / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(".csv.part")
    source = dest if dest.is_file() else part
    if source == part and (not part.exists() or part.stat().st_size != size):
        subprocess.run([*CURL, "--continue-at", "-", "--output", str(part), url], check=True)
    if size is not None and source.stat().st_size != size:
        raise ValueError(f"Size mismatch: {name}")
    size = source.stat().st_size
    with source.open(encoding="latin1", newline="") as stream:
        rows = csv.reader(stream)
        header = [s.strip().lower() for s in next(rows)]
        sample = next(rows)
    required = {"loghub": "eventid", "rt_iot2022": "attack_type"}.get(group, "label")
    if required not in header or len(sample) != len(header):
        raise ValueError(f"Unexpected CSV structure: {name}")
    with source.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if expected_hash and digest != expected_hash:
        raise ValueError(f"SHA-256 mismatch: {name}")
    if source == part:
        part.rename(dest)
    print(f"Verified {group}/{name} ({size:,} bytes)", flush=True)
    return dict(dataset=group, file=name, bytes=size, sha256=digest, url=url)


def run(group):
    sources = {
        "cse_cic_ids2018": aws_files,
        "cic_ids2017": lambda: mirror_files("c01dsnap/CIC-IDS2017", 8),
        "unsw_nb15": lambda: mirror_files("Mireu-Lab/UNSW-NB15", 2),
        "loghub": log_files,
        "ctu_13": ctu_files,
        "rt_iot2022": iot_files,
    }
    entries = sources[group]()
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(download, group, entry) for entry in entries]
        records = [job.result() for job in as_completed(jobs)]
    manifest = ROOT / "docs/datasets" / (group + "_files.json")
    manifest.write_text(json.dumps(sorted(records, key=lambda x: x["file"]), indent=2)
                        + "\n", encoding="utf-8")


if __name__ == "__main__":
    groups = sys.argv[1:] or ["cic_ids2017", "unsw_nb15", "loghub", "cse_cic_ids2018",
                              "ctu_13", "rt_iot2022"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {pool.submit(run, group): group for group in groups}
        failed = False
        for job in as_completed(jobs):
            try:
                job.result()
            except Exception as exc:
                print(f"{jobs[job]}: {exc}", file=sys.stderr, flush=True)
                failed = True
    sys.exit(int(failed))
