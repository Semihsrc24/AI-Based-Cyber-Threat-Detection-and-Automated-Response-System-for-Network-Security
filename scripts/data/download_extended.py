"""Download and inventory additional labeled defensive research datasets."""

import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import quote
from zipfile import ZipFile, is_zipfile

from download_starter import CURL, RAW, ROOT, metadata

GROUPS = ("ton_iot", "hikari_2021", "dohbrw_2020", "edge_iiotset",
          "cic_iot2023", "cic_ddos2019_15c")


def hugging_face(repo, pattern, expected_count):
    base = "https://huggingface.co"
    revision = json.loads(metadata(f"{base}/api/datasets/{repo}"))["sha"]
    tree = json.loads(metadata(f"{base}/api/datasets/{repo}/tree/{revision}?recursive=true"))
    files = []
    for node in tree:
        path = node["path"]
        if re.fullmatch(pattern, path):
            url = f"{base}/datasets/{repo}/resolve/{revision}/{quote(path)}"
            files.append((Path(path).name, url, node["size"], node.get("lfs", {}).get("oid")))
    if len(files) != expected_count:
        raise ValueError(f"{repo}: expected {expected_count} matching files, found {len(files)}")
    return files


def fetch(url, partial):
    for attempt in range(3):
        result = subprocess.run([*CURL, "--continue-at", "-", "--output", str(partial), url])
        if result.returncode == 0:
            return
        if result.returncode not in {18, 28, 56} or attempt == 2:
            result.check_returncode()


def digest(path, algorithm="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def inspect_csv(path, targets):
    with path.open(encoding="latin1", newline="") as stream:
        reader = csv.reader(stream)
        header = [col.strip().lower() for col in next(reader)]
        columns = [target for target in targets if target in header]
        if (targets and not columns) or len(next(reader)) != len(header):
            raise ValueError(f"Unexpected CSV schema in {path.name}")
    return columns


def finalize(partial, destination, url, targets, size=None, sha256=None):
    path = destination if destination.exists() else partial
    actual_size = path.stat().st_size
    if size is not None and size != actual_size:
        raise ValueError(f"Size mismatch in {destination.name}")
    actual_sha = digest(path)
    if sha256 and actual_sha != sha256:
        raise ValueError(f"SHA-256 mismatch in {destination.name}")
    columns = inspect_csv(path, targets)
    if path == partial:
        partial.rename(destination)
    print(f"Verified {destination.parent.name}/{destination.name} ({actual_size:,} bytes)", flush=True)
    return dict(file=destination.name, bytes=actual_size, sha256=actual_sha, url=url,
                target_columns=columns)


def download_csv(folder, entry, targets):
    name, url, size, sha256 = entry
    destination = folder / name
    partial = destination.with_suffix(".csv.part")
    if not destination.exists() and (not partial.exists() or partial.stat().st_size != size):
        fetch(url, partial)
    return finalize(partial, destination, url, targets, size, sha256)


def extract_csvs(folder, archive, url, members, targets):
    records = []
    with ZipFile(archive) as zf:
        for item in zf.infolist():
            name = Path(item.filename).name
            if name.lower() not in members:
                continue
            destination = folder / name
            partial = destination.with_suffix(".csv.part")
            if not destination.exists():
                with zf.open(item) as source, partial.open("wb") as output:
                    shutil.copyfileobj(source, output, 1024 * 1024)
            records.append(finalize(partial, destination, url, targets, item.file_size))
            records[-1]["archive_member"] = item.filename
    if len(records) != len(members):
        raise ValueError(f"{folder.name}: expected {sorted(members)}, found {[x['file'] for x in records]}")
    return records


def download_zip(folder, url, members, targets, md5=None):
    archive = folder / "download.zip.part"
    if not is_zipfile(archive):
        fetch(url, archive)
    if md5 is not None and digest(archive, "md5") != md5:
        raise ValueError(f"Archive checksum mismatch in {folder.name}")
    records = extract_csvs(folder, archive, url, members, targets)
    archive.unlink()
    return records


def download_kaggle_file(folder, base, member, targets):
    name = Path(member).name
    url = f"{base}/{quote(member, safe='')}"
    destination = folder / name
    incoming = destination.with_suffix(".download.part")
    if destination.exists():
        return finalize(incoming, destination, url, targets)
    fetch(url, incoming)
    if is_zipfile(incoming):
        record, = extract_csvs(folder, incoming, url, {name.lower()}, targets)
        incoming.unlink()
        return record
    return finalize(incoming, destination, url, targets)


def run(group):
    if group not in GROUPS:
        raise ValueError(f"Unknown dataset: {group}")
    folder = RAW / group
    folder.mkdir(parents=True, exist_ok=True)
    manifest = ROOT / "docs/datasets" / f"{group}_files.json"
    if manifest.exists():
        previous = json.loads(manifest.read_text(encoding="utf-8"))
        if previous and all(Path(record["file"]).name == record["file"]
                            and (folder / record["file"]).is_file() for record in previous):
            for record in previous:
                path = folder / record["file"]
                if path.stat().st_size != record["bytes"] or digest(path) != record["sha256"]:
                    raise ValueError(f"File differs from the manifest: {path.name}")
            print(f"Verified {len(previous)} existing CSVs in {group}", flush=True)
            return
    if group == "hikari_2021":
        url = "https://zenodo.org/records/5199540/files/ALLFLOWMETER_HIKARI2021.csv.zip?download=1"
        records = download_zip(folder, url, {"allflowmeter_hikari2021.csv"},
                               ("label", "traffic_category"), "d7d9e277fe4a66cb00764d7f91a810dd")
    elif group == "dohbrw_2020":
        url = "https://www.kaggle.com/api/v1/datasets/download/peterfriedrich1/dns-test-traffic-dohbrw2020"
        members = {"benign-chrome.csv", "benign-firefox.csv", "mal-dns2tcp.csv",
                   "mal-dnscat2.csv", "mal-iodine.csv"}
        records = download_zip(folder, url, members, ())
        for record in records:
            record["capture_label"] = ("benign_browsing" if record["file"].startswith("benign-")
                                       else "doh_tunneling")
    elif group == "edge_iiotset":
        url = ("https://www.kaggle.com/api/v1/datasets/download/"
               "mohamedamineferrag/edgeiiotset-cyber-security-dataset-of-iot-iiot")
        directory = "Edge-IIoTset dataset/Selected dataset for ML and DL"
        targets = ("attack_label", "attack_type")
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(download_kaggle_file, folder, url, f"{directory}/{name}", targets)
                    for name in ("DNN-EdgeIIoT-dataset.csv", "ML-EdgeIIoT-dataset.csv")]
            records = [job.result() for job in as_completed(jobs)]
    else:
        if group == "ton_iot":
            files = hugging_face("SilverDragon9/UNSW_TON-IoT_Train_Test_OS_Datasets",
                                 r"(?i)train_test_[a-z0-9_]+\.csv", 12)
            files += hugging_face("codymlewis/TON_IoT_network", r"train_test_network\.csv", 1)
            targets = ("label", "type")
        elif group == "cic_iot2023":
            files = hugging_face("bencorn/CIC-IoT-2023", r"CSV/MERGED_CSV/Merged\d\d\.csv", 63)
            targets = ("label",)
        else:
            files = hugging_face("RonaldoMPF/CIC-DDoS2019-15C", r"(train|test)\.csv", 2)
            targets = ("label", "class")
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(download_csv, folder, entry, targets) for entry in files]
            records = [job.result() for job in as_completed(jobs)]
    manifest.write_text(json.dumps(sorted(records, key=lambda x: x["file"]), indent=2) + "\n",
                        encoding="utf-8")


if __name__ == "__main__":
    groups = sys.argv[1:] or GROUPS
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {pool.submit(run, group): group for group in groups}
        failed = False
        for job in as_completed(jobs):
            try:
                job.result()
            except Exception as error:
                print(f"{jobs[job]}: {error}", file=sys.stderr, flush=True)
                failed = True
    sys.exit(int(failed))
