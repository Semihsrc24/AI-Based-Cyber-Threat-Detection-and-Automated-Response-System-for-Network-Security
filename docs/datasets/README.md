# Capstone dataset inventory

The datasets are stored under `data/raw/`. Each JSON manifest in this directory records local file names, byte counts, SHA-256 hashes and source URLs. The CSV files stay on the local machine and are excluded from Git.

The [exploratory data analysis and preparation report](eda.md) summarizes the file checks, repairs, and cleaned training inputs.

| Directory | Collection and intended use | Target or event field |
| --- | --- | --- |
| `cic_ids2017/` | Eight CICFlowMeter tables from the five-day network capture. Start with the Tuesday file to inspect normal and intrusion traffic together. [UNB](https://www.unb.ca/cic/datasets/ids-2017.html) · [Download mirror](https://huggingface.co/datasets/c01dsnap/CIC-IDS2017) | `Label` after stripping header whitespace |
| `cse_cic_ids2018/` | Ten daily flow tables from the CSE-CIC-IDS2018 collection. Read large files in chunks and align columns by name across days. [UNB](https://www.unb.ca/cic/datasets/ids-2018.html) · [AWS Open Data citation](https://registry.opendata.aws/cse-cic-ids2018/) | `Label` |
| `unsw_nb15/` | The two benchmark partitions preserve the mirror's original file names. [UNSW](https://research.unsw.edu.au/projects/unsw-nb15-dataset) · [Partition mirror](https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15) | `label` for binary classification and `attack_cat` for attack family |
| `ctu_13/` | Thirteen scenarios with labeled bidirectional network flows. Preserve scenario boundaries during evaluation and keep the background category distinct from confirmed normal traffic. [Stratosphere Laboratory](https://www.stratosphereips.org/datasets-ctu13) | `Label` |
| `rt_iot2022/` | A labeled table of device traffic and attacks collected with Zeek and Flowmeter. [UCI dataset and CC BY 4.0 attribution](https://doi.org/10.24432/C5P338) | `Attack_type` |
| `loghub/` | Three structured samples of OpenSSH, Linux and Windows logs for parser and dashboard development. `EventId` identifies a log template. These samples have no attack ground truth. [Loghub and citation instructions](https://github.com/logpai/loghub) | `EventId`, `EventTemplate` |

## Additional benchmarks

| Directory | Collection and intended use | Target fields |
| --- | --- | --- |
| `ton_iot/` | Thirteen tables covering seven IoT devices, five Windows and Linux telemetry sources, and one network sample. Evaluate host telemetry and network flows as separate inputs. [UNSW and citation instructions](https://research.unsw.edu.au/projects/toniot-datasets) | `label`, `type` |
| `hikari_2021/` | FlowMeter table from the authors' version 1.3.5 release for testing intrusion detection with encrypted connections. The download archive is checked against the published MD5 before extraction. [Zenodo and CC BY 4.0 attribution](https://doi.org/10.5281/zenodo.5199540) | `Label`, `traffic_category` |
| `dohbrw_2020/` | Five CSVs from the browser and tunneling capture mirror. Browser files may mix benign DoH with other HTTPS traffic. Keep capture boundaries during evaluation. [UNB](https://www.unb.ca/cic/datasets/dohbrw-2020.html) · [Capture mirror](https://www.kaggle.com/datasets/peterfriedrich1/dns-test-traffic-dohbrw2020) | File-level `capture_label` in the JSON manifest |
| `edge_iiotset/` | The authors' ML and DNN tables provide packet-derived features for industrial IoT. Treat these as alternative views of the same collection when designing experiments. [IEEE Access paper](https://doi.org/10.1109/ACCESS.2022.3165809) | `Attack_label`, `Attack_type` |
| `cic_iot2023/` | The mirror's merged CSV release provides labeled IoT traffic from the CICIoT2023 testbed. Keep the original testbed provenance in the report and read the tables in chunks. [UNB](https://www.unb.ca/cic/datasets/iotdataset-2023.html) | `label` |
| `cic_ddos2019_15c/` | Two tables from a feature-selected and repartitioned derivative of CIC-DDoS2019. Use them for comparisons involving DDoS classes and record the derivative in results. [UNB original](https://www.unb.ca/cic/datasets/ddos-2019.html) · [15C derivative](https://huggingface.co/datasets/RonaldoMPF/CIC-DDoS2019-15C) | `Label` |

The extended downloads can be reproduced from the repository root with `.\.venv\Scripts\python.exe scripts/data/download_extended.py`. Pass a directory name from the table to download one collection. The manifests record the exact mirror revisions and selected archive members.

The ToN-IoT tables contain 759,582 records in total. The Linux disk table has a `type` column with class names. The other tables also provide a binary `label`. The CIC-DDoS2019-15C derivative contains 480,000 training rows and 120,000 test rows, with 12 observed labels in each local split.

The five DoHBrw-2020 capture tables contain 1,167,269 flow records. Each manifest entry records the label for the capture. A comparison of DoH against other HTTPS traffic needs flow-level protocol labels from a release that provides them. The Edge-IIoTset ML table contains 157,800 records and the DNN table contains 2,219,201. Both contain 15 class labels and derive from the same captures.

HIKARI-2021 contains 555,278 rows and six traffic categories. The 63 merged CICIoT2023 tables contain 45,019,243 data lines. A preliminary scan found 34 named classes and nine lines whose last field is blank or numeric. Check row widths and valid class names during ingestion before including those records in an experiment.

## Using the UNSW partitions

The mirror's `test.csv` contains **175,341** records and `train.csv` contains **82,332**. UNSW describes the larger partition as training and the smaller as testing. Map the files explicitly when reproducing that split. Exclude both target columns from the input features.

## Preparing the first experiment

The local CIC-IDS2017 tables contain 2,830,743 records and 15 distinct raw labels. CSE-CIC-IDS2018 contains 16,232,943 labeled data rows and 59 repeated header rows embedded in the data. Exclude embedded headers during preprocessing. The local RT-IoT2022 table contains 123,117 records and 12 distinct classes. The OpenSSH, Linux, and Windows samples contain 2,000 events each. Loghub event identifiers describe log templates.

The four headerless UNSW flow tables in the [full CSV mirror](https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15) contain 2,540,047 rows with a binary value in the last field. UNSW reports 2,540,044 records. The local counts are 700,001 for each of the first three files and 440,044 for the fourth. Use the included feature dictionary to assign column names and investigate the three-row discrepancy before reproducing published totals. The supplied partitions overlap the full collection and should be evaluated separately.

Keep each source in its own experiment until its schema and class definitions are mapped. Use a separate validation partition for selecting the model and reserve test data for final evaluation. Keep the Loghub samples for event parsing and display. Consult each publisher's citation instructions before using these datasets in the report.
