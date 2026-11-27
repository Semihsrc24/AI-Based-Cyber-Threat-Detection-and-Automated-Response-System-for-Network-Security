# Exploratory data analysis and preparation

The inventory covers 129 CSV files across 12 collections. The scan found 92,445,655 data records before filtering, plus two UNSW-NB15 reference tables. Some of these collections offer overlapping views and splits, so the count represents records read from disk.

## Coverage

| Collection | Files | Data records | Notes for training |
| --- | ---: | ---: | --- |
| CIC-IDS2017 | 8 | 2,830,743 | Separate captures. The raw data contains 2,273,097 benign flows and just 11 Heartbleed examples. |
| CSE-CIC-IDS2018 | 10 | 16,233,002 | Daily flow tables. The repaired outputs share the same 80 columns. The timestamp can define a chronological split. |
| UNSW-NB15 | 8 | 2,797,720 | Four full tables, two benchmark partitions and two reference tables. Keep the full collection out of partition-based evaluation. |
| CTU-13 | 13 | 19,976,700 | Keep capture scenarios separate for evaluation. Preserve the distinction between background and confirmed benign traffic. |
| RT-IoT2022 | 1 | 123,117 | Class imbalance includes 94,659 SYN flood records and 28 FIN scan records. |
| Loghub | 3 | 6,000 | Use event template identifiers for parsing and display. The samples lack supervised threat labels. |
| ToN-IoT | 13 | 759,582 | Sensor, operating system, and network tables have different schemas. The Linux disk table uses the `type` target. |
| HIKARI-2021 | 1 | 555,278 | Separate `Label` and `traffic_category` from the input matrix. Review capture identifiers for leakage. |
| CIRA-CIC-DoHBrw-2020 | 5 | 1,167,269 | Labels are attached to captures in the manifest. Browser captures contain mixed HTTPS traffic. |
| Edge-IIoTset | 2 | 2,377,001 | The ML and DNN selections share a collection. Treat them as alternative views. |
| CICIoT2023 | 63 | 45,019,243 | 34 named classes after structural repair. Capture or device metadata is needed for a strong independence claim across partitions. |
| CIC-DDoS2019-15C | 2 | 600,000 | Derived benchmark split. Use the cleaned partitions to avoid exact feature overlap between training and test data. |

Record counts, target frequencies, row widths and embedded headers were checked across every listed file. Feature ranges, missing values, infinities and exact duplicates were profiled in systematic samples from each file. Within-sample duplicate counts describe the samples. The baseline preparation metrics count the affected rows in their entire inputs.

## Repairs applied

- **CIC-IDS2017.** A duplicated forward header length column is removed only after checking equality. The output uses unique normalized names and consistent web attack labels. Rows with nonfinite features or invalid targets, same-feature conflicts and exact duplicates are excluded within each capture. The eight processed captures contain 2,572,546 records. The Tuesday file goes from 445,909 to 421,626 rows. Its retained counts are 412,476 benign, 5,931 FTP-Patator and 3,219 SSH-Patator.
- **CSE-CIC-IDS2018.** The repair removes 59 embedded headers and aligns all daily outputs by dropping the four extra identifiers in the 20 February file. It converts 191,520 bare infinity or NaN cells to missing values. Fit any imputer on the training partition.
- **CICIoT2023.** The repair removes nine records with the wrong number of fields and converts 991 bare infinity or NaN cells to missing values across all 63 files. The prepared collection contains 45,019,234 rows.
- **UNSW-NB15.** The raw mirror uses the inverse of the publisher's partition names. The prepared outputs use the publisher's split by row count and omit the row ID. The preparation removes 10,279 training rows with feature vectors also found in the test partition. It also removes ambiguous training vectors and exact duplicates. The cleaned split contains 98,202 training and 55,945 test records. The test set retains 2,574 entries whose identical features also appear under a different category within that set. Report these results as a cleaned variant of the benchmark and exclude both `label` and `attack_cat` from model inputs.
- **CIC-DDoS2019-15C.** The supplied training split shares 306,586 rows by feature vector with the supplied test split. The cleaned variant removes those training rows, ambiguous training vectors and exact duplicates. It contains 149,911 training rows and 49,779 test rows. The prepared test data retains 3,557 rows whose identical features have different categories within that set.

All outputs reside under `data/processed/`. Sources and citations are listed in the [dataset inventory](README.md). The [full profile](../../reports/metrics/dataset_profile.json), [baseline preparation metrics](../../reports/metrics/baseline_preparation.json) and [flow repair metrics](../../reports/metrics/flow_table_repairs.json) include file-level evidence.

## Reproduce locally

Run the commands from the repository root in PowerShell after the raw data and Python dependencies are available.

```powershell
.\.venv\Scripts\python.exe scripts/data/profile_datasets.py
.\.venv\Scripts\python.exe scripts/data/prepare_baselines.py
.\.venv\Scripts\python.exe scripts/data/repair_flow_tables.py
```

To evaluate the CIC-IDS2017 captures, select a split by capture and check for repeated feature vectors across that split. For the UNSW experiment, use training data for validation and keep the prepared test partition for final scoring. Report class-wise precision, recall and F1 when comparing performance on rare classes.
