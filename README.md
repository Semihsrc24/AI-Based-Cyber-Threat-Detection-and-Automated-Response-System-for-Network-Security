# AI-Based Cyber Threat Detection and Automated Response System for Network Security

This capstone project covers network and system telemetry ingestion, threat detection, risk assessment, a security event dashboard, and controlled defensive responses. The repository contains the project scaffold and dependency list for the first data exploration and modeling steps.

Use English for file and directory names, code identifiers, comments, documentation, configuration descriptions, and interface text. Directory names use lowercase letters and underscores where needed. Empty directories contain `.gitkeep` files so Git can preserve them.

## Local setup

Run these commands from the repository root in PowerShell using Python 3.12.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -c "import pandas, sklearn; print(pandas.__version__, sklearn.__version__)"
```

The [dataset inventory](docs/datasets/README.md) lists the locally downloaded benchmarks, their label fields, and their sources.

## Directory structure

```text
cybersecurity/
├── configs/                      # Runtime configuration
│   ├── data/                     # Data paths, column mappings, and split settings
│   ├── models/                   # Model and training parameters
│   ├── detection/                # Detection thresholds, correlation, and risk settings
│   └── response/                 # Response policies and laboratory targets
├── data/                         # Datasets and processing stages
│   ├── raw/                      # Unmodified source data
│   │   ├── cic_ids2017/
│   │   ├── cse_cic_ids2018/
│   │   ├── unsw_nb15/
│   │   └── lab/                  # Laboratory logs and traffic captures
│   ├── external/                 # Supporting reference data and label mappings
│   ├── interim/                  # Cleaned intermediate data
│   ├── processed/                # Feature tables prepared for modeling
│   └── splits/                   # Training, validation, and test partitions
├── docs/
│   ├── project/                  # Project description form and requirements
│   ├── architecture/             # Architecture diagrams, data flow, and design decisions
│   ├── datasets/                 # Data sources, schemas, and label definitions
│   └── research/                 # Literature notes and references
├── experiments/
│   ├── configs/                  # Dataset, model, seed, and parameters for each run
│   └── results/                  # Run-specific results and comparisons
├── lab/
│   ├── docker/                   # Dockerfiles and Compose definitions
│   ├── zeek/                     # Zeek configuration
│   ├── suricata/                 # Suricata configuration and rules
│   └── scenarios/
│       ├── benign/               # Normal traffic scenarios
│       └── simulated_attacks/    # Controlled laboratory test scenarios
├── logs/                         # Application, detection, and response runtime logs
├── models/
│   ├── trained/                  # Trained models and associated preprocessing objects
│   └── checkpoints/              # Intermediate training checkpoints
├── notebooks/
│   ├── 01_data_exploration/      # Dataset inspection and visualization
│   ├── 02_feature_engineering/   # Feature engineering experiments
│   └── 03_model_experiments/     # Model experiments and comparisons
├── reports/
│   ├── figures/                  # Figures selected for reporting
│   ├── metrics/                  # Final evaluation tables
│   ├── final_report/             # Capstone project report
│   └── presentation/             # Presentation materials
├── scripts/
│   ├── data/                     # Data preparation entry points
│   ├── training/                 # Training entry points
│   ├── evaluation/               # Evaluation and comparison entry points
│   └── lab/                      # Laboratory setup and execution entry points
├── src/
│   └── threat_detection/         # Reusable Python application code
│       ├── ingestion/            # Data readers, log parsers, and event schema mapping
│       ├── preprocessing/        # Cleaning, encoding, and scaling
│       ├── features/             # Traffic and behavioral feature extraction
│       ├── training/             # Training, model selection, and model persistence
│       ├── detection/            # Model loading, inference, and anomaly detection
│       ├── correlation/          # Correlation of related security events
│       ├── risk/                 # Risk scoring and prioritization
│       ├── response/
│       │   ├── actions/          # Predefined laboratory response actions
│       │   └── rollback/         # Response reversal procedures
│       ├── dashboard/            # Event, risk, and response views
│       └── common/               # Shared configuration, logging, and utilities
└── tests/
    ├── unit/                     # Individual component tests
    ├── integration/              # Data flow tests across components
    └── fixtures/                 # Small synthetic events and test inputs
```

## File placement guide

- Place the original project description form and requirements in `docs/project/`.
- Place downloaded datasets in their corresponding `data/raw/` directories. Keep raw inputs unchanged and write processing outputs to `data/interim/` and `data/processed/`.
- Document dataset sources, download URLs, versions, licenses, columns, and label mappings in `docs/datasets/`.
- Use `notebooks/` for exploration. Move reusable processing and modeling logic into `src/threat_detection/`; place command entry points in `scripts/`.
- Split training, validation, and test data before fitting preprocessing transformations. Fit scalers and similar transformations on training data only. Prevent the same session or flow from leaking across partitions, and save partition records in `data/splits/`.
- Store each trained model together with its scaler, encoder, feature order, and label mapping in a versioned directory such as `models/trained/random_forest_v001/`.
- Use matching experiment names, such as `exp_001_random_forest`, in `experiments/configs/` and `experiments/results/`. Record the dataset version, parameters, random seed, and code version so results can be reproduced.
- Keep run-specific outputs in `experiments/results/`. Place final metrics and selected figures in `reports/metrics/` and `reports/figures/`. Evaluation should cover detection performance, false-positive rate, detection latency, and response effectiveness.
- Place response policies in `configs/response/`, implementation code in `src/threat_detection/response/actions/`, and reversal logic in `src/threat_detection/response/rollback/`. Responses are scoped to predefined, reversible actions in the controlled laboratory.

## Version control

The `.gitignore` file excludes large datasets, model binaries, runtime logs, experiment outputs, and local secrets. `.gitkeep` and README files within those directories remain trackable. Keep small synthetic test inputs in `tests/fixtures/` and report deliverables in `reports/`.

The dashboard framework and dependency versions can be selected during implementation. This scaffold follows the Python-based approach described in the project form.
