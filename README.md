# K-FORENSIC AI — AI-Assisted Digital Forensic Log Analyzer

![Version](https://img.shields.io/badge/Version-v1.0.0-00bcd4?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.x-3776ab?style=flat-square&logo=python&logoColor=white)
![Platforms](https://img.shields.io/badge/Platforms-Windows%2011%20%7C%20Ubuntu%20%7C%20Kali%20Linux-2ea44f?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)
![NFSU](https://img.shields.io/badge/NFSU%20Jaipur-M.Sc.%20DFIS%20Practical%2014-6f42c1?style=flat-square)

A cross-platform Python 3 command-line utility for digital forensic log triage, read-only cryptographic integrity verification, statistical outlier detection with Scikit-learn Isolation Forest, and optional AI-assisted interpretation via Google's official Gemini API (`google-genai` SDK).

> **Quick Navigation:** [Installation](#12-installation-on-windows) · [CLI Usage](#17-cli-commands-and-options) · [System Architecture](#9-system-architecture) · [Sample Results](#25-sample-analysis-results) · [Screenshots](#26-screenshots) · [Forensic Considerations](#28-forensic-considerations)

---

## Index

| Overview & Methodology | Setup & Execution | Analysis & Output | Reference & Governance |
| :--- | :--- | :--- | :--- |
| [1. Project Overview](#1-project-overview) | [10. Project Directory Structure](#10-project-directory-structure) | [19. Evidence Integrity Verification](#19-evidence-integrity-verification) | [27. Limitations](#27-limitations) |
| [2. Project Information](#2-project-information) | [11. How the Tool Works](#11-how-the-tool-works) | [20. Isolation Forest Anomaly Detection](#20-isolation-forest-anomaly-detection) | [28. Forensic Considerations](#28-forensic-considerations) |
| [3. Objectives](#3-objectives) | [12. Installation on Windows](#12-installation-on-windows) | [21. Gemini AI Interpretation](#21-gemini-ai-interpretation) | [29. Troubleshooting](#29-troubleshooting) |
| [4. Key Features](#4-key-features) | [13. Installation on Linux](#13-installation-on-linux) | [22. Case-Based Output Management](#22-case-based-output-management) | [30. Future Improvements](#30-future-improvements) |
| [5. Technologies Used](#5-technologies-used) | [14. Installation on Kali Linux](#14-installation-on-kali-linux) | [23. Output Files Explained](#23-output-files-explained) | [31. Author Information](#31-author-information) |
| [6. AI-Assisted Analysis Explained](#6-ai-assisted-analysis-explained) | [15. Gemini API Configuration](#15-gemini-api-configuration) | [24. Dataset Information and Attribution](#24-dataset-information-and-attribution) | [32. Academic Context](#32-academic-context) |
| [7. Machine Learning Methodology](#7-machine-learning-methodology) | [16. First-Time Usage](#16-first-time-usage) | [25. Sample Analysis Results](#25-sample-analysis-results) | [33. License](#33-license) |
| [8. Digital Forensics Workflow](#8-digital-forensics-workflow) | [17. CLI Commands and Options](#17-cli-commands-and-options) | [26. Screenshots](#26-screenshots) | |
| [9. System Architecture](#9-system-architecture) | [18. Analysis Modes](#18-analysis-modes) | | |

---

## 1. Project Overview

Digital forensic examiners frequently encounter large authentication and system log files where manual line-by-line review is slow and error-prone. **K-FORENSIC AI** provides a lightweight, structured terminal workflow that preserves original evidence in read-only mode, computes pre- and post-analysis SHA-256 hashes, extracts key forensic attributes (timestamps, usernames, IPv4 addresses, event categories), flags statistical outliers using Isolation Forest, optionally summarizes investigative leads with Google Gemini, and organizes every run into an isolated case folder inside `output/`.

[↑ Back to Index](#index)

---

## 2. Project Information

| Attribute | Details |
| :--- | :--- |
| **Project Name** | K-FORENSIC AI |
| **Subtitle** | AI-Assisted Digital Forensic Log Analyzer |
| **Version** | `v1.0.0` |
| **Developer** | Kushal Kumawat |
| **Program** | M.Sc. Digital Forensics and Information Security |
| **Institution** | National Forensic Sciences University (NFSU), Jaipur Campus |
| **Academic Module** | Practical No. 14 — AI-Assisted Digital Forensic Analysis using Python and Open-Source Forensic Datasets |
| **Supported Platforms** | Windows 10/11 (PowerShell), Ubuntu Linux, Kali Linux |

[↑ Back to Index](#index)

---

## 3. Objectives

- Preserve original forensic log evidence strictly untouched through read-only inspection and pre/post SHA-256 hashing.
- Parse both structured CSV logs and unstructured plain-text/syslog files (`.csv`, `.txt`, `.log`) into a unified forensic schema.
- Detect statistically unusual log events using unsupervised Machine Learning (`IsolationForest`).
- Provide optional, non-blocking Google Gemini AI interpretation that translates raw statistics and outliers into readable investigative leads.
- Separate every analysis into a unique, timestamped case folder (`evidence/`, `analysis/`, `reports/`, `case_summary.json`) so prior investigations are never overwritten.
- Maintain full usability both offline (`Local ML Only`) and online (`AI + ML Analysis`) across Windows and Linux terminals.

[↑ Back to Index](#index)

---

## 4. Key Features

- **Cybersecurity Terminal Dashboard:** Boxed `DIGITAL FORENSICS WORKBENCH` header with NFSU shield emblem (true-color/Braille or ASCII shield fallback), live `SYSTEM STATUS` panel (version, Gemini connection, active model, Local ML, evidence engine), and a responsive two-column Main Menu.
- **9-Step Guided Interactive Wizard:** Step-by-step terminal workflow (`main.py`) with step progress indicators (`1/9`–`9/9`), `[B] Back`, `[H] Help`, and `[0] Cancel` navigation that preserves entered settings across steps.
- **Structured Tables & Colour-Coded Output:** Readable bordered tables for datasets, event distribution bars, extracted usernames/source IPs, flagged anomalies, and case archives, paired with colour-coded status messages (Green success, Red errors, Yellow warnings, Cyan headings/info, Purple `[AI]` telemetry) and UTF-8/ASCII fallback for Windows PowerShell, VS Code terminal, and Linux.
- **Direct CLI Mode:** Supports scripted/non-interactive execution (`-i`, `-c`, `--source-type`, `--case-name`, `--skip-ai`, `--hash`, `--previous-reports`, `--version`, `--help`).
- **SHA-256 Integrity Verification:** Computes cryptographic hashes before and after analysis in strict read-only binary mode (`open(..., "rb")`) and records verification proof in `evidence/evidence_hash.txt`.
- **Multi-Format Log Parser:** Extracts timestamps, hour-of-day (`0`–`23` or `-1`), usernames (filtering common daemon/status tokens), IPv4 addresses, and normalized event categories (`FAILED_LOGIN`, `INVALID_USER`, `BREAKIN_ATTEMPT`, `SUCCESSFUL_LOGIN`, `CONNECTION_CLOSED`, `SUDO_PRIVILEGE`, `SYSTEM_ERROR`, `SYSTEM_EVENT`).
- **Scikit-learn Isolation Forest ML:** Computes 6 numerical features per entry and labels each record `Normal` or `Anomaly` alongside its continuous `anomaly_score`.
- **Optional Google Gemini AI Integration:** Uses the official `google-genai` SDK with bounded HTTP timeouts, model failover across working models (`gemini-3.6-flash`, `gemini-3.5-flash-lite`, `gemini-4-hydrogen`), and honest handling of busy/incomplete/offline states without ever fabricating missing sections.
- **Case-Based Output Management:** Automatically creates `output/<CaseName>_YYYYMMDD_HHMMSS/` with collision-safe suffixes (`_2`, `_3`, ...) and an interactive Previous Cases & Reports browser.
- **Secure API Key Management:** Stores at most one `GEMINI_API_KEY` entry in local `.env` using atomic temporary-file replacement, hidden `getpass` input, and `0600` permissions on POSIX systems, while never exposing keys in logs, JSON, CSV, or TXT reports.

[↑ Back to Index](#index)

---

## 5. Technologies Used

| Component | Technology / Library | Purpose |
| :--- | :--- | :--- |
| **Runtime** | Python 3 | Core CLI application and cross-platform `pathlib` I/O |
| **Data Processing** | `pandas` (`>=2.0.0`) | CSV ingestion, feature engineering, statistical aggregation, CSV export |
| **Machine Learning** | `scikit-learn` (`>=1.3.0`) | Unsupervised outlier detection via `IsolationForest` |
| **Generative AI** | `google-genai` (`>=1.0.0`) | Official Google Gemini API client SDK |
| **Terminal Styling** | `colorama` (`>=0.4.6`) | Cross-platform ANSI color support on Windows PowerShell & Linux |
| **Banner Rendering** | `Pillow` (`>=10.0.0`) | Optional terminal emblem rendering with automatic ASCII fallback |
| **Standard Library** | `hashlib`, `pathlib`, `re`, `ipaddress`, `argparse`, `json`, `getpass`, `tempfile`, `textwrap` | SHA-256 hashing, regex extraction, IPv4 validation, atomic `.env` writes |

[↑ Back to Index](#index)

---

## 6. AI-Assisted Analysis Explained

K-FORENSIC AI separates forensic analysis into two clearly bounded layers:

1. **Deterministic Local Analysis & Unsupervised ML:** SHA-256 hashing, regex/CSV parsing, frequency counts, and Scikit-learn `IsolationForest` run 100% locally on the examiner's machine without internet access.
2. **Optional Generative AI Interpretation:** When the examiner chooses `AI + ML Analysis` with a configured `GEMINI_API_KEY`, only summarized statistics and the top 8 flagged anomaly records (not the full raw log file) are sent to Google Gemini to generate a four-part investigative briefing (`Executive Summary`, `Anomaly & Threat Pattern Interpretation`, `Recommended Next Forensic Steps`, and `Evidence & Limitations Note`).

[↑ Back to Index](#index)

---

## 7. Machine Learning Methodology

Isolation Forest isolates observations by randomly selecting a feature and a split value between its minimum and maximum bounds. Because rare or unusual events require fewer random splits to isolate, they receive shorter average path lengths and lower decision scores (`anomaly_score < 0` for outliers predicted as `-1`).

K-FORENSIC AI engineers **six numerical features** (`build_ml_features` in `main.py`) for every parsed log record:

| Feature | Description | Forensic Relevance |
| :--- | :--- | :--- |
| `hour_of_day` | Extracted hour (`0`–`23`, or `-1` if missing) | Captures off-hours or unusual-time activity |
| `is_failed_or_invalid` | Binary flag (`1` for `FAILED_LOGIN`, `INVALID_USER`, `BREAKIN_ATTEMPT`, `SYSTEM_ERROR`; else `0`) | Separates authentication failures and errors from routine traffic |
| `ip_frequency` | Total occurrences of the source IPv4 address in the dataset | Distinguishes rare one-off hosts from noisy scanners |
| `user_frequency` | Total occurrences of the username in the dataset | Highlights uncommon service accounts or rare targeted users |
| `ip_failed_count` | Cumulative failed/invalid events associated with that IP | Captures brute-force or spray intensity per IP |
| `message_length` | Character length of `raw_message` | Distinguishes atypical daemon messages, PAM bursts, or disconnect errors |

**Model Parameters:** `IsolationForest(n_estimators=100, contamination=<user_value>, random_state=42)` (default `contamination=0.05`, configurable in `(0.0, 0.5]`).

[↑ Back to Index](#index)

---

## 8. Digital Forensics Workflow

1. **Configuration & Mode Selection:** Load preferences (`config.json` / `.env`) and choose `AI + ML Analysis` or offline `Local ML Only`.
2. **Evidence Acquisition & Read-Only Hashing:** Select a dataset, validate non-binary text/CSV readability, and compute its pre-analysis SHA-256 fingerprint without modifying or copying the source file.
3. **Case Initialization:** Create an isolated case folder under `output/` (`evidence/`, `analysis/`, `reports/`, `case_summary.json`) using either the dataset filename or a custom investigation name.
4. **Parsing & Feature Engineering:** Extract timestamps, usernames, IPv4 addresses, event categories, and numerical features.
5. **Anomaly Detection & Optional AI Triage:** Run Isolation Forest locally and, if enabled, request structured interpretation from Google Gemini.
6. **Post-Analysis Integrity Verification & Reporting:** Recompute SHA-256 to prove the original file remained untouched, export all case artifacts, and allow examiner review.

[↑ Back to Index](#index)

---

## 9. System Architecture

### Component Architecture Diagram

```mermaid
flowchart TD
    A["User (Examiner)"] --> B["CLI / 9-Step Guided Wizard (main.py)"]
    B --> C["Case Configuration (Automatic or Custom Case Name)"]
    C --> D["Evidence Dataset Selection (.csv / .txt / .log)"]
    D --> E["SHA-256 Integrity Verification (Read-Only Pre-Hash)"]
    E --> F["Log Parsing and 6-Feature Extraction (pandas + regex)"]
    F --> G["Isolation Forest Anomaly Detection (scikit-learn)"]
    G --> H{"Analysis Mode?"}
    H -- "AI + ML Analysis" --> I["Optional Gemini AI Interpretation (google-genai SDK)"]
    H -- "Local ML Only" --> J["Forensic Findings & Post-Analysis SHA-256 Re-Check"]
    I --> J
    J --> K["Case-Based Output Management (output/<Case>_YYYYMMDD_HHMMSS/)"]
    K --> L["evidence_hash.txt / anomaly_results.csv / forensic_report.txt / case_summary.json"]
```

### Component Breakdown

- **CLI / Guided Wizard:** Parses CLI arguments (`argparse`) or drives the 9-step interactive dashboard with persistent `WizardState`, live `SYSTEM STATUS` panel, and two-column command menu.
- **Case Configuration:** Sanitizes case names cross-platform and guarantees unique timestamped folders with collision suffixes (`_2`, `_3`, ...).
- **Evidence Dataset Selection:** Discovers files in `./dataset/` or validates custom relative/absolute paths (permissions, extension, non-empty, non-binary).
- **SHA-256 Integrity Verification:** Streams files in 64 KB chunks (`rb`) before and after analysis to confirm zero modification.
- **Log Parsing & Feature Extraction:** Normalizes CSV and syslog/text records into a common DataFrame and computes 6 ML features.
- **Isolation Forest Anomaly Detection:** Labels rows `Normal` or `Anomaly` and ranks strongest outliers by `anomaly_score`.
- **Optional Gemini AI Interpretation:** Sends only summarized telemetry and top 8 anomalies to Google Gemini with explicit timeouts and model failover.
- **Case-Based Output Management:** Writes isolated evidence, ML CSV, TXT forensic report, and JSON case metadata inside each case directory.

### User Journey Workflow Diagram

```mermaid
flowchart TD
    Start(["Launch: python main.py"]) --> FirstRun{"Saved .env / config.json?"}
    FirstRun -- "No" --> Setup["Step 1: Enter Gemini API Key or Choose Local ML Only"]
    FirstRun -- "Yes" --> CheckKey["Step 1: Verify Key Status / View Previous Cases / Help"]
    Setup --> Mode["Step 2: Select Analysis Mode (AI + ML or Local ML Only)"]
    CheckKey --> Mode
    Mode --> Evidence["Step 3: Select Dataset or Enter Custom Path"]
    Evidence --> Hash["Step 4: Compute Pre-Analysis SHA-256 Hash"]
    Hash --> Settings["Step 5: Set Isolation Forest Contamination (default 0.05)"]
    Settings --> CaseCfg["Step 6: Choose Automatic or Custom Case Name"]
    CaseCfg --> Review["Step 7: Review Selections & Confirm"]
    Review -- "Go Back" --> CaseCfg
    Review -- "Confirm" --> Exec["Step 8: Create Case Folder & Run Pipeline (20%-100%)"]
    Exec --> Results["Step 9: View Formatted Findings & Case File Paths"]
    Results --> Post{"Next Action?"}
    Post -- "Analyze Another" --> Mode
    Post -- "Browse Cases" --> Prev["Previous Cases & Reports Browser"]
    Post -- "Exit" --> Done(["Session Closed Safely"])
```

[↑ Back to Index](#index)

---

## 10. Project Directory Structure

```text
k-forensic-ai/
├── main.py                         # Core CLI utility, 9-step wizard, ML, SHA-256, Gemini, case manager
├── requirements.txt                # Python package dependencies
├── README.md                       # Project and GitHub documentation
├── CONTRIBUTING.md                 # Contribution and verification guidelines
├── LICENSE                         # MIT License
├── .env.example                    # Safe template for GEMINI_API_KEY (no real key)
├── .gitignore                      # Excludes .env, config.json, .venv/, assets/*, output/*
├── assets/
│   └── .gitkeep                    # Optional local emblem directory (falls back to ASCII banner)
├── dataset/
│   ├── sample_auth_logs.csv        # Synthetic sample CSV dataset (testing only)
│   ├── sample_auth_logs.txt        # Synthetic sample syslog-style TXT file (testing only)
│   └── OpenSSH_2k.log              # Genuine open-source LogPAI Loghub OpenSSH dataset (2,000 lines)
├── screenshots/                    # Windows PowerShell and Kali Linux execution screenshots
└── output/
    ├── .gitkeep                    # Keeps output/ directory tracked while ignoring local case folders
    └── <CaseName>_YYYYMMDD_HHMMSS/ # Created locally per analysis (ignored by Git)
        ├── evidence/
        │   └── evidence_hash.txt
        ├── analysis/
        │   └── anomaly_results.csv
        ├── reports/
        │   └── forensic_report.txt
        └── case_summary.json
```

[↑ Back to Index](#index)

---

## 11. How the Tool Works

1. At startup, `load_local_env()` reads `.env` without overwriting any `GEMINI_API_KEY` already defined in the operating system environment.
2. `print_banner()` detects terminal width, UTF-8 encoding support, and 24-bit ANSI true-color support to render an optional emblem in `assets/` beside the tool metadata, falling back gracefully to Braille or a clean ASCII shield emblem when absent or on narrow/monochrome terminals. Box-drawing helpers (`print_panel`, `print_kv_panel`, `print_table`, `print_two_column_panel`) automatically adapt between UTF-8 rounded borders and plain ASCII.
3. If CLI flags such as `-i` or `--hash` are supplied, `main()` runs the requested pipeline directly; otherwise `run_guided_wizard()` launches the interactive 9-step workflow.
4. During execution, `execute_forensic_pipeline()` reads the evidence file strictly in read-only mode, creates the unique case folder, runs parsing + Isolation Forest + optional Gemini AI, re-verifies the evidence SHA-256 hash, and writes all four case artifacts.

[↑ Back to Index](#index)

---

## 12. Installation on Windows

**Platform:** Windows 10 / Windows 11 (PowerShell)

```powershell
# 1. Clone the repository and enter the project directory
git clone https://github.com/Kushal96499/k-forensic-ai.git
cd k-forensic-ai

# 2. Create and activate a Python 3 virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# If PowerShell blocks script execution for this session, run:
# Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the guided wizard
python main.py
```

[↑ Back to Index](#index)

---

## 13. Installation on Linux

**Platform:** Ubuntu Linux (22.04 / 24.04 or newer)

```bash
# 1. Ensure Python 3, venv, and pip are installed
sudo apt update && sudo apt install -y python3 python3-venv python3-pip

# 2. Clone the repository and enter the project directory
git clone https://github.com/Kushal96499/k-forensic-ai.git
cd k-forensic-ai

# 3. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt

# 5. Run the guided wizard
python3 main.py
```

[↑ Back to Index](#index)

---

## 14. Installation on Kali Linux

**Platform:** Kali Linux

```bash
# 1. Update apt cache and install Python 3 virtual environment tools
sudo apt update && sudo apt install -y python3 python3-venv python3-pip

# 2. Clone the repository and enter the project directory
git clone https://github.com/Kushal96499/k-forensic-ai.git
cd k-forensic-ai

# 3. Create and activate an isolated .venv (recommended on Kali to avoid PEP 668 system-package conflicts)
python3 -m venv .venv
source .venv/bin/activate

# 4. Install Python dependencies inside .venv
pip install -r requirements.txt

# 5. Verify installation and launch
python3 main.py --version
python3 main.py
```

[↑ Back to Index](#index)

---

## 15. Gemini API Configuration

API keys can be configured in three ways without ever hardcoding secrets in Python files:

1. **Interactive Setup (Recommended):** On Step 1 of the wizard, choose `[1] Enter Gemini API Key` (or `[2] Update / Replace Gemini API Key`). Input is masked via `getpass`, validated against Google's API, and written atomically as a single `GEMINI_API_KEY` entry inside `.env` (with `0600` permissions on Linux).
2. **Manual `.env` File:**
   - Windows PowerShell: `Copy-Item .env.example .env`
   - Linux / Kali: `cp .env.example .env`
   Edit `.env` and replace the placeholder with your key from Google AI Studio (`https://aistudio.google.com/apikey`).
3. **Environment Variable:**
   - Windows PowerShell: `$env:GEMINI_API_KEY = "YOUR_KEY"`
   - Linux / Kali: `export GEMINI_API_KEY="YOUR_KEY"`

**Security Behavior:**
- Updating the key replaces any existing or duplicate `GEMINI_API_KEY` entry in `.env` while keeping unrelated variables intact.
- Non-secret AI mode preferences (`setup_completed`, `ai_mode`) are stored separately in `config.json`.
- Keys are masked in terminal messages (e.g., `AIza****XXXX`) and never written to `config.json`, `case_summary.json`, CSV files, or TXT reports.
- Keys are sent solely to Google's official Gemini API via the `google-genai` SDK.

[↑ Back to Index](#index)

---

## 16. First-Time Usage

When launching `python main.py` before `.env` or `config.json` exists:

1. **Step 1 of 9 (AI Configuration):** Choose `[1] Enter Gemini API Key` to enable AI interpretation, or `[2] Continue Without AI` to save `Local ML Only` in `config.json` (so future launches do not repeatedly prompt for a key).
2. **Steps 2–6:** Select analysis mode, select a dataset (`OpenSSH_2k.log`, `sample_auth_logs.csv`, `sample_auth_logs.txt`, or custom path), verify the read-only SHA-256 hash, set `contamination` (default `0.05`), and pick Automatic or Custom case naming.
3. **Steps 7–9:** Review selections, confirm execution, inspect formatted results in the terminal, open the case folder, or inspect saved cases later via `[4] View Previous Cases & Reports`.

[↑ Back to Index](#index)

---

## 17. CLI Commands and Options

| Flag / Option | Description | Default |
| :--- | :--- | :--- |
| `-i`, `--input <PATH>` | Path to CSV, TXT, or LOG evidence file (runs directly without interactive wizard) | `None` (launches wizard) |
| `-o`, `--output-dir <DIR>` | Root output directory where unique case folders are created | `./output` |
| `-c`, `--contamination <FLOAT>` | Expected anomaly proportion for Isolation Forest (`0.0 < c <= 0.5`) | `0.05` |
| `--source-type {auto,sample,real}` | Explicitly label dataset as sample test data or genuine external dataset | `auto` |
| `--case-name <NAME>` | Custom investigation/case name prefix for the case folder | Input file stem |
| `--previous-reports` | Open the interactive Previous Investigation Cases & Reports browser | `False` |
| `--api-key <KEY>` | Optional per-run Gemini API key override | From OS env / `.env` |
| `--model <MODEL_ID>` | Primary Gemini model ID to query | `gemini-3.6-flash` |
| `--skip-ai` | Force offline `Local ML Only` mode with zero Gemini API calls | `False` |
| `--hash [FILE]` | Compute and print the read-only SHA-256 hash of any file | `None` |
| `-v`, `--version` | Display version (`v1.0.0`) and academic attribution | — |
| `-h`, `--help` | Show CLI usage and all options | — |

### Common Command Examples

```bash
# Guided 9-step interactive wizard
python main.py

# Direct analysis of synthetic sample data (offline ML only)
python main.py -i dataset/sample_auth_logs.csv --skip-ai

# Direct analysis of genuine LogPAI OpenSSH dataset with automatic case folder
python main.py -i dataset/OpenSSH_2k.log --source-type real -c 0.05

# Direct analysis with a custom investigation case folder name
python main.py -i dataset/OpenSSH_2k.log --source-type real --case-name "Unauthorized Login Investigation"

# Browse previously generated case folders and open reports
python main.py --previous-reports

# Compute standalone SHA-256 hash of an evidence file
python main.py --hash dataset/OpenSSH_2k.log
```

[↑ Back to Index](#index)

---

## 18. Analysis Modes

| Mode | Internet Required | Components Executed | Behavior When Key Missing |
| :--- | :--- | :--- | :--- |
| **AI + ML Analysis** | Yes (Gemini API) | SHA-256 + Log Parser + Isolation Forest + Google Gemini AI | Prompts in Step 2 to enter a key or switch to `Local ML Only`; in CLI mode logs skip reason and completes all local artifacts |
| **Local ML Only** | No (100% offline) | SHA-256 + Log Parser + Isolation Forest | Makes zero network or Gemini API calls; records `SKIPPED (Local ML Only)` in the report |

[↑ Back to Index](#index)

---

## 19. Evidence Integrity Verification

Every analysis follows strict non-destructive evidence handling:

1. The input file is opened exclusively in read-only binary mode (`"rb"`) to stream 64 KB chunks through `hashlib.sha256()`.
2. Original files in `dataset/` or user-supplied directories are never modified or duplicated inside case folders.
3. After parsing, ML scoring, and reporting finish, `compute_sha256(input_path)` runs a second time.
4. Both `Pre-Analysis SHA-256` and `Post-Analysis SHA-256` are written to `evidence/evidence_hash.txt`, `reports/forensic_report.txt`, and `case_summary.json` (`integrity_verified: true/false`).

[↑ Back to Index](#index)

---

## 20. Isolation Forest Anomaly Detection

Scikit-learn `IsolationForest` evaluates the 6 engineered features across all parsed rows and assigns:

- `ml_label`: `Normal` (`1`) or `Anomaly` (`-1`)
- `anomaly_score`: Continuous decision score where lower values indicate stronger statistical outliers relative to the analyzed file.

Datasets with fewer than `2` records cannot build a statistical baseline and are labeled `Normal` with a warning; datasets under `10` records emit a small-sample reliability warning.

[↑ Back to Index](#index)

---

## 21. Gemini AI Interpretation

When `AI + ML Analysis` is active:

- `build_gemini_prompt()` constructs a compact summary containing file classification, record counts, time window, top 5 users, top 5 IPs, event distribution, ML counts, and the top 8 lowest-score anomaly records.
- `run_gemini_analysis()` enforces an HTTP request timeout (`18,000 ms`) and attempts failover across `gemini-3.6-flash`, `gemini-3.5-flash-lite`, and `gemini-4-hydrogen` on transient `HTTP 429/500/503/504` or timeout errors.
- Authentication errors (`HTTP 400/401/403`) fail immediately without retrying.
- If Gemini reaches `MAX_TOKENS`, `run_gemini_analysis()` retries once with `16,384` tokens; if still truncated or blocked, the AI section is explicitly marked `INCOMPLETE` or `EMPTY / BLOCKED` without fabricating findings, and all local SHA-256 and Isolation Forest outputs are preserved intact.

[↑ Back to Index](#index)

---

## 22. Case-Based Output Management

Every run generates a new isolated directory inside `output/`:

- **Automatic Naming:** `<DatasetStem>_YYYYMMDD_HHMMSS` (e.g., `output/OpenSSH_2k_20261221_114530/`)
- **Custom Naming:** `<SanitizedCustomCaseName>_YYYYMMDD_HHMMSS` (e.g., `output/Unauthorized_Login_Investigation_20261221_114530/`)
- **Sanitization & Collision Safety:** `sanitize_case_name()` replaces spaces and OS-reserved symbols (`<>:"/\|?*`), handles Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and appends `_2`, `_3`, ... if a directory already exists.

[↑ Back to Index](#index)

---

## 23. Output Files Explained

Inside each `output/<CaseFolder>/`:

| File Path | Format | Contents |
| :--- | :--- | :--- |
| `evidence/evidence_hash.txt` | Plain Text | Case name, original file path/size, pre/post SHA-256 hashes, verification timestamp, read-only confirmation |
| `analysis/anomaly_results.csv` | CSV | All parsed records with `record_id`, `dataset_category`, `timestamp`, `username`, `ip_address`, `event_type`, all 6 ML features, `anomaly_score`, `ml_label`, and `raw_message` |
| `reports/forensic_report.txt` | Plain Text | Complete formatted forensic report covering Integrity, Log Statistics, Isolation Forest, Top Anomalies, Gemini AI Interpretation, and Case Artifact paths |
| `case_summary.json` | JSON | Machine-readable case metadata (case name, timestamps, evidence metadata, SHA-256, record counts, contamination, analysis mode, Gemini model/status, relative artifact paths; never stores API keys) |

[↑ Back to Index](#index)

---

## 24. Dataset Information and Attribution

| Dataset File | Classification | Description & Attribution |
| :--- | :--- | :--- |
| `dataset/OpenSSH_2k.log` | Genuine / External Dataset | 2,000-line OpenSSH authentication log sample (`225,216` bytes, SHA-256 `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`) from the open-source **LogPAI Loghub** dataset collection ([github.com/logpai/loghub](https://github.com/logpai/loghub)), used for academic forensic evaluation. |
| `dataset/sample_auth_logs.csv` | Sample Test Data (Synthetic) | 31 synthetic CSV log rows created strictly for software testing and demonstration (contains benign logins, internal failed login, off-hours service login, and simulated brute-force/invalid-user entries). |
| `dataset/sample_auth_logs.txt` | Sample Test Data (Synthetic) | 26 synthetic syslog-format lines created strictly for parser testing. |

[↑ Back to Index](#index)

---

## 25. Sample Analysis Results

The following metrics were directly observed in an actual generated report (`output/OpenSSH_2k_report_20261221_112820.txt`) from running K-FORENSIC AI on `dataset/OpenSSH_2k.log` with `contamination=0.05`. These figures describe **this specific 2,000-record dataset only** and should not be treated as universal detection accuracy or general benchmark performance.

| Metric | Observed Result (`OpenSSH_2k.log`) |
| :--- | :--- |
| **Evidence File & Size** | `OpenSSH_2k.log` (`219.94 KB` / `225,216` bytes) |
| **SHA-256 (Pre & Post)** | `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f` (Verified unmodified) |
| **Records Parsed** | `2,000` (`Dec 10 06:55:46` to `Dec 10 11:04:45`) |
| **Unique Usernames / Source IPs** | `66` unique usernames / `30` unique IPv4 addresses |
| **Event Breakdown** | `FAILED_LOGIN`: `895` (`44.8%`), `CONNECTION_CLOSED`: `501` (`25.1%`), `INVALID_USER`: `365` (`18.2%`), `SYSTEM_EVENT`: `152` (`7.6%`), `BREAKIN_ATTEMPT`: `85` (`4.2%`), `SUCCESSFUL_LOGIN`: `2` (`0.1%`) |
| **Isolation Forest Output** | Normal: `1,909` \| Anomaly: `91` (`4.5%`) |

*Note on parser refinement:* In that earlier `11:28:20` report, daemon words such as `"authentication"` were extracted as usernames on disconnect messages; `v1.0.0` updated `NON_USER_TOKENS` in `main.py` to exclude `"authentication"`, `"auth"`, `"method"`, and `"methods"` during username extraction.

[↑ Back to Index](#index)

---

## 26. Screenshots

### Windows 11 (PowerShell) — Upgraded Cybersecurity Dashboard

![Header Banner, SYSTEM STATUS Panel & Step 1](screenshots/08_dashboard_banner_status.png)

![Two-Column Main Menu, Analysis Modes & Evidence Datasets](screenshots/09_dashboard_menu_modes_datasets.png)

![SHA-256 Fingerprint, ML Settings, Case Config & Pre-Execution Review](screenshots/10_dashboard_integrity_case_review.png)

![Pipeline Execution Progress Bars, Case Creation & Integrity Verification](screenshots/11_dashboard_execution_progress.png)

![Event Breakdown, Extracted Strings, ML Evaluation & Suspicious Findings](screenshots/12_dashboard_ml_tables_anomalies.png)

![Gemini AI Interpretation, Case Artifacts & Post-Analysis Actions](screenshots/13_dashboard_gemini_ai_artifacts.png)

![Help & Beginner Guide Dashboard](screenshots/14_dashboard_help_guide.png)

### Earlier Terminal Views & Kali Linux Execution

![Windows PowerShell Classic Banner and Step 1](screenshots/02_windows_powershell_banner.png)

![Kali Linux First Launch and Banner](screenshots/01_kali_first_launch_banner.png)

![Kali Linux API Key Setup and Dataset Selection](screenshots/03_api_key_setup_dataset_selection.png)

![SHA-256 Integrity and Case Configuration](screenshots/04_sha256_integrity_case_config.jpg)

![Automatic Case Creation, Execution Progress, and Gemini Failover](screenshots/05_case_execution_and_failover.jpg)

![Results Summary and Isolation Forest Anomalies](screenshots/06_results_ml_anomaly_summary.jpg)

![Gemini AI Interpretation and Case Artifact Paths](screenshots/07_gemini_ai_report_and_case_files.jpg)

[↑ Back to Index](#index)

---

## 27. Limitations

- **Supported Formats:** Supports text-based `.csv`, `.txt`, and `.log` files; binary forensic formats (`.evtx`, `.pcap`, disk images, memory dumps) are rejected safely and not parsed.
- **IPv4 Extraction:** Extracts IPv4 addresses via regex and `ipaddress.IPv4Address`; IPv6 addresses are not currently extracted.
- **Single-Host Context:** Analyzes one log file per run without cross-correlating host process trees, firewall captures, or memory artifacts.
- **Statistical Sensitivity:** Isolation Forest flags mathematical outliers within the current file rather than comparing against multi-week historical baselines; very small logs (`< 10` lines) provide weaker statistical baselines.
- **External API Availability:** Gemini AI features depend on internet connectivity, API quota limits, and model availability; offline environments must use `Local ML Only`.

[↑ Back to Index](#index)

---

## 28. Forensic Considerations

- **An anomaly detected by Isolation Forest is not automatically proof of malicious activity or compromise.** Rare legitimate activity (scheduled backups, off-hours maintenance, infrequent admin commands) can receive negative anomaly scores.
- **Gemini output is an investigative aid, not an independent forensic conclusion.** K-FORENSIC AI is **not** an autonomous forensic investigation system.
- The human investigator must validate every flagged log entry, timestamp, account, and AI observation directly against primary evidence and corroborating host/network logs before drawing forensic conclusions.

[↑ Back to Index](#index)

---

## 29. Troubleshooting

| Issue | Likely Cause | Resolution |
| :--- | :--- | :--- |
| PowerShell blocks `.venv\Scripts\Activate.ps1` | Windows ExecutionPolicy restriction | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then re-run `.\.venv\Scripts\Activate.ps1` |
| `externally-managed-environment` on Kali/Ubuntu | Installing with system `pip` instead of a venv | Create and activate `.venv` with `python3 -m venv .venv && source .venv/bin/activate` before `pip install -r requirements.txt` |
| `HTTP 401` / `403` from Gemini | Invalid, expired, or restricted API key | Replace key in Step 1 (`[2] Update / Replace Gemini API Key`) with a valid key from Google AI Studio |
| `HTTP 429` or `503` / Slow Gemini reply | Free-tier rate limit or temporary model congestion | The tool automatically fails over across working models after `18s` timeout; use `--skip-ai` or `Local ML Only` for instant offline analysis |
| Terminal shows raw `[96m` codes or broken box glyphs | Legacy console or `NO_COLOR` / non-UTF-8 pipe | Ensure `colorama` is installed; set UTF-8 encoding or let the automatic ASCII fallback handle narrow/piped terminals |

[↑ Back to Index](#index)

---

## 30. Future Improvements

- Support for IPv6 address extraction and geolocation/ASN enrichment when offline databases are provided.
- Multi-file correlation across combined SSH, `sudo`, and web/firewall log sources inside a single case directory.
- Optional export of normalized timeline artifacts and unit test suite (`pytest`) in CI for automated cross-platform verification.
- Configurable custom regex profiles for specialized syslog/application formats.

[↑ Back to Index](#index)

---

## 31. Author Information

- **Author:** Kushal Kumawat
- **Program:** M.Sc. Digital Forensics and Information Security
- **Institution:** National Forensic Sciences University (NFSU), Jaipur Campus
- **Repository:** [github.com/Kushal96499/k-forensic-ai](https://github.com/Kushal96499/k-forensic-ai)

[↑ Back to Index](#index)

---

## 32. Academic Context

Developed as **Practical No. 14** (*AI-Assisted Digital Forensic Analysis using Python and Open-Source Forensic Datasets*) under the M.Sc. Digital Forensics and Information Security curriculum at National Forensic Sciences University (NFSU), Jaipur Campus. The project emphasizes forensic evidence preservation, transparent ML feature engineering, clear separation between synthetic test data and genuine open-source datasets, and responsible AI-assisted triage.

[↑ Back to Index](#index)

---

## 33. License

This project is licensed under the **MIT License** — see [`LICENSE`](LICENSE) for full terms.

*Trademark / Logo Note:* The National Forensic Sciences University (NFSU) name is referenced solely for academic attribution (Practical No. 14, NFSU Jaipur). Institutional and personal image assets (`assets/nfsu_logo.*` and `assets/kushal_portrait.*`) are excluded from public Git redistribution via `.gitignore`; when absent, `K-FORENSIC AI` automatically displays its clean ASCII terminal banner. Official university information is available at [nfsu.ac.in](https://www.nfsu.ac.in/).

[↑ Back to Index](#index)
