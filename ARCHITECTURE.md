# Universal Log Pre-processing Framework (ULPF) — Architecture Specification

> **SIH 2026 Evaluation Document** | **Version**: 2.1.0 (Air-Gapped & Plug-and-Play Ready)

---

## 1. Executive System Overview

The **Universal Log Pre-processing Framework (ULPF)** is a vendor-agnostic, enterprise-grade ingestion, parsing, normalization, and machine learning framework. It transforms heterogeneous, unstructured, and fragmented logs generated across hybrid multi-cloud, perimeter network devices, containers, and AI workloads into a standardized **Canonical Security Event (`ulpf.cse/v2`)** schema.

### Core Architectural Principles & Evaluation Mapping:
- **Lossless Auditability (Requirement a, d)**: Stores exact raw log payloads alongside SHA-256 cryptographic hashes (`raw_hash`) for chain-of-custody compliance and forensic auditability.
- **Zero-Setup Plug-and-Play (Requirement e, i)**: Features an automatic directory FileWatcher (`./watch_dir`) and heuristic fingerprinter that ingests and normalizes new log formats without writing custom parsers.
- **Air-Gapped & Container Native (Requirement j, k)**: Operates completely offline with local SQLite storage, embedded Python FastAPI + Isolation Forest ML, and a single-command `docker-compose up` setup.
- **AI/ML-Ready Operational Security (Requirement h)**: Vectorizes logs into 8-dimensional numerical vectors (Shannon Entropy, Port Anomalies, Ingestion Lag) to detect zero-day attacks without pre-labeled datasets.

---

## 2. End-to-End System Dataflow

```mermaid
flowchart TD
    subgraph Sources["Plug-and-Play Ingestion Sources"]
        Syslog["Network & Firewalls (Syslog, CEF, LEEF)"]
        Cloud["Cloud Services (AWS CloudTrail, Azure, GCP)"]
        Apps["Enterprise & Containers (JSON, XML, CSV, Text)"]
        AIWorkload["AI Workloads (LLM Inference, Model Audits)"]
        DirWatcher["Directory Watcher (./watch_dir Folder)"]
    end

    subgraph CoreEngine["ULPF Core Processing Pipeline"]
        Ingester["Ingestion Engine & API Server (Port 8080)"]
        Fingerprinter{"Multi-Format Fingerprinter"}
        ParserReg["Parser Registry & Normalizer"]
        CSEGen["CSE Normalization (ulpf.cse/v2)"]
        SHAHash["SHA-256 Cryptographic Hash Engine"]
    end

    subgraph MLEngine["Unsupervised Machine Learning Engine"]
        FastAPI["Python ML Microservice (Port 5000)"]
        Extractor["8D Feature Extractor (Entropy & Ports)"]
        IsoForest["Scikit-Learn Isolation Forest Model"]
    end

    subgraph StorageUI["Persistence & Enterprise Visibility"]
        SQLite[("SQLite / Data Lake Storage (ulpf.sqlite)")]
        Dashboard["Purity UI Real-Time Operations Dashboard"]
    end

    Syslog -->|POST /v1/events| Ingester
    Cloud -->|POST /v1/events| Ingester
    Apps -->|POST /v1/events/batch| Ingester
    AIWorkload -->|POST /v1/events| Ingester
    DirWatcher -->|Auto File Ingest| Ingester

    Ingester --> Fingerprinter
    Fingerprinter -->|Auto-Detect Format| ParserReg
    ParserReg -->|Extract Attributes| CSEGen
    CSEGen --> SHAHash
    CSEGen -->|Vectorize & Score| FastAPI

    FastAPI --> Extractor
    Extractor --> IsoForest
    IsoForest -->|Anomaly Score & Cluster| CSEGen

    CSEGen --> SQLite
    SQLite --> Dashboard
```

---

## 3. High-Level Component Decomposition

### A. Plug-and-Play File Watcher (`FileWatcherService`)
- Monitors configurable directory (`./watch_dir` or `/var/log`).
- Detects new log files and incremental appends.
- Reads line-by-line, parses JSON/CloudTrail batches, and ingests without manual API interaction.

### B. Multi-Format Fingerprinter (`fingerprinter.js`)
- Zero-copy regex rule engine identifying 8 formats: `json`, `syslog` (RFC 5424/3164), `cef`, `leef`, `xml`, `csv`, `kv` (Key-Value), and `text`.
- Assigns confidence scores (0.0 to 1.0) to select the optimal parser plugin automatically.

### C. CSE Normalization Engine (`cse.js` & `parserRegistry.js`)
- Standardizes raw fields into `ulpf.cse/v2` taxonomy aligned with **OCSF 1.1**.
- Maps common security attributes: `observed_at`, `source_name`, `actor_user`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `severity`, `event_type`, `action`, `outcome`.
- Preserves all unmapped vendor attributes inside the structured `attributes` JSON map (zero data loss).

### D. Unsupervised ML Anomaly Engine (`python_ml/detector.py`)
- **Model**: `sklearn.ensemble.IsolationForest(n_estimators=100, contamination=0.1)`.
- **Feature Vector**:
  1. `severity_numeric` (0 to 5)
  2. `port_anomaly` (High-risk ports: 22, 3389, 445, 1433, etc.)
  3. `is_high_port` (Ephemeral port usage > 1024)
  4. `ingestion_lag` (Difference between `observed_at` and `ingested_at`)
  5. `format_common` (Commonality weight of log format)
  6. `parse_error_present` (Binary flag for syntax errors)
  7. `missing_fields_ratio` (Ratio of null fields in CSE schema)
  8. `payload_entropy` (Shannon Entropy $H = -\sum p_i \log_2 p_i$ detecting obfuscation/exfiltration)

---

## 4. Air-Gapped Packaging & Deployment

ULPF is containerized via `Dockerfile` & `docker-compose.yml`:
- **Node.js 22 Alpine**: Runs Fastify API engine & File Watcher (Port 8080).
- **Python 3.11 Slim**: Runs FastAPI ML microservice & Scikit-Learn Isolation Forest (Port 5000).
- **Zero External Network Dependencies**: SQLite embedded database and local scikit-learn model fitting allow 100% air-gapped deployment in classified or enterprise SIEM environments.
