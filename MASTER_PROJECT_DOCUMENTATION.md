# Universal Log Pre-processing Framework (ULPF) — Master Technical Documentation

> **SIH 2026 Problem Statement Deliverable** | **Universal Log Ingestion, Normalization & Unsupervised ML Platform**

---

## 📑 1. Executive Summary & Problem Statement Alignment

Modern enterprise IT and cybersecurity environments generate massive volumes of logs across heterogeneous systems — firewalls, routers, servers, operating systems, cloud providers (AWS, Azure, GCP), containers (Kubernetes), endpoint tools, identity management systems, and AI workloads. These logs arrive in highly fragmented, vendor-proprietary formats: **JSON, Syslog (RFC 5424 / RFC 3164), CEF, LEEF, XML, CSV, Key-Value, and Plain Text**.

Log format diversity severely impairs centralized monitoring, threat detection, incident response, and SIEM/Data Lake integration. Security operations teams waste hundreds of hours maintaining custom parsers.

The **Universal Log Pre-processing Framework (ULPF)** is a vendor-agnostic, enterprise-grade processing gateway that ingests logs of any format, automatically fingerprints schemas, normalizes events into a Canonical Security Event taxonomy (`ulpf.cse/v2` aligned with **OCSF 1.1**), guarantees cryptographic SHA-256 raw payload retention for forensic auditability, and detects zero-day anomalies using unsupervised Machine Learning (Isolation Forest).

---

## ✅ 2. SIH Problem Statement Requirements Mapping Matrix

| Req ID | SIH Requirement Description | ULPF Technical Implementation | Status |
|--------|-----------------------------|-------------------------------|--------|
| **Req (a)** | **Preserve complete raw event data without information loss** | Exact raw payload string is preserved losslessly in `raw`. An immutable SHA-256 hash (`raw_hash`) guarantees cryptographic chain of custody for forensic audits. Zero payload truncation or alteration. | ✅ **100% Implemented** |
| **Req (b)** | **Extract and parse source-specific attributes** | Structured JSON `attributes` sub-object extracts key-values, RFC syslog headers, priority codes, CloudTrail IAM ARNs, LLM prompt/token metrics, network ports, and vendor flags. | ✅ **100% Implemented** |
| **Req (c)** | **Normalize fields into a common event taxonomy** | Standardized into `ulpf.cse/v2` Canonical Security Event schema (aligned with **OCSF 1.1** taxonomy) with Zod runtime validation. | ✅ **100% Implemented** |
| **Req (d)** | **Maintain traceability between normalized & original events** | SHA-256 `raw_hash` digest links normalized event to original raw payload. Forensics API `/v1/events/:event_id/raw` retrieves exact raw text. | ✅ **100% Implemented** |
| **Req (e)** | **Plug-and-play onboarding of new log sources** | Automated FileWatcher (`./watch_dir`) + regex Fingerprinter + Runtime Dynamic Parser Registration API (`POST /v1/parsers`). | ✅ **100% Implemented** |
| **Req (f)** | **Unified visibility across enterprise environments** | Interactive Operations Center Web Dashboard (`http://localhost:8080/`) featuring ChaiCode UI aesthetics, real-time Chart.js spectrums, and log table filtering. | ✅ **100% Implemented** |
| **Req (g)** | **Efficient SIEM and Data Lake integration** | SQLite relational storage (`data/ulpf.sqlite`) + Fastify JSON REST API export pipeline. | ✅ **100% Implemented** |
| **Req (h)** | **AI/ML-ready security & operational analytics** | 8D vectorization (Shannon Entropy, Port Risk Weighting, Ingestion Lag, Structural Complexity) + Scikit-Learn Isolation Forest. | ✅ **100% Implemented** |
| **Req (i)** | **Reduced parser development effort** | Multi-format fingerprinter auto-detects 8+ formats out of the box (JSON, Syslog, CEF, LEEF, XML, CSV, Key-Value, Text). | ✅ **100% Implemented** |
| **Req (j)** | **Deployable in an air-gapped network** | 100% local dependencies (embedded SQLite + embedded Node.js fallback ML + Python FastAPI ML service). Zero internet connectivity required. | ✅ **100% Implemented** |
| **Req (k)** | **Packaged in a container (Platform independent)** | Containerized via `Dockerfile` and `docker-compose.yml`. Single command launch (`docker compose up --build`). | ✅ **100% Implemented** |

---

## 🏛️ 3. Architecture & Data Pipeline

```mermaid
flowchart TD
    A[Heterogeneous Log Sources\nJSON, Syslog, CEF, LEEF, XML, CSV, KV, Text, Cloud, AI] -->|HTTP POST / POST Batch / FileWatcher| B[Node.js Fastify Backend\nPort 8080]
    
    subgraph Ingestion Pipeline
        B --> C[Log Format Fingerprinter\nRegex Heuristics & Confidence Scoring]
        C --> D[Universal Parser Registry\n8 Plugins + Dynamic Parser API]
        D --> E[CSE Normalization Engine\nulpf.cse/v2 Schema & OCSF 1.1 Alignment]
        E --> F[SHA-256 Hash Engine\nImmutable Chain of Custody]
    end
    
    F --> G[(SQLite Database\ndata/ulpf.sqlite)]
    
    subgraph Machine Learning Anomaly Engine
        G -->|8D Vectorization| H[Python FastAPI ML Service\nPort 5000 / Scikit-Learn IsolationForest]
        H -->|Anomaly Score & Risk Level| G
    end

    G --> I[ChaiCode Style Operations Center UI\nhttp://localhost:8080]
```

### Event Lifecycle:
1. **Ingestion**: Raw logs enter via `POST /v1/events`, `POST /v1/events/batch`, or drop into `./watch_dir/`.
2. **Fingerprinting**: `fingerprinter.js` scores log content against regex patterns to identify format format (`json`, `syslog`, `cef`, `leef`, `xml`, `csv`, `kv`, `text`).
3. **Parsing & Extraction**: Matching parser extracts fields (`observed_at`, `severity`, `actor_user`, `src_ip`, `dst_ip`, `event_type`, `message`, `attributes`).
4. **CSE Normalization**: `createCse()` maps extracted fields onto `ulpf.cse/v2` schema (OCSF 1.1) and calculates SHA-256 digest (`raw_hash`).
5. **Deduplication & Storage**: `EventRepository` checks `raw_hash` uniqueness in SQLite database (`data/ulpf.sqlite`). If duplicate, returns `duplicate: true`.
6. **ML Anomaly Scoring**: 8D vectorizer calculates Shannon Entropy, port risk, ingestion lag, and complexity, passing features to Scikit-Learn IsolationForest.
7. **Real-time Visualization**: Web dashboard displays format spectrum, threat line profile, SHA-256 verifier tool, and log table.

---

## 📂 4. Complete Project Directory Structure & File Guide

```
ulpf/
├── .env                         # Active environment configuration variables
├── .env.example                 # Environment variables template
├── package.json                 # Node.js dependencies, scripts & Vitest runner
├── package-lock.json            # Node.js locked dependency tree
├── docker-compose.yml           # Single-command Docker multi-container manifest
├── Dockerfile                   # Node.js backend container image specification
├── Dockerfile.ml                # Python FastAPI Isolation Forest ML container spec
├── run.sh                       # Unified master launch script (Tests + Services + Demo)
├── test-benchmark.sh            # High-throughput Big Data stress test CLI script
├── demo-events.sh               # Ingests 30 multi-format sample logs for evaluation
├── install.sh                   # Environment & dependency setup installer
├── ARCHITECTURE.md              # Architecture specification & Mermaid diagrams
├── DEMO_GUIDE.md                # 2-Minute hackathon presentation video script & CLI guide
├── PRESENTATION_SLIDES.md       # 5-Slide technical presentation deck outline for judges
├── PROJECT_SUMMARY.md           # Framework overview & operational summary
├── RUN_AND_TEST_GUIDE.md        # API reference, testing & troubleshooting guide
├── MASTER_PROJECT_DOCUMENTATION.md # This comprehensive master technical specification
│
├── python_ml/                   # Standalone Python Machine Learning Service
│   ├── app.py                   # FastAPI application routes (/v1/ml/train, /v1/ml/score, /v1/ml/status)
│   ├── detector.py              # Scikit-Learn IsolationForest model + signature risk engine
│   ├── extractor.py             # 8D feature extraction, Shannon Entropy calculation & scaling
│   ├── schemas.py               # Pydantic data validation schemas
│   ├── requirements.txt         # Python dependencies (scikit-learn, fastapi, uvicorn, numpy)
│   └── run.py                   # Python service launcher (Port 5000)
│
├── src/                         # Modular Node.js Backend Framework
│   ├── config/                  # Configuration modules
│   │   ├── env.js               # Environment variable loader
│   │   └── database.js          # SQLite database connection factory & WAL mode setup
│   ├── models/                  # Data layer & validation schemas
│   │   ├── eventRepository.js   # SQLite CRUD queries, batch transactions & deduplication
│   │   └── types.js             # Zod validation schemas for Canonical Security Events
│   ├── fingerprint/             # Log format auto-detection engine
│   │   └── fingerprinter.js     # Regex fingerprinting engine with confidence scoring
│   ├── parsers/                 # Universal Parser Registry & Plugins
│   │   └── parserRegistry.js    # 8 built-in parsers + registerCustom dynamic parser engine
│   ├── services/                # Business logic services
│   │   ├── ingestionService.js  # Ingestion workflow controller & SQLite write lock queue
│   │   ├── eventService.js      # Event querying & forensic log retrieval service
│   │   ├── mlServiceClient.js   # HTTP client communicating with Python ML service
│   │   └── fileWatcherService.js# Plug-and-Play directory watcher watching ./watch_dir
│   ├── controllers/             # Fastify HTTP request handlers
│   │   ├── eventController.js   # /v1/events & /v1/events/batch handlers
│   │   ├── mlController.js      # /v1/ml/train & /v1/ml/status handlers
│   │   ├── healthController.js  # /health handler
│   │   └── parserController.js  # GET /v1/parsers & POST /v1/parsers handlers
│   ├── routes/                  # Fastify domain route plugins
│   │   ├── eventRoutes.js
│   │   ├── mlRoutes.js
│   │   ├── healthRoutes.js
│   │   └── parserRoutes.js
│   ├── app.js                   # Fastify Application Build Factory
│   ├── server.js                # Server entry point (Port 8080)
│   ├── cse.js                   # Canonical Security Event factory & SHA-256 calculator
│   ├── benchmark.js             # Standalone 5,000 log throughput benchmark runner
│   └── ml-anomaly.js            # Embedded fallback JavaScript statistical ML anomaly detector
│
├── public/                      # ChaiCode-Inspired Web Operations Center
│   └── index.html               # Multi-tab UI dashboard, SHA-256 verifier, live stress test runner
│
└── tests/                       # Automated Test Suite (24 Passing Unit & E2E Tests)
    ├── architecture.test.js     # Architecture modularity & universal parsing tests
    ├── core.test.js             # Fingerprinting, deduplication & CSE taxonomy tests
    ├── ml.test.js               # Statistical & Isolation Forest ML anomaly detector tests
    └── service.test.js          # Fastify API endpoints & dynamic parser registration tests
```

---

## 🏷️ 5. Canonical Security Event Schema (`ulpf.cse/v2`)

Every raw log event (whether JSON, Syslog, CEF, LEEF, XML, CSV, Key-Value, or Text) is transformed into a Zod-validated schema aligned with **OCSF 1.1**:

```json
{
  "event_id": "c89b3f41-47a8-4c8d-98e3-0d5b62b1a110",
  "schema_version": "ulpf.cse/v2",
  "observed_at": "2026-08-31T10:00:00.000Z",
  "ingested_at": "2026-08-31T10:00:01.000Z",
  "clock_skew_ms": 1000,
  "source_name": "edge-firewall",
  "source_ip": "192.168.1.1",
  "raw_format": "syslog",
  "raw_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "raw": "<34>1 2026-08-31T10:00:00Z fw01 kernel - - Connection refused from 192.168.1.100",
  "severity": "High",
  "severity_id": 4,
  "src_severity": "34",
  "event_type": "network.connection_refused",
  "actor_user": null,
  "src_ip": "192.168.1.100",
  "src_port": 54321,
  "dst_ip": "10.0.0.50",
  "dst_port": 443,
  "protocol": "TCP",
  "hostname": "fw01",
  "message": "Connection refused from 192.168.1.100",
  "attributes": {
    "syslog_priority": 34,
    "facility": 4,
    "app_name": "kernel"
  },
  "processing_status": "parsed",
  "anomaly_score": 0.12
}
```

---

## 🧠 6. Machine Learning Anomaly Detection Architecture

ULPF implements a **Dual-Engine Machine Learning Architecture**:
1. **Primary Python Service (`python_ml/`)**: FastAPI web service using **Scikit-Learn IsolationForest** (trained live on ingested event batches).
2. **Embedded JS Fallback (`src/ml-anomaly.js`)**: Pure JavaScript statistical anomaly detector ensuring standalone operation in air-gapped systems without Python.

### 8D Feature Vectorization:
Every log event is converted into an 8-dimensional numerical feature vector:
1. `shannon_entropy`: Text entropy of raw payload ($H(X) = -\sum p(x) \log_2 p(x)$). High entropy indicates obfuscated code, encrypted malware, or base64 payloads.
2. `raw_length`: Character length of raw payload.
3. `ingestion_lag_sec`: Time delta between log observation timestamp and ingestion timestamp.
4. `port_risk_score`: Weight assigned to high-risk administrative network ports (SSH 22, RDP 3389, Telnet 23, SMB 445).
5. `severity_weight`: Numerical severity mapping (Critical: 5.0, High: 4.0, Medium: 3.0, Low: 2.0, Info: 1.0).
6. `attribute_count`: Structural complexity count of extracted vendor key-value pairs.
7. `digit_ratio`: Ratio of numeric digits to total payload length.
8. `special_char_ratio`: Ratio of special characters (`!@#$%^&*()<>={}`) indicating injection attacks.

---

## 📡 7. REST API Reference

| Method | Endpoint | Description | Sample Payload / Response |
|--------|----------|-------------|---------------------------|
| `GET` | `/health` | Service liveness & active fingerprinter count | `{"status":"ok","parsers_count":8}` |
| `GET` | `/v1/parsers` | List registered log parser plugins | `[{"id":"generic.json","formats":["json"]}]` |
| `POST` | `/v1/parsers` | Dynamically register a custom log parser at runtime | `{"id":"custom.cisco","format":"cisco","regex":"..."}` |
| `POST` | `/v1/events` | Ingest single raw event (JSON, Syslog, CEF, XML, etc.) | `POST raw text or JSON` $\rightarrow$ `{"event":{...},"duplicate":false}` |
| `POST` | `/v1/events/batch` | Batch ingest up to 10,000 raw events | `{"events":["raw1","raw2"]}` $\rightarrow$ `{"ingested":2,"duplicates":0}` |
| `GET` | `/v1/events` | Query normalized CSE events with search & severity filters | `GET /v1/events?severity=High&limit=50` |
| `GET` | `/v1/events/:event_id/raw` | Retrieve exact original raw payload for forensic audit | `Returns exact losslessly preserved raw string` |
| `POST` | `/v1/ml/train` | Trigger Isolation Forest ML model training pass | `{"events_used":50,"features_learned":8}` |

---

## ⚡ 8. Execution, Testing & Performance Benchmarking Guide

### A. Quick Start Single-Command Launcher
```bash
./run.sh
```
*Executes test suite, starts backend & Python ML services, ingests initial demo logs, and opens `http://localhost:8080/`.*

### B. High-Throughput Big Data Benchmark
To demonstrate **~1,000 events/sec** throughput to hackathon judges:
```bash
./test-benchmark.sh
```

### C. Run Automated Test Suite
```bash
npm test
```
*Executes all 24 Vitest unit and integration test cases.*

### D. Single-Command Docker Deployment
```bash
docker compose up --build
```
*Spins up Python ML container (Port 5000) and Node.js Backend container (Port 8080).*
