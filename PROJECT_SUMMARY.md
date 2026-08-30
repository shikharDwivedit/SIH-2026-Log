# ULPF — Universal Log Pre-processing Framework: Complete Project Summary

---

## 🚀 Executive Summary

The **Universal Log Pre-processing Framework (ULPF)** is an enterprise-grade log ingestion, normalization, and machine learning anomaly detection engine. ULPF solves the problem of log fragmentation across modern enterprise IT and cybersecurity environments. 

Security Information and Event Management (SIEM) tools struggle with disparate, vendor-proprietary log formats (Syslog, CEF, LEEF, JSON, XML, CSV, Key-Value, raw text). ULPF acts as the high-speed front-line processing gateway that:

1. **Auto-detects and fingerprints** raw log formats with high confidence.
2. **Parses and normalizes** raw log payloads into a standardized **Canonical Security Event** schema (`ulpf.cse/v2`), aligned with **OCSF 1.1** (Open Cybersecurity Schema Framework).
3. **Guarantees cryptographic chain-of-custody** by computing immutable SHA-256 raw-payload hashes for deduplication and forensic auditing.
4. **Executes real-time Machine Learning Anomaly Detection** using **Scikit-Learn IsolationForest**, feature vectorization, entropy scoring, and security attack pattern matching.
5. **Provides an interactive, real-time Web Dashboard** for live stats, event queries, risk filtering, and payload inspection.

---

## 🏛️ System Architecture

ULPF follows a modular, decoupled tier architecture:

```
                          ┌──────────────────────────────────────────────┐
                          │            Raw Log Sources                   │
                          │ (Syslog, CEF, LEEF, JSON, XML, CSV, Text)    │
                          └──────────────────────┬───────────────────────┘
                                                 │
                                                 ▼
                          ┌──────────────────────────────────────────────┐
                          │         Node.js Ingestion Backend            │
                          │              (Port 8080)                     │
                          ├──────────────────────────────────────────────┤
                          │  • Format Fingerprinter                      │
                          │  • Modular Parser Registry (8 Plugins)       │
                          │  • CSE v2 Normalization Engine               │
                          │  • SHA-256 Deduplication & SQLite Store      │
                          └───────┬──────────────────────────────┬───────┘
                                  │                              │
        Real-Time ML Query        │                              │ Web UI Dashboard
     (FastAPI / Scikit-Learn)     ▼                              ▼
┌─────────────────────────────────────────┐          ┌───────────────────────────┐
│     Python ML Service (Port 5000)       │          │   Interactive Web UI      │
├─────────────────────────────────────────┤          │   (http://localhost:8080) │
│ • Isolation Forest Anomaly Detection    │          └───────────────────────────┘
│ • Text Entropy & Feature Scaling        │
│ • Attack Signatures & Risk Scoring      │
└─────────────────────────────────────────┘
```

---

## 📂 Project Directory Structure

```
ulpf/
├── .env                       # Active environment configuration
├── .env.example               # Environment template
├── package.json               # Node.js dependencies & test scripts
├── docker-compose.yml         # Container orchestration manifest
├── Dockerfile                 # Container build instructions
├── demo-events.sh             # Demo script populating 30 multi-format events
├── test-ulpf.sh               # E2E 10-step endpoint validation script
├── test-ml-integration.sh     # ML API test script
├── README.md                  # Quick reference documentation
├── RUN_AND_TEST_GUIDE.md      # Complete execution, testing & API guide
├── PROJECT_SUMMARY.md         # This comprehensive master summary
│
├── python_ml/                 # Dedicated Python Machine Learning Service
│   ├── app.py                 # FastAPI Web API application
│   ├── detector.py            # IsolationForest + Attack Signature Engine
│   ├── extractor.py           # Log entropy, feature vectorization & scaling
│   ├── schemas.py             # Pydantic data schemas
│   ├── requirements.txt       # Python dependencies (scikit-learn, fastapi, uvicorn)
│   └── run.py                 # Python service entry point (Port 5000)
│
├── src/                       # Modular Node.js Backend Framework
│   ├── config/                # Environment (.env) & SQLite database setup
│   │   ├── env.js
│   │   └── database.js
│   ├── models/                # SQLite EventRepository & Zod schemas
│   │   ├── eventRepository.js
│   │   └── types.js
│   ├── fingerprint/           # Log format auto-detection engine
│   │   └── fingerprinter.js
│   ├── parsers/               # Universal Parser Registry & Plugins
│   │   └── parserRegistry.js
│   ├── services/              # Ingestion, query & Python ML client services
│   │   ├── ingestionService.js
│   │   ├── eventService.js
│   │   └── mlServiceClient.js
│   ├── controllers/           # HTTP Request Controllers
│   │   ├── eventController.js
│   │   ├── mlController.js
│   │   ├── healthController.js
│   │   └── parserController.js
│   ├── routes/                # Fastify Route Plugins
│   │   ├── eventRoutes.js
│   │   ├── mlRoutes.js
│   │   ├── healthRoutes.js
│   │   └── parserRoutes.js
│   ├── app.js                 # Fastify Application Build Factory
│   ├── server.js              # Server process entry point (Port 8080)
│   ├── cse.js                 # Canonical Security Event factory
│   └── ml-anomaly.js          # Embedded fallback ML anomaly detector
│
├── public/                    # Web Dashboard
│   └── index.html             # Real-time event inspector & chart dashboard
│
└── tests/                     # 23 Passing Automated Unit & Integration Tests
    ├── architecture.test.js   # Modular layers & universal parsing test
    ├── core.test.js           # Fingerprinting, deduplication & CSE test
    ├── ml.test.js             # Statistical ML anomaly detector test
    └── service.test.js        # Fastify API endpoint test
```

---

## 🔍 Key Framework Components

### 1. Universal Log Parser Registry
ULPF auto-detects and normalizes all major log formats into standardized fields:

| Log Format | Fingerprint Logic | Extracted Core Fields |
|------------|-------------------|-----------------------|
| **JSON** | `{` or `[` starting brace | Parses JSON object, extracts timestamp, actor, severity, message, and unknown vendor attributes. |
| **Syslog** | `<priority>` header pattern | RFC 5424 & RFC 3164 BSD formats. Extracts priority, hostname, app name, timestamp, message. |
| **CEF** | `CEF:version|vendor|...` | Common Event Format headers + extension key-values (`src`, `dst`, `spt`, `dpt`, `msg`). |
| **LEEF** | `LEEF:version|vendor|...` | Log Event Extended Format key-values (`src`, `dst`, `srcPort`, `dstPort`). |
| **XML** | `<tag>content</tag>` structure | Extracts XML leaf tags (`<TargetUserName>`, `<TimeCreated>`) and tag attributes into CSE fields. |
| **CSV** | Comma / tab delimiter | Index-mapped column fields (`col_1`, `col_2`, ...). |
| **Key-Value**| `key=value` or `key:value` pairs | Extracts arbitrary key-value assignments (`user=alice src_ip=10.0.0.1 action=login`). |
| **Text** | Fallback for raw text | Smart heuristic regex engine extracting IPv4s, timestamps, severity keywords (`ERROR`, `WARN`, `CRITICAL`), usernames, and ports. |

---

### 2. Canonical Security Event (`ulpf.cse/v2`)
Every log is normalized into a Zod-validated schema aligned with OCSF 1.1:

```json
{
  "event_id": "c89b3f41-47a8-4c8d-98e3-0d5b62b1a110",
  "schema_version": "ulpf.cse/v2",
  "observed_at": "2024-01-15T12:30:00.000Z",
  "ingested_at": "2026-08-30T20:15:00.000Z",
  "source_name": "edge-firewall",
  "raw_format": "syslog",
  "raw_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "raw": "<34>1 2024-01-15T12:30:00Z fw01 kernel - - Failed login attempt from 192.168.1.50",
  "severity": "High",
  "severity_id": 4,
  "event_type": "kernel",
  "src_ip": "192.168.1.50",
  "anomaly_score": 0.78,
  "behavior_cluster": "CRITICAL",
  "attributes": {
    "ml_analysis": {
      "is_anomaly": true,
      "risk_level": "CRITICAL",
      "anomaly_reasons": [
        "High Isolation Forest anomaly score",
        "Detected known security attack pattern"
      ],
      "provider": "python_fastapi"
    }
  }
}
```

---

### 3. Machine Learning Anomaly Engine
ULPF features a dedicated **Python Machine Learning Engine** (`python_ml/`):

- **Algorithm**: `scikit-learn` `IsolationForest` (100 estimators, unsupervised contamination scaling).
- **Feature Extractor**:
  - **Log Entropy**: Shannon entropy calculations on raw string payloads.
  - **Port Risk**: High-risk sensitive port identification (22, 23, 3389, 445, 1433, 3306, 5432).
  - **Temporal Skew**: Ingestion lag vs event observation time.
  - **Quality Metrics**: Missing required fields ratio and parse error penalty.
- **Attack Pattern Recognition**: Signatures for Brute Force, Port Scanning, Data Exfiltration, Privilege Escalation, and Malware.
- **Real-Time Automated Ingestion Pipeline**: Every event ingested through `POST /v1/events` or `POST /v1/events/batch` is **automatically analyzed by ML in real time** before persistence.

---

## 📡 Complete REST API Endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Ingestion backend liveness status |
| `GET` | `/ready` | Database & parser registry readiness |
| `GET` | `/v1/parsers` | List registered parser plugins and formats |
| `POST` | `/v1/events` | Ingest single raw log event (auto-fingerprinted & ML scored) |
| `POST` | `/v1/events/batch` | Ingest up to 10,000 log events in a single batch |
| `GET` | `/v1/events` | Query and list normalized CSE events with pagination |
| `GET` | `/v1/events/:event_id` | Retrieve normalized CSE event JSON |
| `GET` | `/v1/events/:event_id/raw` | Retrieve exact original raw payload for forensic auditing |
| `POST` | `/v1/ml/train` | Train Isolation Forest ML model on ingested SQLite events |
| `POST` | `/v1/ml/analyze/event` | Analyze a specific event for ML anomalies |
| `POST` | `/v1/ml/analyze/batch` | Perform batch ML anomaly analysis |
| `GET` | `/v1/ml/stats` | Retrieve window anomaly statistics and recent risk distribution |
| `GET` | `/v1/ml/status` | Retrieve Python ML model status and health |

---

## ⚡ Quick Start & Execution Commands

### 1. Start the Node.js Ingestion Backend
```bash
npm install
npm start
# Listens on http://localhost:8080
```

### 2. Start the Python ML Service
```bash
cd python_ml
pip install -r requirements.txt
python3 run.py
# Listens on http://localhost:5000
```

### 3. Run Automated Tests
```bash
npm test
```

### 4. Populate Live Demo Events & View Dashboard
```bash
# Ingest 30 multi-format demo events
bash demo-events.sh

# Open Dashboard in browser
# → http://localhost:8080/
```

---

*Summary prepared for ULPF framework repository.*
