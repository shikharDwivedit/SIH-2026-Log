# Universal Log Pre-processing Framework (ULPF)

**⚡ [COMPREHENSIVE RUN & TEST GUIDE](RUN_AND_TEST_GUIDE.md) — Step-by-step setup, running, and API examples**  
**📖 [Complete Documentation Index](INDEX.md) | [Single Consolidated Guide](COMPLETE_DOCUMENTATION.md)**

ULPF is an enterprise-grade Universal Log Pre-processing Framework that ingests raw logs of any format (JSON, Syslog, CEF, LEEF, CSV, XML, text), fingerprints formats automatically, normalizes them into Canonical Security Events (`ulpf.cse/v2`), guarantees SHA-256 chain-of-custody raw hash integrity, and executes Machine Learning anomaly detection powered by Scikit-Learn IsolationForest.

---

## ✨ Features

- **Multi-Format Ingestion**: Auto-detects and parses JSON, Syslog (RFC 5424/3164), CEF, LEEF, XML, CSV, Key-Value, and raw text.
- **Canonical Schema (`ulpf.cse/v2`)**: Standardized security event format aligned with OCSF 1.1.
- **Cryptographic Deduplication**: Fast SHA-256 raw-hash verification to eliminate duplicate logs.
- **Dedicated Python Machine Learning Engine**: `scikit-learn` IsolationForest + Z-score anomaly scoring + security attack pattern detection (Brute Force, Port Scan, Data Exfiltration, Privilege Escalation, Malware).
- **Embedded Hybrid Resilience**: Automatic fallback model in Node.js when Python ML service is offline.
- **Interactive UI Dashboard**: Real-time web visualization at `http://localhost:8080/`.

---

## 🏗️ Project Architecture

```
ulpf/
├── python_ml/                 # Dedicated Python Machine Learning Service (FastAPI + IsolationForest)
│   ├── app.py                 # FastAPI service endpoints
│   ├── detector.py            # Isolation Forest & Attack Pattern Engine
│   ├── extractor.py           # Log entropy & feature vectorization
│   └── run.py                 # Service runner (Port 5000)
├── src/                       # Modular Node.js Backend Engine
│   ├── config/                # Environment (.env) & database setup
│   ├── models/                # EventRepository & CSE schemas
│   ├── fingerprint/           # Heuristic format detection engine
│   ├── parsers/               # Parser registry & format plugins
│   ├── services/              # Ingestion, query & Python ML client services
│   ├── controllers/           # HTTP handlers
│   ├── routes/                # Domain route plugins
│   ├── app.js                 # Fastify application factory
│   └── server.js              # Server entry point (Port 8080)
├── public/                    # Real-time Web Dashboard (index.html)
└── tests/                     # 22 Vitest Automated Unit & Integration Tests
```

---

## ⚡ Quick Start

### 1. Run Node.js Backend
```bash
npm install
npm start
# Server starts at http://localhost:8080
```

### 2. Run Python ML Service (Optional, but recommended)
```bash
cd python_ml
pip install -r requirements.txt
python3 run.py
# ML Service starts at http://localhost:5000
```

### 3. Send Demo Log Events
```bash
bash demo-events.sh
```

### 4. Run Automated Tests
```bash
npm test
```

---

## 📚 Documentation & Guides

| Guide | Description |
|-------|-------------|
| ⚡ **[RUN_AND_TEST_GUIDE.md](RUN_AND_TEST_GUIDE.md)** | Step-by-step setup, test scripts, and complete cURL API examples |
| 📖 **[COMPLETE_DOCUMENTATION.md](COMPLETE_DOCUMENTATION.md)** | Consolidated single-file manual covering design, architecture, and guides |
| 🎛️ **[DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md)** | Interactive Web Dashboard features & usage guide |
| 📐 **[ULPF_DESIGN_v2_nodejs.md](ULPF_DESIGN_v2_nodejs.md)** | Initial design specification & OCSF alignment |

---

## 📡 API Endpoints Overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Ingestion service liveness |
| `GET` | `/ready` | Storage & parser readiness |
| `GET` | `/v1/parsers` | Registered parser plugin metadata |
| `POST` | `/v1/events` | Ingest single raw log event |
| `POST` | `/v1/events/batch` | Ingest up to 10,000 log events in batch |
| `GET` | `/v1/events` | List & query normalized events |
| `GET` | `/v1/events/:event_id` | Retrieve normalized event JSON |
| `GET` | `/v1/events/:event_id/raw` | Retrieve exact original raw payload |
| `POST` | `/v1/ml/train` | Train Isolation Forest ML model |
| `POST` | `/v1/ml/analyze/event` | Analyze single event for ML anomalies |
| `POST` | `/v1/ml/analyze/batch` | Batch ML anomaly analysis |
| `GET` | `/v1/ml/stats` | Retrieve window anomaly statistics |
| `GET` | `/v1/ml/status` | Retrieve Python ML model status |