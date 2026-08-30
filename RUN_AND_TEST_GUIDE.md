# ULPF Execution, Testing & API Guide

Welcome to the **Universal Log Pre-processing Framework (ULPF)** guide. This document provides step-by-step instructions on setting up, running, testing, and interacting with both the **Node.js Ingestion Backend** and the **Python Machine Learning Service**.

---

## 📋 Table of Contents

1. [Prerequisites](#-prerequisites)
2. [Project Architecture Overview](#-project-architecture-overview)
3. [Running the Services](#-running-the-services)
   - [Starting the Node.js Backend](#1-starting-the-nodejs-backend)
   - [Starting the Python ML Microservice](#2-starting-the-python-ml-microservice)
   - [Using Docker Compose (Optional)](#3-using-docker-compose-optional)
4. [Running Automated Tests](#-running-automated-tests)
   - [Node.js Unit & Integration Tests](#nodejs-unit--integration-tests)
   - [Python ML Model Verification](#python-ml-model-verification)
   - [End-to-End Test Scripts](#end-to-end-test-scripts)
5. [Complete API Reference & Examples](#-complete-api-reference--examples)
   - [1. Ingest Single Log Event](#1-ingest-single-log-event)
   - [2. Ingest Batch of Log Events](#2-ingest-batch-of-log-events)
   - [3. List & Search Events](#3-list--search-events)
   - [4. Retrieve Specific Normalized Event](#4-retrieve-specific-normalized-event)
   - [5. Retrieve Raw Original Payload](#5-retrieve-raw-original-payload)
   - [6. Train Machine Learning Model](#6-train-machine-learning-model)
   - [7. Analyze Event for Anomalies (ML)](#7-analyze-event-for-anomalies-ml)
   - [8. Analyze Batch of Events (ML)](#8-analyze-batch-of-events-ml)
   - [9. Get Anomaly Statistics](#9-get-anomaly-statistics)
   - [10. Check Service Health & Readiness](#10-check-service-health--readiness)
6. [Interactive UI Dashboard](#-interactive-ui-dashboard)

---

## ⚡ Prerequisites

- **Node.js**: `v18.0.0` or higher (`node -v`)
- **npm**: `v9.0.0` or higher (`npm -v`)
- **Python**: `3.9` or higher (`python3 --version`)
- **cURL**: Installed on system (standard on Linux/macOS)

---

## 🏗️ Project Architecture Overview

ULPF separates responsibilities into clear, modular components:

- **Node.js Ingestion & Parser Backend (`src/`)**: Built with Fastify and SQLite (`better-sqlite3`). Fingerprints, parses, validates Zod `ulpf.cse/v2` Canonical Security Events, computes SHA-256 raw hashes, and persists events.
- **Python Machine Learning Service (`python_ml/`)**: Built with FastAPI and Scikit-Learn. Provides unsupervised Isolation Forest anomaly detection, feature extraction (log entropy, numerical port scaling, lag), and security attack pattern matching (Brute Force, Port Scanning, Data Exfiltration, Privilege Escalation, Malware).
- **Fallback Integration**: The Node.js service communicates with Python ML via HTTP (`MlServiceClient`), with an automatic local fallback model if the Python ML service is offline.

---

## 🚀 Running the Services

### 1. Starting the Node.js Backend

1. Install dependencies:
   ```bash
   npm install
   ```

2. Configure environment variables (optional, defaults provided):
   ```bash
   cp .env.example .env
   ```

3. Start the Node.js server:
   ```bash
   npm start
   ```
   *The backend will start listening on `http://localhost:8080`.*

---

### 2. Starting the Python ML Microservice

1. Navigate to the `python_ml` directory:
   ```bash
   cd python_ml
   ```

2. Create a virtual environment & install requirements (recommended):
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. Launch the Python ML service:
   ```bash
   python3 run.py
   # OR
   uvicorn app:app --host 0.0.0.0 --port 5000 --reload
   ```
   *The Python ML service will listen on `http://localhost:5000`.*

---

### 3. Using Docker Compose (Optional)

Run both services seamlessly with containerization:

```bash
docker-compose up --build
```

---

## 🧪 Running Automated Tests

### Node.js Unit & Integration Tests

Run the full Vitest suite (includes core, architecture, ML client, and service tests):

```bash
npm test
```

Expected output:
```text
✓ tests/architecture.test.js (5 tests)
✓ tests/core.test.js (4 tests)
✓ tests/ml.test.js (11 tests)
✓ tests/service.test.js (2 tests)

Test Files  4 passed (4)
     Tests  22 passed (22)
```

---

### Python ML Model Verification

Verify Python ML feature extraction & IsolationForest anomaly detection directly:

```bash
cd python_ml
python3 -c "
from detector import AnomalyDetector
d = AnomalyDetector()
res = d.analyze_event({
    'event_id': 'test-1',
    'raw': 'CEF:0|Palo Alto|PAN-OS|10.1|9999|Threat|5|src=192.168.1.5 dst=10.0.0.50 spt=12345 dpt=22',
    'severity': 'High'
})
print('Anomaly Score:', res['anomaly_score'], '| Risk Level:', res['risk_level'])
"
```

---

### End-to-End Test Scripts

ULPF includes automated shell scripts to test real-world scenarios:

```bash
# 1. Send 30 realistic multi-format events (CEF, Syslog, JSON, LEEF)
bash demo-events.sh

# 2. Run 10 comprehensive endpoint tests
bash test-ulpf.sh

# 3. Test Machine Learning integration endpoints
bash test-ml-integration.sh
```

---

## 📡 Complete API Reference & Examples

### 1. Ingest Single Log Event

**Endpoint**: `POST /v1/events`

#### Example A: JSON Auth Event
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: auth-service' \
  -d '{
    "timestamp": "2024-01-15T12:00:00Z",
    "event_type": "login_failed",
    "severity": "High",
    "actor_user": "alice",
    "src_ip": "192.168.1.50"
  }'
```

#### Example B: RFC 5424 Syslog Firewall Event
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: edge-firewall' \
  -d '<34>1 2024-01-15T12:30:00Z fw01 kernel - - Denied inbound connection from 203.0.113.5:443'
```

#### Example C: Common Event Format (CEF) Event
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: palo-alto-ids' \
  -d 'CEF:0|Palo Alto|PAN-OS|10.1|9999|Threat|5|src=192.168.1.5 dst=10.0.0.50 spt=12345 dpt=443 msg=Malware detected'
```

---

### 2. Ingest Batch of Log Events

**Endpoint**: `POST /v1/events/batch`

```bash
curl -X POST http://localhost:8080/v1/events/batch \
  -H 'Content-Type: application/json' \
  -d '{
    "events": [
      {
        "source_name": "k8s-ingress",
        "raw": "{\"timestamp\":\"2024-01-15T12:00:00Z\",\"path\":\"/api/v1/login\",\"status\":401}"
      },
      {
        "source_name": "syslog-daemon",
        "raw": "<34>1 2024-01-15T12:35:00Z host02 app - - Database connection pool exhausted"
      }
    ]
  }'
```

---

### 3. List & Search Events

**Endpoint**: `GET /v1/events?limit=10&offset=0`

```bash
curl -s "http://localhost:8080/v1/events?limit=5" | jq .
```

---

### 4. Retrieve Specific Normalized Event

**Endpoint**: `GET /v1/events/:event_id`

```bash
curl -s http://localhost:8080/v1/events/<EVENT_UUID> | jq .
```

---

### 5. Retrieve Raw Original Payload

**Endpoint**: `GET /v1/events/:event_id/raw`

```bash
curl -s http://localhost:8080/v1/events/<EVENT_UUID>/raw
```

---

### 6. Train Machine Learning Model

**Endpoint**: `POST /v1/ml/train`

Trains the Isolation Forest ML model using ingested SQLite events:

```bash
curl -X POST http://localhost:8080/v1/ml/train
```

Expected Output:
```json
{
  "status": "training_complete",
  "provider": "python_fastapi",
  "trained": true,
  "events_used": 30,
  "sklearn_isolation_forest": true
}
```

---

### 7. Analyze Event for Anomalies (ML)

**Endpoint**: `POST /v1/ml/analyze/event`

```bash
curl -X POST http://localhost:8080/v1/ml/analyze/event \
  -H 'Content-Type: application/json' \
  -d '{
    "event_id": "<EVENT_UUID>"
  }'
```

Expected Output:
```json
{
  "event_id": "<EVENT_UUID>",
  "anomaly_score": 78,
  "is_anomaly": true,
  "confidence": 78,
  "statistical_score": 82,
  "pattern_score": 70,
  "quality_score": 20,
  "anomaly_reasons": [
    "High Isolation Forest anomaly score",
    "Detected known security attack pattern"
  ],
  "risk_level": "CRITICAL"
}
```

---

### 8. Analyze Batch of Events (ML)

**Endpoint**: `POST /v1/ml/analyze/batch`

```bash
curl -X POST http://localhost:8080/v1/ml/analyze/batch \
  -H 'Content-Type: application/json' \
  -d '{
    "event_ids": ["<EVENT_UUID_1>", "<EVENT_UUID_2>"]
  }'
```

---

### 9. Get Anomaly Statistics

**Endpoint**: `GET /v1/ml/stats`

```bash
curl -s http://localhost:8080/v1/ml/stats | jq .
```

---

### 10. Check Service Health & Readiness

```bash
# Check Node.js API health
curl http://localhost:8080/health

# Check parser registry readiness
curl http://localhost:8080/ready

# Check Python ML service health (if running)
curl http://localhost:5000/health
```

---

## 📊 Interactive UI Dashboard

ULPF includes a built-in real-time dashboard.

1. Open your browser and navigate to:
   `http://localhost:8080/`

2. Features available in the UI:
   - **Real-Time Statistics**: Total events ingested, format distribution, anomaly counts.
   - **Interactive Charts**: Event volume by format (JSON, Syslog, CEF, LEEF) and severity levels.
   - **Event Table & Inspector**: Search, filter, and inspect normalized CSE v2 events alongside original raw log payloads.
   - **Forensic Verification**: Validate SHA-256 chain-of-custody cryptographic digests.

---

*Documentation maintained as part of ULPF project.*
