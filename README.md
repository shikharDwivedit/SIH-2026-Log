# Universal Log Pre-processing Framework (ULPF)

> **SIH 2026 Problem Statement Deliverable** | **Universal Log Ingestion, Normalization & Unsupervised ML Platform**

ULPF is a vendor-agnostic, enterprise-grade Universal Log Pre-processing Framework that ingests raw logs of any format (JSON, Syslog, CEF, LEEF, CSV, XML, Key-Value, Text, AWS CloudTrail, Azure Activity, GCP Audit, Kubernetes, AI Workloads), fingerprints formats automatically, normalizes them into Canonical Security Events (`ulpf.cse/v2`), guarantees SHA-256 chain-of-custody raw hash integrity, and executes Machine Learning anomaly detection powered by Scikit-Learn IsolationForest.

---

## 📑 Required Evaluation Deliverables Index

| Deliverable | Document Link | Description |
|---|---|---|
| 📘 **Complete Easy Guide** | **[FINAL_PROJECT_EXPLANATION.md](FINAL_PROJECT_EXPLANATION.md)** | Easy-to-understand architecture explanation, real-world dataflow sequence diagram, input/output samples & testing guide |
| 🛠️ **Backend Deep-Dive** | **[BACKEND_ARCHITECTURE_GUIDE.md](BACKEND_ARCHITECTURE_GUIDE.md)** | Exhaustive guide to backend Fastify routing, controllers, services, raw payload parsers, SQLite repository, and file watcher |
| 🧠 **Machine Learning Guide** | **[ML_ENGINE_GUIDE.md](ML_ENGINE_GUIDE.md)** | Technical guide to Isolation Forest ML, training data flows, 8D feature vectorization math (entropy, port risk, lag), and scoring metrics |
| 📐 **Architecture Document** | **[ARCHITECTURE.md](ARCHITECTURE.md)** | Max 2-Page architecture specification with Mermaid dataflow diagram & evaluation mapping |
| 🎬 **Demo Video Script** | **[DEMO_GUIDE.md](DEMO_GUIDE.md)** | Max 2-Minute video presentation script & step-by-step CLI demo execution guide |
| 📊 **Technical Presentation** | **[PRESENTATION_SLIDES.md](PRESENTATION_SLIDES.md)** | Max 5-Slide technical presentation deck outline for evaluation judges |
| 📖 **Master Specification** | **[MASTER_PROJECT_DOCUMENTATION.md](MASTER_PROJECT_DOCUMENTATION.md)** | Master technical specification, schema taxonomy, 8D ML vectorization math, and API reference |

---

## ✅ Problem Statement Requirements Coverage Matrix

| Req | Requirement Description | ULPF Implementation |
|---|---|---|
| **a** | **Preserve complete raw event data without information loss** | Exact raw payload preserved in `raw` field with zero truncation or alteration. |
| **b** | **Extract and parse source-specific attributes** | Vendor attributes mapped into structured JSON `attributes` object. |
| **c** | **Normalize fields into a common event taxonomy** | Standardized into `ulpf.cse/v2` taxonomy (aligned with OCSF 1.1). |
| **d** | **Maintain traceability between normalized & original events** | Cryptographic SHA-256 `raw_hash` links normalized event to original raw text. |
| **e** | **Plug-and-play onboarding of new log sources** | Automated FileWatcher (`./watch_dir`) + regex Fingerprinter requires zero custom parsers. |
| **f** | **Unified visibility across enterprise environments** | Real-time Operations Dashboard at `http://localhost:8080/` + REST APIs. |
| **g** | **Efficient SIEM and Data Lake integration** | SQLite relational index (`data/ulpf.sqlite`) + JSON API export. |
| **h** | **AI/ML-ready security & operational analytics** | 8D vectorization (Shannon Entropy, port risk, lag) + Scikit-Learn Isolation Forest. |
| **i** | **Reduced parser development effort** | Multi-format fingerprinter auto-detects 8+ formats out of the box. |
| **j** | **Deployable in an air-gapped network** | 100% local dependencies (embedded SQLite + local Python FastAPI ML). |
| **k** | **Packaged in a container (Platform independent)** | Containerized via `Dockerfile` and `docker-compose.yml`. |

---

## ⚡ Quick Start & Plug-and-Play Setup

### Option 1: Automated Installation & Running (Recommended)
```bash
# 1. Install Node.js & Python Virtualenv dependencies
./install.sh

# 2. Run background services, execute unit & integration tests, and keep UI alive
./run.sh
```
*Access the Web Operations Center at **`http://localhost:8080/`***

---

### Option 2: Plug-and-Play Directory Watcher (`./watch_dir`)
ULPF automatically watches the `./watch_dir` directory. Any log file copied or appended into this folder is automatically picked up, parsed, normalized, scored with ML, and updated on the dashboard live!

```bash
# Copy or echo any log into watch_dir:
echo '<34>1 2026-08-31T00:00:00Z fw01 kernel - - Connection blocked from 192.168.1.50' > watch_dir/firewall.log
```
*Terminal log: `[FileWatcher] 📥 Auto-ingested 1 event(s) from firewall.log`*

---

### Option 3: Single-Command Docker Deployment (Any Machine)
To run the complete system (Node.js Backend + Python Isolation Forest ML + Web UI + File Watcher) on any machine using Docker:

```bash
docker compose up --build
```

**What happens automatically:**
1. Spins up `ulpf-ml-service` (Python FastAPI + Scikit-Learn Isolation Forest) on Port `5000`.
2. Waits for ML healthcheck, then spins up `ulpf-backend-service` (Node.js Fastify + Purity UI Dashboard + Plug-and-Play FileWatcher) on Port `8080`.
3. Opens `./watch_dir` volume mapping: Any log file dropped into `./watch_dir` on your host computer is automatically ingested and updated on the dashboard live!

- **Web Dashboard**: `http://localhost:8080/`
- **Python ML API**: `http://localhost:5000/v1/ml/status`


---

## 📡 Key REST API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Ingestion service liveness |
| `GET` | `/v1/parsers` | List registered parser plugins |
| `POST` | `/v1/events` | Ingest single raw event (JSON, Syslog, CEF, XML, etc.) |
| `POST` | `/v1/events/batch` | Batch ingest log events |
| `GET` | `/v1/events` | List normalized events with search & severity filters |
| `GET` | `/v1/events/:event_id/raw` | Retrieve exact original raw payload for forensic audit |
| `POST` | `/v1/ml/train` | Trigger Isolation Forest ML model training pass |