# Universal Log Pre-processing Framework (ULPF) — Technical Presentation

> **SIH 2026 Evaluation Deck** | **5 Executive Slides Breakdown**

---

## 📌 Slide 1: Problem & Vision
### The Enterprise Log Fragmentation Challenge
- **Background**: Modern enterprise IT generates petabytes of logs daily across perimeter firewalls, Cloud infrastructure (AWS/Azure/GCP), Kubernetes containers, and AI workloads.
- **Problem**: Incompatible log formats (Syslog, JSON, CEF, LEEF, XML, CSV, Key-Value) force security teams to waste 60%+ of operational time building custom parsers.
- **Our Vision**: A Universal Log Pre-processing Framework (ULPF) that ingests, parses, normalizes, and scores ANY log format with **zero-setup plug-and-play onboarding** and **100% raw data preservation**.

---

## 📌 Slide 2: Core Architecture & Plug-and-Play Engine
### How ULPF Works Under the Hood
1. **Plug-and-Play Ingestion**: Automatic Directory Watcher (`./watch_dir`) + REST API (`/v1/events`).
2. **Multi-Format Fingerprinter**: Zero-copy regex rule engine auto-detects 8+ formats instantly.
3. **Canonical Security Event (`ulpf.cse/v2`) Schema**: Standardizes fields into OCSF 1.1 taxonomy while preserving exact raw logs with SHA-256 hashes (`raw_hash`).
4. **Air-Gapped & Container Native**: Single container deployment (`docker-compose up`) running completely offline with local SQLite database.

---

## 📌 Slide 3: AI & Machine Learning Anomaly Detection
### Zero-Day Threat Detection Without Pre-Labeled Training Datasets
- **The Challenge**: Traditional SIEM systems rely on static rules and pre-trained models that fail on zero-day attacks.
- **ULPF Solution**: Unsupervised **Isolation Forest** ML engine (`scikit-learn`) running on 8D numerical feature vectors.
- **Key Features**:
  - **Shannon Entropy Analysis**: Detects encrypted/obfuscated malware payloads.
  - **Cold-Start Resilience**: Hybrid fallback engine handles low-volume initial streams gracefully.
  - **Real-Time Scoring**: Every ingested log is scored (0-100%) and cluster-categorized dynamically.

---

## 📌 Slide 4: Evaluation Checklist & Solution Coverage
### Addressing All 11 Expected Solution Requirements (a - k)

| Req | Description | ULPF Implementation |
|---|---|---|
| **a** | Preserve Raw Data | Full original payload saved in `raw` column with zero loss. |
| **b** | Extract Attributes | Vendor attributes preserved in structured JSON `attributes` map. |
| **c** | Common Taxonomy | Normalized into `ulpf.cse/v2` (OCSF 1.1 aligned). |
| **d** | Traceability | Cryptographic SHA-256 `raw_hash` links raw log to CSE event. |
| **e** | Plug-and-Play | Auto Directory Watcher (`./watch_dir`) + Fingerprinter. |
| **f** | Unified Visibility | Purity UI Operations Center Dashboard + Chart.js Analytics. |
| **g** | SIEM / Data Lake | Standard JSON API export & SQLite relational indexing. |
| **h** | AI/ML-Ready | 8D vectorization + Isolation Forest anomaly detection. |
| **i** | Zero Parser Effort | Auto-fingerprinting eliminates writing custom parsers. |
| **j** | Air-Gapped Ready | 100% local dependencies (SQLite + local FastAPI Python ML). |
| **k** | Containerized | Single command `docker-compose up` setup. |

---

## 📌 Slide 5: Real-World Business Impact & Future Roadmap
### Why ULPF Transforms Enterprise Cybersecurity Operations
- **90% Reduction in Parser Development Effort**: Onboard new perimeter devices & cloud services in seconds.
- **Instant Compliance & Forensic Readiness**: Immutable SHA-256 audit trails.
- **Future Expansion**: Kafka/Kinesis streaming integration, eBPF kernel log capturing, and distributed vector database storage for petabyte-scale Data Lakes.
