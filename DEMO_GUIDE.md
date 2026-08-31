# Universal Log Pre-processing Framework (ULPF) — 2-Minute Demo Script & Guide

> **SIH 2026 Evaluation Deliverable** | **Max 2-Minute Video Walkthrough Script**

---

## ⏱️ Video Script Breakdown (00:00 - 02:00)

| Timestamp | Screen Action | Voiceover Script |
|---|---|---|
| **00:00 - 00:20** | Show Purity UI Dashboard at `http://localhost:8080` with KPI cards and architecture introduction. | *"Hello Judges! Welcome to the Universal Log Pre-processing Framework (ULPF). Modern enterprises produce logs in dozens of incompatible formats across perimeter firewalls, Cloud, and AI workloads. ULPF solves this by providing a plug-and-play, lossless ingestion and ML normalization engine."* |
| **00:20 - 00:45** | Click instant format buttons (`JSON`, `Syslog`, `CEF`, `LEEF`, `XML`, `CSV`, `AWS CloudTrail`, `AI Workload`). Show new rows populating live. | *"Watch as we inject logs across 8+ formats—including Syslog, CEF, XML, AWS CloudTrail, and AI workload logs. ULPF's zero-copy fingerprinter auto-detects each format and normalizes it into our Canonical Security Event schema without writing any custom parsers."* |
| **00:45 - 01:15** | Open terminal, copy a log file into `./watch_dir`. Show terminal log `[FileWatcher] Auto-ingested event(s) from watch_dir` and UI updating automatically. | *"ULPF is 100% plug-and-play. Administrators can simply drop log files into the watch directory. Our FileWatcher automatically picks up new logs, normalizes them, and updates the dashboard live—no manual API calls needed!"* |
| **01:15 - 01:40** | Click an event row to open the Event Inspector modal. Highlight SHA-256 `raw_hash` and ML threat score. | *"For forensics and compliance, ULPF guarantees zero information loss. The raw log payload is preserved verbatim, tied to a cryptographic SHA-256 hash. Meanwhile, our unsupervised Isolation Forest ML model scores anomaly risk in real-time using Shannon Entropy and behavioral features."* |
| **01:40 - 02:00** | Show Docker terminal (`docker-compose up`) and summary. | *"ULPF is packaged in a single Docker container, running 100% air-gapped with local SQLite storage and local Python ML. Thank you!"* |

---

## 🧪 Step-by-Step Live Demo Execution Commands

### 1. Launch Services Live
```bash
./run.sh
```
*App starts at `http://localhost:8080/`*

### 2. Test Plug-and-Play File Watcher
Drop any log file into `./watch_dir`:
```bash
echo '<34>1 2026-08-31T00:00:00Z firewall01 kernel - - Connection blocked from 192.168.1.50' > watch_dir/firewall.log
```
*Observe terminal log `[FileWatcher] Auto-ingested 1 event(s) from firewall.log` and dashboard update!*

### 3. Test Container / Air-Gapped Build
```bash
docker-compose up --build
```
