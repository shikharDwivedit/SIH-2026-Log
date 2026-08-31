# Universal Log Pre-processing Framework (ULPF) — Complete Guide & Architecture Explanation

> **Simple, Step-by-Step Technical Guide for SIH 2026 Problem Statement**

---

## 💡 1. What is ULPF in Simple Terms?

Imagine you are running a giant digital enterprise. Every system inside your company — firewalls, routers, cloud services (AWS), databases, web servers, and AI models — writes notes about everything that happens. These notes are called **logs**.

The problem is that every manufacturer writes logs in a completely different language and format:
- **Cisco Firewalls** write logs in **Syslog** format.
- **Palo Alto Security** writes logs in **CEF** format.
- **AWS Cloud** writes logs in **JSON** format.
- **Windows Servers** write logs in **XML** format.
- **Custom Apps** write logs as **Key-Value pairs** or **Plain Text**.

Because all these logs look different, security teams waste hundreds of hours writing custom code just to clean and read the data before they can spot hackers.

### The Solution: What ULPF Does
**ULPF (Universal Log Pre-processing Framework)** is like a super-smart universal translator and security scanner. It takes logs in **ANY format**, automatically figures out what kind of log it is, extracts important details (like IP addresses, user names, and error messages), arranges everything into **ONE single standard format**, calculates a digital cryptographic seal (SHA-256 hash) to make sure no data is lost or altered, and uses Artificial Intelligence (Machine Learning) to flag suspicious hacking attempts!

---

## 🏛️ 2. Architecture: What Each Component Does

Here is the high-level architecture diagram showing how all components work together:

```mermaid
flowchart TD
    subgraph Log Sources
        L1[JSON Logs]
        L2[Syslog RFC 5424]
        L3[CEF / LEEF]
        L4[XML / CSV / Text]
        L5[AWS CloudTrail / AI Logs]
    end

    subgraph Step 1: Ingestion Gateway
        L1 & L2 & L3 & L4 & L5 -->|HTTP API / FileWatcher| IG[Ingestion Gateway\nFastify Backend Port 8080]
    end

    subgraph Step 2: Schema Identification
        IG --> FP[Format Fingerprinter\nRegex Auto-Detector]
    end

    subgraph Step 3 & 4: Parsing & Normalization
        FP --> PR[Parser Registry\n8 Plugins + Dynamic API]
        PR --> CSE[CSE Normalizer\nulpf.cse/v2 Schema & OCSF 1.1 Alignment]
    end

    subgraph Step 5: Lossless Retention & Hashing
        CSE --> HASH[Cryptographic SHA-256 Engine\nCalculates raw_hash Digest]
        HASH --> DB[(SQLite Database\ndata/ulpf.sqlite)]
    end

    subgraph Step 6: AI Anomaly Detection
        DB -->|8D Feature Vector| ML[Machine Learning Engine\nIsolation Forest Model]
        ML -->|Anomaly Score 0.0 - 1.0| DB
    end

    subgraph Step 7: Operations Dashboard
        DB --> UI[ChaiCode Cyber Grid SOC Dashboard\nhttp://localhost:8080]
    end
```

### Component-by-Component Explanation:

1. **Ingestion Gateway (`src/app.js` & `src/services/fileWatcherService.js`)**:
   - **What it does**: The front door of the system. It receives logs sent via HTTP API calls (`POST /v1/events`) or automatically watches a folder (`./watch_dir`) for newly dropped log files.

2. **Format Fingerprinter (`src/fingerprint/fingerprinter.js`)**:
   - **What it does**: The automatic scanner. It inspects the raw log text using pattern matching rules to figure out if the log is `json`, `syslog`, `cef`, `leef`, `xml`, `csv`, `kv`, or `text` without requiring manual human configuration.

3. **Parser Registry (`src/parsers/parserRegistry.js`)**:
   - **What it does**: The extractor tools. Once the format is known, the matching parser plugin breaks down the log line and pulls out key information: timestamp, severity level, source IP address, destination IP address, user name, and message text. It also includes a **Dynamic Parser API** allowing users to register new custom formats at runtime (`POST /v1/parsers`).

4. **CSE Normalizer (`src/cse.js`)**:
   - **What it does**: The standardizer. It takes the extracted fields and arranges them into **`ulpf.cse/v2`** (Canonical Security Event), a standard schema aligned with the international **OCSF 1.1** (Open Cybersecurity Schema Framework) standard.

5. **Cryptographic SHA-256 Vault (`src/models/eventRepository.js`)**:
   - **What it does**: The integrity keeper. It keeps the **entire original raw log payload 100% losslessly** without dropping a single character. Simultaneously, it calculates a digital SHA-256 fingerprint hash (`raw_hash`). If someone tries to tamper with a log later, the hash won't match, proving the data was modified.

6. **Machine Learning Anomaly Engine (`python_ml/` & `src/ml-anomaly.js`)**:
   - **What it does**: The threat detector. It converts each event into an **8-Dimensional Feature Vector** (measuring text Shannon entropy, network port risk, timing delays, and structural complexity) and feeds it to an **Isolation Forest** model to detect zero-day cyber attacks.

7. **ChaiCode Cyber Grid Operations Dashboard (`public/index.html`)**:
   - **What it does**: The web control center (`http://localhost:8080/`). It displays real-time format charts, persistent total event counters, fixed 10-row paginated event tables with section controls, SHA-256 verifiers, and live benchmark test terminals.

---

## 🔄 3. Step-by-Step Data Journey of ONE Real-World Example

Let's trace **ONE concrete real-world log event** from the moment it enters ULPF to the moment it appears on the dashboard screen!

### The Example Log Event:
> `<34>1 2026-08-31T10:00:00Z fw01 kernel - - Connection refused from 192.168.1.100:54321 to 10.0.0.50:443`

---

### Dataflow Diagram for the Example Event:

```mermaid
sequenceDiagram
    autonumber
    actor Firewall as Cisco Edge Firewall
    participant Gateway as Ingestion Gateway
    participant Fingerprint as Format Fingerprinter
    participant Parser as Syslog Parser Plugin
    participant CSE as CSE Normalizer
    participant Vault as SQLite Vault & SHA-256
    participant ML as Isolation Forest ML
    participant UI as Cyber Grid SOC Dashboard

    Firewall->>Gateway: Send raw text string: "<34>1 2026-08-31T10:00:00Z fw01..."
    Gateway->>Fingerprint: Analyze raw string pattern
    Fingerprint-->>Gateway: Matched Format: "syslog" (Confidence 0.95)
    Gateway->>Parser: Extract syslog header fields
    Parser-->>Gateway: Extracted: priority=34, host="fw01", src_ip="192.168.1.100", dst_ip="10.0.0.50"
    Gateway->>CSE: Map to standard schema (createCse)
    CSE-->>Gateway: Validated "ulpf.cse/v2" JSON object
    Gateway->>Vault: Calculate SHA-256 & Save to SQLite (data/ulpf.sqlite)
    Vault-->>Gateway: SHA-256 Digest: "a7d9f2e8..." (Inserted: True)
    Gateway->>ML: Send 8D feature vector for scoring
    ML-->>Gateway: Anomaly Score: 0.85 (High Threat: Connection Refused)
    Gateway-->>UI: Dynamically update dashboard counters & append to 10-row paginated grid
```

---

### Step-by-Step Breakdown of the Journey:

1. **Step 1: Ingestion**:
   The Cisco Firewall sends the raw text string `<34>1 2026-08-31T10:00:00Z fw01 kernel - - Connection refused from 192.168.1.100:54321 to 10.0.0.50:443` to `POST /v1/events`.

2. **Step 2: Fingerprinting**:
   The `fingerprinter.js` module scans `<34>1` and identifies it as an RFC 5424 **Syslog** message.

3. **Step 3: Attribute Extraction**:
   The `syslogParser` plugin parses the header and extracts:
   - `observed_at`: `2026-08-31T10:00:00Z`
   - `hostname`: `fw01`
   - `severity`: `High` (calculated from priority `<34>`)
   - `src_ip`: `192.168.1.100`
   - `src_port`: `54321`
   - `dst_ip`: `10.0.0.50`
   - `dst_port`: `443`
   - `message`: `Connection refused from 192.168.1.100:54321 to 10.0.0.50:443`

4. **Step 4: Normalization (`ulpf.cse/v2`)**:
   `src/cse.js` packages these fields into a standardized Canonical Security Event JSON object.

5. **Step 5: SHA-256 Hashing & Storage**:
   The framework computes the SHA-256 hash of the exact raw text (`a7d9f2e8...`) and stores the raw text losslessly inside SQLite database `data/ulpf.sqlite`.

6. **Step 6: AI ML Scoring**:
   The ML engine vectorizes the text entropy and port risks, computing an **`anomaly_score` of 0.85 (85%)** due to the connection refusal action and high severity.

7. **Step 7: Dashboard Update**:
   The web dashboard at `http://localhost:8080/` increments **Total Events Preserved** and **Anomalies Detected** counters instantly, rendering the event in the 10-row paginated log table.

---

## 📥 4. Input & Output Reference

### Sample 1: Input Raw Logs (Heterogeneous Formats)

#### Input A (JSON Format):
```json
{"timestamp":"2026-08-31T10:00:00Z","event_type":"login","severity":"High","actor_user":"alice","message":"User authenticated successfully"}
```

#### Input B (CEF Firewall Format):
```text
CEF:0|Palo Alto|PAN-OS|10.1|9999|Malware Detection|5|src=192.168.1.5 dst=10.0.0.50 spt=54321 dpt=443 msg=Malware detected
```

#### Input C (AWS CloudTrail IAM Format):
```json
{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::123456789012:user/admin"},"eventTime":"2026-08-31T10:00:00Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","sourceIPAddress":"54.240.196.187","errorCode":"AccessDenied"}
```

---

### Sample 2: Output Normalized Event (`ulpf.cse/v2` Schema)

This is what ULPF outputs for **ALL** input formats:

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
  "anomaly_score": 0.85
}
```

---

## 🚀 5. How to Run, Test, and Evaluate

### Method 1: Single-Command Master Launcher (Recommended)
Run the master script to build, test, start backend + ML services, inject sample events, and open the dashboard:
```bash
./run.sh
```
*Access Web Dashboard at `http://localhost:8080/`.*

### Method 2: High-Throughput Big Data Stress Benchmark
To test ULPF under heavy load (~1,000 events/sec throughput):
```bash
./test-benchmark.sh
```

### Method 3: Automated Unit Test Suite
To verify all 24 unit and end-to-end integration tests:
```bash
npm test
```

### Method 4: Single-Command Docker Deployment
```bash
docker compose up --build
```
