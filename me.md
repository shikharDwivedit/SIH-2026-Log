Viewed detector.py:1-164
Viewed extractor.py:1-61

# 🛡️ Universal Log Pre-processing Framework (ULPF)
## Comprehensive Technical Presentation & Architecture Guide for Competition Judges

This guide explains **ULPF**, its end-to-end architecture, multi-format parsing engine, and how the **Machine Learning Anomaly Detection Microservice operates dynamically without pre-existing training data**.

---

## 1. Executive Summary & Core Value Proposition

Security Information and Event Management (SIEM) systems struggle with diverse, fragmented log formats (JSON, Syslog, CEF, LEEF, XML, CSV, Key-Value, Plain Text) from firewalls, servers, and cloud environments. 

**ULPF solves this through a 3-Pillar Pipeline:**
1. **Auto-Fingerprinting & Multi-Format Parsing**: Automatically identifies the format of incoming logs using zero-byte overhead heuristics and normalizes them into a unified **Canonical Security Event (CSE)** schema.
2. **Dynamic Ingestion & Deduplication**: Calculates cryptographic SHA-256 hashes (`raw_hash`) to drop duplicates and store immutable payloads in an embedded SQLite database.
3. **Unsupervised ML Anomaly Engine**: Detects zero-day threats, brute-force attacks, and structural anomalies **without requiring a pre-labeled offline dataset**.

---

## 2. How the ML Model Works Without Pre-Existing Training Data

> **Judge Question**: *"How can you classify logs or detect anomalies if you didn't train your model on a dataset beforehand?"*

### 💡 The Solution: Unsupervised Isolation Forest + Hybrid Scoring Engine

Traditional Machine Learning requires millions of labeled examples (*"Class 0 = Normal, Class 1 = Malware"*). In real-world SIEM environments, security logs arrive continuously and unlabeled. ULPF solves this using **Unsupervised Anomaly Detection** paired with a **Cold-Start Hybrid Strategy**.

```
+-------------------------------------------------------------------------------+
|                        ULPF HYBRID ANOMALY SCORING ENGINE                     |
|                                                                               |
| Combined Score = (ML_Score * 0.50) + (Pattern_Score * 0.30) + (Quality_Score * 0.20) |
+------------------------------------+------------------------------------------+
                                     |
         +---------------------------+---------------------------+
         |                                                       |
 [Cold-Start Phase: < 5 Events]                       [Trained Phase: >= 5 Events]
   Heuristic Statistical Vector                         Isolation Forest Model
   (Port Anomaly, Lag, Errors, Entropy)               Fits multidimensional decision trees
         |                                                       |
         +---------------------------+---------------------------+
                                     |
                            [Combined Threshold]
                     Score >= 0.65  --->  IS_ANOMALY
```

### 🔬 Step 1: Feature Extraction Matrix (`python_ml/extractor.py`)
Every log (regardless of raw format) is converted into an 8-dimensional numerical feature vector:

$$\vec{X} = \begin{bmatrix} 
\text{severity\_numeric} \\
\text{port\_anomaly} \\
\text{is\_high\_port} \\
\text{ingestion\_lag} \\
\text{format\_common} \\
\text{parse\_error\_present} \\
\text{missing\_fields\_ratio} \\
\text{payload\_entropy}
\end{bmatrix}$$

* **Shannon Payload Entropy ($H$)**: Computes randomness in raw text ($H = -\sum p_i \log_2 p_i$). High entropy signifies encrypted C2 traffic or obfuscated shellcode.
* **Port Risk Anomaly**: Flagged if sensitive ports (22 SSH, 3389 RDP, 445 SMB, 1433 MSSQL, 3306 MySQL) are targeted.
* **Missing Fields Ratio**: Quantifies missing core fields (`actor_user`, `src_ip`, `dst_ip`, `hostname`, `action`).
* **Clock Skew / Ingestion Lag**: Identifies timestamp spoofing or delayed delivery.

### 🤖 Step 2: Isolation Forest (`python_ml/detector.py`)
* **Algorithm**: `sklearn.ensemble.IsolationForest(n_estimators=100, contamination=0.1)`
* **How it works**: Isolation Forest isolates anomalies by randomly partitioning feature values. Because anomalous logs (e.g., brute-force attacks, port scans, high entropy) have distinct statistical vectors, they require **fewer random splits** to isolate near the root of decision trees.
* **Online Baseline Building**: When logs stream into ULPF, calling `/v1/ml/train` fits the decision trees directly on the ingested stream (`feature_matrix`). As normal traffic dominates the stream, anomalous events deviate mathematically from the baseline.

### 🛡️ Step 3: Cold-Start Fallback Strategy
When fewer than 5 events exist (before model fitting):
1. **Heuristic Statistical Fallback**: Evaluates weighted risk scores from the feature vector.
2. **Signature Attack Pattern Detection**: Keyword-matching rules scan for attack footprints (`bruteForce`, `portScan`, `dataExfil`, `privilegeEscalation`, `malware`).
3. **Data Quality Audit**: Penalty scoring for parse failures, unknown severities, or clock skews $> 5000\text{ms}$.

---

## 3. Visual System Flowcharts

### 📊 Diagram 1: End-to-End Log Ingestion & Processing Pipeline

This diagram shows how raw logs enter the system, get fingerprinted, parsed into CSE schema, evaluated by ML, and rendered on the UI dashboard.

```mermaid
flowchart TD
    A["📡 Raw Log Input (HTTP POST /v1/events)"] --> B{"🔍 Fingerprint Engine\n(src/fingerprint/fingerprinter.js)"}
    
    B -->|"{" or "["| C1["JSON Parser"]
    B -->|"<priority>header"| C2["Syslog Parser (RFC 5424/3164)"]
    B -->|"CEF:version|"| C3["CEF Parser"]
    B -->|"LEEF:version|"| C4["LEEF Parser"]
    B -->|"<tag>content</tag>"| C5["XML Parser"]
    B -->|"," or TAB| C6["CSV Parser"]
    B -->|"key=value"| C7["Key-Value Parser"]
    B -->|"Fallback Text"| C8["Smart Text Heuristic Parser"]

    C1 & C2 & C3 & C4 & C5 & C6 & C7 & C8 --> D["⚙️ CSE Normalization Engine\n(Canonical Security Event)"]
    
    D --> E["🔑 Deduplication Check (SHA-256 raw_hash)"]
    E -->|Duplicate Found| F["Mark duplicate=true"]
    E -->|New Log| G["💾 SQLite Database Storage\n(data/ulpf.sqlite)"]

    G --> H["🤖 Python ML Microservice (Port 5000)\n(/v1/ml/analyze/event)"]
    H --> I["📊 Anomaly Score & Risk Calculation\n(LOW | MEDIUM | HIGH | CRITICAL)"]
    
    I --> J["🌐 Live Frontend Dashboard\n(http://localhost:8080)"]
    F --> J
```

---

### 🧠 Diagram 2: Dual-Engine Machine Learning & Anomaly Scoring Flow

This diagram illustrates how raw logs are converted into numerical feature vectors and evaluated using the hybrid model.

```mermaid
flowchart LR
    subgraph Input ["1. Ingested CSE Event"]
        Raw["Canonical Security Event"]
    end

    subgraph FeatureExtraction ["2. Feature Extraction Matrix (extractor.py)"]
        Raw --> F1["Severity Numeric (0.0 - 1.0)"]
        Raw --> F2["Sensitive Port Anomaly (0/1)"]
        Raw --> F3["Ingestion Lag / Skew"]
        Raw --> F4["Parse Error Present (0/1)"]
        Raw --> F5["Missing Fields Ratio (0.0 - 1.0)"]
        Raw --> F6["Shannon Payload Entropy (H)"]
    end

    subgraph ScoringEngine ["3. Hybrid Scoring Engine (detector.py)"]
        F1 & F2 & F3 & F4 & F5 & F6 --> Vector["Numerical Feature Vector X"]
        
        Vector --> ML{"Is Model Trained?\n(events >= 5)"}
        ML -->|Yes| IF["Isolation Forest\nscore_samples(X)"]
        ML -->|No| HS["Statistical Heuristic\nFallback Score"]
        
        Vector --> AP["Attack Pattern Scanner\n(bruteForce, malware, exfil)"]
        Vector --> DQ["Data Quality Auditor\n(clock skew, parse errors)"]
    end

    subgraph FinalOutput ["4. Risk Assessment Output"]
        IF & HS --> S1["ML Score (Weight: 50%)"]
        AP --> S2["Pattern Score (Weight: 30%)"]
        DQ --> S3["Quality Score (Weight: 20%)"]

        S1 & S2 & S3 --> Combined["Combined Anomaly Score = (S1*0.5)+(S2*0.3)+(S3*0.2)"]
        Combined --> Threshold{"Combined Score >= 0.65?"}
        Threshold -->|True| Anomaly["⚠️ IS_ANOMALY = True\n(Risk: HIGH / CRITICAL)"]
        Threshold -->|False| Normal["✅ IS_ANOMALY = False\n(Risk: LOW / MEDIUM)"]
    end
```

---

### 🔄 Diagram 3: Online Continuous Learning Lifecycle

This diagram demonstrates how ULPF transitions from cold-start heuristics to an online-trained Isolation Forest model.

```mermaid
stateDiagram-v2
    [*] --> ColdStart: System Startup (0 Events)
    
    state ColdStart {
        [*] --> HeuristicMode
        HeuristicMode --> EvaluateHeuristics: Event Received
        EvaluateHeuristics --> CalculateQualityAndPatterns: Combine Rule Weights
        CalculateQualityAndPatterns --> OutputScore1: Return Initial Anomaly Score
    }

    ColdStart --> StreamingIngestion: Stream Logs via /v1/events

    state StreamingIngestion {
        [*] --> BufferEvents: Store Events in SQLite
        BufferEvents --> CheckCount: Count >= 5 Events?
    }

    StreamingIngestion --> TrainingTrigger: Trigger /v1/ml/train

    state TrainingTrigger {
        [*] --> ExtractMatrix: Build N x 8 Feature Matrix
        ExtractMatrix --> FitIsolationForest: IsolationForest.fit(Matrix)
        FitIsolationForest --> ModelTrained: Set is_trained = True
    }

    TrainingTrigger --> ProductionTrainedMode: Active ML Detection

    state ProductionTrainedMode {
        [*] --> TrainedInference: New Log Received
        TrainedInference --> IsolationTreeSplits: Compute Path Length in 100 Trees
        IsolationTreeSplits --> OutputCombinedScore: Return Dynamic ML Anomaly Score
    }
```

---

## 4. Key Talking Points for Judges

| Question / Topic | Answer / Presentation Strategy |
| :--- | :--- |
| **1. How are logs fingerprinted?** | ULPF uses zero-copy regex and structural inspection (`startsWith('{')` for JSON, `<priority>` for Syslog, `CEF:` for CEF, `LEEF:` for LEEF, XML tag matching for XML, delimiter checks for CSV/KV). |
| **2. Why Isolation Forest instead of Neural Networks / LLMs?** | Isolation Forest is fast ($O(n \log n)$ complexity), lightweight, operates natively on tabular log feature vectors, and doesn't require GPU hardware or offline pre-training. |
| **3. How does deduplication work?** | SHA-256 hashes are computed on the raw payload (`raw_hash`). Duplicate submissions hit SQLite's primary key constraint and return `duplicate=true` without redundant processing. |
| **4. What happens when an unknown log format arrives?** | The system falls back to the `generic.text` heuristic parser, which extracts IPs, ISO timestamps, usernames, and severity keywords via regular expressions. |
| **5. How does the frontend update?** | The single-page dashboard polls `/v1/events`, updates Chart.js visualizations (format distribution, severity distribution), and renders an interactive log viewer. |