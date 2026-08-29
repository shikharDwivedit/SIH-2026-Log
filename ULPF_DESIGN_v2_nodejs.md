# Universal Log Pre-processing Framework (ULPF)

> **Version**: 2.1 · **Status**: Design Specification · **Target**: SIH 2025 / Next-Generation SIEM

---

## 1. Executive Summary

The **Universal Log Pre-processing Framework (ULPF)** is a vendor-agnostic, schema-versioned platform for ingesting, parsing, preserving, and normalizing security and operational events from heterogeneous hardware and software systems.

ULPF converts source-specific records into a **Canonical Security Event (CSE)** while retaining the original payload as an immutable, cryptographically verified artifact. This lossless design allows SIEMs, data lakes, threat-hunting tools, dashboards, anomaly-detection pipelines, and machine-learning systems to consume consistent, analytics-ready data without sacrificing forensic integrity.

### Key differentiators over existing solutions

| Capability | Splunk / ELK (raw) | OpenTelemetry | ULPF |
|---|---|---|---|
| Immutable raw preservation | Partial | No | SHA-256 verified |
| Unified canonical schema (OCSF-aligned) | No | Partial | Full OCSF alignment |
| Plug-in parser marketplace | No | No | Yes |
| AI/ML feature store output | No | No | Yes |
| Air-gapped deployment | Partial | No | Yes |
| Adaptive format fingerprinting | No | No | Yes |
| Differential privacy for PII | No | No | Yes |
| STIX/TAXII threat-intel feed | No | No | Yes |
| Federated multi-site processing | No | No | Yes |
| Container-native + k8s-ready | Partial | Yes | Yes |

---

## 2. Problem Statement

Modern enterprises and critical infrastructure generate massive volumes of security and operational telemetry from network devices, servers, operating systems, applications, databases, cloud services, containers, endpoint tools, identity providers, IoT sensors, and industrial control systems.

### 2.1 Format fragmentation

These systems produce events in incompatible and often undocumented formats:

| Format | Common source | Example |
|---|---|---|
| RFC 5424 Syslog | Firewalls, routers, Linux | `<34>1 2024-01-15T12:00:00Z fw1 kernel - - Failed login` |
| CEF (Common Event Format) | ArcSight, Palo Alto | `CEF:0|Palo Alto|PAN-OS|10.1|...` |
| LEEF 2.0 | IBM QRadar | `LEEF:2.0|Cisco|ASA|...` |
| JSON / NDJSON | Cloud APIs, modern apps | `{"event":"login","status":"fail"}` |
| XML | Windows Event Log, SOAP | `<Event xmlns='...'><System>...` |
| CSV / TSV | Legacy systems, NetFlow exports | `192.168.1.1,443,DENY,TCP` |
| Plain text (GROK) | Apache, Nginx, custom apps | `127.0.0.1 - frank [10/Oct/2000:...]` |
| Protobuf / Avro | Kafka producers, gRPC | Binary encoded schemas |
| IPFIX / NetFlow v5/v9 | Network probes | Binary flow records |
| SNMP Traps | Network devices | OID-based structured data |
| Windows ETW | Windows kernel | XML event manifests |
| Cloud audit logs | AWS CloudTrail, GCP Audit | Service-specific JSON |

### 2.2 Downstream consequences

1. **Integration fragility** — Teams write and maintain a separate parser per vendor/product. A firmware update may silently break the parser.
2. **Semantic drift** — The same concept (source IP) appears as `src_ip`, `sourceAddress`, `client_ip`, `c-ip`, `RemoteAddress`, `ipSrc`, depending on vendor.
3. **Broken correlation** — Timestamps may be in local time, epoch seconds, epoch milliseconds, or non-standard strings; severity levels use completely different vocabularies.
4. **Analytics toil** — Dashboards, detection rules, threat-hunting notebooks, and ML models require per-source preprocessing before any cross-source logic can run.
5. **Evidence risk** — Transformation pipelines frequently discard the original payload, creating evidentiary gaps in forensic and regulatory investigations.
6. **Silent data loss** — A malformed event or a parser exception silently drops events, producing invisible gaps in audit trails.
7. **Scaling brittleness** — A single-threaded parser or monolithic log collector fails unpredictably under burst traffic in high-volume environments.

---

## 3. Proposed Solution

ULPF introduces a **three-layer architecture** that cleanly separates evidence preservation, semantic normalization, and analytics readiness.

```
Layer 0 — Evidence Plane     : Immutable, hash-verified raw payload storage
Layer 1 — Normalization Plane: Parsing, field mapping, enrichment, validation
Layer 2 — Analytics Plane    : Feature extraction, ML serving, SIEM/lake export
```

### 3.1 Processing pipeline

```
Source → Collector → Ingestion Gateway → [Raw Store (WORM)]
                                      ↓
                              Format Fingerprinter
                                      ↓
                              Parser Registry (plug-in)
                                      ↓
                              Canonical Normalizer (OCSF-aligned)
                                      ↓
                              Enrichment Engine
                              ├── Geo-IP (offline MaxMind)
                              ├── Asset inventory
                              ├── Threat Intel (STIX/TAXII)
                              ├── MITRE ATT&CK tagger
                              └── Identity resolution
                                      ↓
                              Schema Validator (Zod)
                                      ↓
               ┌──────────────────────┴──────────────────────┐
               ↓                                             ↓
        [Normalized Store]                    [Dead-Letter / Replay Queue]
               ↓
  ┌────────────┼───────────────┬──────────────────────┐
  ↓            ↓               ↓                      ↓
SIEM        Data Lake    ML Feature Store       Threat Hunting
```

A failed parse **never discards** the input. The raw payload is persisted first; the processing attempt is recorded with a status (`parsed` / `partial` / `failed` / `replay_pending`). Events can be replayed after the parser is corrected.

---

## 4. High-Level Architecture

```mermaid
flowchart LR
    subgraph Sources
        A1[Firewall / IDS / IPS]
        A2[Linux / Windows Syslog]
        A3[Cloud Audit APIs]
        A4[NetFlow / IPFIX]
        A5[IoT / SCADA / OT]
        A6[Endpoint EDR / AV]
        A7[Identity Providers]
        A8[Databases / Apps]
    end

    subgraph Collectors
        B1[Filebeat / Logstash]
        B2[Fluent Bit / Fluentd]
        B3[Custom Agents]
        B4[Direct API Push]
    end

    subgraph ULPF Core
        C[Ingestion Gateway]
        D[(Raw Event Store WORM)]
        E[Message Broker Kafka or Redpanda]
        F[Format Fingerprinter]
        G[Parser Registry]
        H[Canonical Normalizer]
        I[Enrichment Engine]
        J[Schema Validator]
        L[(Dead-Letter Queue)]
    end

    subgraph Storage
        K1[(OpenSearch Search Store)]
        K2[(Delta Lake or Iceberg Data Lake)]
        K3[(Feature Store Feast and Redis)]
        K4[(PostgreSQL Config DB)]
    end

    subgraph Consumers
        M[SIEM Platform]
        N[Threat Hunt Notebook]
        O[Dashboards Grafana or Kibana]
        P[ML Anomaly Engine]
        Q[Compliance Reports]
    end

    Sources --> Collectors --> C
    C --> D
    C --> E
    E --> F --> G --> H --> I --> J
    J -->|valid| K1 & K2 & K3
    J -->|invalid| L
    K1 & K2 & K3 --> M & N & O & P & Q
```

### 4.1 Architectural principles

| Principle | Implication |
|---|---|
| **Raw data is immutable** | The ingested payload is never modified or replaced |
| **Hash-verified evidence** | SHA-256 of each raw payload is stored at ingestion time |
| **Processing is replayable** | Events can be reprocessed with a new parser version |
| **Components scale independently** | Ingestion, parsing, enrichment, and storage each scale horizontally |
| **Contracts are versioned** | Schema and parser changes carry explicit version identifiers |
| **Failures are always observable** | Every failed event is counted, stored, and available for replay |
| **Extensions do not alter the core** | New formats added through registered plug-ins only |
| **Zero-trust internal comms** | mTLS between all internal services; SPIFFE/SPIRE identity |

---

## 5. Technology Stack

### 5.0 Node.js-first implementation policy

For this implementation, **Node.js + JavaScript is the primary application stack**. The architecture and functional requirements of ULPF remain unchanged, but technology choices are optimized for a modern JavaScript/Node.js implementation wherever there is no strong reason to use another ecosystem.

**Use Node.js/JavaScript for:**
- Ingestion APIs and request handling
- Parser registry and parser plug-ins
- Format fingerprinting heuristics
- Canonical normalization and field mapping
- CSE validation and schema governance
- Enrichment orchestration and most enrichment adapters
- Replay, retry, and dead-letter workflows
- Kafka/Redpanda producers and consumers
- Database access and service-layer logic
- Metrics, health checks, and API documentation

**Use other technologies only where they provide a material advantage:**
- **Python:** ML/model training/inference where the Python ML ecosystem is substantially stronger.
- **Kafka/Redpanda:** durable distributed streaming once local persistence is no longer sufficient.
- **MinIO/S3:** immutable object storage for production-scale raw evidence.
- **OpenSearch/ClickHouse:** large-scale search and analytics.
- **Kubernetes/service mesh:** only for multi-instance production deployment and zero-trust operational requirements.

This keeps the prototype small and learnable while preserving a path to the production architecture.


### 5.1 Prototype stack

| Area | Technology | Rationale |
|---|---|---|
| Language | Node.js 22 LTS + modern JavaScript | Primary application/runtime stack; strong async I/O and service development |
| Data model | JavaScript modules + Zod | Canonical event contract with runtime validation at service boundaries |
| Serialization | JSON / NDJSON | Universal interchange; human-readable for debugging |
| Local persistence | SQLite via Drizzle ORM (or better-sqlite3) | Zero-dependency local storage for development and demos; keeps the data layer Node.js-native |
| Testing | Vitest + fast-check | Unit, integration, and property-based parser tests in the Node.js ecosystem |
| Static quality | ESLint + Prettier + Node syntax checks | Linting, formatting, and syntax validation for JavaScript |
| Documentation | Markdown + Mermaid | Architecture, schema, and implementation docs |
| Containerization | Docker + docker-compose | Air-gapped demo environment without cloud dependencies |

### 5.2 Production stack

> **Implementation decision for this project:** Node.js + JavaScript is the default runtime for ULPF application services. The Python choices in earlier design drafts are not mandatory. Python is retained only where it provides a material advantage, primarily ML/modeling. Advanced infrastructure such as Kafka, MinIO, OpenSearch, Kubernetes, and service-mesh tooling is introduced incrementally rather than required from the first prototype.

| Area | Technology | Rationale |
|---|---|---|
| Ingestion API | Fastify + Node.js | High-performance async ingestion and query endpoints with a JavaScript-first ecosystem |
| Validation | Zod | Runtime validation and type inference from the same schema definitions |
| Streaming | Apache Kafka or Redpanda | Durable buffering, replay, backpressure, topic partitioning |
| Stream processing | Node.js worker services + KafkaJS initially; Apache Flink only if advanced stateful/windowed processing becomes necessary | Keep the core processing Node.js-native; introduce Flink only for genuinely complex stream-processing requirements |
| Raw storage | MinIO (S3-compatible) | Air-gapped object storage; WORM and legal-hold policies |
| Operational DB | PostgreSQL 16 | Parser registry, tenant config, processing metadata |
| Search / analytics | OpenSearch 2.x or ClickHouse | Full-text search, aggregations, SIEM-style querying |
| Table format | Apache Iceberg + Trino | Schema evolution, time-travel, data-lake interoperability |
| Feature store | Feast (offline + online) | ML-ready feature views built from normalized events |
| Cache / coordination | Redis 7 | Rate limits, deduplication keys, worker coordination |
| Deployment | Docker + Kubernetes (k3s for edge) | Reproducible deployment and horizontal scaling |
| Service mesh | Istio or Linkerd | mTLS, traffic management, circuit breaking |
| Observability | OpenTelemetry + Prometheus + Grafana | Traces, metrics, dashboards, alerting |
| Security | TLS 1.3, OAuth 2.0/OIDC, SPIFFE/SPIRE, Vault | Zero-trust transport, identity, and secrets management |
| CI/CD | GitHub Actions or GitLab CI | Automated tests, image builds, policy checks, deployment |
| ML runtime | Python + scikit-learn or PyTorch + MLflow | Keep ML in Python where its ecosystem is materially stronger; expose models to Node.js through an internal service/API |
| Threat intel | OpenCTI + MISP (STIX/TAXII) | Automated IOC and TTPs enrichment |

---

## 6. Canonical Security Event (CSE) Schema

The CSE schema is ULPF's stable contract. It is **aligned with OCSF (Open Cybersecurity Schema Framework) 1.1** while extending it with forensic and ML-specific fields absent from OCSF.

### 6.1 Field groups

| Group | Fields | Purpose |
|---|---|---|
| Identity | `event_id`, `schema_version`, `correlation_id`, `sequence_id` | Correlation and contract versioning |
| Time | `observed_at`, `ingested_at`, `clock_skew_ms` | Event-time analytics and ingestion monitoring |
| Provenance | `source_name`, `source_ip`, `collector_id`, `raw_format`, `parser_id`, `parser_version`, `raw_hash`, `raw_ref`, `raw` | Origin, chain of custody, forensic evidence |
| Classification (OCSF) | `class_uid`, `class_name`, `category_uid`, `category_name`, `activity_id`, `activity_name`, `type_uid`, `severity`, `severity_id`, `src_severity`, `tags` | OCSF routing, detection, filtering |
| Actor | `actor_user`, `actor_uid`, `actor_type`, `actor_domain`, `actor_session`, `actor_process`, `actor_pid` | Who performed the action |
| Target | `target_name`, `target_uid`, `target_type`, `target_path`, `action`, `outcome`, `message` | What was acted upon |
| Network | `src_ip`, `src_port`, `src_mac`, `dst_ip`, `dst_port`, `dst_mac`, `protocol`, `direction`, `bytes_sent`, `bytes_received`, `packets_sent`, `packets_received`, `nat_src_ip`, `nat_src_port`, `nat_dst_ip`, `nat_dst_port`, `vlan_id`, `firewall_rule`, `firewall_action` | Network analysis and threat detection |
| Host | `hostname`, `asset_id`, `os_name`, `os_version`, `agent_version`, `container_id`, `pod_name`, `namespace` | Endpoint and infrastructure analysis |
| Cloud | `cloud_provider`, `cloud_account_id`, `cloud_region`, `cloud_service`, `cloud_resource_id` | Multi-cloud correlation |
| Threat Intel | `src_ip_rep`, `dst_ip_rep`, `ioc_matches`, `mitre_tactics`, `mitre_techniques` | STIX/TAXII enrichment, ATT&CK tagging |
| Geo | `geo_src_country`, `geo_src_city`, `geo_src_lat`, `geo_src_lon`, `geo_dst_country` | Geographic analytics |
| ML / Analytics | `anomaly_score`, `behavior_cluster`, `feature_vector` | Anomaly detection and behavioral analytics |
| Quality | `processing_status`, `parse_errors`, `attributes`, `data_sensitivity`, `pii_fields_masked` | Reliability, reprocessing, compliance |

### 6.2 OCSF class mapping

ULPF maps every event to an OCSF class. The `type_uid` computed field enables zero-configuration routing in OCSF-native consumers.

| Source action | OCSF class | class_uid | type_uid example |
|---|---|---|---|
| Firewall allow/deny | Network Activity | 4001 | 400101 (allow), 400102 (deny) |
| Login success/fail | Authentication | 3002 | 300201 (success), 300202 (failure) |
| File read/write/delete | File System Activity | 1001 | 100101 / 100102 / 100103 |
| Process create/terminate | Process Activity | 1007 | 100701 / 100702 |
| DNS query/response | DNS Activity | 4003 | 400301 / 400302 |
| IDS/IPS alert | Detection Finding | 2004 | 200401 |
| User account change | Account Change | 3001 | 300101–300106 |
| Vulnerability scan | Vulnerability Finding | 2002 | 200201 |

### 6.3 Schema rules

- All timestamps are UTC ISO-8601 with explicit timezone offset (`+00:00`).
- `severity` uses a fixed vocabulary: `Unknown` / `Informational` / `Low` / `Medium` / `High` / `Critical`. The original vendor value is preserved in `src_severity`.
- Unknown fields are retained under `attributes` — never discarded.
- Every event carries a `schema_version` string (`ulpf.cse/v2`).
- The `raw_hash` (SHA-256) and `raw_ref` (storage URI) form a verifiable chain of custody.
- Schema changes follow a backward-compatibility review. Removed fields are deprecated for at least one major version.
- `pii_fields_masked` records which fields had differential-privacy masking applied.

---

## 7. Novel and Differentiating Capabilities

### 7.1 Adaptive Format Fingerprinting

ULPF does **not** require the source system to declare its format. The Format Fingerprinter uses a layered heuristic cascade:

```
Step 1 — Transport metadata  : MIME type, Content-Type header, file extension
Step 2 — Magic byte detection: Binary formats (Protobuf, Avro, NetFlow)
Step 3 — Structural heuristics: JSON depth, XML root tag, CSV delimiter ratio
Step 4 — Regex signature bank: CEF prefix, LEEF prefix, RFC 5424 PRI field
Step 5 — ML classifier       : Bag-of-tokens model trained on labelled samples
Step 6 — Confidence threshold: If below 0.7, flag as ambiguous but retain raw
```

New devices can be onboarded with **zero manual format declaration**.

### 7.2 Plug-and-Play Parser Registry

Each parser implements a single interface:

```javascript
interface ParserPlugin {
    id: string;              // "palo_alto.pan_os.v1"
    version: string;         // semver
    formats: string[];       // ["syslog", "cef"]
    confidence(raw: string): number;
    parse(raw: string, meta: SourceMeta): ParseResult;
    fieldMap(): Record<string, string>; // source_field -> cse_field
}
```

Adding a new log source = one JavaScript parser module + one registry entry (JSON/YAML/config). **Zero changes to the core pipeline.**

### 7.3 MITRE ATT&CK Auto-Tagging

The Enrichment Engine contains an ATT&CK pattern matcher that maps event characteristics to MITRE ATT&CK tactics and techniques at ingestion time. Navigator heatmap export is available from aggregated `mitre_techniques` field data. This makes threat hunting immediately possible **without any downstream transformation**.

### 7.4 STIX/TAXII Threat Intelligence Integration

The Enrichment Engine polls any TAXII 2.1 server (MISP, OpenCTI, or third-party) and enriches every event with IOC match results, STIX indicator confidence, and campaign or threat actor attribution. In air-gapped deployments, threat-intel bundles are loaded from **offline STIX JSON files**.

### 7.5 Differential Privacy for PII Fields

Fields identified as potentially containing PII can be subjected to configurable masking:

- **Pseudonymization** — deterministic HMAC-SHA256 keyed token; preserves correlation ability without PII exposure.
- **Generalization** — IPv4 address reduced to /24 subnet; preserves analytics value with reduced precision.
- **Suppression** — field value replaced with a null marker.

Masking is applied to normalized (searchable) fields only; the immutable raw payload is governed separately by access control policy.

### 7.6 Federated Multi-Site Processing

ULPF supports a hub-and-spoke federation model for distributed or air-gapped enterprise environments:

```
Site A (air-gapped)              Site B (air-gapped)
  ULPF Edge Node                   ULPF Edge Node
       |                                 |
       +------- Secure Sync (mTLS) ------+
                        |
                  ULPF Central Hub
           (normalized events only; raw stays on-site)
```

Raw payloads never leave the originating site. Normalized events are replicated to the central hub for cross-site correlation. Sync supports offline batch export via removable media when live connectivity is unavailable.

### 7.7 ML/AI Feature Store Integration

Normalized events are automatically projected into pre-defined feature views:

| Feature view | Features | Use case |
|---|---|---|
| `network_flow` | bytes_sent, bytes_received, protocol, direction, duration | Traffic anomaly detection |
| `auth_events` | actor_uid, outcome, hour_of_day, geo_country, failure_streak | Brute-force / account takeover |
| `process_activity` | process_name, parent_process, actor_pid, command_hash | Malware / lateral movement |
| `dns_activity` | query_count, unique_domains, entropy_score, nxdomain_rate | DNS tunneling / DGA detection |

Features are written to a Feast-compatible offline store (Parquet on Delta Lake) and an online store (Redis) for real-time inference.

### 7.8 Schema Governance and Compatibility Enforcement

A Schema Registry (PostgreSQL) tracks registered CSE versions, compatibility mode (`BACKWARD` / `FORWARD` / `FULL`), breaking change detection, and parser-to-schema version mapping. A parser producing events incompatible with the registered schema version is **rejected at CI/CD time**, not at runtime.

---

## 8. Processing Flow

```mermaid
sequenceDiagram
    participant S as Source Device
    participant C as Collector
    participant G as Ingestion Gateway
    participant R as Raw Store WORM
    participant Q as Kafka Topic
    participant F as Format Fingerprinter
    participant P as Parser plug-in
    participant N as Normalizer
    participant E as Enrichment Engine
    participant V as Schema Validator
    participant D as Downstream Consumers
    participant DL as Dead-Letter Queue

    S->>C: Send raw event
    C->>G: Forward with collector metadata
    G->>G: Compute SHA-256 of raw payload
    G->>R: Write-once persist raw and hash
    G->>Q: Publish event reference
    Q->>F: Consume event
    F->>F: Run fingerprint cascade
    F->>P: Dispatch to selected parser
    P->>N: Return ParseResult
    N->>E: Canonical event pre-enrichment
    E->>E: Geo-IP, Asset, STIX IOC, ATT&CK, PII masking
    E->>V: Enriched canonical event
    alt Schema valid
        V->>D: Publish to normalized.events
    else Schema invalid or parse failed
        V->>DL: Route with error context
        DL->>R: Update processing_status
    end
```

### 8.1 Failure handling matrix

| Failure type | Raw preserved | Error recorded | Replayable |
|---|---|---|---|
| Unknown format | Yes | Yes | Yes |
| Parser exception | Yes | Yes | Yes |
| Partial parse | Yes | Yes | Yes |
| Schema validation failure | Yes | Yes | Yes |
| Enrichment service unavailable | Yes | Yes | Yes, with partial enrichment |
| Duplicate event (same hash) | Yes, deduplicated | Yes | Not applicable |
| Downstream outage | Yes, buffered in Kafka | Not applicable | Auto-resume |

---

## 9. Storage and Data Retention

```mermaid
flowchart TD
    E[Incoming Event] --> H[Compute SHA-256 hash]
    H --> W[Write-Once Raw Payload MinIO WORM]
    H --> M[Processing Metadata PostgreSQL]
    M --> C[Canonical Security Event]
    C --> OS[OpenSearch Hot Search 90 days]
    C --> DL[Delta Lake or Iceberg Long-term Analytics]
    C --> FS[Feature Store Feast online and offline]
    W --> AP[Archive Lifecycle Policy]
    AP --> CA[Compliance Archive Encrypted Immutable]
```

### 9.1 Retention tiers

| Tier | Store | Default retention | Purpose |
|---|---|---|---|
| Hot — raw | MinIO WORM bucket | Configurable 90 days to 7 years | Forensic evidence, legal hold |
| Hot — normalized | OpenSearch | 90 days | Active investigations, SIEM queries |
| Warm — analytics | Delta Lake or Iceberg | 1 to 7 years | Historical analytics, compliance |
| Cold — archive | Object storage | Policy-driven | Long-term regulatory retention |
| Online features | Redis | 24 hours | Real-time ML inference |
| Offline features | Parquet or Delta | Rolling 2 years | Model training |

Retention periods are configurable per tenant, source, event class, and compliance policy (PCI-DSS, GDPR, HIPAA, ISO 27001).

---

## 10. Scalability and Reliability

### 10.1 Throughput model

```
Design target: 10 billion events per day

Peak EPS   = 10,000,000,000 / 86,400 = approximately 115,741 events per second
Burst (3x) = approximately 350,000 events per second

Per event:
  Average raw size      = 1 KB
  Normalized event size = 2 KB
  Replication factor    = 3

Ingestion bandwidth  = 350,000 x 1 KB x 3 = approximately 1 GB/s
Storage per day (raw)= 10B x 1 KB         = approximately 9.3 TB/day
Storage per year     = approximately 3.4 PB/year
```

### 10.2 Scaling strategy

| Component | Approach |
|---|---|
| Ingestion Gateway | Stateless Node.js/Fastify pods; scale behind load balancer |
| Kafka / Redpanda | Partition by `source_name` hash; scale partitions according to measured throughput and ordering requirements |
| Parser workers | Consumer group per parser type; auto-scale on Kafka lag |
| Enrichment | Async fan-out with circuit breakers per enrichment service |
| OpenSearch | Tiered hot-warm-cold nodes; Index Lifecycle Management |
| Delta Lake | Partitioned by `ingested_at` date and `class_uid` |
| Feature store | Redis cluster for online; distributed Parquet for offline |

### 10.3 Reliability guarantees

- At-least-once delivery from Kafka with idempotent consumer offsets.
- Deduplication by `raw_hash` at the ingestion gateway; use PostgreSQL uniqueness constraints first, and introduce Redis/Bloom-filter optimization only when throughput requires it.
- Dead-letter queue with configurable retry limit (default: 3) and exponential backoff.
- Checkpointing: consumer offsets committed only after successful write to raw store.
- Graceful shutdown: in-flight events drained before pod termination.

---

## 11. Security and Compliance

| Control | Implementation |
|---|---|
| Transport security | TLS 1.3 for all external and internal communications |
| Service identity | SPIFFE/SPIRE X.509 SVIDs for zero-trust inter-service auth |
| API authentication | OAuth 2.0 / OIDC (Keycloak) with short-lived JWTs |
| Authorization | RBAC with roles: ingestor, analyst, admin, auditor |
| Tenant isolation | Separate Kafka topics, DB schemas, and storage prefixes per tenant |
| Secrets management | HashiCorp Vault; no secrets in source files or environment variables |
| Data at rest | AES-256-GCM encryption for raw object storage and database |
| PII masking | HMAC-SHA256 pseudonymization or generalization, field-level |
| Audit trail | Append-only audit log for access, replay, deletion, config changes |
| Immutable raw events | WORM bucket policy (S3 Object Lock / MinIO object lock) |
| Legal hold | Tag-based hold that suspends lifecycle expiry |
| Compliance reports | PCI-DSS, HIPAA, ISO 27001, GDPR reporting templates |
| Vulnerability scanning | Container image scanning (Trivy) in CI/CD pipeline |
| SBOM | CycloneDX Software Bill of Materials generated per release |

---

## 12. Air-Gap and Offline Deployment

ULPF is designed to operate in **completely air-gapped networks** with no internet connectivity required.

```
Air-gapped deployment bundle
├── docker-images/            # Pre-pulled .tar image files
├── docker-compose.airgap.yml
├── k8s-manifests/            # For k3s offline install
├── threat-intel/
│   └── stix-bundle.json      # Offline TI snapshot
├── maxmind-geoip/
│   └── GeoLite2-City.mmdb    # Offline Geo-IP database
├── install.sh                # Automated offline setup
└── README-AIRGAP.md
```

Threat-intel and Geo-IP updates are delivered as signed bundle files via removable media and loaded through an administrative CLI command.

**Quick start (air-gapped):**

```bash
docker load -i images/ulpf-bundle.tar
docker compose -f docker-compose.airgap.yml up -d
curl -X POST http://localhost:8080/v1/events \
  -H "Content-Type: text/plain" \
  -d '<34>1 2024-01-15T12:00:00Z fw1 kernel - - Failed login from 10.0.0.1'
```

---

## 13. API and Integration Surface

### 13.1 REST API endpoints

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/v1/events` | Ingest a single event |
| `POST` | `/v1/events/batch` | Ingest up to 10,000 events; returns per-event results |
| `GET` | `/v1/events/{event_id}` | Retrieve normalized CSE by ID |
| `GET` | `/v1/events/{event_id}/raw` | Retrieve original raw payload (requires auditor role) |
| `POST` | `/v1/events/{event_id}/replay` | Request controlled reprocessing |
| `GET` | `/v1/parsers` | List registered parsers and their status |
| `POST` | `/v1/parsers/{id}/test` | Test a parser with a sample event without persisting |
| `GET` | `/v1/schema/versions` | List registered schema versions |
| `GET` | `/v1/schema/{version}` | Retrieve JSON Schema for a CSE version |
| `GET` | `/v1/stats` | Ingestion throughput, error rates, source breakdown |
| `GET` | `/health` | Liveness probe |
| `GET` | `/ready` | Readiness probe (Kafka, DB, MinIO) |
| `GET` | `/metrics` | Prometheus-compatible metrics |

### 13.2 Connector integrations

| System | Integration method |
|---|---|
| Splunk | HEC (HTTP Event Collector) output adapter |
| IBM QRadar | Syslog / LEEF output adapter |
| Microsoft Sentinel | Azure Monitor Logs REST API |
| Elastic SIEM | Elasticsearch Bulk API |
| OpenSearch | OpenSearch Bulk API (native) |
| MinIO / S3 | S3 PutObject for raw and Parquet normalized |
| Kafka | Native Kafka producer (configurable topic) |
| Webhooks | Generic HTTPS POST for real-time alerting |
| TAXII 2.1 | Threat-intel pull from any TAXII-compliant server |

---

## 14. Implementation Roadmap

### Phase 1 — Core prototype (Weeks 1–2)

- Define and document CSE schema v2 (this document).
- Implement `CanonicalSecurityEvent` JavaScript schema with Zod validation.
- Implement `ParserPlugin` protocol and `ParserRegistry`.
- Add parsers: JSON generic, Syslog RFC 5424/3164, CEF, LEEF, plain-text regex.
- Implement Adaptive Format Fingerprinter (heuristic cascade, steps 1–4).
- Add SQLite persistence for raw and normalized records through the Node.js data-access layer.
- Unit tests for valid, malformed, unknown, and duplicate events per parser.
- Docker Compose with ULPF and SQLite only (zero external dependencies).

### Phase 2 — Service layer (Weeks 3–4)

- Fastify/Node.js ingestion service with single and batch endpoints.
- SHA-256 raw-hash computation and deduplication at ingestion.
- Health, readiness, and Prometheus metrics endpoints.
- OpenAPI / Swagger documentation.
- Integration tests: ingestion → storage → retrieval → replay.

### Phase 3 — Production pipeline (Weeks 5–6)

- Kafka / Redpanda integration for raw and normalized topics using Node.js workers and KafkaJS.
- Horizontally scalable parser worker processes.
- MinIO raw object storage with WORM policy.
- OpenSearch normalized event storage.
- Prometheus + Grafana observability dashboards.
- Apache Iceberg integration for long-term analytics when the data-lake requirement is justified.

### Phase 4 — Enrichment and threat intel (Weeks 7–8)

- Geo-IP enrichment (MaxMind GeoLite2, offline-capable).
- STIX/TAXII threat-intelligence enrichment with offline bundle support.
- MITRE ATT&CK auto-tagging.
- Asset inventory enrichment (CSV or REST lookup).
- PII field masking (pseudonymization and generalization).

### Phase 5 — Enterprise capabilities (Weeks 9–10)

- OAuth 2.0 / OIDC authentication (Keycloak).
- RBAC enforcement on all endpoints.
- Tenant isolation in Kafka, storage, and database.
- Audit logging for all privileged operations.
- Schema governance registry and compatibility enforcement.
- Parser hot-reload without pipeline restart.

### Phase 6 — ML and advanced analytics (Weeks 11–12)

- Feast feature store integration (offline and online) only when ML feature-serving requirements justify the additional service.
- Pre-built feature views for network, auth, process, and DNS analytics.
- Isolation Forest anomaly detection pipeline.
- Behavioral clustering (K-Means / HDBSCAN) on auth events.
- MLflow experiment tracking and model registry.
- Navigator heatmap export from ATT&CK tag aggregations.

---

## 15. Testing and Quality Strategy

| Test type | What it validates | Tool |
|---|---|---|
| Parser unit tests | Every input format and edge case | Vitest |
| Normalization tests | Field mappings, timestamp UTC conversion, severity mapping | Vitest |
| Property-based tests | Randomized and fuzz inputs that must not crash parsers | fast-check |
| Contract tests | CSE schema backward compatibility across versions | Vitest + Zod |
| Persistence tests | Raw payload byte equality, hash verification, replay idempotency | Vitest |
| Integration tests | Ingestion through storage and downstream publication | Vitest + Docker Compose |
| Load tests | Sustained 100K EPS, burst 350K EPS, Kafka lag, parser throughput | Locust + k6 |
| Security tests | Auth bypass, tenant cross-contamination, PII leakage, injection | Bandit + OWASP ZAP |
| Air-gap tests | Full pipeline with no outbound network access | docker-compose network isolation |

### 15.1 Minimum acceptance criteria (Phase 1)

- No raw event is lost when parsing fails.
- Supported formats produce deterministic, hash-stable normalized output.
- Unknown fields remain available to consumers under `attributes`.
- Duplicate submissions (same `raw_hash`) are handled without double-write.
- Parser failures produce observable metrics and replayable events.
- Full pipeline runs locally with `docker compose up` and no internet access.

---

## 16. Expected Benefits

| Benefit | Mechanism |
|---|---|
| Reduced parser development effort | Single `ParserPlugin` interface; new source = one file |
| Zero evidence loss | Write-once raw store with SHA-256 verification before any parsing |
| Cross-source event correlation | Unified UTC timestamps, common field names, OCSF class taxonomy |
| Immediate threat detection | MITRE ATT&CK and STIX/TAXII enrichment at ingestion time |
| AI/ML readiness | Feast feature views, pre-computed anomaly scores, labeled feedback loop |
| SIEM agnostic | Output adapters for Splunk, QRadar, Sentinel, Elastic, OpenSearch |
| Air-gap compatibility | Full offline operation with signed TI and Geo-IP bundles |
| Compliance alignment | PCI-DSS, HIPAA, ISO 27001, GDPR retention and masking workflows |
| Scalable to 10B events/day | Kafka partitioning, stateless workers, tiered storage |
| Platform independence | Container-native; runs on bare metal, VM, cloud, or k3s edge |

---

## 17. Glossary

| Term | Definition |
|---|---|
| CSE | Canonical Security Event — ULPF's normalized event schema |
| OCSF | Open Cybersecurity Schema Framework — vendor-neutral event taxonomy |
| CEF | Common Event Format — ArcSight log format |
| LEEF | Log Event Extended Format — IBM QRadar log format |
| STIX | Structured Threat Information eXpression — threat intel data model |
| TAXII | Trusted Automated eXchange of Intelligence Information — TI transport |
| MITRE ATT&CK | Adversarial Tactics, Techniques, and Common Knowledge knowledge base |
| WORM | Write Once Read Many — immutable storage policy |
| IPFIX | IP Flow Information Export (RFC 7011) — network flow standard |
| RBAC | Role-Based Access Control |
| PII | Personally Identifiable Information |
| EPS | Events Per Second |
| ILM | Index Lifecycle Management (OpenSearch / Elasticsearch) |
| SPIFFE/SPIRE | Secure Production Identity Framework for Everyone — zero-trust identity |
| DGA | Domain Generation Algorithm — malware C2 technique |
| IOC | Indicator of Compromise |
| TTPs | Tactics, Techniques, and Procedures |
| EDR | Endpoint Detection and Response |
| SBOM | Software Bill of Materials |

---

*ULPF is designed to be the universal data layer for next-generation security operations — parse anything, lose nothing, enrich everything.*
