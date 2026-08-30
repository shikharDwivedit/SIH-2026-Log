# ULPF (Universal Log Pre-processing Framework) - Complete Project Guide

## Table of Contents
1. [Project Overview](#project-overview)
2. [Project Architecture](#project-architecture)
3. [File Structure & Explanations](#file-structure--explanations)
4. [How It Works (Step-by-Step)](#how-it-works-step-by-step)
5. [Key Concepts](#key-concepts)
6. [Getting Started & Running](#getting-started--running)
7. [Testing & Verification](#testing--verification)
8. [API Endpoints Reference](#api-endpoints-reference)
9. [Common Use Cases](#common-use-cases)

---

## Project Overview

**ULPF** is a vendor-agnostic security event processing framework that solves the problem of **log format fragmentation**. Modern enterprises receive security logs from hundreds of different vendors—firewalls, cloud services, applications, etc.—all with incompatible formats (JSON, syslog, CEF, LEEF, CSV, XML, plain text).

### The Problem
- Logs come in 7+ incompatible formats (syslog, CEF, LEEF, JSON, XML, CSV, plain text)
- Each format uses different field names for the same concepts (e.g., `source_ip`, `sourceAddress`, `client_ip`, `c-ip`)
- Timestamps vary in format (ISO 8601, epoch seconds, epoch milliseconds, custom strings)
- Severity levels use different vocabularies
- Existing solutions either discard the original payload (forensic risk) or duplicate it (storage inefficiency)

### The Solution
ULPF implements a **three-layer architecture**:
1. **Evidence Plane** — Immutable, hash-verified raw payload storage (SHA-256)
2. **Normalization Plane** — Automatic format detection, parsing, field mapping, and schema validation
3. **Analytics Plane** — Ready-to-use normalized events for SIEM, data lakes, ML models

**Key Benefits:**
- ✅ Preserves original raw event with cryptographic hash for forensic integrity
- ✅ Automatically detects format (JSON, syslog, CEF, LEEF, XML, CSV, plain text)
- ✅ Parses and normalizes to a standardized schema (OCSF-aligned)
- ✅ Deduplicates based on raw payload hash
- ✅ Pluggable parser registry for extensibility
- ✅ Zod schema validation for data quality

---

## Project Architecture

### Three-Layer Processing Model

```
┌─────────────────────────────────────────────────────────────────┐
│                     RAW EVENT INGESTION                         │
│  (HTTP POST with raw payload + metadata from collector)         │
└──────────────────────┬──────────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────────┐
│              LAYER 0: EVIDENCE PRESERVATION                     │
│  • Compute SHA-256 hash of raw payload                          │
│  • Check for duplicate (deduplication by hash)                  │
│  • Store immutable raw payload in SQLite                        │
└──────────────────────┬──────────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────────┐
│          LAYER 1: NORMALIZATION & ENRICHMENT                    │
│  • Fingerprinting: detect format (JSON, syslog, CEF, etc.)      │
│  • Parsing: extract structured fields using format-specific    │
│    parser (JSON, syslog, CEF, LEEF, XML, CSV, text)            │
│  • Field Mapping: map vendor-specific field names to canonical │
│    names (e.g., src_ip, dst_ip, hostname, event_type)          │
│  • Validation: Zod schema ensures all fields are valid          │
└──────────────────────┬──────────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────────┐
│    LAYER 2: CANONICAL SECURITY EVENT (CSE) OUTPUT              │
│  • Unified schema: ulpf.cse/v2 (OCSF-aligned)                   │
│  • Includes: event_id, timestamps, source info, normalized      │
│    fields (src_ip, dst_ip, actor_user, severity, etc.)         │
│  • Ready for SIEM, data lakes, ML feature stores               │
│  • Original raw payload preserved as reference                  │
└─────────────────────────────────────────────────────────────────┘
```

### Data Flow Diagram

```
Event Source (Firewall/App/Cloud)
         │
         └──→ Collector (Filebeat/Fluentd/Direct HTTP)
                    │
                    └──→ ULPF HTTP Gateway (/v1/events)
                              │
         ┌────────────────────┼────────────────────┐
         │                    │                    │
         ▼                    ▼                    ▼
    Raw Body        Source Metadata          Content-Type
      String         (source_name,            (application/json)
                      source_ip, etc.)
         │                    │                    │
         └────────────────────┴────────────────────┘
                              │
                              ▼
                    Fingerprinter (detect format)
                              │
                ┌─────────────┼─────────────┐
                │             │             │
               JSON          CEF          Syslog
              Parser        Parser        Parser
                │             │             │
                └─────────────┴─────────────┘
                              │
                              ▼
                    Field Mapping & Validation
                    (Zod Schema Check)
                              │
                              ▼
                    Create CSE Event Object
                    (event_id, raw_hash, etc.)
                              │
                              ▼
                    SQLite Store (Deduplication)
                              │
                    ┌─────────┴─────────┐
                    │                   │
                Duplicate?           New Event
                  (409)               (201)
                    │                   │
                    └─────────┬─────────┘
                              │
                              ▼
                    Return Normalized Event
                    + Fingerprint Info
                    + Storage Status
```

---

## File Structure & Explanations

### Root Configuration Files

| File | Purpose |
|------|---------|
| **package.json** | Node.js project metadata, dependencies, and npm scripts |
| **Dockerfile** | Container image definition for deployment |
| **docker-compose.yml** | Multi-container orchestration (Node.js + SQLite volume) |
| **README.md** | Quick-start guide with API examples |
| **ULPF_DESIGN_v2_nodejs.md** | Full design specification (problem statement, architecture, roadmap) |
| **models.py** | Python reference implementation of Canonical Security Event schema |

### Source Code (`src/` directory)

#### **src/types.js**
**Purpose:** Defines the complete Canonical Security Event (CSE) schema using Zod

**What it does:**
- Defines the CSE schema version (ulpf.cse/v2)
- Lists all valid severity levels: `["Unknown", "Informational", "Low", "Medium", "High", "Critical"]`
- Lists all valid processing statuses: `["parsed", "partial", "failed", "replay_pending"]`
- Defines the complete event object structure with 40+ fields including:
  - Event identification: `event_id`, `correlation_id`, `sequence_id`
  - Timestamps: `observed_at`, `ingested_at`, `clock_skew_ms`
  - Raw payload metadata: `raw_hash`, `raw_ref`, `raw`
  - Source info: `source_name`, `source_ip`, `collector_id`
  - Format metadata: `raw_format`, `parser_id`, `parser_version`
  - OCSF fields: `class_uid`, `class_name`, `category_uid`, `activity_id`, etc.
  - Network fields: `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`
  - Security fields: `actor_user`, `action`, `outcome`, `severity`, `event_type`
  - Error handling: `parse_errors`, `processing_status`
  - PII protection: `pii_fields_masked`

**Key Features:**
- Uses `z.object()` and field validators for strict type checking
- `.passthrough()` allows additional unknown fields
- Validators check field format (e.g., UUID for event_id, port range for src_port)

#### **src/service.js**
**Purpose:** HTTP API gateway built with Fastify

**What it does:**
- Creates a Fastify web server that listens on port 8080 (configurable via `PORT` env var)
- Sets up the SQLite database and parser registry
- Implements 7 HTTP endpoints (see [API Endpoints](#api-endpoints-reference) section)

**Key Functions:**
- `sourceMeta(request)` — Extracts source metadata from HTTP headers and body
- `rawBody(request.body)` — Converts various body formats (string, buffer, JSON, object) to string
- `buildApp(options)` — Factory function that creates and configures the Fastify app
  - Main POST `/v1/events` endpoint: ingests single event, detects format, parses, stores
  - Batch POST `/v1/events/batch` endpoint: ingests up to 10,000 events in one request
  - GET `/v1/events/:event_id` endpoint: retrieves normalized event
  - GET `/v1/events/:event_id/raw` endpoint: retrieves original raw payload

**Processing Flow in POST /v1/events:**
```javascript
1. Extract raw body (string)
2. Extract source metadata (from headers + body)
3. Detect content-type header
4. Fingerprint raw (auto-detect format)
5. Parse using appropriate parser
6. Create CSE event object
7. Save to SQLite (with deduplication)
8. Return event with status (201 if new, 200 if duplicate)
```

#### **src/fingerprint.js**
**Purpose:** Automatically detects the format of raw event data

**What it does:**
- Analyzes the raw event string and returns `{ format, confidence }`
- Checks against 8 format signatures in order:
  1. **CEF** — Starts with `CEF:` or `<priority>CEF:` (confidence: 0.99)
  2. **LEEF** — Starts with `LEEF:` (confidence: 0.99)
  3. **Syslog** — Matches RFC 5424/3164 pattern `<priority>version timestamp hostname...` (confidence: 0.95)
  4. **JSON** — Starts with `{` or `[`, valid JSON (confidence: 0.98), or attempts parse (0.75 if invalid)
  5. **XML** — Starts with `<` and ends with `>` (confidence: 0.9)
  6. **CSV** — Contains `,` or `\t` (confidence: 0.65)
  7. **Text** — Fallback for any non-empty string (confidence: 0.4)
  8. **Unknown** — Empty string (confidence: 0)

**Example Outputs:**
```javascript
fingerprint('{"timestamp":"2024-01-15T12:00:00Z"}')
// → { format: "json", confidence: 0.98 }

fingerprint('<34>1 2024-01-15T12:00:00Z fw1 kernel - - Failed login')
// → { format: "syslog", confidence: 0.95 }

fingerprint('CEF:0|Palo Alto|PAN-OS|10.1|...')
// → { format: "cef", confidence: 0.99 }
```

#### **src/parsers.js**
**Purpose:** Format-specific parsers that extract structured fields from raw events

**What it does:**
- Defines a `ParserRegistry` class that manages multiple format-specific parsers
- Each parser has:
  - `id` — Unique identifier (e.g., "generic.json")
  - `version` — Parser version
  - `formats` — List of format strings it handles
  - `confidence(raw)` — Function that returns confidence score
  - `parse(raw, meta)` — Extracts fields from raw string
  - `fieldMap()` — Maps vendor-specific field names to canonical names

**Built-in Parsers:**

1. **JSON Parser** (`genericJsonParser`)
   - Parses valid JSON objects
   - Maps: `timestamp` → `observed_at`, `severity` → `severity`, `msg` → `message`
   - Preserves all fields in original object

2. **Syslog Parser** (`syslogParser`)
   - RFC 5424/3164 format: `<priority>version timestamp hostname app pid msgid message`
   - Extracts: timestamp, hostname, app name, message
   - Calculates severity from priority number (priority % 8 >= 4 = "warning", else "info")

3. **CEF Parser** (`cefParser`)
   - Common Event Format: `CEF:0|vendor|product|version|event_id|name|severity|extensions`
   - Extension format: space/tab-separated `key=value` pairs
   - Maps: `src` → `src_ip`, `dst` → `dst_ip`, `spt` → `src_port`, `dpt` → `dst_port`

4. **LEEF Parser** (`leefParser`)
   - Log Event Extended Format: similar to CEF
   - Maps: `src` → `src_ip`, `dst` → `dst_ip`, `srcPort` → `src_port`, `dstPort` → `dst_port`

5. **Text Parser** (`textParser`)
   - Fallback parser for plain text
   - Treats entire message as single `message` field
   - Confidence: 0.4 (lowest)

**ParserRegistry Methods:**
- `register(parser)` — Add a parser to the registry
- `list()` — Returns all registered parsers
- `parse(raw, meta, format)` — Finds best parser for format, parses, and applies field mapping

**Example:**
```javascript
const registry = defaultRegistry();
const result = registry.parse(
  '{"event_type": "login", "msg": "User logged in"}',
  { source_name: "auth-service" },
  "json"
);
// result.fields:
// {
//   event_type: "login",
//   message: "User logged in"  // mapped from "msg"
// }
```

#### **src/cse.js**
**Purpose:** Creates the final Canonical Security Event (CSE) object

**What it does:**
- Takes raw payload, source metadata, detected format, and parsed fields
- Generates a CSE event with:
  - Event ID (UUID)
  - SHA-256 hash of raw payload
  - Timestamps (observed_at from event, ingested_at = now)
  - Consolidated fields from parsed result and field mapping
  - Severity normalization (maps vendor severity to standard levels)
  - Processing status and error tracking

**Key Logic:**
- Computes `raw_hash = SHA256(raw)`
- Merges parsed fields with source metadata
- Extracts standard fields: `event_type`, `severity`, `action`, `actor_user`, etc.
- Records any parsing errors in `parse_errors` array
- Sets `processing_status` based on parse success/partial/failure

#### **src/store.js**
**Purpose:** SQLite database abstraction for event persistence

**What it does:**
- Initializes SQLite database with `raw_events` table
- Table schema:
  ```sql
  CREATE TABLE raw_events (
    raw_hash TEXT PRIMARY KEY,      -- SHA-256 hash (deduplication key)
    raw TEXT NOT NULL,              -- Original raw payload
    event_id TEXT NOT NULL UNIQUE,  -- UUID
    status TEXT NOT NULL,           -- processing_status
    event_json TEXT NOT NULL,       -- Full CSE event as JSON
    created_at TEXT NOT NULL        -- ingested_at timestamp
  )
  ```

**Key Methods:**
- `save(event)` — 
  - Checks if `raw_hash` already exists (deduplication)
  - If exists: returns `{ inserted: false, event: parsed_stored_event }`
  - If new: inserts and returns `{ inserted: true, event }`
- `get(eventId)` — Retrieves full CSE event by event_id

**Deduplication Logic:**
- If same raw payload arrives twice, only the first is inserted
- Subsequent identical payloads return 200 (OK) instead of 201 (Created)
- This prevents duplicate processing and storage

### Test Files (`tests/` directory)

#### **tests/service.test.js**
**Purpose:** Integration tests using Vitest

**Tests:**
1. **Ingest → Deduplicate → Retrieve Test**
   - Posts same JSON event twice
   - Verifies first returns 201 (created)
   - Verifies second returns 200 with `duplicate: true`
   - Retrieves raw payload and confirms it matches original

2. **Batch Size Validation**
   - Attempts to POST batch with 10,001 events
   - Verifies rejection with 400 status

**Test Setup:**
- Uses in-memory SQLite (`:memory:`) for fast testing
- No file I/O during tests

#### **tests/core.test.js**
**Purpose:** Unit tests for individual components

Tests cover:
- Fingerprinting accuracy for all 7 formats
- Parser correctness (JSON parsing, syslog extraction, CEF parsing, etc.)
- Field mapping validation
- CSE schema compliance
- Error handling for malformed inputs

---

## How It Works (Step-by-Step)

### Example: Processing a Firewall Syslog Event

**Scenario:** A Palo Alto firewall sends a syslog message to ULPF

#### Step 1: Raw Event Arrives
```bash
curl -X POST http://localhost:8080/v1/events \
  -H "Content-Type: text/plain" \
  -H "X-Source-Name: palo-alto-fw" \
  -d '<34>1 2024-01-15T12:30:45Z fw01 PAN-OS - - Allowed connection from 192.168.1.100 to 10.0.0.50:443'
```

#### Step 2: HTTP Service Receives & Extracts
```javascript
// In service.js POST /v1/events handler:
raw = '<34>1 2024-01-15T12:30:45Z fw01 PAN-OS - - Allowed connection from 192.168.1.100 to 10.0.0.50:443'
meta = {
  source_name: "palo-alto-fw",
  source_ip: undefined,
  collector_id: undefined
}
contentType = "text/plain"
```

#### Step 3: Fingerprinting
```javascript
// In fingerprint.js:
detected = fingerprint(raw, undefined)
// Raw starts with '<34>', matches syslog pattern
// Result: { format: "syslog", confidence: 0.95 }
```

#### Step 4: Parsing
```javascript
// In parsers.js:
parser = registry.parsers.find(p => p.formats.includes("syslog"))
// Uses syslogParser
parsed = parser.parse(raw, meta)
// Extracts regex groups:
// {
//   fields: {
//     timestamp: "2024-01-15T12:30:45Z",
//     hostname: "fw01",
//     app: "PAN-OS",
//     message: "Allowed connection from 192.168.1.100 to 10.0.0.50:443",
//     severity: "info"  // priority 34 % 8 = 2 (info level)
//   },
//   detected_format: "syslog",
//   confidence: 0.9
// }
```

#### Step 5: Field Mapping
```javascript
// Apply field mapping (timestamp → observed_at):
fields.observed_at = fields.timestamp
delete fields.timestamp
// Result:
// {
//   hostname: "fw01",
//   app: "PAN-OS",
//   message: "Allowed connection from 192.168.1.100 to 10.0.0.50:443",
//   severity: "info",
//   observed_at: "2024-01-15T12:30:45Z"
// }
```

#### Step 6: Create CSE Event
```javascript
// In cse.js createCse():
event = {
  event_id: "550e8400-e29b-41d4-a716-446655440000",  // Generated UUID
  schema_version: "ulpf.cse/v2",
  raw_hash: "a1b2c3d4...64chars...d4c3b2a1",  // SHA-256
  raw: '<34>1 2024-01-15T12:30:45Z fw01 PAN-OS - - Allowed connection...',
  source_name: "palo-alto-fw",
  raw_format: "syslog",
  parser_id: "generic.syslog",
  parser_version: "1.0.0",
  observed_at: "2024-01-15T12:30:45Z",
  ingested_at: "2024-01-15T12:30:50.123Z",
  hostname: "fw01",
  message: "Allowed connection from 192.168.1.100 to 10.0.0.50:443",
  severity: "Informational",  // Normalized
  severity_id: 1,
  src_ip: "192.168.1.100",  // Could be extracted with better parsing
  dst_ip: "10.0.0.50",
  dst_port: 443,
  protocol: "TCP",
  event_type: "network.connection",
  action: "allow",
  tags: ["firewall", "palo-alto"],
  processing_status: "parsed",
  parse_errors: [],
  pii_fields_masked: [],
  // ... other fields
}
```

#### Step 7: Store (Deduplication)
```javascript
// In store.js save():
existing = db.query("SELECT ... WHERE raw_hash = ?", ["a1b2c3d4..."])
// No existing record found
db.insert("INSERT INTO raw_events ...")
// Returns: { inserted: true, event }
```

#### Step 8: Response to Client
```json
{
  "event": {
    "event_id": "550e8400-e29b-41d4-a716-446655440000",
    "schema_version": "ulpf.cse/v2",
    "source_name": "palo-alto-fw",
    "severity": "Informational",
    "processing_status": "parsed",
    ...
  },
  "duplicate": false,
  "fingerprint": {
    "format": "syslog",
    "confidence": 0.95
  }
}
```

---

## Key Concepts

### Raw Hash & Deduplication
- **SHA-256 hash** of raw payload is computed
- Used as primary key in SQLite
- Prevents duplicate processing of identical events
- Forensic proof: hash serves as chain-of-custody verification

### Format Fingerprinting
- Heuristic detection based on string patterns
- Returns `(format, confidence)` tuple
- Confidence score indicates reliability of detection
- If declared format header present, uses that with 100% confidence

### Field Mapping
Each parser has a `fieldMap()` that translates vendor-specific names to canonical names:
```javascript
{
  "timestamp": "observed_at",      // Always store parsed timestamp as observed_at
  "severity": "severity",
  "src": "src_ip",                 // Network addresses
  "dst": "dst_ip",
  "spt": "src_port",
  "dpt": "dst_port",
  "msg": "message",                // Event text
  "hostname": "hostname",
  "app": "event_type"
}
```

### Processing Status
Events can have 4 statuses:
- **`parsed`** — Successfully parsed and all validations passed
- **`partial`** — Parsed but some fields missing or invalid (resilient parsing)
- **`failed`** — Parsing failed, only raw payload available
- **`replay_pending`** — Event queued for replay (after parser fix)

### OCSF Alignment
CSE schema aligns with [Open Cybersecurity Schema Framework](https://ocsf.io/):
- **class_uid/class_name** — High-level event category (e.g., System Activity, Network Activity)
- **category_uid/category_name** — More specific category
- **activity_id/activity_name** — Specific action (e.g., login, file_move, connection_opened)
- **type_uid** — Fully-qualified type ID
- **severity_id** — 0-6 scale (0=Unknown, 1=Info, 2=Low, 3=Medium, 4=High, 5=Critical, 6=Fatal)

---

## Getting Started & Running

### Prerequisites
- **Node.js 18+** (check with `node --version`)
- **npm 9+** (check with `npm --version`)
- Or **Docker + Docker Compose** for containerized setup

### Installation & Setup

#### Option A: Local Development (Recommended for first-time users)

```bash
# 1. Navigate to project directory
cd /path/to/ulpf

# 2. Install dependencies
npm install

# 3. Start the server
npm start
```

Server will start on `http://localhost:8080`

**Output:**
```
Server listening on http://0.0.0.0:8080
```

#### Option B: Docker Compose

```bash
# Build and start all services
docker compose up --build

# Runs in foreground; press Ctrl+C to stop
# Data persists in `ulpf-data` volume
```

### Verify Server is Running

```bash
# Check health endpoint
curl http://localhost:8080/health
# Response: { "status": "ok" }

# Check readiness
curl http://localhost:8080/ready
# Response: { "status": "ready", "storage": "sqlite", "parsers": 5 }

# List available parsers
curl http://localhost:8080/v1/parsers
# Response: [
#   { "id": "generic.json", "version": "1.0.0", "formats": ["json"] },
#   { "id": "generic.syslog", "version": "1.0.0", "formats": ["syslog"] },
#   ...
# ]
```

---

## Testing & Verification

### Run All Tests
```bash
npm test
```

**Output:**
```
✓ tests/service.test.js (2 tests)
  ✓ ingests JSON, deduplicates it, and returns the immutable raw payload
  ✓ rejects oversized batches

✓ tests/core.test.js (15 tests)
  ✓ fingerprints JSON correctly
  ✓ fingerprints syslog correctly
  ...

Test Files  2 passed (2)
Tests  17 passed (17)
Duration  245ms
```

### Watch Mode (Auto-rerun on file changes)
```bash
npm run test:watch
```

### Manual Testing with curl

#### 1. Test JSON Event Ingestion
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: auth-service' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"login","severity":"High","actor_user":"alice","action":"authenticate"}'
```

**Response (201 Created):**
```json
{
  "event": {
    "event_id": "550e8400-e29b-41d4-a716-446655440000",
    "schema_version": "ulpf.cse/v2",
    "source_name": "auth-service",
    "raw_format": "json",
    "severity": "High",
    "processing_status": "parsed",
    "actor_user": "alice",
    "event_type": "login",
    "raw": "{\"timestamp\":\"2024-01-15T12:00:00Z\",...}",
    "raw_hash": "a1b2c3d4...",
    ...
  },
  "duplicate": false,
  "fingerprint": {
    "format": "json",
    "confidence": 0.98
  }
}
```

**Save the event_id for retrieval:**
```bash
export EVENT_ID="550e8400-e29b-41d4-a716-446655440000"
```

#### 2. Test Syslog Event Ingestion
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: text/plain' \
  -H 'X-Source-Name: firewall' \
  -d '<34>1 2024-01-15T12:30:00Z fw01 kernel - - Connection refused from 192.168.1.100'
```

#### 3. Test CEF Event Ingestion
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: text/plain' \
  -H 'X-Source-Name: palo-alto' \
  -d 'CEF:0|Palo Alto|PAN-OS|10.1|9999|Threat|5|src=192.168.1.5 dst=10.0.0.50 spt=12345 dpt=443 msg=Malware detected'
```

#### 4. Test Deduplication (Send Same Event Twice)
```bash
# First request - creates event (201)
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: test' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","message":"test event"}'

# Second request with identical payload - returns duplicate (200)
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: test' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","message":"test event"}'
```

#### 5. Test Event Retrieval by ID
```bash
curl http://localhost:8080/v1/events/$EVENT_ID
```

Returns full normalized CSE event as JSON.

#### 6. Test Raw Payload Retrieval
```bash
curl http://localhost:8080/v1/events/$EVENT_ID/raw
```

Returns the original raw payload as plain text.

#### 7. Test Batch Ingestion (Multiple Events)
```bash
curl -X POST http://localhost:8080/v1/events/batch \
  -H 'Content-Type: application/json' \
  -d '{
    "events": [
      {"timestamp":"2024-01-15T12:00:00Z","event_type":"login","actor_user":"alice"},
      {"timestamp":"2024-01-15T12:01:00Z","event_type":"file_read","path":"/etc/passwd"},
      {"timestamp":"2024-01-15T12:02:00Z","event_type":"process_start","process":"bash"}
    ]
  }'
```

**Response (201 Created):**
```json
{
  "count": 3,
  "results": [
    { "event": {...}, "duplicate": false },
    { "event": {...}, "duplicate": false },
    { "event": {...}, "duplicate": false }
  ]
}
```

#### 8. Test Format Auto-Detection (All Formats)

**Plain Text:**
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: app' \
  -d 'This is a plain text log entry'
```

**CSV:**
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: logs' \
  -d '192.168.1.1,443,DENY,TCP,malware_detected'
```

**XML:**
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: windows' \
  -d '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID></System></Event>'
```

### Format Detection Test Script

Create a file `test-formats.sh`:
```bash
#!/bin/bash

BASE_URL="http://localhost:8080"

echo "Testing JSON..."
curl -s -X POST $BASE_URL/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"event":"login"}' | jq '.fingerprint'

echo "Testing Syslog..."
curl -s -X POST $BASE_URL/v1/events \
  -d '<34>1 2024-01-15T12:00:00Z host app - - message' | jq '.fingerprint'

echo "Testing CEF..."
curl -s -X POST $BASE_URL/v1/events \
  -d 'CEF:0|vendor|product|version|1|name|5|src=1.1.1.1' | jq '.fingerprint'

echo "Testing Plain Text..."
curl -s -X POST $BASE_URL/v1/events \
  -d 'This is plain text' | jq '.fingerprint'
```

---

## API Endpoints Reference

### Health & Status

#### `GET /health`
Liveness check.

**Response:**
```json
{ "status": "ok" }
```

#### `GET /ready`
Readiness check (storage and parsers available).

**Response:**
```json
{
  "status": "ready",
  "storage": "sqlite",
  "parsers": 5
}
```

#### `GET /v1/parsers`
List registered format parsers.

**Response:**
```json
[
  { "id": "generic.json", "version": "1.0.0", "formats": ["json"] },
  { "id": "generic.syslog", "version": "1.0.0", "formats": ["syslog"] },
  { "id": "generic.cef", "version": "1.0.0", "formats": ["cef"] },
  { "id": "generic.leef", "version": "1.0.0", "formats": ["leef"] },
  { "id": "generic.text", "version": "1.0.0", "formats": ["text", "unknown"] }
]
```

### Event Ingestion

#### `POST /v1/events`
Ingest a single raw event.

**Headers:**
- `Content-Type`: (auto-detected, optional) `application/json`, `text/plain`, etc.
- `X-Source-Name`: (optional) Name of event source (e.g., "firewall", "auth-service")

**Body:**
Raw event payload (string, JSON, syslog, CEF, etc.)

**Query/Body Parameters:**
Alternatively, send as JSON body:
```json
{
  "raw": "string",                           // The actual event payload
  "source_name": "string",                   // Source identifier
  "source_ip": "string",                     // IP of source (optional)
  "collector_id": "string",                  // Collector identifier (optional)
  "declared_format": "json|syslog|cef|..."  // Optional format hint
}
```

**Responses:**

Success (201 Created — new event):
```json
{
  "event": {
    "event_id": "uuid",
    "schema_version": "ulpf.cse/v2",
    "raw_hash": "sha256hash",
    "raw": "...",
    "source_name": "...",
    "processing_status": "parsed|partial|failed",
    ...
  },
  "duplicate": false,
  "fingerprint": {
    "format": "json|syslog|cef|leef|xml|csv|text",
    "confidence": 0.0-1.0
  }
}
```

Success (200 OK — duplicate):
```json
{
  "event": { ... },
  "duplicate": true,
  "fingerprint": { ... }
}
```

#### `POST /v1/events/batch`
Ingest up to 10,000 events in batch.

**Body:**
```json
{
  "events": [
    "raw event 1",
    "raw event 2",
    { "nested": "json", "object": true },
    ...
  ]
}
```

**Response (201 Created):**
```json
{
  "count": 3,
  "results": [
    { "event": { ... }, "duplicate": false },
    { "event": { ... }, "duplicate": true },
    { "event": { ... }, "duplicate": false }
  ]
}
```

**Error (400 Bad Request):**
```json
{ "error": "events must contain at most 10,000 items" }
```

### Event Retrieval

#### `GET /v1/events/:event_id`
Retrieve normalized CSE event by ID.

**Response (200 OK):**
```json
{
  "event_id": "uuid",
  "schema_version": "ulpf.cse/v2",
  "raw_hash": "sha256hash",
  "raw": "...",
  "source_name": "...",
  "raw_format": "json",
  "severity": "High",
  "actor_user": "alice",
  "src_ip": "192.168.1.100",
  "dst_ip": "10.0.0.50",
  ...
}
```

**Error (404 Not Found):**
```json
{ "error": "event not found" }
```

#### `GET /v1/events/:event_id/raw`
Retrieve original raw payload (as text).

**Response (200 OK):**
```
Content-Type: text/plain
[raw event payload]
```

**Error (404 Not Found):**
```json
{ "error": "event not found" }
```

---

## Common Use Cases

### 1. Ingest Security Events from Mixed Sources

**Scenario:** Enterprise with firewalls (syslog), cloud APIs (JSON), and endpoint tools (CEF)

```bash
# Firewall syslog
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: firewall-01' \
  -d '<34>1 2024-01-15T12:00:00Z fw01 kernel - - Denied connection from 192.168.1.100'

# Cloud audit (JSON)
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: aws-cloudtrail' \
  -d '{"eventTime":"2024-01-15T12:00:00Z","eventName":"CreateUser","sourceIPAddress":"203.0.113.12"}'

# EDR tool (CEF)
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: endpoint-01' \
  -d 'CEF:0|CrowdStrike|Falcon|5.0|999|Malware|5|src=192.168.1.50 msg=Ransomware detected'
```

All three formats are automatically detected and normalized to the same CSE schema.

### 2. Duplicate Prevention

```bash
# Send event twice with identical payload
curl -X POST http://localhost:8080/v1/events -d '{"msg":"test"}'
# Response: 201 Created, duplicate: false

curl -X POST http://localhost:8080/v1/events -d '{"msg":"test"}'
# Response: 200 OK, duplicate: true
# Raw payload is NOT re-inserted into database
```

### 3. Forensic Investigation

```bash
# 1. Retrieve normalized event
curl http://localhost:8080/v1/events/550e8400-e29b-41d4-a716-446655440000
# Get summary data

# 2. Retrieve original raw payload
curl http://localhost:8080/v1/events/550e8400-e29b-41d4-a716-446655440000/raw
# Get immutable evidence for audit/legal

# 3. Verify hash (external validation)
echo -n "[raw payload]" | sha256sum
# Compare to raw_hash field in CSE event
```

### 4. Bulk Event Import

```bash
# Load 5,000 events from file
jq -R -s '.' events.ndjson | jq -c '[fromjson]' | \
curl -X POST http://localhost:8080/v1/events/batch \
  -H 'Content-Type: application/json' \
  -d @-
```

### 5. Parser Extensibility

To add a new parser (e.g., for a vendor-specific format):

1. Create parser in `src/parsers.js`:
```javascript
export const customParser = {
  id: "custom.vendor",
  version: "1.0.0",
  formats: ["custom-format"],
  confidence: raw => raw.startsWith("VENDOR:") ? 0.95 : 0,
  parse: raw => {
    // Extract fields from custom format
    return {
      fields: { /* extracted fields */ },
      detected_format: "custom-format",
      confidence: 0.95
    };
  },
  fieldMap: () => ({ /* vendor field names */ })
};
```

2. Register in registry:
```javascript
const registry = defaultRegistry();
registry.register(customParser);
```

3. Start ingesting:
```bash
curl -X POST http://localhost:8080/v1/events \
  -d 'VENDOR:field1=value1|field2=value2'
```

---

## Database Schema

### SQLite `raw_events` Table

```sql
CREATE TABLE raw_events (
  raw_hash TEXT PRIMARY KEY,
  raw TEXT NOT NULL,
  event_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL,
  event_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Indexes (created by SQLite for PK and UNIQUE)
-- PRIMARY KEY: raw_hash
-- UNIQUE: event_id
```

**Column Descriptions:**
- `raw_hash` — SHA-256 hash of raw payload (used for deduplication)
- `raw` — Original event payload (preserved for forensics)
- `event_id` — UUID identifying this CSE event
- `status` — Processing status (parsed/partial/failed/replay_pending)
- `event_json` — Full CSE event object serialized as JSON
- `created_at` — ISO 8601 timestamp when event was ingested

**Queries:**
```sql
-- Find event by event_id
SELECT event_json FROM raw_events WHERE event_id = '550e8400-e29b-41d4-a716-446655440000';

-- Check for duplicate by raw_hash
SELECT event_id FROM raw_events WHERE raw_hash = 'a1b2c3d4...';

-- Count events by source
SELECT JSON_EXTRACT(event_json, '$.source_name') as source, COUNT(*) 
FROM raw_events 
GROUP BY source;

-- Find events with parsing errors
SELECT event_id, JSON_EXTRACT(event_json, '$.parse_errors') 
FROM raw_events 
WHERE JSON_EXTRACT(event_json, '$.processing_status') = 'failed';
```

---

## Troubleshooting

### Server Won't Start
```bash
# Check if port 8080 is already in use
lsof -i :8080

# Start on different port
PORT=9000 npm start
```

### "Event not found" (404) on Retrieval
- Verify event_id is correct (check POST response)
- Ensure server is running and database persists between requests
- In test mode, use in-memory database (:memory:) which clears on restart

### Low Parser Confidence
- Check fingerprinting output in response: `"confidence": 0.4`
- Add explicit `Content-Type` or `X-Source-Name` headers to help detection
- Consider registering custom parser for edge cases

### Batch Ingestion Fails
- Maximum 10,000 events per batch
- Verify each event in array is valid (string, JSON, or object)
- Check error response for details

---

## Development Workflow

```bash
# Install dependencies
npm install

# Format code
npm run format

# Run tests
npm test

# Run tests in watch mode (auto-rerun on changes)
npm run test:watch

# Build (syntax check)
npm run build

# Start server
npm start
```

---

## Summary

ULPF is a **security event preprocessing framework** that:
1. **Ingests** raw events from 7+ log formats
2. **Fingerprints** format automatically
3. **Parses** using format-specific parsers
4. **Normalizes** to unified CSE schema
5. **Deduplicates** via SHA-256 hash
6. **Preserves** immutable raw payload
7. **Validates** using Zod schema
8. **Persists** in SQLite with full forensic chain-of-custody

For a **first-time user**, start with:
```bash
npm install && npm start
# Then: curl examples from testing section above
```
