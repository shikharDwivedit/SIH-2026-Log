# ULPF Backend Architecture & Routing Technical Guide

> **Exhaustive Deep-Dive Guide to Backend Routing, Controllers, Services, and Data Layer**

---

## 🏛️ 1. Architecture Overview & Pattern

The **Universal Log Pre-processing Framework (ULPF)** backend is built on Node.js using **Fastify** (an ultra-high performance web framework capable of handling 30,000+ HTTP requests/sec).

The codebase follows the industry-standard **Controller-Service-Repository Architecture Pattern**:

```mermaid
flowchart TD
    subgraph HTTP Ingress Layer
        API[Fastify Web Server\nPort 8080]
        FW[FileWatcher Service\nchokidar ./watch_dir]
    end

    subgraph Routing & Controller Layer
        API --> Routes[Fastify Route Plugins\n/v1/events, /v1/parsers, /v1/ml]
        Routes --> Controllers[Controllers Layer\nEventController, ParserController, MlController]
    end

    subgraph Service Layer (Business Logic)
        Controllers --> IngestSvc[IngestionService]
        Controllers --> EventSvc[EventService]
        Controllers --> MlClient[MlServiceClient]
        FW --> IngestSvc
    end

    subgraph Core Modules
        IngestSvc --> FP[Fingerprinter Module\nsrc/fingerprint/fingerprinter.js]
        IngestSvc --> PR[Parser Registry\nsrc/parsers/parserRegistry.js]
        IngestSvc --> CSE[CSE Normalizer\nsrc/cse.js]
    end

    subgraph Data & Storage Layer
        IngestSvc & EventSvc --> Repo[EventRepository\nsrc/models/eventRepository.js]
        Repo --> DB[(SQLite Database\ndata/ulpf.sqlite)]
    end
```

---

## 📡 2. Routing System & Fastify Endpoints

All application routes are modular Fastify plugins located in `src/routes/`.

### Complete REST API Route Mapping:

| Method | URL Path | Controller Method | Service Function Called | Description |
|--------|----------|-------------------|-------------------------|-------------|
| `GET` | `/health` | `HealthController.getHealth` | `store.count()` & `registry.list()` | Returns framework liveness, DB count & active fingerprinters. |
| `GET` | `/v1/events` | `EventController.listEvents` | `EventService.listEvents(limit, offset)` | Returns list of recent normalized CSE events. |
| `GET` | `/v1/events/stats` | `EventController.getStats` | `EventService.getStats()` | Returns global persistent event count, total anomalies, and quality score across SQLite database. |
| `POST` | `/v1/events` | `EventController.ingestEvent` | `IngestionService.ingestSingle(...)` | Ingests a single raw log event (JSON, Syslog, CEF, LEEF, XML, CSV, KV, Text). |
| `POST` | `/v1/events/batch` | `EventController.ingestBatch` | `IngestionService.ingestBatch(...)` | Ingests up to 10,000 raw log events in a single HTTP batch request. |
| `GET` | `/v1/events/:event_id` | `EventController.getEventById` | `EventService.getEventById(id)` | Retrieves full normalized JSON object for a specific event. |
| `GET` | `/v1/events/:event_id/raw` | `EventController.getRawEventById` | `EventService.getEventById(id)` | Returns exact, losslessly preserved raw text payload for forensic audit. |
| `GET` | `/v1/parsers` | `ParserController.listParsers` | `ParserRegistry.list()` | Lists all 8 built-in + registered dynamic parsers. |
| `POST` | `/v1/parsers` | `ParserController.registerParser` | `ParserRegistry.registerCustom(...)` | Registers a new custom log parser at runtime via regex. |
| `POST` | `/v1/ml/train` | `MlController.train` | `MlServiceClient.train(events)` | Triggers an Isolation Forest ML training pass over stored logs. |

---

## 🔒 3. Fastify Custom Raw String Content-Type Parser

A critical architectural feature of ULPF is **Lossless Raw Payload Preservation (SIH Requirement a)**.

By default, web frameworks like Fastify or Express auto-parse JSON bodies into JavaScript objects (`JSON.parse()`). However, auto-parsing mutates whitespace, key order, and number formatting, destroying original raw forensic evidence.

To prevent raw payload destruction, `src/app.js` configures Fastify with a custom raw string content-type parser:

```javascript
// src/app.js
app.addContentTypeParser("application/json", { parseAs: "string" }, (req, body, done) => {
  done(null, body);
});
```

### Why this is critical:
1. Fastify passes the raw JSON payload as an un-mutated, exact UTF-8 `string`.
2. The exact raw string is preserved untouched in `event.raw`.
3. The exact raw string is passed to `crypto.createHash("sha256")` to calculate `raw_hash`.

---

## 🛠️ 4. Detailed Component Explanations

### A. Fastify Application Factory (`src/app.js`)
- **Role**: Assembles the Fastify application, registers static file serving for the web dashboard (`public/index.html`), mounts route plugins, and initializes the `FileWatcherService`.

### B. Ingestion Service (`src/services/ingestionService.js`)
- **Role**: Coordinates the core ingestion workflow:
  1. Calls `Fingerprinter.fingerprint(raw)` to detect format.
  2. Calls `ParserRegistry.parse(raw, meta, format)` to extract attributes.
  3. Calls `createCse(raw, meta, format, parsed)` to map fields into `ulpf.cse/v2` schema.
  4. Calls `MlServiceClient.analyzeEvent(event)` to score ML anomaly threat level.
  5. Saves event into SQLite via `EventRepository.save(event)`.

### C. Universal Parser Registry (`src/parsers/parserRegistry.js`)
- **Role**: Houses 8 built-in format parsers + dynamic runtime parser registration engine:
  - **`generic.json`**: Parses JSON logs & CloudTrail / K8s / LLM logs.
  - **`syslog.rfc5424` & `syslog.rfc3164`**: Parses Syslog headers, priority codes, facilities, and messages.
  - **`security.cef`**: Parses Common Event Format pipe-delimited logs (`CEF:0|Vendor|Product|...`).
  - **`security.leef`**: Parses Log Event Extended Format pipe-delimited logs (`LEEF:2.0|...`).
  - **`structured.xml`**: Parses XML tags (`<Event><TimeCreated>...`).
  - **`structured.csv`**: Parses comma-separated value lines.
  - **`structured.kv`**: Parses key-value pairs (`user=alice src_ip=192.168.1.1`).
  - **`generic.text`**: Fallback parser for unstructured text.

### D. SQLite Event Repository (`src/models/eventRepository.js`)
- **Role**: Data persistence layer using `better-sqlite3` in WAL (Write-Ahead Logging) mode.
- **Table Schema**:
  ```sql
  CREATE TABLE IF NOT EXISTS raw_events (
      raw_hash TEXT PRIMARY KEY,
      raw TEXT NOT NULL,
      event_id TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL,
      event_json TEXT NOT NULL,
      created_at TEXT NOT NULL
  );
  ```
- **Deduplication**: `raw_hash` is the `PRIMARY KEY`. If a log with the exact same raw payload enters again, SQLite prevents duplicate insertion and returns `inserted: false`.

### E. Plug-and-Play File Watcher (`src/services/fileWatcherService.js`)
- **Role**: Watches `./watch_dir` using `chokidar`. When a log file is dropped into `./watch_dir`, `FileWatcherService` reads lines, sends them to `IngestionService.ingestBatch()`, and updates the dashboard live.

---

## 🧪 5. Testing & Verification

Run the architecture unit test suite:
```bash
npx vitest run tests/architecture.test.js
```
*Verifies Fastify application build, modular component loading, and dynamic parser registration routes.*
