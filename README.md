# ULPF Core Prototype

**📖 [Complete Documentation Index](INDEX.md) — Navigate all guides**  
**⚡ [GETTING STARTED GUIDE](GETTING_STARTED.md) — Start here! 60-second quick start.**

This repository implements the first two ULPF milestones from the design document:

- SHA-256 verified raw-event preservation
- Adaptive heuristic format fingerprinting for JSON, syslog, CEF, LEEF, CSV, XML, and text
- Pluggable parser registry with field-map normalization
- Zod-validated Canonical Security Event (`ulpf.cse/v2`)
- SQLite persistence with raw-hash deduplication
- Fastify ingestion and retrieval endpoints
- **Real-time web dashboard for event visualization and analysis** ✨

## Dashboard

Access the **interactive event dashboard** at `http://localhost:8080/` to:
- 📊 View real-time statistics (total events, unique sources, top format)
- 📈 Visualize events by format and severity with interactive charts
- 📋 Browse recent events with filtering and search
- 🔍 Click any event to view full details (normalized + raw payload)
- 🔐 Verify forensic chain-of-custody with SHA-256 hashes

**See [DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md) for complete dashboard documentation.**

## Local development

```bash
npm install
npm test
npm run build
npm start
```

The service listens on `http://localhost:8080` and stores events in `data/ulpf.sqlite`.

**Dashboard is available at:** `http://localhost:8080/`

### Send Test Events

```bash
# JSON event
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: auth-service' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"login","severity":"High","actor_user":"alice"}'

# Syslog event
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: firewall' \
  -d '<34>1 2024-01-15T12:30:00Z fw01 kernel - - Failed login attempt'

# CEF event
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: palo-alto' \
  -d 'CEF:0|Palo Alto|PAN-OS|10.1|9999|Threat|5|src=192.168.1.5 dst=10.0.0.50 spt=12345 dpt=443'
```

**Watch the dashboard update in real-time!**

## 📚 Documentation

We've created comprehensive guides to help you:

| Guide | Purpose | Best For |
|-------|---------|----------|
| **[GETTING_STARTED.md](GETTING_STARTED.md)** | ⚡ 60-second quick start | Everyone - start here! |
| **[QUICK_REFERENCE.md](QUICK_REFERENCE.md)** | 📋 Commands, curl examples, API | Quick lookups & common tasks |
| **[PROJECT_GUIDE.md](PROJECT_GUIDE.md)** | 📖 Deep dive into architecture | Understanding how it works |
| **[DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md)** | 🎛️ Dashboard features & customization | Learning the UI & features |
| **[ULPF_DESIGN_v2_nodejs.md](ULPF_DESIGN_v2_nodejs.md)** | 📐 Original design specification | Design rationale & concepts |

## 🚀 Quick Start (30 seconds)

```bash
# 1. Install & start
npm install && npm start

# 2. Open dashboard
# → http://localhost:8080/

# 3. In another terminal, send demo events
bash demo-events.sh

# Watch real-time updates! 📊
```

## 🧪 Automated Testing

```bash
# Run all tests
npm test

# Run demo with 30 realistic events
bash demo-events.sh

# Manual testing script with 10 tests
bash test-ulpf.sh
```

## 🐳 Docker

```bash
docker-compose up -d
# Access at http://localhost:8080/
# Stop: docker-compose down
```

## ✨ Key Features

✅ **7+ log formats** — JSON, Syslog, CEF, LEEF, XML, CSV, plain text  
✅ **Auto-detection** — Intelligent format fingerprinting  
✅ **Deduplication** — SHA-256 raw-hash based duplicate detection  
✅ **Real-time dashboard** — Statistics, charts, filtering, search  
✅ **Forensic hashes** — Chain-of-custody verification  
✅ **Batch ingestion** — Up to 10,000 events per request  
✅ **SQLite persistence** — Single-file database  
✅ **REST API** — 7 endpoints for integration  

## 📁 File Structure

```
ulpf/
├── public/                    # Web dashboard
│   └── index.html            # Interactive UI (2000+ lines)
├── src/
│   ├── service.js            # Fastify API server
│   ├── store.js              # SQLite persistence layer
│   ├── parsers.js            # Format-specific parsers
│   ├── fingerprint.js        # Format auto-detection
│   ├── types.js              # Zod validation schemas
│   └── cse.js                # Canonical event creation
├── tests/                    # Test suite
│   ├── service.test.js       # API tests
│   └── core.test.js          # Unit tests
├── data/                     # SQLite database (auto-created)
├── demo-events.sh            # Send 30 realistic test events
├── test-ulpf.sh              # Run 10 comprehensive tests
├── GETTING_STARTED.md        # Quick start guide
├── QUICK_REFERENCE.md        # Commands & API reference
├── PROJECT_GUIDE.md          # Architecture & implementation
├── DASHBOARD_GUIDE.md        # Dashboard documentation
└── README.md                 # This file
```

## 🎯 Next Steps

1. **👉 Follow [GETTING_STARTED.md](GETTING_STARTED.md)** — It has everything you need
2. **Run** `npm install && npm start`
3. **Open** `http://localhost:8080/` in your browser
4. **Try** `bash demo-events.sh` to populate dashboard
5. **Explore** the documentation files above

---

**Questions?** Check the guides above or run `npm test` to verify everything works! 🚀

## Container development

```bash
docker compose up --build
```

The SQLite database is kept in the named `ulpf-data` volume. The implementation is intentionally local-only at this stage; Kafka, object storage, enrichment, and authentication belong to later roadmap phases.

## API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness |
| `GET` | `/ready` | Storage and parser readiness |
| `GET` | `/v1/parsers` | Registered parser metadata |
| `POST` | `/v1/events` | Ingest one raw event |
| `POST` | `/v1/events/batch` | Ingest up to 10,000 events |
| `GET` | `/v1/events/:event_id` | Retrieve normalized event |
| `GET` | `/v1/events/:event_id/raw` | Retrieve original raw payload |