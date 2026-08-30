# 🗂️ ULPF Project Files Guide

This guide explains what each file in the ULPF project does and where to look for specific information.

---

## 📄 Documentation Files (Start Here!)

### 🎯 Entry Points
These are your starting files for understanding the project:

```
README.md
├─ Project overview
├─ Feature highlights  
├─ Links to all documentation
└─ 3-minute read
   👉 Start here for big picture
```

```
INDEX.md
├─ Complete documentation index
├─ "Find what you need" navigation
├─ Learning paths (15 min → 2 hours)
└─ Quick reference links
   👉 Use this to navigate all docs
```

### 📚 Main Documentation

```
GETTING_STARTED.md (400+ lines)
├─ 60-second quick start
├─ Prerequisites & installation
├─ Dashboard tour
├─ 5 practical test scenarios
├─ Troubleshooting section
├─ Performance tips
└─ Docker instructions
   👉 First-time users: READ THIS!
```

```
QUICK_REFERENCE.md (300+ lines)
├─ Copy/paste ready commands
├─ curl examples for all formats
├─ Database SQL queries
├─ API endpoint reference table
├─ Configuration options
├─ Testing scenarios
└─ Monitoring & forensics queries
   👉 Keep this open while working
```

```
PROJECT_GUIDE.md (1000+ lines)
├─ Complete architecture explanation
├─ File-by-file breakdown
├─ Three-layer processing diagram
├─ Step-by-step example (syslog → CSE)
├─ All 7 log formats explained
├─ 8+ tested curl examples
├─ API endpoints documented
├─ Database schema & queries
└─ Common use cases & extensions
   👉 Understand how everything works
```

```
DASHBOARD_GUIDE.md (300+ lines)
├─ Dashboard features overview
├─ Statistics cards explained
├─ Charts and visualizations
├─ Filtering and search
├─ Event detail modal guide
├─ Status indicator colors
├─ Performance tuning
├─ Customization examples
└─ Troubleshooting dashboard issues
   👉 Learn to use the dashboard
```

```
ULPF_DESIGN_v2_nodejs.md
├─ Original design document
├─ Problem statement
├─ Solution architecture
├─ Concepts and terminology
├─ Design decisions
└─ Future roadmap
   👉 Understand design rationale
```

---

## 💻 Source Code (src/)

### Main Application Files

```
src/service.js (400+ lines)
├─ Fastify HTTP API server
├─ Endpoint 1: GET /health
├─ Endpoint 2: GET /ready
├─ Endpoint 3: GET /v1/parsers
├─ Endpoint 4: GET /v1/events (pagination)
├─ Endpoint 5: POST /v1/events (single)
├─ Endpoint 6: POST /v1/events/batch
├─ Endpoint 7: GET /v1/events/{id}
├─ Static file serving for dashboard
└─ Error handling
   📍 Main API server - start here for API
```

```
src/store.js (150+ lines)
├─ SQLite database abstraction
├─ Methods:
│  ├─ save(event) - persist event
│  ├─ list(limit, offset) - retrieve paginated events
│  ├─ count() - total event count
│  ├─ get(id) - specific event
│  ├─ getRaw(id) - raw payload
│  └─ findByHash(hash) - deduplication lookup
├─ Table schema (raw_events)
└─ Connection management
   📍 Database persistence layer
```

```
src/types.js (200+ lines)
├─ Zod validation schemas
├─ Defined schemas:
│  ├─ rawEventInput - raw incoming event
│  ├─ canonicalEvent - OCSF CSE v2 format
│  ├─ parsedEvent - stored format
│  ├─ Event - API response format
│  └─ BatchInput - batch events format
├─ Field validations
└─ Type safety
   📍 Validation & type definitions
```

```
src/parsers.js (300+ lines)
├─ Format-specific parsers
├─ Supported formats:
│  ├─ JSON parser
│  ├─ Syslog parser (RFC 5424 & 3164)
│  ├─ CEF parser (Common Event Format)
│  ├─ LEEF parser (Log Event Extended Format)
│  ├─ XML parser
│  ├─ CSV parser
│  └─ Text parser (fallback)
├─ Parser registry pattern
└─ Field mapping to CSE
   📍 Format parsing - add parsers here
```

```
src/fingerprint.js (150+ lines)
├─ Format auto-detection
├─ Detection heuristics:
│  ├─ JSON detection (JSON patterns)
│  ├─ Syslog detection (priority/timestamp)
│  ├─ CEF detection (CEF header)
│  ├─ LEEF detection (LEEF prefix)
│  ├─ XML detection (< > tags)
│  ├─ CSV detection (comma-separated)
│  └─ Text fallback
├─ Confidence scoring
└─ Adaptive learning ready
   📍 Format detection logic
```

```
src/cse.js (200+ lines)
├─ Canonical Security Event creation
├─ OCSF v2 alignment
├─ Creates normalized event from:
│  ├─ Format-specific parsed fields
│  ├─ Source metadata
│  └─ Timestamp
├─ Fields: timestamp, severity, actor, etc.
├─ Hashing & deduplication
└─ Event ID generation
   📍 Event normalization
```

---

## 🎨 Web Interface (public/)

```
public/index.html (2000+ lines)
├─ Complete single-page dashboard
├─ Sections:
│  ├─ HTML structure (page layout)
│  ├─ CSS styling (responsive design)
│  └─ JavaScript logic (interactivity)
├─ Features:
│  ├─ Statistics cards (auto-updating)
│  ├─ Doughnut charts (format & severity)
│  ├─ Event table (sortable, filterable)
│  ├─ Search functionality
│  ├─ Event detail modal
│  ├─ Raw payload viewer
│  ├─ SHA-256 hash verification
│  └─ Responsive mobile design
├─ Fetches: GET /v1/events (auto-refresh)
└─ Auto-refresh: every 5 seconds
   🎛️ Dashboard - the main UI
```

---

## 🧪 Testing Files (tests/)

```
tests/service.test.js
├─ API endpoint tests
├─ Tests for:
│  ├─ GET /health
│  ├─ GET /ready
│  ├─ POST /v1/events (single)
│  ├─ POST /v1/events/batch
│  ├─ GET /v1/events (pagination)
│  └─ Error cases
├─ Framework: Vitest
└─ Approach: unit & integration
   ✅ API testing
```

```
tests/core.test.js
├─ Core functionality tests
├─ Tests:
│  ├─ Format detection
│  ├─ Event parsing
│  ├─ Deduplication
│  ├─ Normalization
│  └─ Edge cases
├─ Framework: Vitest with fast-check
└─ Property-based testing
   ✅ Unit testing
```

---

## 🧬 Automation Scripts

```
demo-events.sh (300+ lines)
├─ Sends 30 realistic test events
├─ Covers:
│  ├─ Security events (login, password change)
│  ├─ Firewall events (blocked connections, DDoS)
│  ├─ Endpoint events (processes, file writes)
│  ├─ Database events (connections, backups)
│  ├─ Cloud events (IAM, storage)
│  ├─ Application events (HTTP, deployments)
│  └─ Batch events (mixed formats)
├─ Real-world scenarios
├─ Perfect for dashboard demo
└─ Color-coded output
   🚀 Quick dashboard population
```

```
test-ulpf.sh (200+ lines)
├─ 10 comprehensive functionality tests
├─ Tests:
│  ├─ Server health check
│  ├─ JSON ingestion
│  ├─ Syslog ingestion
│  ├─ CEF ingestion
│  ├─ Plain text ingestion
│  ├─ Deduplication
│  ├─ Event retrieval
│  ├─ Batch processing
│  ├─ Parser listing
│  └─ LEEF parsing
├─ Bash-based automation
├─ Color-coded pass/fail
└─ Uses curl & jq
   🧪 Comprehensive test runner
```

```
start-dashboard.sh
├─ Quick startup helper
├─ Checks Node.js version
├─ Runs npm install
├─ Starts server
├─ Provides user feedback
└─ Simple one-liner startup
   ⚡ Quick start script
```

---

## ⚙️ Configuration Files

```
package.json
├─ Project metadata
├─ Dependencies:
│  ├─ fastify (HTTP server)
│  ├─ @fastify/static (file serving)
│  ├─ better-sqlite3 (database)
│  ├─ zod (validation)
│  └─ Other utilities
├─ Dev dependencies: vitest, fast-check
├─ Scripts:
│  ├─ npm start (run server)
│  ├─ npm test (run tests)
│  └─ npm run build (syntax check)
└─ Version & license
   📦 Dependency management
```

```
Dockerfile
├─ Container image definition
├─ Base: Node.js alpine
├─ Setup:
│  ├─ Install dependencies
│  ├─ Copy files
│  └─ Expose port 8080
├─ Entrypoint: npm start
└─ Production-ready
   🐳 Container image
```

```
docker-compose.yml
├─ Multi-container orchestration
├─ Services: ulpf (Node.js app)
├─ Ports: 8080:8080
├─ Volumes: ./data:/app/data
├─ Environment setup
└─ Easy deployment
   🐳 Container orchestration
```

---

## 💾 Data Files (data/)

```
data/ulpf.sqlite (created at runtime)
├─ SQLite database file
├─ Persists all events
├─ Single table: raw_events
├─ Columns:
│  ├─ raw_hash (PRIMARY KEY)
│  ├─ raw (original payload)
│  ├─ event_id (unique identifier)
│  ├─ status (parsed/partial/failed)
│  ├─ event_json (normalized CSE)
│  └─ created_at (timestamp)
├─ Deduplication via raw_hash
└─ Auto-created on first run
   💾 Persistent storage
```

---

## 📊 File Dependency Graph

```
README.md (entry point)
    ↓
INDEX.md (navigation hub)
    ↓
GETTING_STARTED.md (quick start)
    ↓
public/index.html (dashboard)
    ↓
src/service.js (API)
    ├→ src/parsers.js (format parsing)
    ├→ src/fingerprint.js (format detection)
    ├→ src/store.js (persistence)
    ├→ src/types.js (validation)
    └→ src/cse.js (normalization)
    ↓
data/ulpf.sqlite (storage)

Tests (tests/ directory)
    ├→ service.test.js (API testing)
    └→ core.test.js (unit testing)

Automation (bash scripts)
    ├→ demo-events.sh (demo data)
    ├→ test-ulpf.sh (automated tests)
    └→ start-dashboard.sh (quick start)
```

---

## 🎯 Quick File Lookup Table

| Need | File |
|------|------|
| **Project overview** | README.md |
| **Documentation navigation** | INDEX.md |
| **Getting started** | GETTING_STARTED.md |
| **Quick commands** | QUICK_REFERENCE.md |
| **Architecture details** | PROJECT_GUIDE.md |
| **Dashboard tutorial** | DASHBOARD_GUIDE.md |
| **Design rationale** | ULPF_DESIGN_v2_nodejs.md |
| **HTTP API** | src/service.js |
| **Database layer** | src/store.js |
| **Validation schemas** | src/types.js |
| **Format parsers** | src/parsers.js |
| **Format detection** | src/fingerprint.js |
| **Event normalization** | src/cse.js |
| **Dashboard UI** | public/index.html |
| **API tests** | tests/service.test.js |
| **Unit tests** | tests/core.test.js |
| **Demo data** | demo-events.sh |
| **Automated tests** | test-ulpf.sh |
| **Configuration** | package.json |
| **Container setup** | Dockerfile, docker-compose.yml |

---

## 📈 File Complexity Level

### 🟢 Easy (Start here)
- README.md
- GETTING_STARTED.md
- QUICK_REFERENCE.md
- public/index.html (skim)

### 🟡 Medium (Next level)
- PROJECT_GUIDE.md
- DASHBOARD_GUIDE.md
- src/service.js
- src/parsers.js

### 🔴 Advanced (Deep dive)
- src/cse.js (OCSF alignment)
- src/fingerprint.js (heuristics)
- tests/core.test.js (property-based testing)
- ULPF_DESIGN_v2_nodejs.md

---

## ✨ File Purpose Summary

| Category | Files | Purpose |
|----------|-------|---------|
| **Documentation** | 6 .md files | Learning & reference |
| **Source Code** | 6 files in src/ | Application logic |
| **Web UI** | 1 file (index.html) | Dashboard interface |
| **Tests** | 2 files in tests/ | Quality assurance |
| **Automation** | 3 .sh scripts | Quick start & testing |
| **Configuration** | 3 files | Setup & dependencies |
| **Data** | 1 .sqlite file | Persistent storage |

---

## 🚀 Getting Started Path

1. **Read**: README.md (2 min)
2. **Read**: GETTING_STARTED.md (5 min)
3. **Run**: `npm install && npm start`
4. **Run**: `bash demo-events.sh`
5. **Visit**: `http://localhost:8080/`
6. **Explore**: Project structure
7. **Read**: PROJECT_GUIDE.md (30 min)

---

**Ready to start?** Open [INDEX.md](INDEX.md) for navigation! 🚀
