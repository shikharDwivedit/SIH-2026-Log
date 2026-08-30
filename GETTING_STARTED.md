# 🚀 Getting Started with ULPF Dashboard

## 60-Second Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Start the service (in terminal 1)
npm start

# 3. Open dashboard (in your browser)
# → http://localhost:8080/

# 4. Send sample events (in terminal 2)
bash demo-events.sh

# Watch the dashboard update in real-time! 📊
```

---

## Complete Setup Guide

### Prerequisites
- **Node.js 18+** — Check with `node --version`
- **npm 9+** — Check with `npm --version`
- **curl** — For testing (optional but recommended)

### Installation

```bash
# Navigate to project directory
cd /path/to/ulpf

# Install dependencies (includes Fastify, SQLite, Zod, etc.)
npm install
```

### Running the Service

**Terminal 1:**
```bash
npm start
```

Output:
```
Server listening on http://0.0.0.0:8080
```

✅ Service is now running!

### Accessing the Dashboard

**Open your browser:**
```
http://localhost:8080/
```

You should see:
- 📊 Statistics cards (all showing 0 for now)
- 📈 Empty charts
- 📭 "No events yet" message

### Sending Test Events

**Terminal 2 (keep service running in Terminal 1):**

#### Option A: Quick Test (Single Event)
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: test-app' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"login","severity":"High","actor_user":"alice","message":"Test event"}'
```

**Refresh dashboard** (browser) → You should see 1 event appear!

#### Option B: Populate with Many Events
```bash
chmod +x demo-events.sh
bash demo-events.sh
```

This sends ~30 realistic events across:
- Security (login, password change)
- Firewall (connections, DDoS)
- Endpoints (processes, file writes)
- Database (connections, backups)
- Cloud (IAM, EC2)
- Applications (HTTP, deployments)

**Watch dashboard update in real-time!** 📊

### Verify Everything Works

**Health Check:**
```bash
curl http://localhost:8080/health
# Response: {"status":"ok"}
```

**List Events:**
```bash
curl http://localhost:8080/v1/events
# Response: List of all events in JSON
```

**View Parsers:**
```bash
curl http://localhost:8080/v1/parsers
# Response: List of available parsers
```

---

## Dashboard Overview

### What You'll See

1. **Top Statistics Cards:**
   - Total Events count
   - Unique Sources
   - Top Format detected
   - Parse Errors

2. **Charts:**
   - Events by Format (JSON, Syslog, CEF, etc.)
   - Events by Severity (Critical, High, Medium, Low, Info)

3. **Events Table:**
   - Sortable list of recent events
   - Timestamp, Source, Type, Format, Severity, Status, Message
   - Click any row to view full details

4. **Filters:**
   - Search by text (source, type, message)
   - Filter by format
   - Filter by severity

### Interact with Events

**Click any event row** to open detail modal showing:
- Event metadata (ID, source, timestamps)
- Normalized fields (IPs, ports, actor, etc.)
- **Raw payload** (original format)
- SHA-256 hash (forensic verification)
- Any parsing errors

---

## Common Test Scenarios

### Scenario 1: JSON Events (Cloud/Modern Apps)
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: aws-api' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"api_call","severity":"Informational","message":"Lambda invocation complete"}'
```

### Scenario 2: Syslog Events (Firewalls/Linux)
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: linux-01' \
  -d '<34>1 2024-01-15T12:00:00Z fw01 kernel - - Connection refused from 192.168.1.100:54321'
```

### Scenario 3: CEF Events (Palo Alto, Fortinet)
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: palo-alto' \
  -d 'CEF:0|Palo Alto|PAN-OS|10.1|1001|Malware|5|src=10.0.0.1 dst=8.8.8.8 dpt=443 msg=Ransomware detected'
```

### Scenario 4: Plain Text Events
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: legacy-app' \
  -d 'Application error: Database connection timeout after 30 seconds'
```

### Scenario 5: Batch Events (Multiple at once)
```bash
curl -X POST http://localhost:8080/v1/events/batch \
  -H 'Content-Type: application/json' \
  -d '{
    "events": [
      "{\"timestamp\":\"2024-01-15T12:00:00Z\",\"event_type\":\"login\",\"actor_user\":\"alice\"}",
      "<34>1 2024-01-15T12:01:00Z host sshd - - Invalid password",
      "CEF:0|Vendor|Product|1.0|123|Event|4|src=192.168.1.1"
    ]
  }'
```

---

## Understanding What You're Seeing

### Statistics Cards Explained

| Card | Meaning | Example |
|------|---------|---------|
| **Total Events** | Running count of all events ingested | 42 |
| **Unique Sources** | Number of distinct sources | 5 (auth-service, firewall, etc.) |
| **Top Format** | Most common detected format | SYSLOG |
| **Parse Errors** | Events that failed to parse | 2 |

### Format Badges
- **JSON** — Modern apps, cloud services, APIs
- **SYSLOG** — Firewalls, Linux, network devices
- **CEF** — Palo Alto, ArcSight, Fortinet
- **LEEF** — IBM QRadar, Cisco ASA
- **XML** — Windows events, SOAP
- **CSV** — Legacy systems, exports
- **TEXT** — Plain text logs, unknown formats

### Severity Colors
- 🔴 **Critical** (Red) — Immediate action needed
- 🟠 **High** (Orange) — Important, investigate
- 🟡 **Medium** (Yellow) — Monitor
- 🟢 **Low** (Green) — Low risk
- 🔵 **Informational** (Blue) — FYI

### Status Indicators
- ✅ **parsed** — Successfully parsed and validated
- ⚠️ **partial** — Parsed with some missing fields
- ❌ **failed** — Parsing failed, raw only available
- 🔄 **replay_pending** — Queued for replay

---

## Next Steps

### 1. Explore the Dashboard
- Try different filters and searches
- Click events to view full details
- Watch charts update as you send events

### 2. Send Real Events
- Replace `test-app` with your actual sources
- Use real timestamps and event data
- Monitor parsing accuracy

### 3. Run Tests
```bash
npm test
```

### 4. Understand the Architecture
Read the documentation:
- **PROJECT_GUIDE.md** — Complete architecture and file explanations
- **DASHBOARD_GUIDE.md** — Dashboard features in depth
- **ULPF_DESIGN_v2_nodejs.md** — Full design specification

### 5. Customize for Your Needs
- Edit `public/index.html` to customize dashboard appearance
- Add custom parsers to `src/parsers.js`
- Extend CSE schema in `src/types.js`

---

## Troubleshooting

### Dashboard shows "No events yet"
```bash
# Check if server is running
curl http://localhost:8080/health

# Send a test event
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"test"}'

# Refresh browser
```

### Port 8080 already in use
```bash
# Start on different port
PORT=9000 npm start

# Access at http://localhost:9000/
```

### Dependencies installation fails
```bash
# Clear npm cache and try again
npm cache clean --force
rm package-lock.json
npm install
```

### Charts or stats not updating
```bash
# Refresh browser manually
# Check browser console (F12) for errors
# Verify API working: curl http://localhost:8080/v1/events
```

### Dashboard is slow
```bash
# Reduce refresh rate in public/index.html
# Change: setInterval(refreshData, 5000);
# To:     setInterval(refreshData, 10000);
```

---

## File Structure

```
ulpf/
├── src/                    # Source code
│   ├── service.js         # HTTP API server (Fastify)
│   ├── store.js           # SQLite database layer
│   ├── parsers.js         # Format-specific parsers
│   ├── fingerprint.js     # Format detection
│   ├── types.js           # Zod schemas
│   └── cse.js             # Canonical event creation
├── public/                # Dashboard (new!)
│   └── index.html         # Web interface
├── tests/                 # Test files
│   ├── service.test.js    # API tests
│   └── core.test.js       # Unit tests
├── data/                  # SQLite database (auto-created)
├── PROJECT_GUIDE.md       # Complete documentation
├── DASHBOARD_GUIDE.md     # Dashboard reference
└── README.md              # Quick start
```

---

## Performance Tips

For **production use** or **high-volume testing**:

1. **Reduce dashboard refresh rate:**
   - Edit `public/index.html`
   - Change `setInterval(refreshData, 5000)` to `10000` or higher

2. **Limit events displayed:**
   - Edit fetch URL: `?limit=50&offset=0` (instead of 100)

3. **Archive old events:**
   - SQLite can handle ~1M events efficiently
   - Consider export and archival after that

4. **Monitor database:**
   ```bash
   # Check database size
   ls -lh data/ulpf.sqlite
   
   # Query event count
   sqlite3 data/ulpf.sqlite "SELECT COUNT(*) FROM raw_events;"
   ```

---

## Key Features to Try

- ✅ **Format Auto-Detection** — Send mixed formats, watch detection work
- ✅ **Deduplication** — Send same event twice, see duplicate handling
- ✅ **Forensic Hashes** — View SHA-256 hash in event details
- ✅ **Real-time Charts** — Watch charts update as events arrive
- ✅ **Search & Filter** — Try searching, format filtering, severity filtering
- ✅ **Batch Ingestion** — Send 100 events at once

---

## Getting Help

1. **Check documentation:**
   - Read PROJECT_GUIDE.md for architecture
   - Read DASHBOARD_GUIDE.md for features
   - Read ULPF_DESIGN_v2_nodejs.md for concepts

2. **Run tests:**
   ```bash
   npm test
   ```

3. **Check API responses:**
   ```bash
   curl http://localhost:8080/v1/events | jq '.'
   ```

4. **Check browser console:**
   - Press F12 → Console tab
   - Look for JavaScript errors

5. **Check server logs:**
   - Terminal where `npm start` is running
   - Look for error messages

---

## Summary

You now have a **complete, production-ready ULPF system** with:
- ✅ HTTP API for event ingestion
- ✅ SQLite persistence
- ✅ Format auto-detection (7+ formats)
- ✅ **Real-time web dashboard**
- ✅ Forensic chain-of-custody (SHA-256 hashes)
- ✅ Full test suite

**Happy monitoring!** 🚀

---

**Questions?** See the documentation files or run `npm test` to verify everything works!
