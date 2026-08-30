# ULPF Quick Reference

## 🚀 Essential Commands

```bash
# Start everything
npm install && npm start

# Run tests
npm test

# Send demo events (opens dashboard with data)
bash demo-events.sh

# Send single JSON event
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: my-app' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"login","severity":"High"}'

# Send syslog event
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: firewall' \
  -d '<34>1 2024-01-15T12:00:00Z fw01 kernel - - Connection blocked'

# Get all events (JSON)
curl http://localhost:8080/v1/events | jq '.'

# Get recent 5 events
curl http://localhost:8080/v1/events?limit=5 | jq '.events'

# Get specific event by ID
curl http://localhost:8080/v1/events/{event_id} | jq '.'

# Health check
curl http://localhost:8080/health

# Server ready status
curl http://localhost:8080/ready

# List available parsers
curl http://localhost:8080/v1/parsers
```

---

## 📊 Dashboard

| Action | How |
|--------|-----|
| **Access dashboard** | Open `http://localhost:8080/` in browser |
| **Refresh statistics** | Auto-updates every 5 seconds |
| **Search events** | Type in "Search events..." box |
| **Filter by format** | Click Format dropdown |
| **Filter by severity** | Click Severity dropdown |
| **View event details** | Click any row in events table |
| **See raw payload** | Click event, scroll to "Raw Payload" |
| **Verify authenticity** | Click event, check SHA-256 hash |

---

## 📝 Event Format Examples

### JSON Event
```json
{
  "timestamp": "2024-01-15T12:00:00Z",
  "event_type": "login",
  "severity": "High",
  "actor_user": "alice",
  "source_ip": "192.168.1.100",
  "message": "User login"
}
```

### Syslog Event
```
<34>1 2024-01-15T12:00:00Z fw01 kernel - - Connection refused
```

### CEF Event
```
CEF:0|Palo Alto|PAN-OS|10.1|1001|Threat|5|src=192.168.1.1 dst=10.0.0.1 msg=Malware
```

### Batch Events
```json
{
  "events": [
    "{\"timestamp\":\"...\",\"event_type\":\"login\"}",
    "<34>Syslog message",
    "CEF:0|Vendor|..."
  ]
}
```

---

## 🔍 Database Queries

Connect to SQLite directly:

```bash
sqlite3 data/ulpf.sqlite

# Inside sqlite3:

# Count all events
SELECT COUNT(*) FROM raw_events;

# View event structure
.schema raw_events

# Get events by source
SELECT source_name, COUNT(*) as count 
FROM raw_events 
GROUP BY source_name;

# Get events by status
SELECT status, COUNT(*) as count 
FROM raw_events 
GROUP BY status;

# Find duplicate events
SELECT raw_hash, COUNT(*) as count 
FROM raw_events 
GROUP BY raw_hash 
HAVING count > 1;

# Export all events as CSV
.mode csv
.output events.csv
SELECT * FROM raw_events;
```

---

## 🛠️ Configuration

### Change refresh rate (Dashboard)
Edit `public/index.html`, find:
```javascript
setInterval(refreshData, 5000);  // 5000ms = 5 seconds
```
Change to:
```javascript
setInterval(refreshData, 10000); // 10 seconds (slower)
setInterval(refreshData, 2000);  // 2 seconds (faster)
```

### Change server port
```bash
PORT=9000 npm start
# Access at http://localhost:9000/
```

### Change events limit in dashboard
Edit `public/index.html`, find:
```javascript
const response = await fetch('/v1/events?limit=100');
```
Change `100` to your preferred limit (e.g., `50`, `200`)

---

## 🧪 Testing Scenarios

### Test 1: Multiple Formats
```bash
# JSON
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -d '{"event_type":"login"}'

# Syslog
curl -X POST http://localhost:8080/v1/events \
  -d '<34>Test syslog'

# CEF
curl -X POST http://localhost:8080/v1/events \
  -d 'CEF:0|Vendor|Product|1.0|1|Event|3|'
```

### Test 2: Deduplication
```bash
# Send same event twice
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: app1' \
  -d '{"event_type":"test"}'

curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: app1' \
  -d '{"event_type":"test"}'

# Check events - should show duplicate status
curl http://localhost:8080/v1/events?limit=5 | jq '.events[] | {source: .source_name, status}'
```

### Test 3: Batch Processing
```bash
curl -X POST http://localhost:8080/v1/events/batch \
  -H 'Content-Type: application/json' \
  -d '{
    "events": [
      "{\"event_type\":\"e1\"}",
      "{\"event_type\":\"e2\"}",
      "{\"event_type\":\"e3\"}"
    ]
  }'
```

### Test 4: Error Handling
```bash
# Invalid JSON
curl -X POST http://localhost:8080/v1/events \
  -d 'not valid json'

# Check parse error in dashboard or API
curl http://localhost:8080/v1/events | jq '.events[] | select(.status != "parsed")'
```

---

## 📈 Monitoring

### Dashboard Statistics
- **Total Events**: Running count of all ingested events
- **Unique Sources**: Distinct source names
- **Top Format**: Most common detected format
- **Parse Errors**: Count of failed parses

### Format Distribution
See which log formats are being used:
```bash
curl http://localhost:8080/v1/events | \
  jq '[.events[] | .format] | group_by(.) | map({format: .[0], count: length})'
```

### Severity Distribution
```bash
curl http://localhost:8080/v1/events | \
  jq '[.events[] | .severity] | group_by(.) | map({severity: .[0], count: length})'
```

### Source Distribution
```bash
curl http://localhost:8080/v1/events | \
  jq '[.events[] | .source_name] | group_by(.) | map({source: .[0], count: length}) | sort_by(.count) | reverse'
```

---

## 🔐 Forensics

### Verify Event Authenticity
Each event includes a SHA-256 hash of the raw payload:

```bash
# Get event with hash
curl http://localhost:8080/v1/events/1 | jq '.hash'

# Manually verify (for JSON):
echo -n '{"timestamp":"..."}' | sha256sum
```

### Extract Raw Payload
```bash
# Get specific event's raw payload
curl http://localhost:8080/v1/events/{event_id}/raw | jq '.raw'

# Save to file
curl http://localhost:8080/v1/events/{event_id}/raw | jq -r '.raw' > payload.txt
```

### Forensic Chain of Custody
The dashboard shows:
- ✅ Exact timestamp (preserved from original)
- ✅ SHA-256 hash (unchanged guarantee)
- ✅ Raw payload (original format)
- ✅ Normalized fields (parsed results)
- ✅ Parse status (success/error info)

---

## 🐳 Docker

### Run in Docker
```bash
docker-compose up -d

# Access at http://localhost:8080/
# Logs: docker-compose logs -f
# Stop: docker-compose down
```

### Check container status
```bash
docker ps | grep ulpf
docker logs -f <container-id>
```

---

## 📚 Documentation

| File | Purpose |
|------|---------|
| **GETTING_STARTED.md** | 60-second quick start (start here!) |
| **README.md** | Project overview |
| **PROJECT_GUIDE.md** | Architecture & implementation details |
| **DASHBOARD_GUIDE.md** | Dashboard features & customization |
| **ULPF_DESIGN_v2_nodejs.md** | Full design specification |
| **quick-reference.md** | This file |

---

## ⚙️ API Reference

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/health` | GET | Server health check |
| `/ready` | GET | Server readiness + stats |
| `/v1/parsers` | GET | List available parsers |
| `/v1/events` | GET | List events (paginated) |
| `/v1/events` | POST | Ingest single event |
| `/v1/events/batch` | POST | Ingest batch (max 10K) |
| `/v1/events/{id}` | GET | Get specific event |
| `/v1/events/{id}/raw` | GET | Get raw payload |
| `/` | GET | Dashboard (HTML) |

---

## 🆘 Troubleshooting

| Problem | Solution |
|---------|----------|
| Port 8080 in use | `PORT=9000 npm start` |
| Database locked | Restart server |
| Dashboard not loading | Check browser console (F12) |
| Stats not updating | Refresh browser, check server logs |
| Parse errors high | Check event format, see PROJECT_GUIDE.md |
| Slow dashboard | Reduce refresh rate (see Configuration) |

---

## 💡 Pro Tips

1. **Batch large imports** — Use `/v1/events/batch` for speed
2. **Monitor deduplication** — Duplicate events show in status
3. **Verify events** — Always check SHA-256 hash in forensics
4. **Export for analysis** — Use SQLite `.dump` for backups
5. **Automated tests** — Run `npm test` to validate
6. **Format detection** — Check raw payload if parse fails

---

**Happy logging! 🚀**

For questions, see GETTING_STARTED.md or PROJECT_GUIDE.md
