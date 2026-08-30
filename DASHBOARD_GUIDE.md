# ULPF Dashboard Guide

## Overview

The ULPF Dashboard is a modern, real-time web interface for monitoring and analyzing security events processed by the Universal Log Pre-processing Framework. It provides visual insights into event formats, severity levels, and allows detailed inspection of individual events.

## Features

### 📊 Statistics Cards
- **Total Events** — Running count of all ingested events
- **Unique Sources** — Number of distinct event sources
- **Top Format** — Most common log format detected
- **Parse Errors** — Count of events with parsing failures

### 📈 Charts
- **Events by Format** — Doughnut chart showing distribution across JSON, syslog, CEF, LEEF, XML, CSV, and text formats
- **Events by Severity** — Doughnut chart breaking down Critical, High, Medium, Low, and Informational severity levels

### 📋 Event List
- Real-time table of recent events (up to 100 most recent)
- Sortable columns: Timestamp, Source, Event Type, Format, Severity, Status, Message
- Quick visual indicators:
  - **Format Badge** — Blue badge showing detected format
  - **Severity Badge** — Color-coded by severity level
  - **Status Badge** — Shows processing status (parsed/partial/failed)

### 🔍 Filtering & Search
- **Search Box** — Free-text search across source name, event type, and message
- **Format Filter** — Quick filter by detected format (JSON, Syslog, CEF, LEEF, XML, CSV, Text)
- **Severity Filter** — Quick filter by severity level (Critical, High, Medium, Low, Informational)

### 🔬 Event Details Modal
Click any event in the table to view full details:
- **Metadata** — Event ID, source info, timestamps, parser info
- **Normalized Fields** — Actor user, source/destination IPs and ports, protocol, etc.
- **Raw Payload** — Original event in monospace font with syntax highlighting
- **Hash Verification** — SHA-256 raw hash for forensic chain-of-custody
- **Parse Errors** — Any parsing errors encountered during processing

## Getting Started

### Prerequisites
- ULPF service running on `http://localhost:8080`
- Node.js 18+ installed
- npm dependencies installed

### Installation

```bash
# 1. Install dependencies (includes @fastify/static)
npm install

# 2. Start the ULPF service
npm start
```

The service will now:
- Listen on `http://localhost:8080`
- Serve the dashboard at `http://localhost:8080/`
- Store events in `data/ulpf.sqlite`

### Accessing the Dashboard

Open your browser and navigate to:
```
http://localhost:8080/
```

The dashboard will load and automatically fetch events from the backend API.

## Usage Guide

### Viewing the Dashboard

The dashboard loads with:
1. **Statistics cards** showing current system status
2. **Two charts** visualizing format and severity distribution
3. **Recent events list** showing the latest 100 events
4. **Refresh button** to manually update data
5. **Auto-refresh** every 5 seconds (configurable in JavaScript)

### Ingesting Test Events

While the dashboard is open, ingest events using curl in another terminal:

#### Test 1: JSON Event
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: auth-service' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"login","severity":"High","actor_user":"alice","action":"authenticate"}'
```

#### Test 2: Syslog Event
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: firewall' \
  -d '<34>1 2024-01-15T12:30:00Z fw01 kernel - - Connection refused from 192.168.1.100'
```

#### Test 3: CEF Event
```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'X-Source-Name: palo-alto' \
  -d 'CEF:0|Palo Alto|PAN-OS|10.1|9999|Malware Detection|5|src=192.168.1.5 dst=10.0.0.50 spt=54321 dpt=443 msg=Suspicious traffic pattern'
```

#### Test 4: Batch Events
```bash
curl -X POST http://localhost:8080/v1/events/batch \
  -H 'Content-Type: application/json' \
  -d '{
    "events": [
      "{\"timestamp\":\"2024-01-15T14:00:00Z\",\"event_type\":\"process_start\",\"process\":\"bash\",\"pid\":1234}",
      "{\"timestamp\":\"2024-01-15T14:01:00Z\",\"event_type\":\"network_connection\",\"src\":\"192.168.1.10\",\"dst\":\"8.8.8.8\"}",
      "{\"timestamp\":\"2024-01-15T14:02:00Z\",\"event_type\":\"file_created\",\"filename\":\"/tmp/test.txt\"}"
    ]
  }'
```

**Watch the dashboard update in real-time!** The statistics cards, charts, and event list will automatically refresh every 5 seconds.

### Searching & Filtering Events

1. **Text Search** — Type in the search box to filter by:
   - Source name (e.g., "firewall", "auth-service")
   - Event type (e.g., "login", "file_read")
   - Message content (e.g., "connection refused")

2. **Format Filter** — Select a format from dropdown:
   - Shows only events with that detected format
   - Combines with text search for refined filtering

3. **Severity Filter** — Select a severity level:
   - Shows only events with that severity
   - Combines with other filters

**Example:** To see all high-severity syslog events mentioning "connection":
1. Type "connection" in search box
2. Select "Syslog" from format filter
3. Select "High" from severity filter

### Viewing Event Details

Click any row in the event table to open the detail modal:

**Modal Layout:**
- **Top row** — Event metadata (ID, source, timestamps)
- **Middle rows** — Normalized fields (IPs, ports, actor, action)
- **Bottom** — Raw payload in monospace font
- **If errors exist** — Parse error list at bottom

**Example Detail View for a Firewall Event:**
```
Event ID: 550e8400-e29b-41d4-a716-446655440000
Source Name: firewall
Event Type: network.connection
Format Detected: syslog
Severity: High
Status: parsed
Observed At: 2024-01-15T12:30:00Z
Ingested At: 2024-01-15T12:30:45.123Z
Raw Hash: a1b2c3d4...64chars...d4c3b2a1

Message: Connection refused from 192.168.1.100

[Raw Payload shown below]
<34>1 2024-01-15T12:30:00Z fw01 kernel - - Connection refused...
```

### Understanding Status Indicators

**Format Badges** (Blue):
- Shows detected format: JSON, SYSLOG, CEF, LEEF, XML, CSV, TEXT

**Severity Badges**:
- 🔴 **Critical** (Red) — Immediate action required
- 🟠 **High** (Orange) — Important, should be investigated
- 🟡 **Medium** (Yellow) — Monitor and investigate
- 🟢 **Low** (Green) — Low risk but note-worthy
- 🔵 **Informational** (Blue) — FYI events

**Status Badges**:
- ✅ **parsed** (Green) — Successfully parsed and validated
- ⚠️ **partial** (Yellow) — Parsed with some missing fields
- ❌ **failed** (Red) — Parsing failed, only raw available
- 🔄 **replay_pending** (Gray) — Queued for replay after parser fix

### Charts Explained

**Events by Format (Doughnut Chart)**
- Each slice represents a detected format
- Slice size proportional to number of events
- Hover for exact count
- Shows format diversity of your event stream

**Events by Severity (Doughnut Chart)**
- Shows severity distribution across all events
- Helps identify if you're ingesting mostly critical events or mostly informational
- Use for capacity planning and alert tuning

## API Integration

The dashboard fetches data from these backend endpoints:

### List Events
```
GET /v1/events?limit=100&offset=0
```

**Response:**
```json
{
  "events": [
    {
      "event_id": "uuid",
      "source_name": "firewall",
      "raw_format": "syslog",
      "severity": "High",
      "processing_status": "parsed",
      ...
    },
    ...
  ],
  "total": 1523,
  "limit": 100,
  "offset": 0
}
```

### Get Event by ID
```
GET /v1/events/:event_id
```

### Get Raw Payload
```
GET /v1/events/:event_id/raw
```

The dashboard automatically calls `GET /v1/events` every 5 seconds to update the display.

## Performance Tips

### For Large Event Volumes

1. **Adjust Refresh Rate**
   - Open browser DevTools (F12)
   - Find this line in HTML: `setInterval(refreshData, 5000);`
   - Change `5000` to higher value (e.g., `10000` for 10 seconds)
   - Save and reload

2. **Limit Display**
   - The API supports `?limit=X` parameter
   - Default is 100 events, can reduce to 50 for faster loading
   - Edit in JavaScript: `fetch('${API_BASE}/v1/events?limit=50&offset=0')`

3. **Database Optimization**
   - ULPF uses SQLite with indexed columns
   - For 100k+ events, consider:
     - Adding database indexes: `CREATE INDEX idx_source ON raw_events...`
     - Archiving old events to separate tables

## Troubleshooting

### Dashboard Shows "No events yet"
- **Check:** Is ULPF service running? (`http://localhost:8080/health`)
- **Check:** Have you sent any events? Try test curl commands above
- **Check:** Are events being saved to database? Check `data/ulpf.sqlite` exists

### Charts show empty
- Same as above — wait for events to be ingested
- Refresh manually with 🔄 button

### Search/filters not working
- Try clearing all filters first
- Check browser console (F12 → Console) for errors
- Verify API is responding: `curl http://localhost:8080/v1/events`

### Dashboard is slow
- Reduce refresh interval (see Performance Tips)
- Reduce limit parameter in fetch
- Check browser DevTools Network tab for slow API responses

### Dashboard doesn't auto-refresh
- Check if server is still running
- Try manual refresh with 🔄 button
- Check browser console for JavaScript errors

## Customization

### Change Auto-Refresh Rate

Edit `public/index.html`, find this line:
```javascript
setInterval(refreshData, 5000); // Auto-refresh every 5 seconds
```

Change `5000` to desired milliseconds:
- `3000` = 3 second refresh (more responsive, more traffic)
- `10000` = 10 second refresh (less responsive, less traffic)
- `30000` = 30 second refresh (minimal traffic)

### Change Color Scheme

Edit CSS variables in `<style>` section:
```css
:root {
    --primary: #0066cc;           /* Blue */
    --success: #28a745;           /* Green */
    --warning: #ffc107;           /* Yellow */
    --danger: #dc3545;            /* Red */
    /* ... etc ... */
}
```

### Add Custom Columns to Event Table

Edit the event table HTML in `renderEventsList()` function to add more columns.

### Customize Default Filters

Edit the select dropdowns in the HTML to add/remove format or severity options.

## Best Practices

1. **Keep dashboard open during incident response** — Real-time view helps track event volume spikes
2. **Use format filters** — Quickly isolate issues to specific source types
3. **Note raw hash in reports** — Use SHA-256 hash for forensic chain-of-custody
4. **Archive events regularly** — SQLite works well up to ~1M rows, then consider archival
5. **Monitor parse errors** — High error count may indicate parser issues

## API Endpoints Reference

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/` | GET | Serve dashboard HTML |
| `/v1/events` | GET | List events (paginated) |
| `/v1/events` | POST | Ingest single event |
| `/v1/events/batch` | POST | Ingest batch of events |
| `/v1/events/:event_id` | GET | Get event by ID |
| `/v1/events/:event_id/raw` | GET | Get raw payload |
| `/v1/parsers` | GET | List registered parsers |
| `/health` | GET | Liveness check |
| `/ready` | GET | Readiness check |

## Further Reading

- See **PROJECT_GUIDE.md** for complete ULPF architecture and API documentation
- See **README.md** for quick start and development setup
- See **ULPF_DESIGN_v2_nodejs.md** for full design specification

## Support

For issues or questions:
1. Check the troubleshooting section above
2. Review PROJECT_GUIDE.md for ULPF concepts
3. Run `npm test` to verify system integrity
4. Check browser console (F12) for JavaScript errors
5. Verify API responses with curl commands

---

**Happy log processing!** 🚀
