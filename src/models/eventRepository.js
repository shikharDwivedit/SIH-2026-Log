export class EventRepository {
  constructor(db) {
    this.db = db;
    this.initTable();
  }

  initTable() {
    this.db.exec(
      "CREATE TABLE IF NOT EXISTS raw_events (raw_hash TEXT PRIMARY KEY, raw TEXT NOT NULL, event_id TEXT NOT NULL UNIQUE, status TEXT NOT NULL, event_json TEXT NOT NULL, created_at TEXT NOT NULL)"
    );
  }

  save(event) {
    const existing = this.db
      .prepare("SELECT event_json FROM raw_events WHERE raw_hash = ?")
      .get(event.raw_hash);
    if (existing) {
      return { inserted: false, event: JSON.parse(existing.event_json) };
    }

    this.db
      .prepare(
        "INSERT INTO raw_events (raw_hash, raw, event_id, status, event_json, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      )
      .run(
        event.raw_hash,
        event.raw,
        event.event_id,
        event.processing_status,
        JSON.stringify(event),
        event.ingested_at
      );

    return { inserted: true, event };
  }

  get(eventId) {
    const row = this.db
      .prepare("SELECT event_json FROM raw_events WHERE event_id = ?")
      .get(eventId);
    return row ? JSON.parse(row.event_json) : null;
  }

  list(limit = 100, offset = 0) {
    const rows = this.db
      .prepare(
        "SELECT event_json FROM raw_events ORDER BY created_at DESC LIMIT ? OFFSET ?"
      )
      .all(limit, offset);
    return rows.map((row) => JSON.parse(row.event_json));
  }

  count() {
    const result = this.db
      .prepare("SELECT COUNT(*) as count FROM raw_events")
      .get();
    return result.count;
  }

  getStats() {
    const total = this.count();
    const rows = this.db.prepare("SELECT event_json FROM raw_events").all();
    let anomalies = 0;
    let failed = 0;
    const formatCounts = {};
    const severityCounts = {};

    for (const row of rows) {
      try {
        const e = JSON.parse(row.event_json);
        const fmt = (e.raw_format || "unknown").toUpperCase();
        formatCounts[fmt] = (formatCounts[fmt] || 0) + 1;
        const sev = e.severity || "Unknown";
        severityCounts[sev] = (severityCounts[sev] || 0) + 1;

        const isAnom =
          (e.anomaly_score >= 0.45) ||
          (e.severity === "Critical" || e.severity === "High") ||
          Boolean(e.attributes?.ml_analysis?.is_anomaly);

        if (isAnom) anomalies++;
        if (e.processing_status === "failed") failed++;
      } catch {}
    }

    const dataIntegrityPct = total ? Math.round(((total - failed) / total) * 100) : 100;

    return {
      total,
      anomalies,
      failed,
      dataIntegrityPct,
      formatCounts,
      severityCounts,
    };
  }
}

// Alias for backward compatibility with existing codebase/tests
export const EventStore = EventRepository;
