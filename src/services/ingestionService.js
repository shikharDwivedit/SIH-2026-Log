import { createCse } from "../cse.js";
import { fingerprint } from "../fingerprint/fingerprinter.js";
import { MlServiceClient } from "./mlServiceClient.js";

export function sourceMeta(request) {
  const body = request.body && typeof request.body === "object" ? request.body : {};
  return {
    source_name: String(body.source_name ?? request.headers["x-source-name"] ?? "unknown"),
    source_ip: typeof body.source_ip === "string" ? body.source_ip : undefined,
    collector_id: typeof body.collector_id === "string" ? body.collector_id : undefined,
  };
}

export function rawBody(body) {
  if (typeof body === "string") return body;
  if (Buffer.isBuffer(body)) return body.toString("utf8");
  if (body && typeof body === "object" && "raw" in body) return String(body.raw);
  return body == null ? "" : JSON.stringify(body);
}

export class IngestionService {
  constructor(store, registry, mlClient = new MlServiceClient()) {
    this.store = store;
    this.registry = registry;
    this.mlClient = mlClient;
  }

  async ingestSingle(rawPayload, meta, contentType = "") {
    const raw = rawBody(rawPayload);
    const mime = String(contentType).split(";", 1)[0];
    const detected = fingerprint(raw, mime === "application/json" ? "json" : undefined);
    const parsed = this.registry.parse(raw, meta, detected.format);
    const event = createCse(raw, meta, detected.format, parsed);

    // Automatic Real-Time ML Anomaly Scoring upon Ingestion
    try {
      const mlAnalysis = await this.mlClient.analyzeEvent(event);
      event.anomaly_score = (mlAnalysis.anomaly_score || 0) / 100.0;
      event.behavior_cluster = mlAnalysis.risk_level || "UNKNOWN";
      if (!event.attributes) event.attributes = {};
      event.attributes.ml_analysis = {
        is_anomaly: mlAnalysis.is_anomaly,
        risk_level: mlAnalysis.risk_level,
        anomaly_reasons: mlAnalysis.anomaly_reasons,
        statistical_score: mlAnalysis.statistical_score,
        pattern_score: mlAnalysis.pattern_score,
        provider: mlAnalysis.provider,
      };
    } catch (err) {
      console.warn("Real-time ML scoring fallback:", err.message);
    }

    const saved = this.store.save(event);
    return {
      event: saved.event,
      duplicate: !saved.inserted,
      fingerprint: detected,
      statusCode: saved.inserted ? 201 : 200,
    };
  }

  async ingestBatch(eventsArray, defaultHeaders = {}) {
    const results = [];
    for (const item of eventsArray) {
      const raw = rawBody(item);
      const meta = sourceMeta({ headers: defaultHeaders, body: item });
      const detected = fingerprint(raw);
      const parsed = this.registry.parse(raw, meta, detected.format);
      const event = createCse(raw, meta, detected.format, parsed);

      try {
        const mlAnalysis = await this.mlClient.analyzeEvent(event);
        event.anomaly_score = (mlAnalysis.anomaly_score || 0) / 100.0;
        event.behavior_cluster = mlAnalysis.risk_level || "UNKNOWN";
        if (!event.attributes) event.attributes = {};
        event.attributes.ml_analysis = {
          is_anomaly: mlAnalysis.is_anomaly,
          risk_level: mlAnalysis.risk_level,
          anomaly_reasons: mlAnalysis.anomaly_reasons,
          statistical_score: mlAnalysis.statistical_score,
          pattern_score: mlAnalysis.pattern_score,
          provider: mlAnalysis.provider,
        };
      } catch {}

      const saved = this.store.save(event);
      results.push({ event: saved.event, duplicate: !saved.inserted });
    }
    return results;
  }
}
