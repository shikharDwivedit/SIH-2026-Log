import { createHash, randomUUID } from "node:crypto";
import { cseSchema } from "./types.js";

const severityMap = {
  unknown: { name: "Unknown", id: 0 },
  debug: { name: "Informational", id: 1 },
  info: { name: "Informational", id: 1 },
  informational: { name: "Informational", id: 1 },
  low: { name: "Low", id: 2 },
  warn: { name: "Medium", id: 3 },
  warning: { name: "Medium", id: 3 },
  medium: { name: "Medium", id: 3 },
  error: { name: "High", id: 4 },
  high: { name: "High", id: 4 },
  fatal: { name: "Critical", id: 5 },
  critical: { name: "Critical", id: 5 },
};

function timestamp(value, fallback) {
  if (typeof value !== "string") return fallback;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? fallback : parsed.toISOString();
}

export function createCse(raw, meta, format, result) {
  const ingestedAt = new Date().toISOString();
  const observedAt = timestamp(result.fields.observed_at ?? result.fields.timestamp, ingestedAt);
  const severityKey = String(result.fields.severity ?? "unknown").toLowerCase();
  const severity = severityMap[severityKey] ?? severityMap.unknown;
  const known = new Set([
    "timestamp",
    "observed_at",
    "severity",
    "message",
    "action",
    "outcome",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "hostname",
    "actor_user",
    "event_type",
  ]);
  const attributes = Object.fromEntries(
    Object.entries(result.fields).filter(([key]) => !known.has(key))
  );
  const event = {
    event_id: randomUUID(),
    schema_version: "ulpf.cse/v2",
    correlation_id: null,
    sequence_id: null,
    observed_at: observedAt,
    ingested_at: ingestedAt,
    clock_skew_ms: new Date(ingestedAt).getTime() - new Date(observedAt).getTime(),
    source_name: meta?.source_name ?? "unknown",
    source_ip: meta?.source_ip ?? null,
    collector_id: meta?.collector_id ?? null,
    raw_format: format,
    parser_id: null,
    parser_version: null,
    raw_hash: createHash("sha256").update(raw, "utf8").digest("hex"),
    raw_ref: null,
    raw,
    class_uid: null,
    class_name: null,
    category_uid: null,
    category_name: null,
    activity_id: null,
    activity_name: null,
    type_uid: null,
    severity: severity.name,
    severity_id: severity.id,
    src_severity: result.fields.severity ? String(result.fields.severity) : null,
    tags: [],
    event_type: String(result.fields.event_type ?? "unknown"),
    actor_user: stringOrNull(result.fields.actor_user),
    action: stringOrNull(result.fields.action),
    outcome: stringOrNull(result.fields.outcome),
    message: stringOrNull(result.fields.message),
    src_ip: stringOrNull(result.fields.src_ip),
    src_port: numberOrNull(result.fields.src_port),
    dst_ip: stringOrNull(result.fields.dst_ip),
    dst_port: numberOrNull(result.fields.dst_port),
    protocol: stringOrNull(result.fields.protocol),
    hostname: stringOrNull(result.fields.hostname),
    attributes,
    processing_status: result.errors.length ? "partial" : "parsed",
    parse_errors: result.errors,
    pii_fields_masked: [],
  };
  return cseSchema.parse(event);
}

function stringOrNull(value) {
  return value == null ? null : String(value);
}
function numberOrNull(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}