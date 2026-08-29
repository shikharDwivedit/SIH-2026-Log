const result = (fields, detected_format, confidence, errors = []) => ({ fields, errors, detected_format, confidence });

export const jsonParser = {
  id: "generic.json", version: "1.0.0", formats: ["json"], confidence: raw => raw.trim().startsWith("{") ? 0.98 : 0,
  parse: raw => { try { const value = JSON.parse(raw); return typeof value === "object" && value !== null && !Array.isArray(value) ? result(value, "json", 0.98) : result({}, "json", 0, ["JSON event must be an object"]); } catch (error) { return result({}, "json", 0, [`Invalid JSON: ${error instanceof Error ? error.message : "parse error"}`]); } },
  fieldMap: () => ({ timestamp: "observed_at", severity: "severity", msg: "message" })
};

export const syslogParser = {
  id: "generic.syslog", version: "1.0.0", formats: ["syslog"], confidence: raw => /^<\d+>/.test(raw) ? 0.95 : 0,
  parse: raw => { const match = raw.match(/^<(?<priority>\d+)>(?:(?<version>\d)\s+)?(?<timestamp>\S+)\s+(?<host>\S+)\s+(?<app>\S+)\s+\S+\s+\S+\s+(?<message>.*)$/); if (!match?.groups) return result({}, "syslog", 0, ["Invalid RFC 5424/3164 syslog structure"]); return result({ timestamp: match.groups.timestamp, hostname: match.groups.host, message: match.groups.message, event_type: match.groups.app, severity: Number(match.groups.priority) % 8 >= 4 ? "warning" : "info" }, "syslog", 0.9); },
  fieldMap: () => ({ timestamp: "observed_at", hostname: "hostname", message: "message" })
};

function keyValueParser(raw, format) { const fields = { message: raw }; const parts = raw.split("|"); const extension = parts.slice(format === "cef" ? 7 : 5).join("|"); for (const token of extension.split(/[\s\t]+/)) { const separator = token.indexOf("="); if (separator > 0) fields[token.slice(0, separator)] = token.slice(separator + 1); } return result(fields, format, 0.9); }

export const cefParser = { id: "generic.cef", version: "1.0.0", formats: ["cef"], confidence: raw => raw.startsWith("CEF:") ? 0.99 : 0, parse: raw => keyValueParser(raw, "cef"), fieldMap: () => ({ src: "src_ip", dst: "dst_ip", spt: "src_port", dpt: "dst_port", msg: "message" }) };
export const leefParser = { id: "generic.leef", version: "1.0.0", formats: ["leef"], confidence: raw => raw.startsWith("LEEF:") ? 0.99 : 0, parse: raw => keyValueParser(raw, "leef"), fieldMap: () => ({ src: "src_ip", dst: "dst_ip", srcPort: "src_port", dstPort: "dst_port" }) };
export const textParser = { id: "generic.text", version: "1.0.0", formats: ["text", "unknown"], confidence: raw => raw.trim().length > 0 ? 0.4 : 0, parse: raw => result({ message: raw }, "text", 0.4), fieldMap: () => ({}) };

export class ParserRegistry {
  constructor() { this.parsers = []; }
  register(parser) { this.parsers.push(parser); }
  list() { return [...this.parsers]; }
  parse(raw, meta, format) { const parser = this.parsers.filter(item => item.formats.includes(format)).sort((a, b) => b.confidence(raw) - a.confidence(raw))[0]; if (!parser) return result({}, format, 0, [`No parser registered for format: ${format}`]); const parsed = parser.parse(raw, meta); const mapping = parser.fieldMap(); const fields = Object.fromEntries(Object.entries(parsed.fields).map(([key, value]) => [mapping[key] ?? key, value])); return { ...parsed, fields }; }
}

export function defaultRegistry() { const registry = new ParserRegistry(); [jsonParser, syslogParser, cefParser, leefParser, textParser].forEach(parser => registry.register(parser)); return registry; }