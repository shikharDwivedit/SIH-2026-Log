const createParseResult = (fields, detected_format, confidence, errors = []) => ({
  fields,
  errors,
  detected_format,
  confidence,
});

export const jsonParser = {
  id: "generic.json",
  version: "1.1.0",
  formats: ["json"],
  confidence: (raw) => (raw.trim().startsWith("{") ? 0.98 : 0),
  parse: (raw) => {
    try {
      const value = JSON.parse(raw);
      if (typeof value !== "object" || value === null || Array.isArray(value)) {
        return createParseResult({}, "json", 0, ["JSON event must be an object"]);
      }

      // Smart normalization for Cloud (AWS CloudTrail, Azure, GCP, K8s) and AI Workloads
      const fields = { ...value };

      // AWS CloudTrail
      if (value.eventSource || value.eventName || value.userIdentity) {
        fields.event_type = value.eventName || value.eventSource || "cloudtrail.event";
        fields.observed_at = value.eventTime || value.timestamp;
        fields.actor_user = value.userIdentity?.arn || value.userIdentity?.userName || value.userIdentity?.principalId;
        fields.src_ip = value.sourceIPAddress;
        fields.message = `AWS ${value.eventSource} ${value.eventName} by ${fields.actor_user || "unknown"}`;
        fields.severity = value.errorCode ? "high" : "info";
      }
      // Azure Activity Log
      else if (value.operationName || value.caller || value.resourceId) {
        fields.event_type = value.operationName || "azure.activity";
        fields.observed_at = value.eventTimestamp || value.timestamp;
        fields.actor_user = value.caller;
        fields.message = `Azure ${value.operationName} on ${value.resourceId || "resource"}`;
      }
      // GCP Audit Log
      else if (value.protoPayload) {
        fields.event_type = value.protoPayload.methodName || "gcp.audit";
        fields.actor_user = value.protoPayload.authenticationInfo?.principalEmail;
        fields.src_ip = value.protoPayload.requestMetadata?.callerIp;
        fields.message = `GCP ${value.protoPayload.serviceName} ${value.protoPayload.methodName}`;
      }
      // Kubernetes Container / Pod Logs
      else if (value.log || value.kubernetes) {
        fields.message = value.log || value.message;
        fields.observed_at = value.time || value.timestamp;
        fields.hostname = value.kubernetes?.pod_name || value.hostname;
        fields.event_type = value.stream ? `k8s.${value.stream}` : "k8s.container";
      }
      // AI Workload / LLM Inference Logs
      else if (value.model_id || value.prompt || value.tokens_used || value.ai_agent_id) {
        fields.event_type = value.event_type || `ai.inference.${value.model_id || "llm"}`;
        fields.actor_user = value.user_id || value.ai_agent_id || value.actor_user;
        fields.message = value.message || `AI Inference model=${value.model_id || "unknown"} tokens=${value.tokens_used || 0}`;
        fields.severity = value.status === "error" || value.safety_flag ? "high" : "info";
      }

      return createParseResult(fields, "json", 0.98);
    } catch (error) {
      return createParseResult(
        {},
        "json",
        0,
        [`Invalid JSON: ${error instanceof Error ? error.message : "parse error"}`]
      );
    }
  },
  fieldMap: () => ({ timestamp: "observed_at", severity: "severity", msg: "message" }),
};


export const syslogParser = {
  id: "generic.syslog",
  version: "1.0.0",
  formats: ["syslog"],
  confidence: (raw) => (/^<\d+>/.test(raw) ? 0.95 : 0),
  parse: (raw) => {
    const match = raw.match(
      /^<(?<priority>\d+)>(?:(?<version>\d)\s+)?(?<timestamp>\S+)\s+(?<host>\S+)\s+(?<app>\S+)\s+\S+\s+\S+\s+(?<message>.*)$/
    );
    if (!match?.groups) {
      // Fallback for BSD Syslog RFC 3164 without priority header
      const bsdMatch = raw.match(
        /^(?<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+)\s+(?<host>\S+)\s+(?<app>[^:\[\s]+)?(?:\[\d+\])?:?\s*(?<message>.*)$/
      );
      if (bsdMatch?.groups) {
        return createParseResult(
          {
            timestamp: bsdMatch.groups.timestamp,
            hostname: bsdMatch.groups.host,
            event_type: bsdMatch.groups.app || "syslog",
            message: bsdMatch.groups.message,
            severity: "info",
          },
          "syslog",
          0.85
        );
      }
      return createParseResult({}, "syslog", 0, ["Invalid RFC 5424/3164 syslog structure"]);
    }

    return createParseResult(
      {
        timestamp: match.groups.timestamp,
        hostname: match.groups.host,
        message: match.groups.message,
        event_type: match.groups.app,
        severity: Number(match.groups.priority) % 8 >= 4 ? "warning" : "info",
      },
      "syslog",
      0.9
    );
  },
  fieldMap: () => ({ timestamp: "observed_at", hostname: "hostname", message: "message" }),
};

function parseKeyValuePairs(text) {
  const fields = {};
  const regex = /(?:([a-zA-Z0-9_\-\.]+)=("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\S+))|(?:([a-zA-Z0-9_\-\.]+):("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\S+))/g;
  let match;
  while ((match = regex.exec(text)) !== null) {
    const key = match[1] || match[3];
    let val = match[2] || match[4];
    if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
    if (val.startsWith("'") && val.endsWith("'")) val = val.slice(1, -1);
    fields[key] = val;
  }
  return fields;
}

function cefKeyValueParser(raw, format) {
  const fields = { message: raw };
  const parts = raw.split("|");
  const extension = parts.slice(format === "cef" ? 7 : 5).join("|");
  Object.assign(fields, parseKeyValuePairs(extension));
  return createParseResult(fields, format, 0.9);
}

export const cefParser = {
  id: "generic.cef",
  version: "1.0.0",
  formats: ["cef"],
  confidence: (raw) => (raw.startsWith("CEF:") || /^<\d+>CEF:/.test(raw) ? 0.99 : 0),
  parse: (raw) => cefKeyValueParser(raw, "cef"),
  fieldMap: () => ({ src: "src_ip", dst: "dst_ip", spt: "src_port", dpt: "dst_port", msg: "message" }),
};

export const leefParser = {
  id: "generic.leef",
  version: "1.0.0",
  formats: ["leef"],
  confidence: (raw) => (raw.startsWith("LEEF:") ? 0.99 : 0),
  parse: (raw) => cefKeyValueParser(raw, "leef"),
  fieldMap: () => ({ src: "src_ip", dst: "dst_ip", srcPort: "src_port", dstPort: "dst_port" }),
};

export const xmlParser = {
  id: "generic.xml",
  version: "1.0.0",
  formats: ["xml"],
  confidence: (raw) => (raw.trim().startsWith("<") && raw.trim().endsWith(">") ? 0.9 : 0),
  parse: (raw) => {
    const fields = { message: raw };
    // Match non-nested leaf tag values like <Tag>Value</Tag>
    const leafTagRegex = /<([a-zA-Z0-9_\-]+)>([^<]+)<\/\1>/g;
    let match;
    while ((match = leafTagRegex.exec(raw)) !== null) {
      fields[match[1]] = match[2].trim();
    }

    // Match XML attributes like Name="Value" or TargetUserName="admin"
    const attrRegex = /([a-zA-Z0-9_\-]+)=["']([^"']+)["']/g;
    while ((match = attrRegex.exec(raw)) !== null) {
      fields[match[1]] = match[2].trim();
    }

    return createParseResult(fields, "xml", 0.9);
  },
  fieldMap: () => ({ TimeCreated: "observed_at", TargetUserName: "actor_user", EventID: "event_type" }),
};

export const csvParser = {
  id: "generic.csv",
  version: "1.0.0",
  formats: ["csv"],
  confidence: (raw) => (raw.includes(",") || raw.includes("\t") ? 0.65 : 0),
  parse: (raw) => {
    const delimiter = raw.includes("\t") ? "\t" : ",";
    const parts = raw.split(delimiter).map((p) => p.trim());
    const fields = { message: raw };
    parts.forEach((part, idx) => {
      fields[`col_${idx + 1}`] = part;
    });
    return createParseResult(fields, "csv", 0.65);
  },
  fieldMap: () => ({}),
};

export const kvParser = {
  id: "generic.keyvalue",
  version: "1.0.0",
  formats: ["kv", "keyvalue"],
  confidence: (raw) => (raw.includes("=") ? 0.75 : 0),
  parse: (raw) => {
    const fields = parseKeyValuePairs(raw);
    fields.message = raw;
    return createParseResult(fields, "kv", 0.75);
  },
  fieldMap: () => ({ user: "actor_user", src_ip: "src_ip", dst_ip: "dst_ip", ip: "src_ip" }),
};

export const textParser = {
  id: "generic.text",
  version: "1.0.0",
  formats: ["text", "unknown"],
  confidence: (raw) => (raw.trim().length > 0 ? 0.4 : 0),
  parse: (raw) => {
    const fields = { message: raw };

    const ipMatch = raw.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g);
    if (ipMatch) {
      fields.src_ip = ipMatch[0];
      if (ipMatch[1]) fields.dst_ip = ipMatch[1];
    }

    const timeMatch = raw.match(/\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/);
    if (timeMatch) fields.observed_at = timeMatch[0];

    const sevMatch = raw.match(/\[?(CRITICAL|FATAL|ERROR|WARN|WARNING|INFO|DEBUG)\]?/i);
    if (sevMatch) fields.severity = sevMatch[1].toUpperCase();

    const userMatch = raw.match(/\b(?:user|username|actor|account)=?["']?([a-zA-Z0-9_\-\.@]+)["']?/i);
    if (userMatch) fields.actor_user = userMatch[1];

    return createParseResult(fields, "text", 0.4);
  },
  fieldMap: () => ({}),
};

export class ParserRegistry {
  constructor() {
    this.parsers = [];
  }

  register(parser) {
    this.parsers.push(parser);
  }

  registerCustom(config) {
    const format = (config.format || config.id || "custom").toLowerCase();
    const customParser = {
      id: config.id || `custom.${format}`,
      version: config.version || "1.0.0",
      formats: [format],
      confidence: (raw) => {
        if (config.regex) {
          try {
            return new RegExp(config.regex).test(raw) ? 0.95 : 0;
          } catch {
            return 0.5;
          }
        }
        return 0.8;
      },
      parse: (raw) => {
        const fields = { message: raw };
        if (config.regex) {
          try {
            const re = new RegExp(config.regex);
            const match = raw.match(re);
            if (match && match.groups) {
              Object.assign(fields, match.groups);
            }
          } catch {}
        }
        return createParseResult(fields, format, 0.85);
      },
      fieldMap: () => config.fieldMap || {},
    };
    this.parsers.unshift(customParser);
    return customParser;
  }

  list() {
    return [...this.parsers];
  }

  parse(raw, meta, format) {
    const parser = this.parsers
      .filter((item) => item.formats.includes(format))
      .sort((a, b) => b.confidence(raw) - a.confidence(raw))[0];

    if (!parser) {
      const fallbackParser = this.parsers.find((p) => p.id === "generic.text") || textParser;
      const parsed = fallbackParser.parse(raw, meta);
      return { ...parsed, fields: parsed.fields };
    }

    const parsed = parser.parse(raw, meta);
    const mapping = parser.fieldMap();
    const fields = Object.fromEntries(
      Object.entries(parsed.fields).map(([key, value]) => [mapping[key] ?? key, value])
    );

    return { ...parsed, fields };
  }
}

export function defaultRegistry() {
  const registry = new ParserRegistry();
  [jsonParser, syslogParser, cefParser, leefParser, xmlParser, csvParser, kvParser, textParser].forEach((parser) =>
    registry.register(parser)
  );
  return registry;
}
