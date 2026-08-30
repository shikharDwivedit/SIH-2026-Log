export function fingerprint(raw, declaredFormat) {
  const value = raw.trim();
  if (
    declaredFormat &&
    ["json", "xml", "cef", "leef", "syslog", "csv", "text"].includes(declaredFormat)
  ) {
    return { format: declaredFormat, confidence: 1 };
  }
  if (value.startsWith("CEF:") || /^<\d+>CEF:/.test(value)) {
    return { format: "cef", confidence: 0.99 };
  }
  if (value.startsWith("LEEF:")) {
    return { format: "leef", confidence: 0.99 };
  }
  if (/^<\d+>\d\s/.test(value) || /^<\d+>\w{3}\s/.test(value)) {
    return { format: "syslog", confidence: 0.95 };
  }
  if (value.startsWith("{") || value.startsWith("[")) {
    try {
      JSON.parse(value);
      return { format: "json", confidence: 0.98 };
    } catch {
      return { format: "json", confidence: 0.75 };
    }
  }
  if (value.startsWith("<") && value.endsWith(">")) {
    return { format: "xml", confidence: 0.9 };
  }
  if (value.includes(",") || value.includes("\t")) {
    return { format: "csv", confidence: 0.65 };
  }
  if (value.length > 0) {
    return { format: "text", confidence: 0.4 };
  }
  return { format: "unknown", confidence: 0 };
}
