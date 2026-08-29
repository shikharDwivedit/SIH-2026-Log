import Database from "better-sqlite3";
import { describe, expect, it } from "vitest";
import { createCse } from "../src/cse.js";
import { fingerprint } from "../src/fingerprint.js";
import { defaultRegistry } from "../src/parsers.js";
import { EventStore } from "../src/store.js";

describe("ULPF Phase 1 core", () => {
  it("fingerprints supported formats without trusting a declaration", () => {
    expect(fingerprint('{"event":"login"}').format).toBe("json");
    expect(fingerprint("CEF:0|Vendor|Product|1|100|Denied|10|src=10.0.0.1").format).toBe("cef");
    expect(fingerprint("<34>1 2024-01-15T12:00:00Z fw1 app - - Failed login").format).toBe("syslog");
  });

  it("preserves unknown JSON fields and produces a valid CSE", () => {
    const raw = '{"timestamp":"2024-01-15T12:00:00Z","event_type":"login","severity":"High","new_vendor_field":"kept"}';
    const parsed = defaultRegistry().parse(raw, { source_name: "test" }, "json");
    const event = createCse(raw, { source_name: "test" }, "json", parsed);
    expect(event.attributes).toEqual({ new_vendor_field: "kept" });
    expect(event.raw_hash).toMatch(/^[a-f0-9]{64}$/);
  });

  it("applies parser field maps and safely accepts plain text", () => {
    const registry = defaultRegistry();
    const cef = registry.parse("CEF:0|Vendor|Product|1|100|Denied|10|src=10.0.0.1", { source_name: "fw" }, "cef");
    expect(cef.fields.src_ip).toBe("10.0.0.1");
    const text = registry.parse("unstructured vendor event", { source_name: "app" }, "text");
    expect(text.errors).toEqual([]);
    expect(text.fields.message).toBe("unstructured vendor event");
  });

  it("keeps malformed input replayable and deduplicates by raw hash", () => {
    const raw = "{invalid";
    const parsed = defaultRegistry().parse(raw, { source_name: "test" }, "json");
    const event = createCse(raw, { source_name: "test" }, "json", parsed);
    const store = new EventStore(new Database(":memory:"));
    expect(store.save(event).inserted).toBe(true);
    expect(store.save(event).inserted).toBe(false);
    expect(store.get(event.event_id)?.raw).toBe(raw);
    expect(event.processing_status).toBe("partial");
  });
});