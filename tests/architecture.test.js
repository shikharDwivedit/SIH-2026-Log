import { describe, it, expect } from "vitest";
import Database from "better-sqlite3";
import { rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildApp } from "../src/app.js";
import { EventRepository } from "../src/models/eventRepository.js";
import { defaultRegistry } from "../src/parsers/parserRegistry.js";
import { IngestionService } from "../src/services/ingestionService.js";
import { EventService } from "../src/services/eventService.js";
import { MlServiceClient } from "../src/services/mlServiceClient.js";
import AnomalyDetector from "../src/ml-anomaly.js";

describe("Modular Architecture & Universal Parsing", () => {
  it("should initialize EventRepository in memory cleanly", () => {
    const db = new Database(":memory:");
    const repo = new EventRepository(db);
    expect(repo.count()).toBe(0);
  });

  it("should process log ingestion with automatic ML scoring", async () => {
    const db = new Database(":memory:");
    const repo = new EventRepository(db);
    const registry = defaultRegistry();
    const service = new IngestionService(repo, registry);

    const result = await service.ingestSingle(
      '<34>1 2024-01-15T12:30:00Z fw01 kernel - - Failed login attempt',
      { source_name: 'test-firewall' }
    );

    expect(result.duplicate).toBe(false);
    expect(result.event.source_name).toBe('test-firewall');
    expect(result.event.raw_format).toBe('syslog');
    expect(result.event.behavior_cluster).toBeDefined();
    expect(result.event.attributes.ml_analysis).toBeDefined();
    expect(repo.count()).toBe(1);
  });

  it("should parse XML, CSV, KeyValue, and Unstructured text logs seamlessly", async () => {
    const db = new Database(":memory:");
    const repo = new EventRepository(db);
    const registry = defaultRegistry();
    const service = new IngestionService(repo, registry);

    // 1. XML
    const xmlRes = await service.ingestSingle('<Event><TargetUserName>admin</TargetUserName></Event>', { source_name: 'xml-src' });
    expect(xmlRes.event.raw_format).toBe('xml');
    expect(xmlRes.event.actor_user).toBe('admin');

    // 2. CSV
    const csvRes = await service.ingestSingle('2024-01-15,192.168.1.1,denied,SSH', { source_name: 'csv-src' });
    expect(csvRes.event.raw_format).toBe('csv');
    expect(csvRes.event.attributes.col_2).toBe('192.168.1.1');

    // 3. KeyValue
    const kvRes = await service.ingestSingle('user=bob src_ip=10.0.0.5 action=login status=failed', { source_name: 'kv-src' });
    expect(kvRes.event.actor_user).toBe('bob');
    expect(kvRes.event.src_ip).toBe('10.0.0.5');

    // 4. Unstructured text with regex extraction
    const textRes = await service.ingestSingle('ERROR Failed authentication attempt for user root from 192.168.1.100', { source_name: 'text-src' });
    expect(textRes.event.severity).toBe('High');
    expect(textRes.event.src_ip).toBe('192.168.1.100');
  });

  it("should query events via EventService", async () => {
    const db = new Database(":memory:");
    const repo = new EventRepository(db);
    const registry = defaultRegistry();
    const ingestion = new IngestionService(repo, registry);
    const eventService = new EventService(repo);

    await ingestion.ingestSingle('{"event":"login"}', { source_name: 'auth' });
    const list = eventService.listEvents(10, 0);

    expect(list.total).toBe(1);
    expect(list.events[0].source_name).toBe('auth');
  });

  it("should handle ML client requests and fallback smoothly", async () => {
    const mlClient = new MlServiceClient();
    const status = await mlClient.getStatus();
    expect(status).toHaveProperty("provider");
    expect(status).toHaveProperty("model_trained");
  });

  it("should persist and reload training data across model restarts", () => {
    const statePath = fileURLToPath(new URL("../data/test-ml-state.json", import.meta.url));
    rmSync(statePath, { force: true });

    const firstRun = new AnomalyDetector({
      threshold: 0.65,
      storagePath: statePath,
    });

    const initialEvents = [
      { event_id: "evt-1", src_ip: "10.0.0.1", dst_ip: "10.0.0.2", raw: "login attempt", severity: "Low", observed_at: "2024-01-01T00:00:00Z", ingested_at: "2024-01-01T00:00:05Z", parse_errors: [], attributes: {}, source_name: "auth" },
      { event_id: "evt-2", src_ip: "10.0.0.3", dst_ip: "10.0.0.4", raw: "authentication success", severity: "Medium", observed_at: "2024-01-01T00:05:00Z", ingested_at: "2024-01-01T00:05:10Z", parse_errors: [], attributes: {}, source_name: "auth" },
    ];

    const result = firstRun.train(initialEvents);
    expect(result.events_used).toBe(2);

    const secondRun = new AnomalyDetector({
      threshold: 0.65,
      storagePath: statePath,
    });

    expect(secondRun.trainingData).toHaveLength(initialEvents.length);

    secondRun.train([{ event_id: "evt-3", src_ip: "10.0.0.9", dst_ip: "10.0.0.10", raw: "failed login via sudo", severity: "High", observed_at: "2024-01-01T00:10:00Z", ingested_at: "2024-01-01T00:10:03Z", parse_errors: [], attributes: {}, source_name: "auth" }]);
    expect(secondRun.trainingData).toHaveLength(initialEvents.length + 1);

    rmSync(statePath, { force: true });
  });

  it("should build Fastify application with modular components", async () => {
    const app = buildApp({ db: new Database(":memory:") });
    const res = await app.inject({ method: "GET", url: "/health" });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ status: "ok" });
  });
});
