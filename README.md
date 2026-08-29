# ULPF Core Prototype

This repository implements the first two ULPF milestones from the design document:

- SHA-256 verified raw-event preservation
- Adaptive heuristic format fingerprinting for JSON, syslog, CEF, LEEF, CSV, XML, and text
- Pluggable parser registry with field-map normalization
- Zod-validated Canonical Security Event (`ulpf.cse/v2`)
- SQLite persistence with raw-hash deduplication
- Fastify ingestion and retrieval endpoints

## Local development

```bash
npm install
npm test
npm run build
npm start
```

The service listens on `http://localhost:8080` and stores events in `data/ulpf.sqlite`.

```bash
curl -X POST http://localhost:8080/v1/events \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: auth-service' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"login","severity":"High","actor_user":"alice"}'
```

## Container development

```bash
docker compose up --build
```

The SQLite database is kept in the named `ulpf-data` volume. The implementation is intentionally local-only at this stage; Kafka, object storage, enrichment, and authentication belong to later roadmap phases.

## API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness |
| `GET` | `/ready` | Storage and parser readiness |
| `GET` | `/v1/parsers` | Registered parser metadata |
| `POST` | `/v1/events` | Ingest one raw event |
| `POST` | `/v1/events/batch` | Ingest up to 10,000 events |
| `GET` | `/v1/events/:event_id` | Retrieve normalized event |
| `GET` | `/v1/events/:event_id/raw` | Retrieve original raw payload |