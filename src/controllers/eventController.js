import { sourceMeta, rawBody } from "../services/ingestionService.js";

export class EventController {
  constructor(ingestionService, eventService) {
    this.ingestionService = ingestionService;
    this.eventService = eventService;
  }

  listEvents = async (request, reply) => {
    const { limit, offset } = request.query;
    const data = this.eventService.listEvents(limit, offset);
    return reply.send(data);
  };

  ingestEvent = async (request, reply) => {
    const raw = rawBody(request.body);
    const meta = sourceMeta(request);
    const contentType = String(request.headers["content-type"] ?? "");
    const result = await this.ingestionService.ingestSingle(raw, meta, contentType);
    return reply.code(result.statusCode).send({
      event: result.event,
      duplicate: result.duplicate,
      fingerprint: result.fingerprint,
    });
  };

  ingestBatch = async (request, reply) => {
    let body;
    try {
      body = JSON.parse(String(request.body));
    } catch {
      return reply.code(400).send({ error: "request body must be valid JSON" });
    }

    if (!body || !Array.isArray(body.events) || body.events.length > 10000) {
      return reply
        .code(400)
        .send({ error: "events must contain at most 10,000 items" });
    }

    const results = await this.ingestionService.ingestBatch(body.events, request.headers);
    return reply.code(201).send({ count: results.length, results });
  };

  getEventById = async (request, reply) => {
    const event = this.eventService.getEventById(request.params.event_id);
    return event
      ? reply.send(event)
      : reply.code(404).send({ error: "event not found" });
  };

  getRawEventById = async (request, reply) => {
    const event = this.eventService.getEventById(request.params.event_id);
    return event
      ? reply.type("text/plain").send(event.raw)
      : reply.code(404).send({ error: "event not found" });
  };

  getStats = async (request, reply) => {
    const stats = this.eventService.getStats();
    return reply.send(stats);
  };
}
