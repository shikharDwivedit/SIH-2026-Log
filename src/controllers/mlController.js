export class MlController {
  constructor(mlClient, eventStore) {
    this.mlClient = mlClient;
    this.eventStore = eventStore;
  }

  train = async (request, reply) => {
    const events = this.eventStore.list(1000, 0);
    const trainResult = await this.mlClient.train(events);
    return reply.code(200).send({
      status: "training_complete",
      ...trainResult,
    });
  };

  analyzeEvent = async (request, reply) => {
    let body;
    try {
      body = JSON.parse(String(request.body));
    } catch {
      return reply.code(400).send({ error: "invalid JSON body" });
    }

    if (!body.event_id) {
      return reply.code(400).send({ error: "event_id is required" });
    }

    const event = this.eventStore.get(body.event_id);
    if (!event) {
      return reply.code(404).send({ error: "event not found" });
    }

    const analysis = await this.mlClient.analyzeEvent(event);
    return reply.code(200).send(analysis);
  };

  analyzeBatch = async (request, reply) => {
    let body;
    try {
      body = JSON.parse(String(request.body));
    } catch {
      return reply.code(400).send({ error: "invalid JSON body" });
    }

    if (!Array.isArray(body.event_ids)) {
      return reply.code(400).send({ error: "event_ids must be an array" });
    }

    const events = body.event_ids
      .map((id) => this.eventStore.get(id))
      .filter((e) => e !== null);

    if (events.length === 0) {
      return reply.code(404).send({ error: "no valid events found" });
    }

    const batchResult = await this.mlClient.analyzeBatch(events);
    return reply.code(200).send(batchResult);
  };

  getStats = async (request, reply) => {
    const limit = Math.min(Number(request.query.limit ?? 500), 1000);
    const events = this.eventStore.list(limit, 0);
    const batchResult = await this.mlClient.analyzeBatch(events);

    const recentAnomalies = (batchResult.analyses || [])
      .filter((a) => a.is_anomaly)
      .slice(0, 10);

    return reply.code(200).send({
      provider: batchResult.provider,
      window_size: limit,
      statistics: batchResult.statistics,
      recent_anomalies: recentAnomalies,
    });
  };

  getStatus = async (request, reply) => {
    const status = await this.mlClient.getStatus();
    return reply.code(200).send(status);
  };
}
