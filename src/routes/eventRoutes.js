export async function registerEventRoutes(app, controller) {
  app.get("/v1/events", controller.listEvents);
  app.get("/v1/events/stats", controller.getStats);
  app.post("/v1/events", controller.ingestEvent);
  app.post("/v1/events/batch", controller.ingestBatch);
  app.get("/v1/events/:event_id", controller.getEventById);
  app.get("/v1/events/:event_id/raw", controller.getRawEventById);
}
