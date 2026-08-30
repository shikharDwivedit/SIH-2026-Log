export async function registerMlRoutes(app, controller) {
  app.post("/v1/ml/train", controller.train);
  app.post("/v1/ml/analyze/event", controller.analyzeEvent);
  app.post("/v1/ml/analyze/batch", controller.analyzeBatch);
  app.get("/v1/ml/stats", controller.getStats);
  app.get("/v1/ml/status", controller.getStatus);
}
