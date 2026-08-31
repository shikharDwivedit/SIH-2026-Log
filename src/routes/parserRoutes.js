export async function registerParserRoutes(app, controller) {
  app.get("/v1/parsers", controller.listParsers);
  app.post("/v1/parsers", controller.registerParser);
}
