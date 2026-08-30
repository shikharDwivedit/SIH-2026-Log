export async function registerParserRoutes(app, controller) {
  app.get("/v1/parsers", controller.listParsers);
}
