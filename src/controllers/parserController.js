export class ParserController {
  constructor(registry) {
    this.registry = registry;
  }

  listParsers = async (request, reply) => {
    const list = this.registry.list().map((parser) => ({
      id: parser.id,
      version: parser.version,
      formats: parser.formats,
    }));
    return reply.send(list);
  };

  registerParser = async (request, reply) => {
    let config = request.body || {};
    if (typeof config === "string") {
      try {
        config = JSON.parse(config);
      } catch {
        config = {};
      }
    }
    if (!config.id && !config.format) {
      return reply.status(400).send({ error: "Parser configuration must include 'id' or 'format'" });
    }
    const created = this.registry.registerCustom(config);
    return reply.status(201).send({
      message: "Custom parser registered successfully",
      parser: {
        id: created.id,
        version: created.version,
        formats: created.formats,
      },
    });
  };
}
