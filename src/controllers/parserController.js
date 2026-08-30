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
}
