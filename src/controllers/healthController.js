export class HealthController {
  constructor(registry) {
    this.registry = registry;
  }

  getHealth = async () => {
    return { status: "ok" };
  };

  getReadiness = async () => {
    return {
      status: "ready",
      storage: "sqlite",
      parsers: this.registry.list().length,
    };
  };
}
