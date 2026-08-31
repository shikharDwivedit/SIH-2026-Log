import Fastify from "fastify";
import StaticPlugin from "@fastify/static";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

import { createDatabaseConnection } from "./config/database.js";
import { EventRepository } from "./models/eventRepository.js";
import { defaultRegistry } from "./parsers/parserRegistry.js";

import { IngestionService } from "./services/ingestionService.js";
import { EventService } from "./services/eventService.js";
import { MlServiceClient } from "./services/mlServiceClient.js";
import { FileWatcherService } from "./services/fileWatcherService.js";

import { HealthController } from "./controllers/healthController.js";
import { EventController } from "./controllers/eventController.js";
import { ParserController } from "./controllers/parserController.js";
import { MlController } from "./controllers/mlController.js";

import { registerHealthRoutes } from "./routes/healthRoutes.js";
import { registerEventRoutes } from "./routes/eventRoutes.js";
import { registerParserRoutes } from "./routes/parserRoutes.js";
import { registerMlRoutes } from "./routes/mlRoutes.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

export function buildApp(options = {}) {
  const database = options.db ?? createDatabaseConnection(options.databasePath);
  const store = new EventRepository(database);
  const registry = options.registry ?? defaultRegistry();

  const ingestionService = new IngestionService(store, registry);
  const eventService = new EventService(store);
  const mlClient = options.mlClient ?? new MlServiceClient();

  // Initialize Plug-and-Play File Watcher
  if (options.enableFileWatcher !== false) {
    const watcher = new FileWatcherService(ingestionService, {
      watchDir: options.watchDir,
    });
    watcher.start();
  }

  const healthController = new HealthController(registry);
  const eventController = new EventController(ingestionService, eventService);
  const parserController = new ParserController(registry);
  const mlController = new MlController(mlClient, store);

  const app = Fastify({ logger: options.logger ?? false });

  // Custom parser to accept raw JSON payloads without auto-parsing
  app.removeContentTypeParser("application/json");
  app.addContentTypeParser(
    "application/json",
    { parseAs: "string" },
    (_request, body, done) => done(null, body)
  );

  // Serve static UI dashboard if public directory exists
  try {
    const publicPath = resolve(__dirname, "../public");
    app.register(StaticPlugin, {
      root: publicPath,
      prefix: "/",
    });
  } catch (e) {
    console.log("Dashboard not available (public directory not found)");
  }

  // Register domain route plugins
  registerHealthRoutes(app, healthController);
  registerEventRoutes(app, eventController);
  registerParserRoutes(app, parserController);
  registerMlRoutes(app, mlController);

  return app;
}

