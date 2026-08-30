import { config } from "./config/env.js";
import { buildApp } from "./app.js";

async function startServer() {
  try {
    const app = buildApp({ logger: true });
    await app.listen({ port: config.port, host: config.host });
    console.log(`🚀 ULPF Server running on http://${config.host}:${config.port}`);
  } catch (error) {
    console.error("Failed to start ULPF server:", error);
    process.exit(1);
  }
}

if (process.argv[1]?.endsWith("server.js")) {
  startServer();
}
