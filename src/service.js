import { buildApp } from "./app.js";
import { config } from "./config/env.js";

export { buildApp };

if (process.argv[1]?.endsWith("service.js")) {
  const port = Number(process.env.PORT ?? config.port);
  const host = process.env.HOST ?? config.host;
  buildApp()
    .listen({ port, host })
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}