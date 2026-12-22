import { NestFactory } from "@nestjs/core";
import type { IncomingMessage, ServerResponse } from "http";
import type { TLSSocket } from "tls";
import { AppModule } from "./app.module";
import { configureApp } from "./configure-app";
import { corsConfig } from "./config/cors.config";
import { buildHttpTlsConfig, describeHttpTlsConfig } from "./config/http-tls.config";
import { isJsonLdExternalContextFetchEnabled } from "./config/jsonld-context.config";
import { getAppVersion } from "./utils/version.util";
import { parsePositiveInt } from "./config/env";

const HEALTH_PATHS = new Set(["/health", "/health/liveness", "/health/readiness"]);

function isHealthPath(url: string | undefined): boolean {
  if (!url) {
    return false;
  }
  return HEALTH_PATHS.has(url.split("?")[0] ?? "");
}

function configureInternalMtlsGate(
  app: Awaited<ReturnType<typeof NestFactory.create>>,
  mtlsEnabled: boolean
): void {
  if (!mtlsEnabled) {
    return;
  }

  app.use((req: IncomingMessage, res: ServerResponse, next: () => void) => {
    if (isHealthPath(req.url)) {
      next();
      return;
    }

    const socket = req.socket as TLSSocket;
    if (!socket.authorized) {
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ message: "Client certificate required" }));
      return;
    }

    next();
  });
}

function listenPort(): number {
  return parsePositiveInt(process.env.PORT, 3000);
}

async function bootstrap() {
  const httpTls = buildHttpTlsConfig();
  const app = await NestFactory.create(AppModule, {
    bodyParser: false,
    ...(httpTls.enabled ? { httpsOptions: httpTls.httpsOptions } : {}),
  });
  app.enableShutdownHooks();
  configureApp(app);
  configureInternalMtlsGate(app, httpTls.mtls);
  const version = getAppVersion();
  const port = listenPort();

  console.log(`🚀 Starting key-service v${version}`);
  console.log(`🔐 Internal HTTP transport: ${describeHttpTlsConfig(httpTls)}`);

  if (corsConfig.enabled) {
    console.log(`🔒 CORS enabled with restricted origins: ${corsConfig.options?.origin}`);
  } else {
    console.log(`🚫 CORS disabled`);
  }

  console.log(`🔒 Input validation enabled with security settings`);

  if (isJsonLdExternalContextFetchEnabled()) {
    console.log(`🌐 JSON-LD external context fetch enabled`);
  } else {
    console.log(`📁 JSON-LD external context fetch disabled (filesystem cache only)`);
  }

  await app.listen(port);
  console.log(`✅ key-service v${version} is running on port ${port}`);
}
bootstrap().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
