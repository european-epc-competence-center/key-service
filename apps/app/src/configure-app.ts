import { INestApplication, ValidationPipe } from "@nestjs/common";
import { NestExpressApplication } from "@nestjs/platform-express";
import helmet from "helmet";
import { corsConfig } from "./config/cors.config";
import { GlobalExceptionFilter } from "./filters/global-exception.filter";

/** JSON bodies larger than this are rejected before parsing completes. */
export const JSON_BODY_LIMIT = "256kb";

/**
 * Shared HTTP hardening for bootstrap and e2e tests: security headers,
 * body-size limits, CORS allowlisting, exception sanitization, and validation.
 */
export function configureApp(app: INestApplication): void {
  const expressApp = app as NestExpressApplication;
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'none'"],
          formAction: ["'none'"],
        },
      },
      // Browser clients on an allowlisted origin must be able to read JSON.
      crossOriginResourcePolicy: {
        policy: corsConfig.enabled ? "cross-origin" : "same-origin",
      },
      xFrameOptions: { action: "deny" },
    })
  );

  expressApp.useBodyParser("json", { limit: JSON_BODY_LIMIT });
  expressApp.useBodyParser("urlencoded", {
    limit: JSON_BODY_LIMIT,
    extended: true,
  });

  if (corsConfig.enabled && corsConfig.options) {
    app.enableCors(corsConfig.options);
  }

  app.useGlobalFilters(new GlobalExceptionFilter());
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
      disableErrorMessages: false,
      validationError: {
        target: false,
        value: false,
      },
      stopAtFirstError: false,
    })
  );
}
