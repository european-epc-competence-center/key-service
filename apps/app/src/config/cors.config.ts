import { CorsOptions } from "@nestjs/common/interfaces/external/cors-options.interface";

/**
 * CORS Configuration
 *
 * Environment Variables:
 * - CORS_ENABLED: Enable/disable CORS (default: false; this API is service-to-service)
 * - CORS_ORIGINS: Comma-separated list of allowed origins (required when CORS is enabled)
 * - CORS_METHODS: Comma-separated list of allowed methods (default: GET,HEAD,PUT,PATCH,POST,DELETE)
 * - CORS_CREDENTIALS: Allow credentials (default: false)
 * - CORS_MAX_AGE: Preflight cache duration in seconds (default: 86400)
 */

export interface CorsConfig {
  enabled: boolean;
  options?: CorsOptions;
}

const DEFAULT_METHODS = ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"];

function parseOrigins(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
}

function parseMaxAge(raw: string | undefined): number {
  if (!raw) {
    return 86400;
  }
  const parsed = parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 86400;
}

/**
 * Builds CORS settings from the environment.
 * Enabling CORS without an explicit origin allowlist is rejected: Nest's
 * default `enableCors()` reflects `Access-Control-Allow-Origin: *`.
 */
export function buildCorsConfig(
  env: NodeJS.ProcessEnv = process.env
): CorsConfig {
  const enabled = env.CORS_ENABLED === "true";
  if (!enabled) {
    return { enabled: false };
  }

  const origins = parseOrigins(env.CORS_ORIGINS);
  if (origins.length === 0) {
    throw new Error(
      "CORS_ENABLED=true requires CORS_ORIGINS with at least one origin"
    );
  }
  if (origins.includes("*")) {
    throw new Error(
      "CORS_ORIGINS must list explicit origins; wildcard '*' is not allowed"
    );
  }

  const credentials = env.CORS_CREDENTIALS === "true";
  return {
    enabled: true,
    options: {
      origin: origins,
      methods: env.CORS_METHODS?.split(",")
        .map((method) => method.trim())
        .filter(Boolean) || DEFAULT_METHODS,
      credentials,
      maxAge: parseMaxAge(env.CORS_MAX_AGE),
    },
  };
}

export const corsConfig: CorsConfig = buildCorsConfig();
