import { ConfigurationException } from "../types/custom-exceptions";

export const JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV =
  "JSONLD_FETCH_EXTERNAL_CONTEXTS";

/**
 * Whether unknown JSON-LD `@context` URLs may be fetched over HTTPS/IPFS.
 *
 * Default: allowed. Set `JSONLD_FETCH_EXTERNAL_CONTEXTS=false` to resolve
 * contexts from the filesystem cache only (bundled + injected directories).
 */
export function isJsonLdExternalContextFetchEnabled(
  env: NodeJS.ProcessEnv = process.env
): boolean {
  const value = env[JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV];
  if (value == null || value.trim() === "") {
    return true;
  }
  const normalized = value.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) {
    return true;
  }
  if (["0", "false", "no", "off"].includes(normalized)) {
    return false;
  }
  throw new ConfigurationException(
    `Invalid ${JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV} "${value}". Use true/false.`
  );
}
