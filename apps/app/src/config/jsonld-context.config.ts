import { parseEnabledFlag } from "./env";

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
  return parseEnabledFlag(
    env[JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV],
    JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV,
    true
  );
}
