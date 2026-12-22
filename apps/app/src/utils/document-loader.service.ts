// @ts-ignore: No types for 'jsonld-signatures'
import jsonldSignatures from "jsonld-signatures";
import NodeCache from "node-cache";
import { JsonLdContextCache } from "./jsonld-context-cache";
import {
  fetchSafeIpfsJson,
  fetchSafeRemoteJson,
} from "./safe-remote-document";
import { logWarn } from "./log/logger";

const IPFS_GATEWAYS = [
  "https://ipfs.io",
  "https://gateway.pinata.cloud",
  "https://cloudflare-ipfs.com",
];

/** In-memory TTL cache for contexts fetched over the network (not bundled). */
const runtimeCache = new NodeCache({ stdTTL: 3600 });

export class DocumentLoaderService {
  /**
   * Returns a JSON-LD document loader that resolves contexts in order:
   * 1. Persistent filesystem cache (bundled + injected) — no network
   * 2. In-memory TTL cache of previously fetched documents
   * 3. HTTPS / IPFS fetch of a public host (then stored in the in-memory cache)
   */
  static async getDocumentLoader() {
    JsonLdContextCache.load();

    const documentLoader = jsonldSignatures.extendContextLoader(
      async (url: string) => {
        const persistent = JsonLdContextCache.get(url);
        if (persistent !== undefined) {
          return {
            contextUrl: null,
            documentUrl: url,
            document: persistent,
            tag: "static",
          };
        }

        let document = runtimeCache.get(url);

        if (!document) {
          logWarn(`Fetching JSON-LD document from ${url}`);
          try {
            document = url.startsWith("ipfs://")
              ? await fetchSafeIpfsJson(url, IPFS_GATEWAYS)
              : await fetchSafeRemoteJson(url);
          } catch (error: unknown) {
            const message = error instanceof Error ? error.message : String(error);
            logWarn(`Failed to fetch JSON-LD document from ${url}: ${message}`);
          }
          if (document) {
            runtimeCache.set(url, document);
          }
        }

        return {
          contextUrl: null,
          documentUrl: url,
          document: document,
        };
      }
    );
    return documentLoader;
  }
}
