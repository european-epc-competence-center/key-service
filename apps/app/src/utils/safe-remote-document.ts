import { lookup } from "dns/promises";
import { isIP } from "net";

const MAX_REMOTE_DOCUMENT_BYTES = 256 * 1024;
const FETCH_TIMEOUT_MS = 5000;
const MAX_REDIRECTS = 3;
const IPFS_PATH_PATTERN = /^[a-zA-Z0-9]+(?:\/[a-zA-Z0-9._-]+)*$/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export class UnsafeRemoteDocumentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeRemoteDocumentError";
  }
}

function ipv4Octets(ip: string): number[] | undefined {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return undefined;
  }
  const octets = parts.map((part) => Number(part));
  if (octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
    return undefined;
  }
  return octets;
}

/** True for loopback, RFC1918, link-local, and other non-public addresses. */
export function isPrivateIp(ip: string): boolean {
  const mapped = ip.toLowerCase().startsWith("::ffff:")
    ? ip.slice(7)
    : ip;
  const octets = ipv4Octets(mapped);
  if (octets) {
    const [a, b] = octets;
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    );
  }

  const normalized = ip.toLowerCase();
  return (
    normalized === "::1" ||
    normalized === "::" ||
    normalized.startsWith("fc") ||
    normalized.startsWith("fd") ||
    normalized.startsWith("fe80:")
  );
}

function hostnameOf(url: URL): string {
  return url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
}

export function assertSafeHttpsUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new UnsafeRemoteDocumentError("Remote document URL is invalid");
  }

  if (parsed.protocol !== "https:") {
    throw new UnsafeRemoteDocumentError("Remote documents must use HTTPS");
  }
  if (parsed.username || parsed.password) {
    throw new UnsafeRemoteDocumentError(
      "Remote document URL must not include credentials"
    );
  }

  const hostname = hostnameOf(parsed);
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    throw new UnsafeRemoteDocumentError(
      "Remote document host is not allowed"
    );
  }
  if (isIP(hostname) && isPrivateIp(hostname)) {
    throw new UnsafeRemoteDocumentError(
      "Remote document host is not allowed"
    );
  }

  return parsed;
}

export function ipfsPathFromUrl(rawUrl: string): string {
  if (!rawUrl.startsWith("ipfs://")) {
    throw new UnsafeRemoteDocumentError("Not an IPFS URL");
  }
  const path = rawUrl.slice("ipfs://".length);
  if (!IPFS_PATH_PATTERN.test(path) || path.includes("..")) {
    throw new UnsafeRemoteDocumentError("IPFS URL is invalid");
  }
  return path;
}

async function assertResolvedHostIsPublic(hostname: string): Promise<void> {
  if (isIP(hostname)) {
    if (isPrivateIp(hostname)) {
      throw new UnsafeRemoteDocumentError(
        "Remote document host is not allowed"
      );
    }
    return;
  }

  const records = await lookup(hostname, { all: true });
  if (records.length === 0 || records.some((record) => isPrivateIp(record.address))) {
    throw new UnsafeRemoteDocumentError(
      "Remote document host is not allowed"
    );
  }
}

async function readBoundedJson(response: Response): Promise<unknown> {
  const contentLength = response.headers.get("content-length");
  if (contentLength && Number(contentLength) > MAX_REMOTE_DOCUMENT_BYTES) {
    throw new UnsafeRemoteDocumentError("Remote document is too large");
  }

  const buffer = Buffer.from(await response.arrayBuffer());
  if (buffer.byteLength > MAX_REMOTE_DOCUMENT_BYTES) {
    throw new UnsafeRemoteDocumentError("Remote document is too large");
  }

  return JSON.parse(buffer.toString("utf8")) as unknown;
}

/**
 * Fetches a JSON document from a public HTTPS URL.
 * Redirects are followed only after the next URL is checked the same way,
 * so a public host cannot bounce the request onto a private address.
 */
export async function fetchSafeRemoteJson(rawUrl: string): Promise<unknown> {
  let current = rawUrl;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const parsed = assertSafeHttpsUrl(current);
    await assertResolvedHostIsPublic(hostnameOf(parsed));

    const response = await fetch(parsed, {
      redirect: "manual",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { Accept: "application/json, application/ld+json" },
    });

    if (REDIRECT_STATUSES.has(response.status)) {
      const location = response.headers.get("location");
      if (!location) {
        throw new UnsafeRemoteDocumentError(
          "Remote document redirect is missing a Location header"
        );
      }
      current = new URL(location, parsed).href;
      continue;
    }

    if (!response.ok) {
      throw new Error(
        `Remote document fetch failed with status ${response.status}`
      );
    }

    return readBoundedJson(response);
  }

  throw new UnsafeRemoteDocumentError("Remote document redirected too many times");
}

export async function fetchSafeIpfsJson(
  rawUrl: string,
  gateways: readonly string[]
): Promise<unknown> {
  const path = ipfsPathFromUrl(rawUrl);
  const document = await Promise.any(
    gateways.map((gateway) => fetchSafeRemoteJson(`${gateway}/ipfs/${path}`))
  );
  return document;
}
