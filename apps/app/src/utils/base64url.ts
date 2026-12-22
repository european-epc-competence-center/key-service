/** Encode bytes as unpadded base64url. */
export function bufferToBase64Url(value: Uint8Array | Buffer): string {
  return Buffer.from(value).toString("base64url");
}

/**
 * Encode optional bytes or strings as base64url.
 * Azure JWK fields may already be strings; those are returned unchanged.
 */
export function bytesToBase64Url(
  value: Uint8Array | Buffer | string | undefined | null
): string | undefined {
  if (value == null) {
    return undefined;
  }
  if (typeof value === "string") {
    return value;
  }
  return bufferToBase64Url(value);
}

/** UTF-8 encode strings, then base64url. Used for PEM and attestation blobs. */
export function utf8OrBytesToBase64Url(
  value: Uint8Array | Buffer | string | undefined | null
): string | undefined {
  if (value == null) {
    return undefined;
  }
  if (typeof value === "string") {
    return bufferToBase64Url(Buffer.from(value, "utf8"));
  }
  return bufferToBase64Url(value);
}
