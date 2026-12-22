/**
 * Load the Cloud KMS SDK on demand.
 *
 * A static import of `@google-cloud/kms` would evaluate it in every process,
 * including software-only deployments. Call this helper only after the
 * Google backend is enabled and a real client must be constructed.
 */

let kmsModule: Promise<typeof import("@google-cloud/kms")> | undefined;

export function loadGoogleCloudKms(): Promise<
  typeof import("@google-cloud/kms")
> {
  kmsModule ??= import("@google-cloud/kms").catch((error: unknown) => {
    kmsModule = undefined;
    throw error;
  });
  return kmsModule;
}
