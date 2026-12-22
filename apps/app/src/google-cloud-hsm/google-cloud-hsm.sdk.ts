/**
 * Load the Cloud KMS SDK on demand.
 *
 * A static import of `@google-cloud/kms` would evaluate it in every process,
 * including software-only deployments. Call this helper only after the
 * Google backend is enabled and a real client must be constructed.
 */

import { memoizedImport } from "../utils/memoized-import";

export const loadGoogleCloudKms = memoizedImport(
  () => import("@google-cloud/kms")
);
