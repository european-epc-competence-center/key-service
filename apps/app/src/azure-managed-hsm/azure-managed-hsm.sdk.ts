/**
 * Load Azure HSM SDKs on demand.
 *
 * Static imports of these packages would evaluate them in every process,
 * including software-only deployments. Call these helpers only after the
 * Azure backend is enabled and a real client must be constructed.
 */

import { memoizedImport } from "../utils/memoized-import";

export const loadAzureIdentity = memoizedImport(
  () => import("@azure/identity")
);

export const loadAzureKeyVaultKeys = memoizedImport(
  () => import("@azure/keyvault-keys")
);
