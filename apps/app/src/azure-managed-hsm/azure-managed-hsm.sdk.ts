/**
 * Load Azure HSM SDKs on demand.
 *
 * Static imports of these packages would evaluate them in every process,
 * including software-only deployments. Call these helpers only after the
 * Azure backend is enabled and a real client must be constructed.
 */

let identityModule: Promise<typeof import("@azure/identity")> | undefined;
let keysModule: Promise<typeof import("@azure/keyvault-keys")> | undefined;

export function loadAzureIdentity(): Promise<typeof import("@azure/identity")> {
  identityModule ??= import("@azure/identity").catch((error: unknown) => {
    identityModule = undefined;
    throw error;
  });
  return identityModule;
}

export function loadAzureKeyVaultKeys(): Promise<
  typeof import("@azure/keyvault-keys")
> {
  keysModule ??= import("@azure/keyvault-keys").catch((error: unknown) => {
    keysModule = undefined;
    throw error;
  });
  return keysModule;
}
