import { ConfigurationException } from "../types/custom-exceptions";
import {
  AZURE_KEY_NAME_PREFIX_PATTERN,
  AZURE_MANAGED_HSM_HOST_SUFFIX,
} from "./azure-managed-hsm.constants";
import {
  AzureManagedHsmConfig,
  AzureManagedHsmModuleOptions,
} from "./azure-managed-hsm.types";

function parseEnabledFlag(value: string | undefined): boolean | undefined {
  if (value == null || value.trim() === "") {
    return undefined;
  }
  const normalized = value.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) {
    return true;
  }
  if (["0", "false", "no", "off"].includes(normalized)) {
    return false;
  }
  throw new ConfigurationException(
    `Invalid AZURE_MANAGED_HSM_ENABLED "${value}". Use true/false.`
  );
}

function assertManagedHsmUrl(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new ConfigurationException(
      `AZURE_MANAGED_HSM_URL is not a valid URL: ${url}`
    );
  }
  if (parsed.protocol !== "https:") {
    throw new ConfigurationException(
      "AZURE_MANAGED_HSM_URL must use https://"
    );
  }
  // Require exact suffix (leading dot) so "evilmanagedhsm.azure.net" is rejected.
  const host = parsed.hostname.toLowerCase();
  const suffix = AZURE_MANAGED_HSM_HOST_SUFFIX;
  if (host !== suffix && !host.endsWith(`.${suffix}`)) {
    throw new ConfigurationException(
      `AZURE_MANAGED_HSM_URL must be a Managed HSM endpoint (*.${suffix}), not a standard Key Vault URL`
    );
  }
}

function assertKeyPrefix(keyPrefix: string): void {
  if (!AZURE_KEY_NAME_PREFIX_PATTERN.test(keyPrefix)) {
    throw new ConfigurationException(
      "AZURE_MANAGED_HSM_KEY_PREFIX may only contain letters, digits, and hyphens"
    );
  }
}

/**
 * Resolve Azure Managed HSM module config from explicit options and/or env.
 *
 * Env:
 * - `AZURE_MANAGED_HSM_ENABLED` — optional; default enabled when URL is set
 * - `AZURE_MANAGED_HSM_URL` — `https://{name}.managedhsm.azure.net`
 * - `AZURE_MANAGED_HSM_KEY_PREFIX` — optional Azure key-name prefix
 */
export function loadAzureManagedHsmConfig(
  options: AzureManagedHsmModuleOptions = {},
  env: NodeJS.ProcessEnv = process.env
): AzureManagedHsmConfig {
  const url = (options.url ?? env.AZURE_MANAGED_HSM_URL ?? "").trim();
  const keyPrefix = (
    options.keyPrefix ??
    env.AZURE_MANAGED_HSM_KEY_PREFIX ??
    ""
  ).trim();

  assertKeyPrefix(keyPrefix);

  const envEnabled = parseEnabledFlag(env.AZURE_MANAGED_HSM_ENABLED);
  let enabled: boolean;
  if (options.enabled !== undefined) {
    enabled = options.enabled;
  } else if (envEnabled !== undefined) {
    enabled = envEnabled;
  } else {
    // Convenience: URL alone turns the module on; set ENABLED=false to keep URL for later.
    enabled = url.length > 0;
  }

  if (enabled) {
    if (!url) {
      throw new ConfigurationException(
        "Azure Managed HSM is enabled but AZURE_MANAGED_HSM_URL is missing " +
          "(e.g. https://myhsm.managedhsm.azure.net)"
      );
    }
    assertManagedHsmUrl(url);
  } else if (url) {
    // Validate early so misconfigured vault URLs fail at boot even when disabled.
    assertManagedHsmUrl(url);
  }

  return { enabled, url, keyPrefix };
}
