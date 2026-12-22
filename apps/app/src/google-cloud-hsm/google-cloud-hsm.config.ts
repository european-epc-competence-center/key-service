import { ConfigurationException } from "../types/custom-exceptions";
import { parseEnabledFlag, trimConfigValue } from "../config/env";
import {
  GOOGLE_CLOUD_HSM_KEY_ID_PATTERN,
  GOOGLE_CLOUD_HSM_KEY_PREFIX_PATTERN,
} from "./google-cloud-hsm.constants";
import {
  GoogleCloudHsmConfig,
  GoogleCloudHsmModuleOptions,
  GoogleCloudHsmProtectionLevel,
} from "./google-cloud-hsm.types";

const LOCATION_PATTERN = /^[a-z0-9-]{1,63}$/;
const PROJECT_PATTERN = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const SINGLE_TENANT_PATTERN =
  /^projects\/[a-z][a-z0-9-]{4,28}[a-z0-9]\/locations\/[a-z0-9-]+\/singleTenantHsmInstances\/[a-zA-Z0-9_-]+$/;

function parseProtectionLevel(
  value: string | undefined
): GoogleCloudHsmProtectionLevel {
  const normalized = (value ?? "hsm").trim().toLowerCase().replace(/-/g, "_");
  if (normalized === "" || normalized === "hsm") {
    return "HSM";
  }
  if (normalized === "hsm_single_tenant") {
    return "HSM_SINGLE_TENANT";
  }
  throw new ConfigurationException(
    `Invalid GOOGLE_CLOUD_HSM_PROTECTION_LEVEL "${value}". Use hsm or hsm-single-tenant.`
  );
}

function assertResourceId(label: string, value: string): void {
  if (!GOOGLE_CLOUD_HSM_KEY_ID_PATTERN.test(value)) {
    throw new ConfigurationException(
      `${label} must be 1–63 characters of letters, digits, '_' or '-'`
    );
  }
}

/**
 * Resolve Google Cloud HSM module config from explicit options and/or env.
 *
 * Env:
 * - `GOOGLE_CLOUD_HSM_ENABLED` — optional; default enabled when project, location, and key ring are set
 * - `GOOGLE_CLOUD_HSM_PROJECT_ID`
 * - `GOOGLE_CLOUD_HSM_LOCATION`
 * - `GOOGLE_CLOUD_HSM_KEY_RING`
 * - `GOOGLE_CLOUD_HSM_KEY_PREFIX` — optional cryptoKeyId prefix
 * - `GOOGLE_CLOUD_HSM_PROTECTION_LEVEL` — `hsm` (default) or `hsm-single-tenant`
 * - `GOOGLE_CLOUD_HSM_SINGLE_TENANT_INSTANCE` — required for single-tenant
 */
export function loadGoogleCloudHsmConfig(
  options: GoogleCloudHsmModuleOptions = {},
  env: NodeJS.ProcessEnv = process.env
): GoogleCloudHsmConfig {
  const projectId = trimConfigValue(
    options.projectId,
    env.GOOGLE_CLOUD_HSM_PROJECT_ID
  );
  const locationId = trimConfigValue(
    options.locationId,
    env.GOOGLE_CLOUD_HSM_LOCATION
  );
  const keyRingId = trimConfigValue(
    options.keyRingId,
    env.GOOGLE_CLOUD_HSM_KEY_RING
  );
  const keyPrefix = trimConfigValue(
    options.keyPrefix,
    env.GOOGLE_CLOUD_HSM_KEY_PREFIX
  );
  const protectionLevel =
    options.protectionLevel ??
    parseProtectionLevel(env.GOOGLE_CLOUD_HSM_PROTECTION_LEVEL);
  const singleTenantHsmInstance = trimConfigValue(
    options.singleTenantHsmInstance,
    env.GOOGLE_CLOUD_HSM_SINGLE_TENANT_INSTANCE
  );

  if (keyPrefix && !GOOGLE_CLOUD_HSM_KEY_PREFIX_PATTERN.test(keyPrefix)) {
    throw new ConfigurationException(
      "GOOGLE_CLOUD_HSM_KEY_PREFIX may only contain letters, digits, '_' or '-'"
    );
  }

  const envEnabled = parseEnabledFlag(
    env.GOOGLE_CLOUD_HSM_ENABLED,
    "GOOGLE_CLOUD_HSM_ENABLED",
    undefined
  );
  const locatorComplete =
    projectId.length > 0 && locationId.length > 0 && keyRingId.length > 0;
  let enabled: boolean;
  if (options.enabled !== undefined) {
    enabled = options.enabled;
  } else if (envEnabled !== undefined) {
    enabled = envEnabled;
  } else {
    enabled = locatorComplete;
  }

  if (enabled) {
    if (!locatorComplete) {
      throw new ConfigurationException(
        "Google Cloud HSM is enabled but GOOGLE_CLOUD_HSM_PROJECT_ID, " +
          "GOOGLE_CLOUD_HSM_LOCATION, and GOOGLE_CLOUD_HSM_KEY_RING are required"
      );
    }
    assertEnabledLocators(
      projectId,
      locationId,
      keyRingId,
      protectionLevel,
      singleTenantHsmInstance
    );
  } else if (projectId || locationId || keyRingId) {
    if (projectId && !PROJECT_PATTERN.test(projectId)) {
      throw new ConfigurationException(
        `GOOGLE_CLOUD_HSM_PROJECT_ID is not a valid Google Cloud project id: ${projectId}`
      );
    }
    if (locationId && !LOCATION_PATTERN.test(locationId)) {
      throw new ConfigurationException(
        `GOOGLE_CLOUD_HSM_LOCATION is not a valid Cloud KMS location: ${locationId}`
      );
    }
    if (keyRingId) {
      assertResourceId("GOOGLE_CLOUD_HSM_KEY_RING", keyRingId);
    }
  }

  return {
    enabled,
    projectId,
    locationId,
    keyRingId,
    keyPrefix,
    protectionLevel,
    singleTenantHsmInstance,
  };
}

function assertEnabledLocators(
  projectId: string,
  locationId: string,
  keyRingId: string,
  protectionLevel: GoogleCloudHsmProtectionLevel,
  singleTenantHsmInstance: string
): void {
  if (!PROJECT_PATTERN.test(projectId)) {
    throw new ConfigurationException(
      `GOOGLE_CLOUD_HSM_PROJECT_ID is not a valid Google Cloud project id: ${projectId}`
    );
  }
  if (!LOCATION_PATTERN.test(locationId)) {
    throw new ConfigurationException(
      `GOOGLE_CLOUD_HSM_LOCATION is not a valid Cloud KMS location: ${locationId}`
    );
  }
  assertResourceId("GOOGLE_CLOUD_HSM_KEY_RING", keyRingId);
  if (protectionLevel === "HSM_SINGLE_TENANT") {
    if (!SINGLE_TENANT_PATTERN.test(singleTenantHsmInstance)) {
      throw new ConfigurationException(
        "GOOGLE_CLOUD_HSM_SINGLE_TENANT_INSTANCE must be " +
          "projects/{project}/locations/{location}/singleTenantHsmInstances/{id}"
      );
    }
  }
}
