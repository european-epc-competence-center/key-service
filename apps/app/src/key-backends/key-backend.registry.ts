import { Injectable, Optional } from "@nestjs/common";
import { loadKeyBackend } from "../config/key-backend.config";
import { AzureManagedHsmBackend } from "../azure-managed-hsm/azure-managed-hsm.backend";
import { GoogleCloudHsmBackend } from "../google-cloud-hsm/google-cloud-hsm.backend";
import { SoftwareKeyBackend } from "../software-keys/software-key.backend";
import { UnsupportedException } from "../types/custom-exceptions";
import { KeyBackendId } from "../types/key-backend.enum";
import { KeyBackend } from "./key-backend";
import {
  throwAzureUnavailable,
  throwGoogleUnavailable,
} from "./key-backend.errors";

@Injectable()
export class KeyBackendRegistry {
  constructor(
    private readonly software: SoftwareKeyBackend,
    @Optional()
    private readonly azure?: AzureManagedHsmBackend,
    @Optional()
    private readonly google?: GoogleCloudHsmBackend
  ) {}

  /** Backend selected by `KEY_BACKEND` for `POST /generate`. */
  forGenerate(): KeyBackend {
    const backend = this.require(loadKeyBackend());
    backend.assertAvailable();
    return backend;
  }

  /** Backend stored on an existing row. Generate config does not rewrite old keys. */
  forRow(backendId: KeyBackendId | string): KeyBackend {
    const backend = this.resolve(backendId);
    backend.assertAvailable();
    return backend;
  }

  /**
   * Look up a stored backend without requiring the HSM to be enabled.
   * Cached attestation can be returned while the HSM module is offline.
   */
  resolve(backendId: KeyBackendId | string): KeyBackend {
    return this.require(backendId);
  }

  private require(backendId: KeyBackendId | string): KeyBackend {
    if (backendId === KeyBackendId.SOFTWARE) {
      return this.software;
    }
    if (backendId === KeyBackendId.AZURE_MANAGED_HSM) {
      if (!this.azure) {
        throwAzureUnavailable();
      }
      return this.azure;
    }
    if (backendId === KeyBackendId.GOOGLE_CLOUD_HSM) {
      if (!this.google) {
        throwGoogleUnavailable();
      }
      return this.google;
    }
    throw new UnsupportedException(
      `Key attestation is not available for backend ${backendId}`
    );
  }
}
