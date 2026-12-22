import { VerificationMethod } from "./verification-method.types";
import { SignatureType } from "./key-types.enum";
import { KeyType } from "./key-format.enum";
import { KeyBackendId } from "./key-backend.enum";
import type { KeyAttestationEvidence } from "../key-backends/key-backend.types";

/**
 * `POST /generate` and `POST /import` response. `signatureType` and `keyType`
 * are the values stored with the key, beside the public verification method.
 */
export interface KeyResponse {
  verificationMethod: VerificationMethod;
  signatureType: SignatureType;
  keyType: KeyType;
}

/**
 * `POST /attestation` response. `attestation` matches Azure Managed HSM key
 * attestation evidence. Software and Google Cloud HSM keys fill that same
 * object. `azureKeyId` / `azureKeyName` are set for Azure rows;
 * `googleKeyId` / `googleKeyName` are set for Google rows.
 */
export interface KeyAttestationResponse {
  backend: KeyBackendId;
  identifier: string;
  azureKeyId: string | null;
  azureKeyName: string | null;
  googleKeyId: string | null;
  googleKeyName: string | null;
  attestation: KeyAttestationEvidence;
  attestationFetchedAt: string | null;
  /** True when evidence was issued or fetched on this request (vs cached row). */
  refreshed: boolean;
}
