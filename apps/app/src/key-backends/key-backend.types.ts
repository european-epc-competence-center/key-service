/**
 * Shared key-attestation evidence. Azure Managed HSM, Google Cloud HSM, and
 * software attestation all return this JSON shape on `POST /attestation`.
 */
export interface KeyAttestationEvidence {
  key: {
    kid?: string;
    kty?: string;
    keyOps?: string[];
    crv?: string;
    x?: string;
    y?: string;
    n?: string;
    e?: string;
  };
  attributes: {
    enabled?: boolean;
    created?: string | Date | null;
    updated?: string | Date | null;
    version?: string;
    attestation?: {
      version?: string;
      certificatePemFile?: string;
      privateKeyAttestation?: string;
      publicKeyAttestation?: string;
    };
  };
}
