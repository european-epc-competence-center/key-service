import { KeyBackendRegistry } from "./key-backend.registry";
import { SoftwareKeyAttestationService } from "../software-keys/software-key-attestation";
import { SoftwareKeyBackend } from "../software-keys/software-key.backend";
import { SoftwareKeyService } from "../software-keys/software-key.service";

/** Nest providers needed to construct KeyService against the software backend. */
export const softwareCustodyProviders = [
  KeyBackendRegistry,
  SoftwareKeyBackend,
  SoftwareKeyService,
  SoftwareKeyAttestationService,
];
