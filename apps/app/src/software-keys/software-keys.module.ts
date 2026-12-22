import { Module } from "@nestjs/common";
import { SecretService } from "../key-services/secret.service";
import { SoftwareKeyAttestationService } from "./software-key-attestation";
import { SoftwareKeyBackend } from "./software-key.backend";
import { SoftwareKeyService } from "./software-key.service";

/**
 * Always-on software custody. Private keys stay encrypted in PostgreSQL.
 * SecretService is provided here so attestation HKDF shares the same
 * mounted-secret reader as the rest of the app when this module is imported.
 */
@Module({
  providers: [
    SecretService,
    SoftwareKeyService,
    SoftwareKeyAttestationService,
    SoftwareKeyBackend,
  ],
  exports: [
    SecretService,
    SoftwareKeyService,
    SoftwareKeyAttestationService,
    SoftwareKeyBackend,
  ],
})
export class SoftwareKeysModule {}
