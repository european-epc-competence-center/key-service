import { BadRequestException, Injectable } from "@nestjs/common";
import { JwtSigningService } from "./signing-services/jwt-signing.service";
import { DataIntegritySigningService } from "./signing-services/data-integrity-signing.service";
import { KeyService } from "./key-services/key.service";
import { PayloadEncryptionService } from "./key-services/payload-encryption.service";
import { SignType } from "./types/sign-types.enum";
import {
  AttestationRequestDto,
  GenerateRequestDto,
  KeyRequestDto,
  SignRequestDto,
  RawSignRequestDto,
  ExportKeyRequestDto,
  ImportKeyRequestDto,
} from "./types/request.dto";
import { VerifiableCredential, VerifiablePresentation } from "./types/verifiable-credential.types";
import { KeyAttestationResponse, KeyResponse } from "./types";
import { EncryptedPayloadDto } from "./types/encrypted-payload.dto";

@Injectable()
export class AppService {
  constructor(
    private readonly jwtSigningService: JwtSigningService,
    private readonly dataIntegritySigningService: DataIntegritySigningService,
    private readonly keyService: KeyService,
    private readonly encryptionService: PayloadEncryptionService
  ) {}

  /**
   * Decrypts payload if encryption is enabled and encryptedData field is present
   * @param body - Request body that may contain encryptedData field
   * @returns Decrypted payload or original body if not encrypted
   */
  private decryptPayloadIfNeeded<T>(body: any): T {
    // Only process if encryption is enabled
    if (!this.encryptionService.isEnabled()) {
      return body as T;
    }

    // Check if request contains encrypted data
    if (body && typeof body === "object" && "encryptedData" in body) {
      try {
        // Decrypt the payload
        const decryptedPayload = this.encryptionService.decryptJson<T>(
          body.encryptedData
        );

        return decryptedPayload;
      } catch (error) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        throw new BadRequestException(
          `Failed to decrypt request payload: ${errorMessage}`
        );
      }
    }

    // Return unencrypted payload as-is
    return body as T;
  }

  private getSigningService(type: SignType) {
    switch (type) {
      case SignType.JWT:
        return this.jwtSigningService;
      case SignType.DATA_INTEGRITY:
        return this.dataIntegritySigningService;
      case SignType.SD_JWT:
        throw new Error("Signed SD-JWT (not implemented)");
      default:
        throw new Error(
          `Unsupported sign type: ${type}. Choose one of ${Object.values(SignType).join(", ")}`
        );
    }
  }

  async signCredential(
    type: SignType,
    body: SignRequestDto | EncryptedPayloadDto
  ): Promise<VerifiableCredential | string> {
    // Decrypt payload if encrypted
    const decryptedBody = this.decryptPayloadIfNeeded<SignRequestDto>(body);
    
    const { verifiable, identifier, secrets, publicIdentifier } = decryptedBody;
    if (!verifiable) {
      throw new BadRequestException(
        "Verifiable credential is required for credential signing"
      );
    }
    const service = this.getSigningService(type);
    return service.signCredential(
      verifiable as VerifiableCredential,
      identifier,
      secrets,
      publicIdentifier,
    );
  }

  async signPresentation(
    type: SignType,
    body: SignRequestDto | EncryptedPayloadDto
  ): Promise<VerifiablePresentation | string> {
    const {
      verifiable,
      identifier,
      secrets,
      challenge,
      domain,
      validUntil,
      publicIdentifier,
    } = this.decryptPayloadIfNeeded<SignRequestDto>(body);
    if (!verifiable) {
      throw new BadRequestException(
        "Verifiable presentation is required for presentation signing"
      );
    }
    const service = this.getSigningService(type);
    return service.signPresentation(
      verifiable as VerifiablePresentation,
      identifier,
      secrets,
      challenge,
      domain,
      validUntil?.trim() || undefined,
      publicIdentifier,
    );
  }

  /**
   * Proof-of-possession: same `type` values as `POST /sign/vp/:type`.
   * For `jwt`, OpenID4VCI Appendix F.1 — non-empty `domain` → JWT `aud`; `verifiable` optional and ignored.
   * For `data-integrity`, OpenID4VCI Appendix F.2 `di_vp` — builds a minimal VP shell and delegates to `signPresentation` (`domain` required, optional `challenge`); request `verifiable` is ignored.
   */
  async signProofOfPossession(
    type: SignType,
    body: SignRequestDto | EncryptedPayloadDto,
  ): Promise<VerifiablePresentation | string> {
    if (type === SignType.SD_JWT) {
      throw new BadRequestException(
        "Proof-of-possession supports jwt and data-integrity only (not sd-jwt)",
      );
    }

    const decryptedBody = this.decryptPayloadIfNeeded<SignRequestDto>(body);
    const {
      identifier,
      secrets,
      challenge,
      domain,
      validUntil,
      publicIdentifier,
    } = decryptedBody;

    if (type === SignType.JWT) {
      const aud = domain?.trim();
      if (!aud) {
        throw new BadRequestException(
          "JWT proof of possession requires non-empty `domain` (Credential Issuer Identifier) for JWT claim `aud` (OpenID4VCI Appendix F.1).",
        );
      }
      return this.jwtSigningService.signProofOfPossession(
        identifier,
        secrets,
        aud,
        challenge?.trim() || undefined,
        validUntil?.trim() || undefined,
        publicIdentifier,
      );
    }

    if (!domain?.trim()) {
      throw new BadRequestException(
        "Data Integrity proof of possession requires non-empty `domain` (Credential Issuer Identifier) for proof `domain` (OpenID4VCI Appendix F.2 di_vp).",
      );
    }

    return this.signPresentation(SignType.DATA_INTEGRITY, {
      ...decryptedBody,
      verifiable: {
        "@context": [
          "https://www.w3.org/ns/credentials/v2",
          "https://www.w3.org/ns/credentials/examples/v2",
        ],
        type: ["VerifiablePresentation"],
        holder: (publicIdentifier || identifier)?.split("#")[0] as string,
        ...(validUntil?.trim() && { validUntil: validUntil.trim() }),
      } satisfies VerifiablePresentation,
    });
  }

  /**
   * Raw-byte signing with any stored key (`POST /sign/raw`).
   *
   * Signs arbitrary bytes with the key's native algorithm (EdDSA / ECDSA-SHA256 / RSA-PSS-SHA256);
   * no multibase/proofValue encoding. `data`/`signature` are standard base64 (not url-safe).
   */
  async signRaw(
    body: RawSignRequestDto | EncryptedPayloadDto
  ): Promise<{ signature: string }> {
    const { identifier, secrets, data } =
      this.decryptPayloadIfNeeded<RawSignRequestDto>(body);

    // Decrypts the private key, applies failed-attempt protection, rejects unsupported key types.
    const keyPair = await this.keyService.getKeyPair(identifier, secrets);

    // A non-empty base64 string can still decode to zero bytes.
    const dataBytes = Buffer.from(data, "base64");
    if (dataBytes.length === 0) {
      throw new BadRequestException(
        "Raw signing input must decode to at least one byte"
      );
    }

    const signer = await keyPair.signer();
    const signatureBytes = await signer.sign({ data: dataBytes });

    return { signature: Buffer.from(signatureBytes).toString("base64") };
  }

  async generateKey(request: GenerateRequestDto | EncryptedPayloadDto): Promise<KeyResponse> {
    const decryptedRequest = this.decryptPayloadIfNeeded<GenerateRequestDto>(request);
    const { keyType, signatureType, identifier, secrets } = decryptedRequest;
    const verificationMethod = await this.keyService.generateKeyPair(
      signatureType,
      keyType,
      identifier,
      secrets
    );
    return { verificationMethod, signatureType, keyType };
  }

  async deleteKey(request: KeyRequestDto | EncryptedPayloadDto): Promise<void> {
    // Decrypt payload if encrypted
    const decryptedRequest = this.decryptPayloadIfNeeded<KeyRequestDto>(request);
    
    const { identifier, secrets } = decryptedRequest;
    return await this.keyService.deleteKey(identifier, secrets);
  }

  async getKeyAttestation(
    request: AttestationRequestDto | EncryptedPayloadDto
  ): Promise<KeyAttestationResponse> {
    const { identifier, secrets, refresh } =
      this.decryptPayloadIfNeeded<AttestationRequestDto>(request);
    return await this.keyService.getKeyAttestation(
      identifier,
      secrets,
      refresh === true
    );
  }

  async exportKey(
    request: ExportKeyRequestDto | EncryptedPayloadDto
  ): Promise<{ exportedKey: string }> {
    const { identifier, secrets, passphrase } =
      this.decryptPayloadIfNeeded<ExportKeyRequestDto>(request);
    const exportedKey = await this.keyService.exportKey(
      identifier,
      secrets,
      passphrase
    );
    return { exportedKey };
  }

  async importKey(
    request: ImportKeyRequestDto | EncryptedPayloadDto
  ): Promise<KeyResponse> {
    const { exportedKey, passphrase, secrets, identifier } =
      this.decryptPayloadIfNeeded<ImportKeyRequestDto>(request);
    return await this.keyService.importKey(
      exportedKey,
      passphrase,
      secrets,
      identifier
    );
  }
}
