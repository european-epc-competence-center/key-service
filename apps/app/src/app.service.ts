import { BadRequestException, Injectable, Type } from "@nestjs/common";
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
import { validateRequestDto } from "./pipes/validate-request-dto";

@Injectable()
export class AppService {
  constructor(
    private readonly jwtSigningService: JwtSigningService,
    private readonly dataIntegritySigningService: DataIntegritySigningService,
    private readonly keyService: KeyService,
    private readonly encryptionService: PayloadEncryptionService
  ) {}

  /**
   * Decrypts an encrypted request when needed, then validates the payload
   * against the endpoint DTO. Encrypted bodies skip DTO checks at the pipe
   * (only the envelope is validated), so the inner object is checked here.
   */
  private async decryptAndValidate<T extends object>(
    body: unknown,
    dto: Type<T>
  ): Promise<T> {
    let payload: unknown = body;

    if (
      this.encryptionService.isEnabled() &&
      body !== null &&
      typeof body === "object" &&
      "encryptedData" in body
    ) {
      try {
        payload = this.encryptionService.decryptJson(
          (body as EncryptedPayloadDto).encryptedData
        );
      } catch {
        throw new BadRequestException("Failed to decrypt request payload");
      }
    }

    return validateRequestDto(dto, payload);
  }

  private getSigningService(type: SignType) {
    switch (type) {
      case SignType.JWT:
        return this.jwtSigningService;
      case SignType.DATA_INTEGRITY:
        return this.dataIntegritySigningService;
      case SignType.SD_JWT:
        throw new BadRequestException("Signed SD-JWT (not implemented)");
      default:
        throw new BadRequestException(
          `Unsupported sign type: ${type}. Choose one of ${Object.values(SignType).join(", ")}`
        );
    }
  }

  async signCredential(
    type: SignType,
    body: SignRequestDto | EncryptedPayloadDto
  ): Promise<VerifiableCredential | string> {
    const decryptedBody = await this.decryptAndValidate(body, SignRequestDto);
    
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
    } = await this.decryptAndValidate(body, SignRequestDto);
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

    const decryptedBody = await this.decryptAndValidate(body, SignRequestDto);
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
    const { identifier, secrets, data } = await this.decryptAndValidate(
      body,
      RawSignRequestDto
    );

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
    const decryptedRequest = await this.decryptAndValidate(
      request,
      GenerateRequestDto
    );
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
    const decryptedRequest = await this.decryptAndValidate(
      request,
      KeyRequestDto
    );
    
    const { identifier, secrets } = decryptedRequest;
    return await this.keyService.deleteKey(identifier, secrets);
  }

  async getKeyAttestation(
    request: AttestationRequestDto | EncryptedPayloadDto
  ): Promise<KeyAttestationResponse> {
    const { identifier, secrets, refresh } = await this.decryptAndValidate(
      request,
      AttestationRequestDto
    );
    return await this.keyService.getKeyAttestation(
      identifier,
      secrets,
      refresh === true
    );
  }

  async exportKey(
    request: ExportKeyRequestDto | EncryptedPayloadDto
  ): Promise<{ exportedKey: string }> {
    const { identifier, secrets, passphrase } = await this.decryptAndValidate(
      request,
      ExportKeyRequestDto
    );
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
      await this.decryptAndValidate(request, ImportKeyRequestDto);
    return await this.keyService.importKey(
      exportedKey,
      passphrase,
      secrets,
      identifier
    );
  }
}
