import { Injectable } from "@nestjs/common";
import { KeyService } from "../key-services/key.service";
import { DocumentLoaderService } from "../utils/document-loader.service";
import {
  VerifiableCredential,
  VerifiablePresentation,
} from "../types/verifiable-credential.types";
// @ts-ignore
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
// @ts-ignore
import { cryptosuite as eddsaRdfc2022CryptoSuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
// @ts-ignore
import { cryptosuite as ecdsaRdfc2019CryptoSuite } from "@digitalbazaar/ecdsa-rdfc-2019-cryptosuite";
// @ts-ignore
import { issue, signPresentation as vcSignPresentation } from "@digitalbazaar/vc";

import { formatSigningError, logSigningError } from "../utils/format-signing-error";
import { SignatureType } from "../types/key-types.enum";
import {
  SigningException,
  UnsupportedException,
} from "../types/custom-exceptions";
// @ts-ignore
import { cryptosuite as rsaRdfc2025CryptoSuite } from "@eecc/rsa-rdfc-2025-cryptosuite";
import { KeyPair } from "../types/keypair.types";
import { controllerFromId } from "../utils/key-id";
import { applyCredentialIssuer } from "./credential-issuer";

const CRYPTOSUITE_BY_SIGNATURE_TYPE = {
  [SignatureType.ED25519_2020]: eddsaRdfc2022CryptoSuite,
  [SignatureType.ES256]: ecdsaRdfc2019CryptoSuite,
  [SignatureType.PS256]: rsaRdfc2025CryptoSuite,
} as const;

@Injectable()
export class DataIntegritySigningService {
  constructor(private readonly keyService: KeyService) {}

  /**
   * Sign a verifiable credential using Data Integrity proof
   * @param credential - The verifiable credential to sign
   * @param identifier - Identifier the signing key is stored under
   * @param secrets - Array of secrets for key derivation
   * @param publicIdentifier - Optional verification-method ID to publish instead of `identifier`
   * @returns Signed verifiable credential with proof
   */
  async signCredential(
    credential: VerifiableCredential,
    identifier: string,
    secrets: string[],
    publicIdentifier?: string,
  ): Promise<VerifiableCredential> {
    const keyPair = await this.keyService.getKeyPair(
      identifier,
      secrets,
      publicIdentifier
    );
    const suite = await this.createSuite(keyPair);
    applyCredentialIssuer(credential, keyPair.id);

    const documentLoader = await DocumentLoaderService.getDocumentLoader();
    try {
      return await issue({ credential, suite, documentLoader });
    } catch (error: unknown) {
      throw this.signingFailure(error);
    }
  }

  /**
   * Sign a verifiable presentation using Data Integrity proof
   * @param presentation - The verifiable presentation to sign
   * @param identifier - Identifier the signing key is stored under
   * @param secrets - Array of secrets for key derivation
   * @param challenge - Challenge for the proof (e.g. OpenID4VCI `c_nonce` for `di_vp` when the issuer uses a Nonce Endpoint)
   * @param domain - Optional domain for the proof; required for OpenID4VCI `di_vp` (Credential Issuer Identifier), enforced at `AppService.signProofOfPossession`
   * @param validUntil - ISO 8601 date-time; overwrites `presentation.validUntil` when set
   * @param publicIdentifier - Optional verification-method ID to publish instead of `identifier`
   * @returns Signed verifiable presentation with proof
   */
  async signPresentation(
    presentation: VerifiablePresentation,
    identifier: string,
    secrets: string[],
    challenge: string = "",
    domain?: string,
    validUntil?: string,
    publicIdentifier?: string,
  ): Promise<VerifiablePresentation> {
    const keyPair = await this.keyService.getKeyPair(
      identifier,
      secrets,
      publicIdentifier
    );
    const suite = await this.createSuite(keyPair);

    if (!presentation.holder) {
      presentation.holder = (
        keyPair.id ? controllerFromId(keyPair.id) : undefined
      ) as string;
    }

    // Request-level `validUntil` overwrites whatever is on the presentation object
    if (validUntil) {
      presentation.validUntil = validUntil;
    }

    const documentLoader = await DocumentLoaderService.getDocumentLoader();
    try {
      return await vcSignPresentation({
        presentation,
        suite,
        documentLoader,
        challenge,
        domain,
      });
    } catch (error: unknown) {
      throw this.signingFailure(error);
    }
  }

  private async createSuite(keyPair: KeyPair) {
    const cryptosuite =
      CRYPTOSUITE_BY_SIGNATURE_TYPE[
        keyPair.signatureType as keyof typeof CRYPTOSUITE_BY_SIGNATURE_TYPE
      ];
    if (!cryptosuite) {
      throw new UnsupportedException(
        `Signature type ${keyPair.signatureType} is not supported for data integrity proof`
      );
    }
    return new DataIntegrityProof({
      signer: keyPair.signer(),
      cryptosuite,
    });
  }

  private signingFailure(error: unknown): SigningException {
    logSigningError(error);
    return new SigningException(formatSigningError(error));
  }
}
