import {
  Issuer,
  VerifiableCredential,
} from "../types/verifiable-credential.types";
import { controllerFromId } from "../utils/key-id";

/** Set credential issuer from the signing key controller when it is missing or a string. */
export function applyCredentialIssuer(
  credential: VerifiableCredential,
  keyPairId: string | undefined
): void {
  const controller = keyPairId ? controllerFromId(keyPairId) : undefined;
  if (!credential.issuer || typeof credential.issuer === "string") {
    credential.issuer = controller as Issuer;
  } else if (controller) {
    credential.issuer.id = controller;
  }
}
