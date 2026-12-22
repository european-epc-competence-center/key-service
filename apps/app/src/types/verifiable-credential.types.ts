/**
 * Verifiable Credential types following VC Data Model 2.0 specification
 * https://www.w3.org/TR/vc-data-model-2.0/
 */

// Base types for common properties
export type URI = string;
export type DateTime = string; // ISO 8601 format

// Context types
export type Context = URI | ContextObject | (URI | ContextObject)[];
export interface ContextObject {
  [key: string]: any;
}

// Credential Subject types
export interface CredentialSubject {
  id?: URI;
  [key: string]: any;
}

// Issuer types
export type Issuer = URI | IssuerObject;
export interface IssuerObject {
  id: URI;
  name?: string;
  image?: URI;
  url?: URI;
  [key: string]: any;
}

// Proof types
export interface Proof {
  type: string;
  created?: DateTime;
  verificationMethod?: URI;
  proofPurpose?: string;
  proofValue?: string;
  jws?: string;
  [key: string]: any;
}

// Evidence types
export interface Evidence {
  id?: URI;
  type: string | string[];
  verifier?: URI;
  evidenceDocument?: URI;
  subjectPresence?: "Physical" | "Digital";
  documentPresence?: "Physical" | "Digital";
  [key: string]: any;
}

// RefreshService types
export interface RefreshService {
  id: URI;
  type: string;
  [key: string]: any;
}

// TermsOfUse types
export interface TermsOfUse {
  type: string;
  id?: URI;
  profile?: URI;
  prohibition?: any[];
  permission?: any[];
  obligation?: any[];
  [key: string]: any;
}

// CredentialStatus types
export interface CredentialStatus {
  id: URI;
  type: string;
  [key: string]: any;
}

// Main Verifiable Credential interface
export interface VerifiableCredential {
  // Required properties
  "@context": Context;
  type: string | string[];
  issuer: Issuer;
  credentialSubject: CredentialSubject | CredentialSubject[];

  // Optional properties
  id?: URI;
  issuanceDate?: DateTime;
  expirationDate?: DateTime;
  validFrom?: DateTime;
  validUntil?: DateTime;
  credentialStatus?: CredentialStatus;
  credentialSchema?:
    | {
        id: URI;
        type: string;
      }
    | {
        id: URI;
        type: string;
      }[];
  evidence?: Evidence | Evidence[];
  termsOfUse?: TermsOfUse | TermsOfUse[];
  refreshService?: RefreshService | RefreshService[];

  // Proof properties (one of these must be present)
  proof?: Proof | Proof[];
  jwt?: string;
  sd_jwt?: string;
  disclosures?: string[];
}

// Verifiable Presentation types
export interface VerifiablePresentation {
  "@context": Context;
  type: string | string[];
  verifiableCredential?: VerifiableCredential | VerifiableCredential[];

  id?: URI;
  holder?: URI;
  verifier?: URI | URI[];
  issuanceDate?: DateTime;
  expirationDate?: DateTime;
  validFrom?: DateTime;
  validUntil?: DateTime;

  proof?: Proof | Proof[];
  jwt?: string;
  sd_jwt?: string;
  disclosures?: string[];
}
