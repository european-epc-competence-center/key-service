# Data Integrity Signatures

## Overview

The Key Service supports W3C Data Integrity proofs for Verifiable Credentials and Verifiable Presentations using multiple signature algorithms.

## Supported Signature Algorithms

Selection is in `apps/app/src/signing-services/data-integrity-signing.service.ts`. Proof `type` is `DataIntegrityProof`.

### EdDSA RDFC 2022 (Ed25519)
- **Algorithm**: EdDSA with Ed25519. A potential later replacement is described in `docs/jose-algorithm-roadmap.md`. This suite stays in use.
- **Library**: `@digitalbazaar/eddsa-rdfc-2022-cryptosuite` + `@digitalbazaar/data-integrity`
- **Key library**: `@digitalbazaar/ed25519-multikey`

### ECDSA RDFC 2019 (ES256)
- **Algorithm**: ECDSA. This service generates `curve: 'P-256'` only (`KeyService.generateEcdsaMultikey`), which the suite hashes with SHA-256. The same library can generate `P-384`; that path is unused. See `docs/jose-algorithm-roadmap.md`.
- **Library**: `@digitalbazaar/ecdsa-rdfc-2019-cryptosuite`
- **Key library**: `@digitalbazaar/ecdsa-multikey`

### RSA RDFC 2025 (PS256)
- **Algorithm**: RSA-PSS with SHA-256. Not in that draft's deprecation list.
- **Library**: `@eecc/rsa-rdfc-2025-cryptosuite`
- **Key library**: `@eecc/rsa-multikey` (default modulus 4096)

## Implementation Details

### JSON-LD document loading

`DocumentLoaderService` uses `JsonLdContextCache` for filesystem-backed contexts (`contexts/` in the image, optional `/contexts` mount). Bundled URLs are not fetched. Unknown URLs use HTTPS/IPFS with an in-memory TTL cache when `JSONLD_FETCH_EXTERNAL_CONTEXTS` is allowed (default). Set it to `false` to require the filesystem cache only. See `contexts/README.md`.

### Service integration

`DataIntegritySigningService` builds `new DataIntegrityProof({ signer: keyPair.signer(), cryptosuite })`. The cryptosuite is `eddsaRdfc2022CryptoSuite`, `ecdsaRdfc2019CryptoSuite`, or `rsaRdfc2025CryptoSuite`, chosen from `keyPair.signatureType`. Keys are Multikey (`publicKeyMultibase` / `secretKeyMultibase`) from `KeyService.getKeyPair`.

ES256 public keys are P-256. The same `ecdsa-multikey` package can generate `P-384`.

## Usage

### Signing a Verifiable Credential

```typescript
const signedVC = await dataIntegritySigningService.signCredential(
  credential,
  verificationMethod, // e.g., "did:web:example.com#key-1"
  secrets
);
```

The service automatically selects the appropriate signature suite based on the key type associated with the `verificationMethod`.

### Signing a Verifiable Presentation

```typescript
const signedVP = await dataIntegritySigningService.signPresentation(
  presentation,
  verificationMethod,
  secrets,
  challenge, // required for VPs
  domain     // optional
);
```

## Proof Structure

Proofs use `type: "DataIntegrityProof"` and a `cryptosuite` of `eddsa-rdfc-2022`, `ecdsa-rdfc-2019`, or the RSA suite from `@eecc/rsa-rdfc-2025-cryptosuite`.

## Testing

Tests are in `data-integrity-signing.service.spec.ts`. Proofs are `DataIntegrityProof` with `cryptosuite` `eddsa-rdfc-2022`, `ecdsa-rdfc-2019`, or `rsa-rdfc-2025`.

## Error Handling

Signing failures from `@digitalbazaar/vc` / jsonld attach structured `error.details` (not always with a top-level `message`). jose throws `JOSEError` subclasses with `code`, and optionally `claim` / `reason` / `cause`. Use `apps/app/src/utils/format-signing-error.ts` (`formatSigningError`, `logSigningError`) when throwing `SigningException`: `formatSigningError` builds a short API message; `logSigningError` records full `details`, stack, and cause for operators.

## Security Considerations

1. **Private Key Protection**: Private keys never leave the key service, stored encrypted
2. **Signature Verification**: Verifiers can validate signatures using only public keys
3. **Proof Purpose**: Proofs include purpose (e.g., `assertionMethod`, `authentication`)
4. **Canonicalization**: Uses JSON-LD canonicalization (URDNA2015) before signing

## References

- [W3C Data Integrity](https://www.w3.org/TR/vc-data-integrity/)
- [ECDSA cryptosuites](https://www.w3.org/TR/vc-di-ecdsa/) (`ecdsa-rdfc-2019`, P-256 and P-384)
- [EdDSA cryptosuites](https://www.w3.org/TR/vc-di-eddsa/)

