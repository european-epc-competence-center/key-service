# Types

TypeScript types for the key service.

- `request.dto.ts` — request DTOs and validation constants
- `request.types.ts` — `KeyResponse` and `KeyAttestationResponse`
- `verifiable-credential.types.ts` — VC Data Model 2.0 credential and presentation shapes
- `keypair.types.ts` — stored key pair and JWK types
- `verification-method.types.ts` — DID verification methods
- `key-types.enum.ts` — `Ed25519`, `ES256`, `PS256`
- `key-format.enum.ts` — `Multikey`, `JsonWebKey`
- `sign-types.enum.ts` — `jwt`, `data-integrity`, `sd-jwt`
- `key-backend.enum.ts` — `software`, `azure-managed-hsm`, `google-cloud-hsm`
- `custom-exceptions.ts` — HTTP exception subclasses
- `encrypted-payload.dto.ts` — encrypted request envelope
- `generic-api-response.interface.ts` — error response envelope
