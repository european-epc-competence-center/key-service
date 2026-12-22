# Technical Architecture

## Service Layer Structure

### Core Services Hierarchy

```
AppModule
├── KeyService (orchestrates custody via KeyBackendRegistry)
├── KeyExportService (passphrase JWE export/import; see security.md)
├── KeyStorageService (database layer)
├── PayloadEncryptionService (AES-256-GCM payload encryption)
├── FailedAttemptsCacheService (security)
├── JwtSigningService (JWT-VC signing)
├── DataIntegritySigningService (DI proofs - Ed25519, ES256, PS256)
├── KeyBackendsModule
│   ├── KeyBackendRegistry — `forGenerate()` / `forRow()` / `resolve()`
│   ├── SoftwareKeysModule (always on)
│   │   ├── SecretService
│   │   ├── SoftwareKeyBackend / SoftwareKeyService
│   │   └── SoftwareKeyAttestationService (`POST /attestation`; see azure-managed-hsm.md)
│   ├── AzureManagedHsmModule (optional; see azure-managed-hsm.md)
│   │   └── AzureManagedHsmBackend → AzureManagedHsmService
│   └── GoogleCloudHsmModule (optional; see google-cloud-hsm.md)
│       └── GoogleCloudHsmBackend → GoogleCloudHsmService
└── DocumentLoaderService (static JSON-LD loader) → JsonLdContextCache (filesystem)
```

### JSON-LD context cache

- Bundled: `contexts/` → `/app/contexts` in image (`manifest.json` URL→file); nested packs with their own manifest (e.g. `contexts/gs1/`) load automatically
- Inject: mount at `/contexts` or set `JSONLD_CONTEXT_DIRS`; later dirs override same URL
- Loader order: FS cache → in-memory TTL → public HTTPS/IPFS fetch (`safe-remote-document.ts`)
- External fetch: `JSONLD_FETCH_EXTERNAL_CONTEXTS` (default allowed; `false` = filesystem cache only). Helm: `keyService.jsonLdFetchExternalContexts`. Config: `jsonld-context.config.ts`
- Code: `jsonld-context-cache.ts`, `document-loader.service.ts`; ops: `contexts/README.md`

### Key backends

`KeyBackend` (`apps/app/src/key-backends/key-backend.ts`) is the shared custody contract: `supports`, `generate`, `toKeyPair`, `deleteRemote`, `fetchAttestation`. Azure and Google backends extend `HsmKeyBackend` (`hsm-backend.ts`). Shared HSM helpers: `hsm-crypto.ts` (digest, key-name hash), `utils/base64url.ts`, `utils/memoized-import.ts`, `config/env.ts`. Persistence, secret authorization, export/import policy, and attestation cache stay in `KeyService` / `KeyStorageService`. Signing still uses `KeyPair.signer()`. Attestation JSON is `KeyAttestationEvidence`. HSM adapter modules stay registered when disabled; Azure and Google SDK packages load only when an enabled backend constructs a real client (`azure-managed-hsm.sdk.ts`, `google-cloud-hsm.sdk.ts`).

### Key Dependencies

- **@nestjs/typeorm** - Database ORM integration
- **@digitalbazaar/vc** / **@digitalbazaar/data-integrity** - VC issue + Data Integrity proofs
- **@digitalbazaar/eddsa-rdfc-2022-cryptosuite** / **ecdsa-rdfc-2019-cryptosuite** / **@eecc/rsa-rdfc-2025-cryptosuite** - DI cryptosuites
- **@digitalbazaar/ed25519-multikey** / **ecdsa-multikey** / **@eecc/rsa-multikey** - key material
- **jsonld-signatures** - document loader / Linked Data signatures base
- **jose** - JWT operations and ES256/PS256 signing
- See `security.md` → Dependency notes for unused direct deps and the accidental npm `node` peer from `@eecc/rsa-multikey`

## Database Architecture

### Entities
- **EncryptedKey** entity (`apps/app/src/key-services/entities/encrypted-key.entity.ts`)
- TypeORM configuration in `apps/app/src/config/database.config.ts`
- Migrations in `migrations/` directory

### Key Storage Strategy
- Keys stored encrypted in PostgreSQL
- Multi-layer encryption with service + user secrets
- Database operations abstracted through KeyStorageService

## Configuration Management

### Config Files Location: `apps/app/src/config/`
- `cors.config.ts` - CORS policy configuration
- `database.config.ts` - PostgreSQL connection
- `failed-attempts.config.ts` - Security rate limiting
- `payload-encryption.config.ts` - Request decryption settings (AES-256-GCM)
- `jsonld-context.config.ts` - Whether unknown JSON-LD `@context` URLs may be fetched (`JSONLD_FETCH_EXTERNAL_CONTEXTS`, default allowed)

### Request Decryption Architecture
- **Service-layer decryption** (in `AppService`) for enhanced security
  - Detects requests with `encryptedData` field
  - Decrypts payload after controller, in the service layer
  - Re-validates the decrypted object against the endpoint DTO
  - Keeps decrypted secrets isolated from request pipeline (reduces logging exposure risk)
  - Controllers pass raw request body to service methods

### Environment Variables
- Database connection (DB_HOST, DB_PORT, etc.)
- CORS settings (CORS_ENABLED, CORS_ORIGINS)
- Node environment (NODE_ENV)
- Signing key path (SIGNING_KEY_PATH)
- Inter-service request decryption (INTER_SERVICE_ENCRYPTION_ENABLED, INTER_SERVICE_SHARED_SECRET)
- JSON-LD context dirs (`JSONLD_CONTEXT_DIRS`; default cwd `contexts/` + `/contexts` if present)
- JSON-LD external context fetch (`JSONLD_FETCH_EXTERNAL_CONTEXTS`; default allowed)

## Signing Service Architecture

### JWT Signing (`jwt-signing.service.ts`)
- Uses `jose` library for JWT operations
- Supports Ed25519, ES256, and PS256 signatures
- Auto-sets issuer and issuance date
- **W3C JWT-VC** (`signCredential` / `signPresentation`, `POST /sign/vc|vp/jwt`): JWS protected header is `typ` (`vc+jwt` / `vp+jwt`) + `alg` + `kid` + `iss` (signing key controller: `kid` without fragment), per [VC-JOSE-COSE](https://www.w3.org/TR/vc-jose-cose/) / [key discovery](https://w3c.github.io/vc-jose-cose/#using-header-params-claims-key-discovery); JWT Claims Set has `iat` and optional VP `nonce`/`aud`/`exp` only (no `iss`); `preSignHook` runs before the payload snapshot; private `signJwtVerifiable(…, typ, validUntil?, preSignHook?, nonce?, aud?)` — both VC and VP may pass `validUntil` → `exp`
- **OpenID4VCI proof JWT** (`signProofOfPossession`, `POST /sign/pop/jwt`): Credential Request `proofs.jwt` (spec §8.2), Appendix F.1 `jwt` proof — JWT body is only `aud` (required), `iat` (required), optional `iss` / `nonce` / `exp`; not a VC; JOSE header `typ` `openid4vci-proof+jwt`, `alg`, `kid`; API requires `domain` → `aud`, optional `challenge` → `nonce`, optional `validUntil` → `exp`; `verifiable` optional and ignored for `jwt`
- **Data Integrity PoP** (`POST /sign/pop/data-integrity`): OpenID4VCI Appendix F.2 [`di_vp`](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-di_vp-proof-type) — `AppService` builds minimal VP shell, then `signPresentation` / `DataIntegritySigningService.signPresentation`; non-empty `domain`; optional `challenge`; request `verifiable` ignored
- **Proof-of-possession HTTP**: `POST /sign/pop/:type` — body `SignRequestDto` (same as `/sign/vp`); same `SignType` as `POST /sign/vp/:type` (`jwt` → OID4VCI proof JWT; `data-integrity` → same as `POST /sign/vp/data-integrity`; `sd-jwt` → 400)
- VC/VP compact JWS is built in private `signJwtVerifiable`. `signProofOfPossession` uses the same `loadSigningContext` / `compactSign` helpers with a different payload
- **Raw signing** (`POST /sign/raw`): `AppService.signRaw` loads the key pair and signs decoded base64 bytes; response is standard base64

### Data Integrity Signing (`data-integrity-signing.service.ts`)
- Uses Digital Bazaar libraries
- Cryptosuites: `eddsa-rdfc-2022`, `ecdsa-rdfc-2019`, `@eecc/rsa-rdfc-2025-cryptosuite`
- JSON-LD context processing via static `DocumentLoaderService.getDocumentLoader()`
- Suite selection is shared in private `createSuite`. Issuer assignment uses `applyCredentialIssuer`

### Key retrieval on the signing path

Signing uses `KeyService.getKeyPair` → `KeyStorageService.authorizeKeyAccess`. Export uses the already authorized software material. Delete authorizes once, then `removeStoredKey`. `retrieveKey` remains for import. There is no decrypted-key cache. Cost, in order:

- `SecretService.hash` — PBKDF2 of the identifier (default 100000 iterations) used as the lookup key
- one indexed `findOne` on `keys`
- Software: `SecretService.decrypt` of the public key and private key. HSM: decrypt public key and `authProof`

`SecretService` keeps those PBKDF2 outputs on the service instance (cap `PBKDF2_CACHE_MAX_KEYS`, default 1000). The cache key is a SHA-256 of the KDF inputs, not the secrets. A hit resets a 10 second TTL. When the cap is reached the oldest entry is dropped; the next use of that derivation calculates it again. The three derivations in one sign do not share an entry (different salts). JWT and Data Integrity share the cache because both use the singleton `SecretService`. A cold sign is still about 50 ms of PBKDF2; a warm sign pays the database read (~2 ms) plus signing. See `npm run test:perf`.

### Common Patterns
Both signing services expose `signCredential()` and `signPresentation()`. JWT also has `signProofOfPossession()`. Issuer/controller is derived from the key id fragment.

## Type System

### Key Type Definitions (`apps/app/src/types/`)
- `verifiable-credential.types.ts` - VC Data Model 2.0 types
- `keypair.types.ts` - Key pair and JWK types
- `verification-method.types.ts` - DID verification methods
- `request.types.ts` - API request/response types
- `key-types.enum.ts` - Supported key formats
- `sign-types.enum.ts` - Signature type enumeration
- Verification methods: `key-services/verification-method.ts`. Software suites: `software-keys/software-multikey.ts`

## Health Check System

### Health Module (`apps/app/src/health/`)
- Standard health check (`/health`)
- Kubernetes liveness probe (`/health/liveness`)  
- Kubernetes readiness probe (`/health/readiness`)
- Database connectivity checks

## Error Handling

### Global Exception Filter (`apps/app/src/filters/global-exception.filter.ts`)
- Structured error responses
- HTTP status code mapping
- 4xx keeps the HttpException message; 5xx returns `Internal server error` and logs the real error