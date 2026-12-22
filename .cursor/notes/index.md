# Key Service Project Overview

## Project Summary

The Key Service is a NestJS-based API for signing verifiable credentials using multiple signature formats (JWT, Data Integrity, SD-JWT). It provides secure key management, credential signing, and public key retrieval capabilities.

**Current Version**: v3.0.4  
**License**: AGPL-3.0 (GNU Affero General Public License v3.0)  
**Author**: Christian Fries  
**Technology Stack**: NestJS, TypeScript, PostgreSQL, Docker  
**Node.js**: ≥24.22.3

## Project Structure

```
key-service/
├── apps/app/                    # Main NestJS application
│   ├── src/
│   │   ├── config/             # Configuration files (CORS, DB, failed attempts, JSON-LD fetch)
│   │   ├── configure-app.ts    # Helmet, body limit, CORS, validation, exception filter
│   │   ├── filters/            # Global exception handling
│   │   ├── health/             # Health check endpoints
│   │   ├── key-backends/       # Shared KeyBackend interface + registry
│   │   ├── software-keys/      # Always-on software custody module
│   │   ├── key-services/       # Core key management services
│   │   ├── pipes/              # Request body validation pipe
│   │   ├── signing-services/   # Credential signing services
│   │   ├── types/              # TypeScript type definitions
│   │   └── utils/              # Utilities (logging, DocumentLoader, JsonLdContextCache, format-signing-error)
│   └── test/                   # Test configuration and E2E tests
├── contexts/                   # Bundled JSON-LD @context cache (incl. `gs1/`; inject extras at /contexts)
├── docker/                     # Docker configuration
├── docs/                       # Security and architecture documentation (incl. `azure-managed-hsm-integration.md`)
│                               # Software: `apps/app/src/software-keys/`; Azure HSM: `apps/app/src/azure-managed-hsm/`; Google Cloud HSM: `apps/app/src/google-cloud-hsm/` (HSMs optional, disabled by default; vendor SDKs load only when an enabled backend constructs a client). Shared contract: `apps/app/src/key-backends/`
├── helm/                       # Kubernetes Helm chart
├── migrations/                 # Database migrations
├── scripts/                    # Build and release scripts
├── security_audit/             # Multi-agent security audit framework and outputs
└── security_crew/              # Security audit tooling (Python-based)
```

## Core Features

- **Multiple Signature Types**: JWT, Data Integrity, SD-JWT
- **Key Management**: Ed25519, ES256 (P-256), PS256. Potential migration: `docs/jose-algorithm-roadmap.md`
- **Encrypted Storage**: Keys encrypted using secret service
- **Request Encryption**: AES-256-GCM decryption of encrypted incoming requests in service layer (responses are plain JSON)
- **Verifiable Credentials**: W3C VC Data Model 2.0 compliant
- **Health Checks**: Kubernetes-ready health endpoints
- **Docker Support**: Production-ready containers

## Key Services Architecture

### Main Components

1. **KeyService** - Orchestrates generate/sign/delete/attest/export/import via `KeyBackendRegistry`
2. **KeyExportService** - Passphrase-encrypted compact JWE for key export (`PBES2-HS512+A256KW` + `A256GCM`)
3. **KeyStorageService** - Database operations for encrypted keys
4. **SecretService** - Encryption/decryption of key materials
5. **PayloadEncryptionService** - AES-256-GCM request decryption (clients send encrypted, service responds plain)
6. **SoftwareKeysModule** / **SoftwareKeyAttestationService** - software custody and `POST /attestation` (same evidence shape as Azure HSM; see azure-managed-hsm.md)
7. **JwtSigningService** - JWT-VC signing implementation
8. **DataIntegritySigningService** - Data Integrity proof signing
9. **FailedAttemptsCacheService** - Security rate limiting
10. **JsonLdContextCache** / **DocumentLoaderService** - Filesystem-backed JSON-LD contexts (+ optional public HTTPS fallback; `JSONLD_FETCH_EXTERNAL_CONTEXTS`, default allowed)

### Database

- **PostgreSQL** - Primary database for encrypted key storage
- **TypeORM** - Database ORM with entity management
- **Migration System** - Version-controlled schema management

## Security Architecture

Based on `docs/security_and_key_management_concept.md`, the system implements:

- **Multi-layer encryption** with service + user secrets
- **Zero-knowledge architecture** - private keys never exposed
- **Failed attempt protection** with cooldown mechanisms
- **Physical secret separation** across security domains
- **Multi-signature authorization** for shared keys

## Development & Testing

### Scripts

- `npm run dev` - Development with hot reload
- `npm run test:db:start` - Start test PostgreSQL (required for unit + e2e)
- `npm test` / `npm run test:with-db` - All tests (unit then e2e); `with-db` manages container lifecycle
- `npm run test:unit` / `test:unit:with-db` - Unit tests (DB required)
- `npm run test:e2e` / `test:e2e:with-db` - E2E tests (same test DB)
- `npm run build` - Production build

### Environment

- Node.js >=24.22.3
- PostgreSQL test DB required for tests (`docker/docker-compose.test.yml`)
- Docker support for containerized deployment

## API Endpoints

- `POST /sign/vc/:type` - Sign verifiable credentials (type: jwt, data-integrity, sd-jwt)
- `POST /sign/vp/:type` - Sign verifiable presentations (type: jwt, data-integrity, sd-jwt)
- `POST /sign/pop/:type` - Same `type` enum as `/sign/vp`; body `SignRequestDto` (same as `/sign/vp`)
- `POST /sign/raw` - Sign arbitrary bytes with a stored key. Body `RawSignRequestDto` (`identifier`, `secrets`, base64 `data`). Response `{ signature }` is standard base64. No VC/VP wrapping.
- `POST /generate` - Generate new key pairs (algorithms: Ed25519, ES256, PS256). Response is `{ verificationMethod, signatureType, keyType }`, same shape as `POST /import`
- `POST /export` - Export a stored key as a passphrase-encrypted compact JWE (`PBES2-HS512+A256KW` + `A256GCM`). Caller sends storage `secrets` plus a `passphrase`. Refused for HSM keys and when `SOFTWARE_KEY_ATTESTATION_ENABLED=true`
- `POST /import` - Import that JWE with the `passphrase` and store it under new `secrets` (optional new `identifier`). Response is `{ verificationMethod, signatureType, keyType }` from the stored row. The JWE protected header carries the same two type fields so the file can be identified before decrypt
- `POST /attestation` - Key attestation (`identifier` + `secrets`, optional `refresh`). HSM: row cache or live attestation. Software: only when `SOFTWARE_KEY_ATTESTATION_ENABLED=true`; same evidence shape, signed from the mounted signing secret (`EECC-SW-1`, not a Marvell chain)
- **Note**: All POST endpoints automatically support encrypted requests (decryption handled in AppService layer for enhanced security)
- `GET /health` - General health check
- `GET /health/liveness` - Kubernetes liveness probe
- `GET /health/readiness` - Kubernetes readiness probe

### Request Structure (v1.5.0)

All signing and generation requests use:
- `verifiable`: Optional in DTO; required for `/sign/vc` and `/sign/vp` at service layer; VC or VP object (not `"credential"`)
- `secrets`: Array of 1-10 secrets (not single "secret")
- `identifier`: Key identifier (alphanumeric + `-_:.#`)
- `SignRequestDto`: optional `verifiable`, `secrets`, `identifier`, optional `challenge`, `domain` — used for `/sign/vc`, `/sign/vp`, `/sign/pop` (`verifiable` required for vc/vp; PoP `jwt` / `data-integrity` ignore `verifiable`; di PoP builds minimal VP then `signPresentation`; F.1/F.2 require `domain`)

## Notes Files Reference

- [architecture.md](./architecture.md) - Detailed technical architecture
- [security.md](./security.md) - Security implementation, audit framework, dependency/supply-chain notes (overrides for `undici@5`, `glob@10`/`glob@13`, `minimatch@10`; Node 24.22.3 is the current 24 LTS security release)
- [azure-managed-hsm.md](./azure-managed-hsm.md) - Optional Azure Managed HSM Nest module: enable/env, API map (create/sign-hash/attestation), integration status, cheap testing, non-Azure WSCD options, Google/OVH API comparison
- [google-cloud-hsm.md](./google-cloud-hsm.md) - Optional Google Cloud HSM Nest module: Cloud KMS API map, env/Helm, Node sample comparison, spec notes (`primary` omitted on asymmetric keys, CRC32C, attestation)
- [data-integrity-signatures.md](./data-integrity-signatures.md) - Data Integrity proofs (`eddsa-rdfc-2022`, `ecdsa-rdfc-2019`, `@eecc/rsa-rdfc-2025-cryptosuite`)
- [input-validation-implementation.md](./input-validation-implementation.md) - Input validation security implementation (2025-10-07)
- [development.md](./development.md) - Development workflows and patterns
- [deployment.md](./deployment.md) - Helm, Docker and deployment configuration
- [testing.md](./testing.md) - Testing strategies and patterns (Postgres required; Azure HSM tests use mocks, not a live pool)

## Implementation Plans

- [postgresql-mtls.md](../plans/postgresql-mtls.md) - PostgreSQL mTLS rollout (Helm, Docker Compose, code, cert generation)
- [jose-algorithm-roadmap.md](../../docs/jose-algorithm-roadmap.md) - Potential roadmap only. Ed25519 and ES256 stay issued. Target is ML-DSA-87 (RFC 9964) if `draft-jones-jose-update-alg-recommendations-00` proceeds

## Quick Start Commands

```bash
# Install dependencies
npm install

# Start development server
npm run dev

# Start test database (required for unit + e2e)
npm run test:db:start

# Run all tests
npm test
# or: npm run test:with-db

# Build for production
npm run build
```

## Important Files to Reference

- `README.md` - Project documentation (API, local testing with test DB, deployment)
- `apps/app/src/app.module.ts` - Main application module
- `apps/app/src/key-backends/` - Shared `KeyBackend` interface and registry
- `apps/app/src/software-keys/` - Software custody module
- `apps/app/src/main.ts` - Application bootstrap
- `apps/app/src/configure-app.ts` - Helmet, body-size limit, CORS, validation, exception filter
- `apps/app/src/app.controller.ts` - API endpoints (VC/VP signing, key generation)
- `apps/app/src/types/request.dto.ts` - Request DTOs with validation decorators
- `apps/app/src/types/` - Core type definitions
- `package.json` - Dependencies and scripts
- `docs/security_and_key_management_concept.md` - Security architecture concept
- `docs/azure-managed-hsm-integration.md` - Branch guide: Azure Managed HSM `KeyBackend`, `signer()` hook, schema, PR split (EUBW device custody)
- `security_audit/security_review_prompt.md` - Comprehensive multi-agent security audit framework
- `SECURITY_REPORT.md` - External security analysis report; reformatted for pandoc PDF compilation (no emojis, correct heading hierarchy, list spacing, `lang: en`, fancyhdr)
- `CHANGELOG.md` - Version history and changes (current: v2.7.0)
- `docs/REQUEST_ENCRYPTION_QUICK_START.md` - **NEW** Quick configuration reference for request encryption
- `docs/payload-encryption-spring-boot.md` - **NEW** Spring Boot/Java client implementation guide
- `docs/REQUEST_ENCRYPTION_USAGE.md` - **NEW** Multi-language client examples (Java, Node.js, Python)
