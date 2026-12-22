[![Test and Build](https://github.com/european-epc-competence-center/key-service/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/european-epc-competence-center/key-service/actions/workflows/ci-cd.yml)

# Key Service

A secure NestJS-based cryptographic signing service for W3C Verifiable Credentials (VC Data Model 2.0) and Verifiable Presentations. The service implements multiple signature formats with enterprise-grade key management and multi-layer encryption.

## Features

- **Multiple Signature Formats**: JWT-VC, Data Integrity proofs (Ed25519Signature2020), and SD-JWT
- **Cryptographic Algorithms**: Ed25519, ES256, PS256 support
- **Secure Key Management**: Automatic key pair generation with PostgreSQL storage
- **Multi-Layer Encryption**: Keys encrypted with service + key access secrets
- **W3C Standards Compliance**: Full VC Data Model 2.0 and DID Core support
- **Input Validation**: Comprehensive security-focused validation using class-validator
- **Failed Attempt Protection**: Rate limiting with cooldown mechanisms
- **Health Checks**: Kubernetes-ready liveness and readiness probes
- **RESTful API**: Clean HTTP endpoints with comprehensive error handling
- **TypeScript**: Fully typed with extensive type definitions
- **Testing**: Comprehensive unit and integration test coverage
- **Docker Support**: Production-ready containers with PostgreSQL integration

## Local Testing

```bash
# Install dependencies
npm install

# Run in development mode (generates docker/signing-key if missing)
npm run dev

# Run in production mode locally (same signing key setup)
npm start
```

Unit and E2E tests both need the **test PostgreSQL** (many `.spec.ts` suites use a real TypeORM connection, not only mocks). Start it before running tests, or use a `*:with-db` script that starts and stops it for you.

### Test database (required)

```bash
# Start PostgreSQL 17 on localhost:5433 (database: key_service_test)
npm run test:db:start

# Stop and remove the test database container
npm run test:db:stop
```

Compose file: `docker/docker-compose.test.yml`. Defaults match CI (`TEST_DB_HOST` / `TEST_DB_PORT` / etc.).

### Quick Test Commands

```bash
# Start DB once, then run suites as needed
npm run test:db:start
npm test                 # unit + e2e
npm run test:coverage    # unit + e2e with coverage

# Or one-shot (start DB → run → stop DB)
npm run test:with-db
npm run test:unit:with-db
npm run test:e2e:with-db
```

### Unit Tests

Located next to source as `*.spec.ts`. Several suites (e.g. key, JWT, Data Integrity, app service) talk to the test database via TypeORM.

```bash
npm run test:db:start          # if not already running
npm run test:unit
npm run test:unit:watch
npm run test:unit:coverage
# one-shot:
npm run test:unit:with-db
```

### End-to-End (E2E) Tests

Full NestJS HTTP stack (`apps/app/test/*.e2e-spec.ts`). Jest setup points `DB_*` at the same test PostgreSQL as unit tests.

```bash
npm run test:db:start          # if not already running
npm run test:e2e
npm run test:e2e:watch
npm run test:e2e:coverage
# one-shot:
npm run test:e2e:with-db
```

### Test Configuration

- **Unit Tests**: `apps/app/test/jest-unit.json`
- **E2E Tests**: `apps/app/test/jest-e2e.json`
- **Test Setup**: `apps/app/test/test-setup.ts` (signing key + DB env for Jest)
- **Test Database**: `docker/docker-compose.test.yml`

### Test Coverage

The test suite includes:

- ✅ Key generation and storage
- ✅ Multi-secret encryption/decryption
- ✅ JWT-VC signing
- ✅ Data Integrity signing
- ✅ Input validation (comprehensive security tests)
- ✅ Failed attempt protection
- ✅ Health check endpoints
- ✅ Error handling and edge cases

## Database Setup

This service uses PostgreSQL to store encrypted keys. You can run PostgreSQL alone or as part of the full Docker Compose stack (see [Docker](#docker)).

```bash
# PostgreSQL only (from project root)
docker compose -f docker/docker-compose.yml up -d postgres

# Wait for database to be ready
docker compose -f docker/docker-compose.yml logs -f postgres
```

When running the app with `npm run dev` against this database, set TLS env vars (certificates are created by `npm run docker:certs`):

```bash
npm run docker:certs
docker compose -f docker/docker-compose.yml up -d postgres
export DB_SSL=true DB_SSL_MODE=verify-full
export DB_SSL_CA=./docker/certs/postgres/ca.crt
export DB_SSL_CERT=./docker/certs/postgres/client.crt
export DB_SSL_KEY=./docker/certs/postgres/client.key
npm run dev
```

`npm run docker:up` generates certificates automatically and starts the full mTLS stack.

## Environment Variables

The service is configured using environment variables. Create a `.env` file in the project root:

### Required Variables

```env
# Database Configuration
DB_HOST=localhost              # PostgreSQL host
DB_PORT=5432                   # PostgreSQL port
DB_USERNAME=postgres           # Database username
DB_PASSWORD=postgres           # Database password
DB_NAME=key_service           # Database name
DB_SSL=false                  # Enable TLS: true (Docker Compose sets true with mTLS)
# When DB_SSL=true, also set:
# DB_SSL_MODE=verify-full     # verify-ca | verify-full | require | disable (default: verify-full)
# DB_SSL_CA=/path/to/ca.crt   # CA bundle for server verification (required for verify-* modes)
# DB_SSL_CERT=/path/to/client.crt   # Client cert (mTLS — required by Docker Compose postgres)
# DB_SSL_KEY=/path/to/client.key    # Client key (mTLS)

# Application Configuration
NODE_ENV=development          # Environment: development, production
PORT=3000                     # Application port (default: 3000)
SIGNING_KEY_PATH=/run/secrets/signing-key  # Path to signing key file
```

### Optional Variables

```env
# CORS Configuration
CORS_ENABLED=true             # Enable/disable CORS (default: false)
CORS_ORIGINS=https://example.com,https://app.example.com  # Required when CORS is enabled; wildcards are rejected
CORS_METHODS=GET,POST,PUT,DELETE  # Allowed methods (default: GET,HEAD,PUT,PATCH,POST,DELETE)
CORS_CREDENTIALS=false        # Allow credentials (default: false)
CORS_MAX_AGE=86400           # Preflight cache duration in seconds (default: 86400)

# Security Configuration
PBKDF2_ITERATIONS=100000     # PBKDF2 iterations for key derivation (default: 100000)

# JSON-LD context cache (Data Integrity signing)
# Colon-separated dirs with manifest.json + *.jsonld (see contexts/README.md).
# Image default: /app/contexts:/contexts — bundled contexts never need network fetch.
# JSONLD_CONTEXT_DIRS=/app/contexts:/contexts
# Fetch unknown @context URLs over HTTPS/IPFS (default: true). Set false for filesystem cache only.
# JSONLD_FETCH_EXTERNAL_CONTEXTS=true

# Key custody backend for POST /generate (default: software)
# KEY_BACKEND=software
# KEY_BACKEND=azure-managed-hsm
# KEY_BACKEND=google-cloud-hsm
# Only one backend may be active. An enabled HSM requires KEY_BACKEND to match.

# Software key attestation (lab). Default off. When true, POST /export is refused.
# SOFTWARE_KEY_ATTESTATION_ENABLED=true

# Google Cloud HSM (Cloud KMS). Enabled when project, location, and key ring are set.
# GOOGLE_CLOUD_HSM_ENABLED=true
# GOOGLE_CLOUD_HSM_PROJECT_ID=my-project-1
# GOOGLE_CLOUD_HSM_LOCATION=europe-west3
# GOOGLE_CLOUD_HSM_KEY_RING=key-service
# GOOGLE_CLOUD_HSM_KEY_PREFIX=ks-
# GOOGLE_CLOUD_HSM_PROTECTION_LEVEL=hsm
# GOOGLE_APPLICATION_CREDENTIALS=/path/to/adc.json
```

### JSON-LD context cache

Data Integrity signing resolves `@context` URLs via a filesystem cache shipped in the image (`contexts/`). Mount additional contexts at `/contexts` (or set `JSONLD_CONTEXT_DIRS`) so custom vocabularies do not require outbound fetches. Unknown URLs are fetched over public HTTPS/IPFS by default; set `JSONLD_FETCH_EXTERNAL_CONTEXTS=false` to require the filesystem cache only. See [`contexts/README.md`](contexts/README.md).

### Production Recommendations

- Set `NODE_ENV=production` in production environments
- Always configure `CORS_ORIGINS` with specific trusted domains in production
- Use strong database passwords
- Enable database TLS/mTLS for production (`DB_SSL=true`, `DB_SSL_MODE=verify-full`, CA + client cert paths — see `.cursor/plans/postgresql-mtls.md`)
- Do **not** use `DB_SSL_MODE=require` in production — it encrypts traffic but does not authenticate the server (see plan for details)
- Provide a cryptographically random signing key (minimum 32 characters) via `SIGNING_KEY_PATH` — never commit it to version control (see [Signing key](#signing-key-required-for-docker-compose))
- For Kubernetes deployments, use the Helm chart and mount secrets from Vault or equivalent — see `helm/README.md`

### Manual Database Setup

If you prefer to set up PostgreSQL manually:

1. Install PostgreSQL
2. Create a database named `key_service`
3. Create a user with appropriate permissions
4. Update the environment variables accordingly

The application will automatically create the required tables on startup when `NODE_ENV` is not set to `production`.

### Database Migrations

The service uses TypeORM migrations for database schema management:

```bash
# Generate a new migration from entity changes
npm run migration:generate -- migrations/MigrationName

# Create a blank migration file
npm run migration:create -- migrations/MigrationName

# Run pending migrations
npm run migration:run

# Revert the last migration
npm run migration:revert
```

Migrations are stored in the `migrations/` directory and are automatically run on application startup in development mode.

## Docker

The service includes production-ready Docker containers with PostgreSQL integration.

### Signing key (required for Docker Compose)

The service reads a **service signing key** from a file (default path: `/run/secrets/signing-key`, overridable via `SIGNING_KEY_PATH`). This key is combined with user-provided secrets to derive encryption keys for stored key material. The file is **not** stored in this repository.

Docker Compose mounts a host file into the container:

```yaml
# docker/docker-compose.yml
volumes:
  - ./signing-key:/run/secrets/signing-key:ro
```

Choose one of the following:

#### Local development / testing

Generate a random key locally (creates gitignored `docker/signing-key`):

```bash
npm run docker:signing-key
```

Or let the convenience script create it on first start:

```bash
npm run docker:up
```

If you change or regenerate the signing key, existing encrypted keys in the local database will no longer decrypt. Reset local data with:

```bash
docker compose -f docker/docker-compose.yml down -v
```

#### Production or staging (Docker Compose)

Create a production-grade secret outside the repository and mount it read-only:

```bash
openssl rand -base64 64 > /secure/path/signing-key
chmod 600 /secure/path/signing-key
```

Point the Compose volume at that file (edit `docker/docker-compose.yml` or use an override file):

```yaml
volumes:
  - /secure/path/signing-key:/run/secrets/signing-key:ro
```

Store and rotate this key using your organization's secret management process. For Kubernetes, prefer the Helm chart with Vault or Kubernetes secrets rather than a host file — see `helm/README.md`.

### Using Docker Compose (Recommended)

The easiest way to run the full stack locally:

```bash
# Start PostgreSQL + Key Service (generates a local signing key if missing)
npm run docker:up

# Or manually: create signing key first, then start
npm run docker:signing-key
docker compose -f docker/docker-compose.yml up -d

# View logs
docker compose -f docker/docker-compose.yml logs -f

# Stop all services
docker compose -f docker/docker-compose.yml down

# Stop and remove volumes (cleans database)
docker compose -f docker/docker-compose.yml down -v
```

The Docker Compose setup includes:

- PostgreSQL 17 database with persistent storage
- Key Service with health checks (`NODE_ENV=production`)
- Network isolation
- Read-only volume mount for the signing key (see [Signing key](#signing-key-required-for-docker-compose))

### Building Docker Image Manually

```bash
# Build production image (--pull recommended: refreshes distroless base, including OpenSSL)
docker build --pull -t key-service:latest -f docker/Dockerfile .

# Run with environment variables and signing key mounted
docker run -p 3000:3000 \
  -v /secure/path/signing-key:/run/secrets/signing-key:ro \
  -e NODE_ENV=production \
  -e DB_HOST=postgres \
  -e DB_NAME=key_service \
  -e DB_USERNAME=postgres \
  -e DB_PASSWORD=postgres \
  key-service:latest
```

For local testing, use `/path/to/docker/signing-key` after running `npm run docker:signing-key`.

### Docker Health Checks

The container includes health checks that verify:

- Application is running
- HTTP server is responding
- Health endpoint returns 200 OK

### Docker Configuration

- **Dockerfile**: `docker/Dockerfile` - Multi-stage production build
- **Compose**: `docker/docker-compose.yml` - Full stack with PostgreSQL
- **Test Compose**: `docker/docker-compose.test.yml` - Test database only

## API Endpoints

### Publishing a signature under a different DID

All supported structured signing flows—VC, VP, and proof of possession using
JWT or Data Integrity—accept an optional `publicIdentifier` through
`/sign/vc/:type`, `/sign/vp/:type`, and `/sign/pop/:type`. This supports
publishing the same public key in paired `did:web` and `did:webvh` DID
documents without storing the private key twice.

Relevant request fields (in addition to the endpoint's other required fields):

```json
{
  "identifier": "did:web:example.com#key-1",
  "publicIdentifier": "did:webvh:QmYwAPJzv5CZsnAzt8auVZRnGi2C9r4f9VZ5B5nTQw3q4p:example.com#key-1",
  "secrets": ["user-secret-key"]
}
```

- `identifier` keeps its usual meaning on every endpoint: it is what the key is
  stored under, and it is used to find and decrypt that key.
- `publicIdentifier` is only published in the signature — the Data Integrity
  `proof.verificationMethod` or the JWT `kid`, plus the controller derived from
  it (credential `issuer`, presentation `holder`, JWT `iss`). Omit it to publish
  `identifier`, preserving the previous behavior.

The public key published by the DID document for `publicIdentifier` must match
the stored key material; the service does not resolve the DID document while
signing, so it cannot verify that binding itself. `publicIdentifier` does not
apply to key generation, deletion, or raw-byte signing.

### Sign Verifiable Credential

Sign a W3C Verifiable Credential with the specified signature format.

```
POST /sign/vc/:type
```

**Parameters:**

- `type`: Signature type - `jwt`, `data-integrity`, or `sd-jwt`

**Request Body:**

```json
{
  "verifiable": {
    "@context": ["https://www.w3.org/2018/credentials/v1"],
    "type": ["VerifiableCredential"],
    "issuer": "did:example:123",
    "issuanceDate": "2023-01-01T00:00:00Z",
    "credentialSubject": {
      "id": "did:example:456",
      "name": "John Doe"
    }
  },
  "secrets": ["user-secret-key"],
  "identifier": "key-identifier"
}
```

**Response:**

Returns the signed credential in the format specified by the signature type.

### Sign Verifiable Presentation

Sign a W3C Verifiable Presentation with the specified signature format.

```
POST /sign/vp/:type
```

**Parameters:**

- `type`: Signature type - `jwt`, `data-integrity`, or `sd-jwt`

**Request Body:**

```json
{
  "verifiable": {
    "@context": ["https://www.w3.org/2018/credentials/v1"],
    "type": ["VerifiablePresentation"],
    "holder": "did:example:123",
    "verifiableCredential": [...]
  },
  "secrets": ["user-secret-key"],
  "identifier": "key-identifier",
  "challenge": "nonce-value",
  "domain": "example.com"
}
```

**Response:**

Returns the signed presentation in the format specified by the signature type.

### Proof of possession (OpenID4VCI JWT or linked-data VP)

Use this for credential-request key proofs (OpenID4VCI Appendix F.1 JWT) or a Data Integrity VP without going through `POST /sign/vp/jwt` with OID4VCI `typ`.

```
POST /sign/pop/:type
```

**Parameters:**

- `type`: Same values as `POST /sign/vp/:type` (`jwt`, `data-integrity`, `sd-jwt`). For POP, use `jwt` (OpenID4VCI Appendix F.1 proof JWT) or `data-integrity` (same as `POST /sign/vp/data-integrity`). `sd-jwt` returns 400.

**Request body:** `SignRequestDto` — `secrets`, `identifier`, optional **`publicIdentifier`**, optional **`verifiable`**, **`domain`** (required for both PoP types: Credential Issuer Identifier — OpenID4VCI F.1 JWT `aud`, F.2 `di_vp` proof `domain`), optional **`challenge`** (F.1 JWT `nonce` / F.2 proof `challenge` when the issuer uses `c_nonce`). For `POST /sign/vc` and `POST /sign/vp`, `verifiable` is required (validated in the service). For `POST /sign/pop/jwt`, `verifiable` is optional and ignored. For `POST /sign/pop/data-integrity`, the service always builds a minimal VP shell per F.2 and signs it via the same path as `POST /sign/vp/data-integrity`; request `verifiable` is ignored (use `POST /sign/vp/data-integrity` for a custom VP). JWT PoP uses JOSE `typ` `openid4vci-proof+jwt` and a minimal F.1 JWT body, not a VC.

### Generate Key Pair

Generate a new cryptographic key pair and store it encrypted in the database.

```
POST /generate
```

**Request Body:**

```json
{
  "secrets": ["user-secret-key"],
  "identifier": "key-identifier",
  "signatureType": "Ed25519",
  "keyType": "JWK"
}
```

**Parameters:**

- `secrets`: Array of 1-10 secrets for multi-layer encryption
- `identifier`: Unique identifier for the key (alphanumeric, `-_:.#` allowed)
- `signatureType`: Algorithm - `Ed25519`, `ES256`, or `PS256`
- `keyType`: Key format - `JWK` or `VerificationKey2020`

**Response:**

```json
{
  "verificationMethod": {
    "id": "did:web:example.com#z6Mk...",
    "type": "JsonWebKey",
    "controller": "did:web:example.com",
    "publicKeyJwk": {}
  },
  "signatureType": "Ed25519",
  "keyType": "JsonWebKey"
}
```

`signatureType` and `keyType` are the values stored with the key. The private key is not returned. `POST /import` uses this same shape.

### Export Key

Decrypt a stored key with its secrets and return it as a passphrase-encrypted compact JWE. The stored key is left in place. The passphrase is the only secret protecting the export, so another deployment can import it without this service's vault secret.

```
POST /export
```

**Request Body:**

```json
{
  "secrets": ["user-secret-key"],
  "identifier": "did:web:example.com#z6Mk...",
  "passphrase": "correct-horse-battery"
}
```

**Parameters:**

- `secrets`: The secrets that unlock the stored key (1-10)
- `identifier`: Stored key identifier
- `passphrase`: 12-1000 characters. Encrypts the export with PBES2-HS512+A256KW and A256GCM (210000 PBKDF2-HMAC-SHA512 iterations)

**Response:**

```json
{
  "exportedKey": "eyJ...compact-jwe..."
}
```

`exportedKey` is a [compact JWE](https://www.rfc-editor.org/rfc/rfc7516) (`alg` `PBES2-HS512+A256KW`, `enc` `A256GCM`, content type `application/eecc-key-export+json`). The protected header also carries `signatureType` and `keyType` from the stored key, so the file can be identified before the passphrase. The decrypted plaintext is JSON:

```json
{
  "version": 1,
  "id": "did:web:example.com#z6Mk...",
  "signatureType": "Ed25519",
  "keyType": "Multikey",
  "publicKey": "z6Mk...",
  "privateKey": "z..."
}
```

`publicKey` and `privateKey` are the multibase values stored for that key.

### Import Key

Decrypt an export with its passphrase and store the key under a new set of secrets.

```
POST /import
```

**Request Body:**

```json
{
  "secrets": ["new-user-secret"],
  "passphrase": "correct-horse-battery",
  "exportedKey": "eyJ...compact-jwe...",
  "identifier": "did:web:other.example#z6Mk..."
}
```

**Parameters:**

- `secrets`: Secrets that will encrypt the key in this deployment (1-10)
- `passphrase`: The passphrase used when the key was exported
- `exportedKey`: Compact JWE from `POST /export`
- `identifier`: Optional storage id. Omit it to keep the id embedded in the export. That is the usual case when migrating a DID from one wallet to another: the identifier stays the same and only the storage secrets change. Set it only when this deployment must look the same key up under a different id

**Response:**

```json
{
  "verificationMethod": {
    "id": "did:web:other.example#z6Mk...",
    "type": "Multikey",
    "controller": "did:web:other.example",
    "publicKeyMultibase": "z6Mk..."
  },
  "signatureType": "Ed25519",
  "keyType": "Multikey"
}
```

Same shape as `POST /generate`. `signatureType` and `keyType` are the values stored with the key. The private key is not returned.

### Health Check

The service provides comprehensive health check endpoints optimized for Kubernetes:

#### `/health`

General health check endpoint that includes database connectivity check.

#### `/health/liveness`

Liveness probe endpoint for Kubernetes. Returns 200 if the application is running.

#### `/health/readiness`

Readiness probe endpoint for Kubernetes. Returns 200 if the application is ready to serve traffic (includes database connectivity check).

**Response Format:**

```json
{
  "status": "ok",
  "info": {
    "database": {
      "status": "up"
    }
  },
  "error": {},
  "details": {
    "database": {
      "status": "up"
    }
  }
}
```

## Sample Requests

### Generate a Key Pair

First, generate a key pair that will be used for signing:

```bash
curl -X POST http://localhost:3000/generate \
  -H "Content-Type: application/json" \
  -d '{
    "secrets": ["my-secret-key"],
    "identifier": "my-signing-key",
    "signatureType": "Ed25519",
    "keyType": "JWK"
  }'
```

### Sign a Verifiable Credential (JWT)

```bash
curl -X POST http://localhost:3000/sign/vc/jwt \
  -H "Content-Type: application/json" \
  -d '{
    "verifiable": {
      "@context": ["https://www.w3.org/2018/credentials/v1"],
      "type": ["VerifiableCredential"],
      "issuer": "did:example:123",
      "issuanceDate": "2023-01-01T00:00:00Z",
      "credentialSubject": {
        "id": "did:example:456",
        "name": "John Doe"
      }
    },
    "secrets": ["my-secret-key"],
    "identifier": "my-signing-key"
  }'
```

### Sign a Verifiable Credential (Data Integrity)

```bash
curl -X POST http://localhost:3000/sign/vc/data-integrity \
  -H "Content-Type: application/json" \
  -d '{
    "verifiable": {
      "@context": ["https://www.w3.org/2018/credentials/v1"],
      "type": ["VerifiableCredential"],
      "issuer": "did:example:123",
      "issuanceDate": "2023-01-01T00:00:00Z",
      "credentialSubject": {
        "id": "did:example:456",
        "name": "John Doe"
      }
    },
    "secrets": ["my-secret-key"],
    "identifier": "my-signing-key"
  }'
```

### Sign a Verifiable Presentation

```bash
curl -X POST http://localhost:3000/sign/vp/jwt \
  -H "Content-Type: application/json" \
  -d '{
    "verifiable": {
      "@context": ["https://www.w3.org/2018/credentials/v1"],
      "type": ["VerifiablePresentation"],
      "holder": "did:example:123",
      "verifiableCredential": []
    },
    "secrets": ["my-secret-key"],
    "identifier": "my-signing-key",
    "challenge": "random-nonce-12345",
    "domain": "example.com"
  }'
```

## Sample Responses

### Signed JWT Credential

**GS1 GO Sample**

```
eyJraWQiOiJkaWQ6d2ViOmNicHZzdmlwLXZjLmdzMXVzLm9yZyNJeXIwZndUdmRsRVJrOEVCWFZ1SXM3NjgyeW45ZGpjQng2aEdtemNhb2FzIiwiYWxnIjoiRVMyNTYifQ.eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiLCJodHRwczovL3JlZi5nczEub3JnL2dzMS92Yy9saWNlbnNlLWNvbnRleHQiXSwiaWQiOiJodHRwczovL2NicHZzdmlwLXZjLWFwaS5nczF1cy5vcmcvY3JlZGVudGlhbHMvMDgxMDE1OTU1IiwidHlwZSI6WyJWZXJpZmlhYmxlQ3JlZGVudGlhbCIsIkdTMUNvbXBhbnlQcmVmaXhMaWNlbnNlQ3JlZGVudGlhbCJdLCJpc3N1ZXIiOnsiaWQiOiJkaWQ6d2ViOmNicHZzdmlwLXZjLmdzMXVzLm9yZyIsIm5hbWUiOiJHUzEgVVMifSwibmFtZSI6IkdTMSBDb21wYW55IFByZWZpeCBMaWNlbnNlIiwiZGVzY3JpcHRpb24iOiJUSElTIEdTMSBESUdJVEFMIExJQ0VOU0UgQ1JFREVOVElBTCBJUyBGT1IgVEVTVElORyBQVVJQT1NFUyBPTkxZLiBBIEdTMSBDb21wYW55IFByZWZpeCBMaWNlbnNlIGlzIGlzc3VlZCBieSBhIEdTMSBNZW1iZXIgT3JnYW5pemF0aW9uIG9yIEdTMSBHbG9iYWwgT2ZmaWNlIGFuZCBhbGxvY2F0ZWQgdG8gYSB1c2VyIGNvbXBhbnkgb3IgdG8gaXRzZWxmIGZvciB0aGUgcHVycG9zZSBvZiBnZW5lcmF0aW5nIHRpZXIgMSBHUzEgaWRlbnRpZmljYXRpb24ga2V5cy4iLCJ2YWxpZEZyb20iOiIyMDI0LTAxLTI1VDEyOjMwOjAwLjAwMFoiLCJjcmVkZW50aWFsU3ViamVjdCI6eyJpZCI6ImRpZDp3ZWI6aGVhbHRoeXRvdHMubmV0Iiwib3JnYW5pemF0aW9uIjp7ImdzMTpwYXJ0eUdMTiI6IjA4MTAxNTk1NTAwMDAiLCJnczE6b3JnYW5pemF0aW9uTmFtZSI6IkhlYWx0aHkgVG90cyJ9LCJleHRlbmRzQ3JlZGVudGlhbCI6Imh0dHBzOi8vaWQuZ3MxLm9yZy92Yy9saWNlbnNlL2dzMV9wcmVmaXgvMDgiLCJsaWNlbnNlVmFsdWUiOiIwODEwMTU5NTUiLCJhbHRlcm5hdGl2ZUxpY2Vuc2VWYWx1ZSI6IjgxMDE1OTU1In0sImNyZWRlbnRpYWxTY2hlbWEiOnsiaWQiOiJodHRwczovL2lkLmdzMS5vcmcvdmMvc2NoZW1hL3YxL2NvbXBhbnlwcmVmaXgiLCJ0eXBlIjoiSnNvblNjaGVtYSJ9LCJjcmVkZW50aWFsU3RhdHVzIjp7ImlkIjoiaHR0cHM6Ly9jYnB2c3ZpcC12Yy1hcGkuZ3MxdXMub3JnL3N0YXR1cy84MDFjNmNjNi00ZmM0LTRhYTMtYTM0Ny0zYjMxYTE3NWFjMTQjMTAwMTAiLCJ0eXBlIjoiQml0c3RyaW5nU3RhdHVzTGlzdEVudHJ5Iiwic3RhdHVzUHVycG9zZSI6InJldm9jYXRpb24iLCJzdGF0dXNMaXN0SW5kZXgiOiIxMDAxMCIsInN0YXR1c0xpc3RDcmVkZW50aWFsIjoiaHR0cHM6Ly9jYnB2c3ZpcC12Yy1hcGkuZ3MxdXMub3JnL3N0YXR1cy84MDFjNmNjNi00ZmM0LTRhYTMtYTM0Ny0zYjMxYTE3NWFjMTQvIn19.qP5k8uO9yuQdIWSl9ws5FlRFmUOzxgNgtWs8VFifVEjLWTUx1Hc1m4fIet7EF0njlelNy8G5SZarW7DDaWiJDA
```

### Signed Data Integrity Credential

```json
{
  "signedCredential": {
    "@context": ["https://www.w3.org/2018/credentials/v1"],
    "type": ["VerifiableCredential"],
    "issuer": "did:example:123",
    "issuanceDate": "2023-01-01T00:00:00Z",
    "credentialSubject": {
      "id": "did:example:456",
      "name": "John Doe"
    },
    "proof": {
      "type": "Ed25519Signature2020",
      "created": "2023-01-01T00:00:00Z",
      "verificationMethod": "did:example:123#key-1",
      "proofPurpose": "assertionMethod",
      "proofValue": "z58DAdFfa9SkqZMVPxAQpic7ndSayn1PzZs6ZjWp1CktyGesjuTSwRdoWhAfGFCF5bppETSTojQCrfFPP2oumHKtz"
    }
  }
}
```

## Security Features

### Input Validation

The service implements comprehensive input validation to prevent injection attacks and buffer overflows:

- **Global ValidationPipe**: Enabled with security-focused configuration
- **DTO Validation**: All API requests validated using class-validator decorators
- **Security Constraints**:
  - Identifier max length: 500 characters
  - Secret max length: 1000 characters
  - Array size limits: 1-10 secrets per request
  - Pattern matching: Identifiers only allow alphanumeric characters and `-_:.`
  - Enum validation for signature and key types

### Multi-Layer Encryption

Keys are encrypted using multiple secrets to ensure security even if one secret is compromised:

- **Service Secret**: Application-level encryption key
- **Key Access Secret**: Per-key encryption secret
- **User Secrets**: User-provided secrets (1-10 per key)

### Failed Attempt Protection

- Rate limiting on key access attempts
- Configurable cooldown mechanisms
- Protection against brute force attacks

### Zero-Knowledge Architecture

- Private keys never exposed in decrypted form
- Keys only decrypted in memory during signing operations
- Secure memory clearing after use

## Key Dependencies

### Core Framework

- **@nestjs/core** & **@nestjs/common**: NestJS framework
- **@nestjs/typeorm**: TypeORM integration for database operations
- **@nestjs/terminus**: Health check endpoints

### Cryptography & Verifiable Credentials

- **@digitalbazaar/vc**: W3C Verifiable Credentials implementation
- **@digitalbazaar/data-integrity** / **eddsa-rdfc-2022** / **ecdsa-rdfc-2019** / **@eecc/rsa-rdfc-2025-cryptosuite**: Data Integrity proofs
- **@digitalbazaar/ed25519-multikey** / **ecdsa-multikey** / **@eecc/rsa-multikey**: Key material
- **jose**: JWT operations (JWT-VC signing)
- **jsonld-signatures**: JSON-LD signature support

### Validation & Security

- **class-validator**: DTO validation decorators
- **class-transformer**: Request payload transformation
- **node-cache**: In-memory caching for failed attempts

### Database

- **typeorm**: TypeScript ORM
- **pg**: PostgreSQL client

## Project Structure

```
key-service/
├── apps/app/src/
│   ├── config/              # Configuration (CORS, database, rate limiting)
│   ├── filters/             # Global exception handling
│   ├── health/              # Health check endpoints
│   ├── key-services/        # Key management services
│   │   ├── key.service.ts   # Core key operations
│   │   ├── key-storage.service.ts
│   │   ├── secret.service.ts
│   │   └── failed-attempts-cache.service.ts
│   ├── signing-services/    # Credential signing services
│   │   ├── jwt-signing.service.ts
│   │   └── data-integrity-signing.service.ts
│   ├── types/               # TypeScript type definitions
│   ├── utils/               # Utility functions and logging
│   └── main.ts              # Application entry point
├── contexts/                # Bundled JSON-LD @context cache (inject extras at /contexts)
├── docker/                  # Docker configuration
├── migrations/              # Database migrations
├── docs/                    # Documentation
└── scripts/                 # Build and release scripts
```

## License

Copyright 2025 European EPC Competence Center GmbH (EECC). Corresponding Author: Christian Fries <christian.fries@eecc.de>

<a href="https://www.gnu.org/licenses/agpl-3.0.html">
<img alt="AGPLV3" style="border-width:0" src="https://www.gnu.org/graphics/agplv3-with-text-162x68.png" /><br />
</a>

All code published in this repository is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.
</a>

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied
warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

## Contributing

This is a security-critical component. Please open [issues](https://github.com/european-epc-competence-center/key-service/issues) to discuss any proposed changes. PRs are welcome but will be critically reviewed by the maintainers. Please first discuss changes before opening PRs.

## Further Documentation

- [Docker setup](docker/README.md) — image build, Compose, signing key
- [Helm chart](helm/README.md) — Kubernetes deployment and production secret management
- [Security and Key Management Concept](docs/security_and_key_management_concept.md)
- [JOSE algorithm roadmap](docs/jose-algorithm-roadmap.md) — potential move off Ed25519 and ES256; current algorithms unchanged
- [Changelog](CHANGELOG.md)
- [Security Report](SECURITY_REPORT.md)
