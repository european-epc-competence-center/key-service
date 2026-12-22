# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Deduplicated signing, software multikey, and HSM adapter helpers. JWT compact signing, Data Integrity suite selection, Azure/Google backend flow, env flag parsing, SHA-256 digest checks, and base64url encoding now share one implementation. Empty `secrets` return HTTP 400. `SecretService` no longer reorders the caller secrets array. Invalid integer env values fall back instead of becoming `NaN`. Unused types, HSM methods, and vendor barrel files were removed

### Security
- Return a generic `Internal server error` for HTTP 5xx responses so driver messages, file paths, and stack traces stay in server logs
- Enable Helmet security headers, hide `X-Powered-By`, and cap JSON bodies at 256kb
- Require an explicit `CORS_ORIGINS` allowlist when `CORS_ENABLED=true`; reject wildcard origins
- Re-validate decrypted request payloads against the endpoint DTO so encrypted bodies cannot skip input checks
- Restrict JSON-LD context fetches to public HTTPS hosts, re-check redirect targets, and bound response size and time
- Listen on `PORT` (Helm and Docker already set this) instead of the unused lowercase `port` variable

### Fixed
- Duplicate key generation now returns HTTP 409 instead of an unhandled 500
- `publicIdentifier` uses the same character allowlist as `identifier`

### Changed
- Upgrade TypeScript from 5.9.3 to 6.0.3, the latest release that Nest CLI 11 and ts-jest can compile with. TypeScript 7.1.2 is npm `latest` but does not expose the compiler API those tools need. `tsconfig` now uses `moduleResolution: bundler`, explicit `rootDir` / `types`, and the migration compile step passes `--ignoreConfig --types node`
- Azure Managed HSM and Google Cloud HSM SDKs load only when an enabled backend constructs a real client. Software-only processes no longer import `@azure/identity`, `@azure/keyvault-keys`, or `@google-cloud/kms` at startup. Adapter modules stay registered so cached HSM attestation still works
- Software key custody is a Nest module (`apps/app/src/software-keys/`) that implements the shared `KeyBackend` interface with Azure Managed HSM and Google Cloud HSM. `KeyService` selects backends through `KeyBackendRegistry`. HTTP, storage, Helm, and attestation JSON are unchanged

### Added
- `JSONLD_FETCH_EXTERNAL_CONTEXTS` controls whether Data Integrity signing may fetch unknown JSON-LD `@context` URLs over HTTPS/IPFS. Default is allowed. Set `false` to resolve contexts from the filesystem cache only. Helm: `keyService.jsonLdFetchExternalContexts`
- Optional Google Cloud HSM backend (`apps/app/src/google-cloud-hsm/`) using Cloud KMS with `protectionLevel` `HSM` or `HSM_SINGLE_TENANT`. Configure with `GOOGLE_CLOUD_HSM_*` and `KEY_BACKEND=google-cloud-hsm`. Generate creates `EC_SIGN_P256_SHA256` or `RSA_SIGN_PSS_4096_SHA256` keys, signing uses `asymmetricSign` on a SHA-256 digest (ES256 DER signatures are converted to IEEE P1363), delete schedules version destruction, and `POST /attestation` returns Cloud HSM attestation evidence. Dependency: `@google-cloud/kms`. Helm: `keyService.googleCloudHsm` and `keyService.keyBackend`
- `KEY_BACKEND` selects the generate backend (`software`, `azure-managed-hsm`, `google-cloud-hsm`). Only one backend may be active; boot fails if Azure and Google are both enabled or if `KEY_BACKEND` does not match the enabled HSM. HSM generate stores a public key plus `authProof`, refuses `/export`, and signs through the HSM. Ed25519 stays software-only
- Software key attestation is opt-in via `SOFTWARE_KEY_ATTESTATION_ENABLED` (default off). When it is enabled, `POST /export` is refused and software attestation statements set `exportable: false`
- `POST /attestation` hands out key attestation for an authorized key (`identifier` + `secrets`, optional `refresh`). Azure Managed HSM keys return cached evidence or a live `KeyClient.getKeyAttestation` result. Software keys get the same evidence shape, signed by a P-256 key derived with HKDF from the mounted signing secret (`SIGNING_KEY_PATH`). The certificate is self-signed and versioned `EECC-SW-1`; it is not a Marvell or Microsoft HSM chain
- Optional Azure Key Vault Managed HSM Nest module (`apps/app/src/azure-managed-hsm/`), disabled by default. Configure with `AZURE_MANAGED_HSM_ENABLED`, `AZURE_MANAGED_HSM_URL` (`*.managedhsm.azure.net`), and `AZURE_MANAGED_HSM_KEY_PREFIX`. Helm: `keyService.azureManagedHsm`. Dependencies: `@azure/identity`, `@azure/keyvault-keys`. Service covers create (`EC-HSM` P-256 / `RSA-HSM` 4096), digest sign (`ES256`/`PS256`), soft-delete, and `getKeyAttestation`. Mappers and Nest DI override tokens keep the Azure client testable without a test-only service API. HSM generate/sign/export refusal wiring comes next
- Potential JOSE algorithm roadmap in `docs/jose-algorithm-roadmap.md`. Records how `draft-jones-jose-update-alg-recommendations-00` would deprecate this service's Ed25519 and ES256 issuance, and a staged move toward ML-DSA-87 (RFC 9964). Issued algorithms are unchanged

### Security
- Raise the Node engine to `>=24.22.3` and pin the image build stage to `node:24.22.3-alpine`. Node 24.15 bundles undici 7.24.4, which is inside GHSA-qrxm-fqhp-jwvm. Signing uses Node `fetch` for `@context` URLs that are not already on disk. CI uses the same Node version. The distroless runner tag is still floating; rebuild it with `--pull`
- Override `brace-expansion` 1.x to `>=1.1.22 <2` and 5.x to `>=5.0.13 <6` (GHSA-6jwq-xf8q-xcwh). The lockfile resolves 1.1.22 and 5.1.2. Parents still request 1.1.21 and 5.0.12. The production copy is only used for the static migration glob

### Changed
- Raise the app TypeScript target from `es2016` to `es2020` so BigInt literals in software attestation signing compile
- Bump NestJS 11.2 packages to 11.2.12, `jose` to 6.2.18, and `@types/node` to 24.19.4
- Stay on NestJS 11, TypeORM 0.3.31, and TypeScript 5.9.3

## [3.0.4] - 2026-11-11

### Security
- Refresh dependencies and drop overrides whose parent ranges already resolve to a patched release
  - `body-parser` 2.4.0 (GHSA-27r3-jxmh-p828, trailing bytes after a compressed body). Express `^2.2.1` already allows it
  - `qs` 6.17.1 (GHSA-6pq8-jhm2-2vcw)
  - `handlebars` 4.7.10 (GHSA-8r5x-fm3f-whwj, GHSA-p8wg-vrv2-v86f, GHSA-xw65-4hp5-5hc7), via `ts-jest` `^4.7.10`
  - `fast-uri` stays on 3.1.9. The old `>=3.1.4` override was floating Ajv's `^3` range onto vulnerable 4.x (GHSA-w74x-v6f9-j3xg and related)
  - `js-yaml` stays on 4.3.2 and 3.15.2. The old `>=4.3.0` override was selecting vulnerable 5.2.3 (GHSA-r3ph-w7gj-g6xm, fixed in 5.5.0, which these parents do not use)
  - `multer` 2.5.0 now comes from `@nestjs/platform-express` 11.2.9, so the override is gone
  - `proxy-addr` 2.0.8, `form-data` 4.0.6, and `brace-expansion` 1.1.21 / 5.0.12 resolve from parent ranges
- Keep overrides where the parent range cannot reach the fix
  - `undici@5` to `>=6.29.1 <7` (GHSA-2m5v-pch6-74hx, GHSA-qrxm-fqhp-jwvm, GHSA-9fm3-97px-rjf6, GHSA-4qv8-2p9j-2685, GHSA-xjj6-f33q-929c). `@digitalbazaar/http-client` 3.x still requests undici 5. Stay below 7 so Jest keeps working
  - `glob` 10 and 13 to `>=14.0.4 <15` (GHSA-3g3m-2fjr-6pw4). No patched 10.x or 13.x exists
  - `minimatch` 10 to `>=11.0.8 <12` (GHSA-g3hv-75wg-m249). `test-exclude` 7 requests minimatch 10. minimatch 3.1.5 is outside the affected range and is left alone
- `deepmerge` 4.3.1 (GHSA-gcqx-w48m-w2h4) has no patched release. It is only pulled by Jest and `@nestjs/cli` (`fork-ts-checker-webpack-plugin`). npm's suggested fix is a downgrade to Jest 25 / Nest CLI 7

### Fixed
- Jest compiles tests as ES2022. `jose` 6.2.17 puts `code` on its `Error` subclasses as a class field, and the app `tsconfig` target `es2016` emits that assignment before `super()`

### Changed
- Bump NestJS packages on the 11.2 line to 11.2.9, Jest to 30.5.2, `jose` to 6.2.17, `pg` to 8.23.1, `supertest` to 7.3.2, `ts-jest` to 29.4.15, `tsx` to 4.23.15, and `@types/node` to 24.19.2
- Stay on NestJS 11, TypeORM 0.3.31, and TypeScript 5.9.3. `@nestjs/cli` 12 depends on TypeScript 6


## [3.0.3] - 2026-10-27

### Security
- Mitigate `multer` CVE-2026-113872 / GHSA-q7qp-rjg7-q26m (an async `fileFilter` that is still pending when the request is aborted resumes a torn-down parser and crashes the process): bump override from `>=2.3.0` to `>=2.5.0`. This service does not configure `fileFilter` or accept uploads; the override removes the vulnerable release from the image. 2.4.0 was in the affected range 2.0.0–2.4.x.


## [3.0.2] - 2026-10-22

### Fixed

(CVE-2026-106069, CVE-2026-106072) tls: reject non-canonical IP addresses (Matteo Collina) – High
(CVE-2026-105482) dns: validate resolve inputs for null bytes (James M Snell) – High
(CVE-2026-105483) tls: fix ip normalization regression (James M Snell) – High
(CVE-2026-111497) deps: brotli: cherry-pick 0ed4268a4401abcb44720963 (Evgenii Kliuchnikov) – High
(CVE-2026-105481) http: ensure agent data guard works without I/O (James M Snell) – Medium
(CVE-2026-106074) crypto: reset random caches across snapshots (Filip Skokan) – Medium
(CVE-2026-106073) permission: check permission model in realpathSync (RafaelGSS) – Low

### Added
- Versioned container images are also tagged with the major version (`3` for `v3.0.0`) on GitHub Container Registry and Azure Container Registry


## [3.0.1] - 2026-10-12

### Security
- Mitigate `proxy-addr` CVE-2026-90711 / GHSA-jqcg-44mw-7w3h (IPv4-mapped IPv6 trust prefixes shorter than 96 bits match every IPv4 address, so `X-Forwarded-For` is trusted from any client): override to `>=2.0.8`. Express pulls `proxy-addr` transitively; 2.0.7 was in the affected range 1.1.0–2.0.7.
- Mitigate `brace-expansion` CVE-2026-102277 / GHSA-q2hr-2g5m-vwhr (quadratic rescans of `{a},b}`-shaped input block the event loop) and CVE-2026-102278 / GHSA-qhr7-859c-m2p7 (nested brace groups exhaust the stack): bump overrides from `1.1.18` / `5.0.9` to `1.1.21` / `5.0.12`. Prior pins remain inside both affected ranges.
- Mitigate `undici` CVE-2026-19534 / GHSA-rfgv-xxqx-mfg5 (an unrequested `Sec-WebSocket-Protocol` on a 101 response throws an uncaught `TypeError` and terminates the process): raise the 6.x override floor from `>=6.24.0` to `>=6.28.1` (resolves to 6.29.0). Stay below 7 because undici 8 breaks Jest. 6.28.0 was the last affected 6.x release.


## [3.0.0] - 2026-10-07

### Changed
- `POST /generate` and `POST /import` return `{ verificationMethod, signatureType, keyType }`. `signatureType` and `keyType` are the values stored with the key. The response body is no longer the verification method itself. Breaking; a major version will carry this change
- Key export JWE protected headers include `signatureType` and `keyType`, copied from the stored key so the file shows what it contains before the passphrase


## [2.9.0] - 2026-10-06

### Added
- `POST /export` and `POST /import` move a stored key between deployments. The caller unlocks the stored key with `secrets`, and a separate `passphrase` encrypts the export. The export is a compact JWE (`PBES2-HS512+A256KW` / `A256GCM`, 210000 PBKDF2-HMAC-SHA512 iterations) whose plaintext is a versioned JSON document (`application/eecc-key-export+json`) containing the multibase key material. Import stores that key under the caller's `secrets`, optionally under a new `identifier`.

### Changed
- Generate and import build the public verification method in one place, `toVerificationMethod`. Import reads the stored key back before building that response

### Fixed
- Key identifiers may include a `#` fragment, matching the ids this service stores after generation


## [2.8.0] - 2026-10-02

### Added
- `npm run test:perf` measures JWT and Data Integrity credential signing with a cached key and with the production path (PBKDF2 identifier hash, PostgreSQL read, and two PBKDF2 key decrypts per request)

### Changed
- `SecretService` caches PBKDF2 outputs on the service instance. Each hit resets a 10 second TTL. At 1000 entries the oldest derivation is dropped and calculated again on the next use (`PBKDF2_CACHE_MAX_KEYS`)


## [2.7.1] - 2026-09-14

### Security
- Mitigate `multer` CVE-2026-77078 / AIKIDO-2026-18568 (DoS via crafted multipart field names): bump override from `>=2.2.0` to `>=2.3.0` (resolves to 2.4.0). Prior pin still resolved to vulnerable 2.2.0.


## [2.7.0] - 2026-08-28

### Added
- Optional `SignRequestDto.publicIdentifier` for VC, VP, and proof-of-possession
signing. `identifier` still locates the stored key, while `publicIdentifier` is
published as the verification-method ID, enabling paired `did:web` / `did:webvh`
DID documents to use the same key material.


## [2.6.1] - 2026-08-05

- GS1 JSON-LD contexts under `contexts/gs1/` (license, declaration, product, EECC render-method, EECC epcis-credential) from company-wallet GS1 plugin URLs


## [2.6.0] - 2026-08-05

### Added
- Persistent filesystem JSON-LD context cache shipped with the image (`contexts/`); Data Integrity signing resolves bundled contexts without network fetch
- Deploy-time context injection via mount at `/contexts` or `JSONLD_CONTEXT_DIRS` (Helm `keyService.extraContexts`)
- `RequestBodyValidationPipe` so DTO validation works for endpoints that accept plain DTOs or `EncryptedPayloadDto` (TypeScript unions made Nest’s global `ValidationPipe` skip validation)

### Fixed
- Mark optional `challenge` / `domain` on `SignRequestDto` with `@IsOptional()` so valid requests without those fields are not rejected once body validation runs
- `signCredential` / `signPresentation` return 400 when `verifiable` is missing

### Removed
- Unused direct dependencies: `@digitalbazaar/ed25519-signature-2020`, `@digitalbazaar/ed25519-verification-key-2020`, `@noble/curves`, `uint8arrays`
- Unused imports and unused Nest constructor injection of `DocumentLoaderService` in `DataIntegritySigningService` (loader is used statically)

### Changed
- `app.e2e-spec` now asserts `GET /health` instead of obsolete Nest scaffold `GET /` “Hello World”
- Test setup imports `reflect-metadata` for decorator metadata under Jest

### Security
- Documented accidental npm peer `node` from `@eecc/rsa-multikey` (should be `engines`); fix upstream — do not leave the binary npm `node` package in production images if auto-installed


## [2.5.4] - 2026-08-04

### Security
- Mitigate `brace-expansion` CVE-2026-69152 (DoS via unbounded intermediate arrays, bypass of CVE-2026-14257): bump overrides to `1.1.18` (1.x) and `5.0.9` (non-1.x). Prior pins `1.1.16` / `5.0.8` remain affected.


## [2.5.3] - 2026-07-28

### Security
- Mitigate `brace-expansion` CVE-2026-14257 (OOM DoS): override non-1.x to `5.0.8` (1.x stays `1.1.16`). TypeORM’s `glob@10` pulled `minimatch@9` → `brace-expansion@2` (no 2.x patch for this CVE; 5.x is not API-compatible with minimatch 9), so also override `minimatch@9` → `10.2.5` (uses brace-expansion 5 natively). No app code depended on brace-expansion 2.x directly.


## [2.5.2] - 2026-07-23

### Changed
- Local testing docs and scripts: unit and E2E both require the test PostgreSQL (`npm run test:db:start`); added `test:with-db` / `test:e2e:with-db`; `npm test` runs unit then e2e; Jest `test-setup` aligns `DB_*` with the test database
- Bumped direct dependencies to latest compatible versions (NestJS 11.1.28, TypeORM 0.3.31, jose 6.2.4, pg 8.22.0, Jest tooling, and others); held majors that break peers (`typescript` 5.x, `@types/node` 24.x, `@noble/curves` 1.x, `uint8arrays` 3.x)

### Security
- npm dependency refresh and `overrides` for transitive CVEs: `brace-expansion` (1.1.16 / 2.1.2 / 5.0.7, CVE-2026-13149), `body-parser` (>=2.3.0, CVE-2026-12590), `js-yaml` (>=4.3.0, CVE-2026-59869), `fast-uri` (>=3.1.4, CVE-2026-16221)


## [2.5.1] - 2026-07-23

### Changed
- JWT-VC / JWT-VP signing: JOSE protected header now includes `typ` `vc+jwt` / `vp+jwt` per [VC-JOSE-COSE](https://www.w3.org/TR/vc-jose-cose/)


## [2.5.0] - 2026-07-03

### Added
- `POST /sign/raw` endpoint: signs arbitrary raw bytes (base64-encoded) with any stored key


## [2.4.3] - 2026-06-22

### Changed
- Signing error API messages: concise human-readable text in `SigningException` responses; full structured error details remain in server logs via `logSigningError`


## [2.4.2] - 2026-06-22

### Fixed
- Data Integrity signing (`signCredential`, `signPresentation`): surface jsonld/`@digitalbazaar` error details in `SigningException` messages instead of `undefined - [object Object]`
- JWT signing (`signCredential`, `signPresentation`, `signProofOfPossession`): wrap failures in `SigningException` via `formatSigningError` so jose `ERR_J*` errors expose `message`, `code`, `claim`, and `reason` instead of opaque objects

### Added
- PostgreSQL TLS/mTLS client configuration via `DB_SSL_MODE`, `DB_SSL_CA`, `DB_SSL_CERT`, and `DB_SSL_KEY` environment variables (opt-in: `DB_SSL=false` by default — existing plain-TCP installs unchanged)
- Helm `database.ssl` feature flags: `database.ssl.enabled`, `database.ssl.mode`, and `database.ssl.mtls.enabled` wire `DB_SSL*` env vars and optional cert volume mounts (all default off)
- Internal HTTPS server TLS/mTLS via `TLS_ENABLED`, `TLS_CERT`, `TLS_KEY`, `TLS_CA`, and `TLS_MTLS` (opt-in; default plain HTTP for existing installs)
- `scripts/generate-postgres-tls-certs.sh` and `npm run docker:certs` for local PKI generation
- Docker Compose PostgreSQL mTLS: TLS-enabled postgres service, client cert mounts for key-service, `pg_hba.conf` with `clientcert=verify-full`
- Unit tests for the database SSL config builder

### Security
- Removed committed `docker/signing-key` from the repository; local Docker Compose setups generate a random key via `npm run docker:signing-key` (gitignored)
- Removed hardcoded development fallback signing key from `SecretService`; service now fails startup when the signing key file is missing or shorter than 32 characters
- When `DB_SSL=true`, replaced insecure `rejectUnauthorized: false` default with validated TLS modes (`verify-full` default); production rejects `DB_SSL_REJECT_UNAUTHORIZED=false` and `DB_SSL_MODE=require` (remediates audit finding R7-001). TLS/mTLS remain opt-in — `DB_SSL=false` preserves legacy plain-TCP behavior
- Internal HTTPS mTLS enforces client certificates on API routes via application middleware; Kubernetes health probes remain on `/health*` without client certs

### Changed
- README Docker Compose docs: signing key section for local dev vs production secret mounting; fixed outdated `docker-compose` commands
- `npm run dev` and `npm run start` generate `docker/signing-key` locally and set `SIGNING_KEY_PATH` automatically
- E2E Jest config (`jest-e2e.json`) aligned with unit-test ESM preset so integration tests can load `@digitalbazaar/*` modules


## [2.4.1] - 2026-06-17

### Security
- Upgraded npm dependencies and added `overrides` for transitive vulnerabilities: `form-data` (>=4.0.6, CRLF injection), `multer` (>=2.2.0, DoS), `undici` (>=6.24.0, HTTP smuggling/decompression), `js-yaml` (>=4.2.0, DoS)
- Bumped direct dependencies to latest compatible versions (NestJS 11.1.27, Jest 30.4.2, supertest 7.2.2, and others)

### Removed
- Unused `sqlite3` dependency (application uses PostgreSQL only via TypeORM)


## [2.4.0] - 2026-05-21

### Added
- `SignRequestDto.validUntil`: optional ISO 8601 date-time defining proof expiry, with `@Matches` validation
  - JWT VP / PoP: converted to `exp` claim and replaces `validUntil` in the JWT payload
  - Data Integrity VP / PoP: overwrites `presentation.validUntil` before signing


## [2.3.6] - 2026-05-19

- upgrade container depdendencies


## [2.3.5] - 2026-05-13

- move image to debian 13


## [2.3.4] - 2026-05-13

### Security
- Docker production runner: `gcr.io/distroless/nodejs24-debian12:nonroot` again (minimal image); OpenSSL tracks the distroless base — rebuild with `docker build --pull` to pick up newer digests when Google refreshes Debian layers
- Helm `securityContext`: `runAsUser` / `runAsGroup` **65532** to match distroless `nonroot`
- Move `tsx` to devDependencies so production `node_modules` no longer ships `esbuild` (Go binary / stdlib CVE noise such as CVE-2026-27143, CVE-2025-68121); runtime remains `node dist/...` — `npm start` / `npm run dev` still use `tsx` where dev deps are installed


## [2.3.3] - 2026-04-29

- fix package-lock sync


## [2.3.2] - 2026-04-29

### Security
- Upgrade node 22 to 24
  - **high**: `tar` — arbitrary file creation/overwrite via hardlink path traversal, symlink poisoning via insufficient path sanitisation, hardlink/symlink drive-relative linkpath traversal, race condition via Unicode ligature collisions on macOS APFS (all fixed in `tar≥7.5.11`)
  - **high**: `cacache`, `make-fetch-happen`, `node-gyp` — resolved transitively via updated `tar`
- Remaining audit findings (accepted / not actionable):
  - **high**: `minimatch@3.1.5` — ReDoS via repeated wildcards and GLOBSTAR segments; dev/build-only (via `node-gyp`), not reachable at runtime
  - **high**: `undici` — `npm audit` flags range `≤6.23.0`; installed versions `6.25.0` and `5.29.0` are already above the fix threshold — false positive
  - **moderate**: `jsonld`, `@digitalbazaar/http-client` — flagged transitively via `undici`; false positive (see above)
  - **moderate**: `uuid` — missing buffer bounds check (transitive via `typeorm`); fix requires downgrading `typeorm` to `0.2.41` — breaking, not applied
  - **low**: `@tootallnate/once` — incorrect control flow scoping (transitive via `node-gyp`); dev/build-only


## [2.3.1] - 2026-04-02

### Changed
- `SignRequestDto.verifiable` is optional at the DTO layer; `POST /sign/vc` and `POST /sign/vp` still require a non-array object (enforced in `AppService`). `POST /sign/pop/jwt` can omit it; `POST /sign/pop/data-integrity` ignores it and always builds a minimal VP shell, then calls `signPresentation` (OpenID4VCI Appendix F.2 `di_vp`)
- **Breaking**: `POST /sign/pop/data-integrity` requires non-empty `domain` (Credential Issuer Identifier for proof `domain`, [OpenID4VCI F.2 `di_vp`](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-di_vp-proof-type)); `POST /sign/vp/data-integrity` unchanged (`domain` still optional there)
- **Breaking**: `POST /sign/pop/data-integrity` no longer uses request `verifiable` — use `POST /sign/vp/data-integrity` for a custom VP


## [2.3.0] - 2026-04-02

### Added
- `POST /sign/pop/:type` — proof-of-possession signing with `type` `jwt` (OpenID4VCI Appendix F.1 key proof JWT) or `data-integrity` (linked-data VP, same as `POST /sign/vp/data-integrity`); body uses `SignRequestDto` (same as `/sign/vp`)
- Signing entry points: `signCredential`, `signPresentation`, `signProofOfPossession` on `JwtSigningService` / `DataIntegritySigningService` / `AppService` (controller handlers match); JWT uses private `signJwt` for W3C VC/VP; OpenID4VCI proof JWT uses `signProofOfPossession` with a minimal F.1 JWT body (not a VC)
- Unit tests for OID4VCI (`jwt-signing.service.spec.ts`)

### Changed
- **Breaking**: W3C JWT VC/VP (`signCredential` / `signPresentation`, `POST /sign/vc|vp/jwt`): `iss` is in the JWS **protected header** (signing key controller: `kid` without fragment), per [VC-JOSE-COSE key discovery](https://w3c.github.io/vc-jose-cose/#using-header-params-claims-key-discovery); JWT Claims Set carries `iat` and optional VP `nonce`/`aud` only (no `iss`, avoiding overlap with VC `issuer`)
- **Breaking**: `PresentRequestDto` and `ProofOfPossessionRequestDto` removed — `SignRequestDto` carries optional `challenge` / `domain` for VP and PoP; `POST /sign/vc|vp|pop/*` share it; OpenID4VCI JWT PoP JOSE header remains only `typ` `openid4vci-proof+jwt`, `alg`, and `kid`
- **Breaking**: OpenID4VCI JWT proof (`signProofOfPossession`, `POST /sign/pop/jwt`) matches [Appendix F.1](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-jwt-proof-type): JWT payload is only `aud` / `iat` / optional `iss` / `nonce` — no VC merge; non-empty `domain` is required (`aud`); `verifiable` is ignored for `jwt`
- Documentation: `JwtSigningService.signProofOfPossession` documents Appendix F.1 layout; OID4VCI PoP signing stays inlined in `signProofOfPossession`
- `POST /sign/pop/:type` uses `SignType` (same URL param as `POST /sign/vp/:type`) instead of a separate `SignPopType` enum; `sd-jwt` is rejected with 400
- **Breaking**: OpenID4VCI proof JWTs use `POST /sign/pop/jwt` or `JwtSigningService.signProofOfPossession` (not W3C JWT VC/VP signing on `POST /sign/vc|vp/jwt`)
- JWT `signPresentation` / `signCredential`: `iss` in JWS protected header; OID4VCI proof JWT keeps optional `iss` in the JWT body via `signProofOfPossession` only (Appendix F.1)
- Unit tests (`jwt-signing.service.spec.ts`): VC/VP assert `iss` on decoded header, not payload; OID4VCI tests unchanged; ES256/PS256 VP header asserts no `iat` in the JWS protected header

### Fixed
- JWT signing: VC `preSignHook` (issuer derived from `kid`) runs before the payload snapshot so the JWT body includes the correct issuer DID

### Removed
- **Breaking**: `additionalHeaders` on `SignRequestDto` and on `JwtSigningService` / `DataIntegritySigningService` VC/VP signing — extra JWS protected-header fields are no longer accepted; use `POST /sign/pop/jwt` for OpenID4VCI proof JWT header `typ`


## [2.2.0] - 2026-03-27

### Added
- JWT signing: `signVC` / `signVP` accept optional `additionalHeaders`; `SignRequestDto` / `POST /sign/vc|vp/jwt` accept optional `additionalHeaders` for extra JWS header properties
- Unit test: `typ: openid4vci-proof+jwt` via `additionalHeaders` is present in the signed JWS protected header (`jwt-signing.service.spec.ts`)

### Changed
- JWT signing: issuance time `iat` is set only in the JWS protected header (no longer duplicated in the payload JSON)
- JWT signing: signing key controller identifier is included as `iss` in the JWS protected header (DID string before `#` in `kid`, same as VC `issuer`)
- `docs/SECURITY_REPORT.md`: removed emojis for professional PDF rendering, fixed pandoc formatting (blank lines before lists, heading hierarchy, YAML header with `lang: en` and fancyhdr)
- `docs/SECURITY_REPORT.md`: fixed table column width proportions for all dependency/license tables; removed inline-code backtick formatting from package name cells so LaTeX can wrap long names at hyphens; added `\small` for longtable environments via etoolbox
- `docs/SECURITY_REPORT.md`: fixed mermaid xychart bar chart colors — used correct nested `xyChart.plotColorPalette` variable instead of `primaryColor` (which only affects flowchart nodes); bars now render as professional blue on white background
- `docs/SECURITY_REPORT.md`: fixed code block overflow with `fvextra` package (`breaklines` on `Highlighting` verbatim environment); reduced `\tabcolsep` to 3pt for tighter tables
- `docs/SECURITY_REPORT.md`: removed redundant "Risk Level" column from License Distribution Analysis (derivable from Category) and redundant "Compliance" column from crypto package license table (all rows identical); reduces both from 5 to 4 data columns, preventing horizontal page overflow
- `docs/md_to_pdf.sh`: added `--columns=1000` flag so pandoc uses separator-dash proportions for column widths instead of clamping to terminal width


## [2.1.0] - 2026-01-29

- allow key deletion


## [2.0.1] - 2026-01-22

### Added
- Azure Container Registry support for tagged releases
  - Docker images for version tags are now pushed to both GitHub Container Registry and Azure Container Registry (`gs1euwstvcacr.azurecr.io`)
  - Automated push for version tags (e.g., `v1.7.0`) with semantic versioning tags
  - GitHub Actions workflow configured with Azure CR authentication

### Fixed
- SecretService test suite now correctly validates secure-by-default behavior
  - Service throws error when NODE_ENV is undefined or any non-development value and signing key file cannot be read
  - Added test coverage for test, staging, and undefined NODE_ENV scenarios
  - Fallback secret only used when explicitly in development mode
  - Ensures production deployments fail fast when misconfigured rather than using insecure defaults


## [2.0.0] - 2025-12-15

- move to multikey for all keytypes
- move to latest version of DataIntegrityProof


## [1.9.0] - 2025-12-08

- integrate PS256 data integrity signature


## [1.8.1] - 2025-11-13

- fix es256 data integrity signature in signature package


## [1.8.0] - 2025-11-13

- add ES256 signature package for data integrity proof with es256 JWK


## [1.7.0] - 2025-10-31

### Added
- **Automatic request payload decryption for request encryption**
  - Implemented PayloadEncryptionService using AES-256-GCM encryption
  - Service-layer decryption for enhanced security (decrypted data never exposed in request pipeline)
  - Automatically detects and decrypts requests with `encryptedData` field in AppService
  - Request encryption shared secret configuration via `REQUEST_ENCRYPTION_SHARED_SECRET` environment variable
  - Service decrypts incoming encrypted requests, returns plain JSON responses
  - Simple format: base64(iv:authTag:ciphertext) - compatible with all major platforms
  - Comprehensive unit tests for encryption service
  - Spring Boot, Node.js, and Python client examples
  - All existing endpoints (`/generate`, `/sign/vc/:type`, `/sign/vp/:type`) support both encrypted and plain requests

### Documentation
- Added `docs/payload-encryption-spring-boot.md` with full Spring Boot/Java integration guide
- Added `docs/REQUEST_ENCRYPTION_USAGE.md` with multi-language client examples
- Includes configuration, security best practices, and troubleshooting


## [1.6.1] - 2025-10-29

- auto create github release on tag


## [1.6.0] - 2025-10-29

- implement presentation signing endpoint


## [1.5.0] - 2025-10-27

### Security
- **Implemented comprehensive input validation** - Addresses "Insufficient Input Validation" security issue identified in SECURITY_REPORT.md
  - Added class-validator and class-transformer for DTO validation
  - Created validated DTOs (SignRequestDto, GenerateRequestDto) with security constraints
  - Enabled global ValidationPipe with security settings (whitelist, forbidNonWhitelisted)
  - Implemented length limits: identifiers (max 500 chars), secrets (max 1000 chars)
  - Added array size constraints: 1-10 secrets maximum
  - Pattern validation for identifiers (alphanumeric + `-_:.` only)
  - Enum validation for signatureType and keyType fields
  - Comprehensive validation test suite (validation.e2e-spec.ts)
  - make PBKDF2_ITERATIONS configurable through env
  - make ES256 generation NIST compliant

### Changed
- Updated main.ts to enable global input validation with security-focused configuration
- Updated app.controller.ts to use validated DTOs instead of plain interfaces
- Updated app.service.ts to use validated DTOs
- Exported DTOs from types/index.ts for easy import

### Fixed
- jest-e2e.json configuration path for test-setup.ts


## [1.4.1] - 2025-09-11

- fix app version read


## [1.4.0] - 2025-09-11

- fix release version

## [1.3.0] - 2025-09-11

- put complete keyId into vc jwt header

## [1.2.0] - 2025-09-09

## Fixed

- fix ES256 jose signatures

## [1.1.0] - 2025-08-25

- added PS256 key support

## [1.0.0] - 2025-08-07

### Added

- Automated release script with changelog detection
- Enhanced error handling for malformed requests
- Support for additional key algorithms
- added failed attempt cooldown cache

### Changed

- Improved logging format for better debugging
- Updated dependency versions for security patches

## [0.0.1] - 2024-01-01

### Added

- Initial key service implementation
- JWT signature support for Verifiable Credentials
- Data Integrity signature support for Verifiable Credentials
- Ed25519 key generation and management
- Public key retrieval endpoints
- Health check endpoints for Kubernetes
- Global exception handling with structured API responses
- TypeORM database integration
- Docker containerization support
- GitLab CI/CD pipeline configuration

### Security

- Secure key storage and management
- Environment-based configuration for sensitive data
