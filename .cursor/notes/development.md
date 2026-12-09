# Development Guide

## Development Workflow

### Getting Started
```bash
npm install           # Install dependencies
npm run dev          # Start development server with hot reload
npm run test:db:start # Start test PostgreSQL database
```

### Code Organization

#### Service Pattern
- Services in `apps/app/src/` follow NestJS dependency injection
- Clear separation: KeyService → KeyStorageService → Database
- Each service has focused responsibility

#### Type-First Development
- All types defined in `apps/app/src/types/`
- Strong TypeScript typing throughout
- Enums for API parameters (`SignType`, `KeyType`)

#### Configuration Management
- Environment-based configuration in `apps/app/src/config/`
- No hardcoded values in business logic
- Centralized config files per concern

## Testing Strategy

### Prerequisite: test database
```bash
npm run test:db:start   # localhost:5433 / key_service_test
```
Unit and E2E both need this DB. One-shot: `npm run test:with-db` / `test:unit:with-db` / `test:e2e:with-db`.

### Unit Tests
- `npm run test:unit` (DB required — several suites use real TypeORM)
- Located alongside source (`.spec.ts`)

### Integration Tests (E2E)
- `npm run test:e2e` — same test DB (`DB_*` set in `test-setup.ts`)
- Full HTTP request/response cycle

See [testing.md](./testing.md) for commands and patterns.

## Build & Release

### Build Process
- TypeScript compilation with `nest build`
- Migration compilation included in build
- Production-ready bundle output

### Release Management
- Automated release script in `scripts/release.js`
- Semantic versioning (patch/minor/major)
- CHANGELOG.md automatically updated
- Version bumping integrated with git tags

### Version Commands
```bash
npm run release:patch  # Bug fixes
npm run release:minor  # New features
npm run release:major  # Breaking changes
```

## Code Style & Patterns

### NestJS Conventions
- Decorator-based architecture (`@Injectable`, `@Controller`)
- Module-based organization
- Dependency injection throughout

### Error Handling
- Custom exceptions in `apps/app/src/types/custom-exceptions.ts`
- Global exception filter for consistent API responses
- Proper HTTP status code mapping

### Async Patterns
- Promise-based service methods
- Proper error propagation
- Clean async/await usage

## Database Development

### Migration Workflow
```bash
npm run migration:generate  # Generate migration from entity changes
npm run migration:run      # Apply pending migrations (may need tsx CLI — see below)
npm run migration:revert   # Rollback last migration
```

If `npm run migration:run` fails with module resolution errors, use:
```bash
npx tsx ./node_modules/typeorm/cli.js migration:run -d migrations/data-source.ts
```

### Schema Conventions
- `keys` table columns use **snake_case** names (`key_type`, `signature_type`, `encrypted_private_key`, `encrypted_public_key`, `created_at`) for PostgreSQL compatibility across versions/settings
- String columns use `text` (not `varchar`)
- `EncryptedKey` entity maps camelCase TypeScript properties to snake_case DB columns via `@Column({ name: "..." })`
- Production runs migrations on startup (`migrationsRun`); dev/tests use `synchronize`

### Entity Management
- TypeORM entities in `apps/app/src/key-services/entities/`
- Database configuration in `apps/app/src/config/database.config.ts`
- Migration files in `migrations/` directory

## Dependencies & Security

- Direct versions in `package.json`; transitive CVEs via `overrides` (see `package.json`): `form-data`, `multer` (>=2.5.0, CVE-2026-113872 / GHSA-q7qp-rjg7-q26m async `fileFilter` teardown crash; also covers CVE-2026-77078), `undici` (>=6.28.1 <7, CVE-2026-19534 / GHSA-rfgv-xxqx-mfg5 — unrequested WebSocket subprotocol crashes the process; stay below 7 because v8 breaks Jest), `js-yaml` (>=4.3.0), `brace-expansion` / `minimatch` (see below), `body-parser` (>=2.3.0), `fast-uri` (>=3.1.4), `proxy-addr` (>=2.0.8, CVE-2026-90711 / GHSA-jqcg-44mw-7w3h — undersized IPv4-mapped IPv6 trust prefixes trust every IPv4 address)
- **`brace-expansion` majors**: not chosen by this app — pulled by different `minimatch` lines (`minimatch@3` → brace 1.x; formerly `minimatch@9` via TypeORM `glob@10` → brace 2.x; `minimatch@10` → brace 5.x). Forcing 5.x into minimatch 9 breaks (`default is not a function`). Overrides: `brace-expansion@1` → `1.1.21`, else → `5.0.12` (CVE-2026-14257, CVE-2026-69152, CVE-2026-102278 nested-brace stack exhaustion, CVE-2026-102277 quadratic `{a},b}` rescans), and `minimatch@9` → `10.2.5` so production TypeORM glob uses brace 5 correctly. Nothing in app code imports brace-expansion directly.
- Hold majors that break peers: `typescript` 5.x (ts-jest), `@types/node` 24.x; ignore npm `typeorm@1.x` (unrelated/yanked line — stay on `0.3.x`)
- `@eecc/rsa-multikey` should use `engines.node`, not `peerDependencies.node` (avoids installing the npm binary `node` package)
- `npm audit fix` for non-breaking fixes; avoid `npm audit fix --force` (downgrades NestJS/Jest)
- Node engine: `>=24.22.3` (CI and the Docker build stage use 24.22.3)

## Environment Setup

### Required Environment Variables
- Database connection (DB_HOST, DB_PORT, DB_USERNAME, DB_PASSWORD, DB_NAME)
- Application config (NODE_ENV, SIGNING_KEY_PATH)
- CORS settings (optional, with defaults)
- Docker Compose: run `npm run docker:signing-key` before first `docker compose up` (creates gitignored `docker/signing-key`)
- Local `npm run dev` / `npm run start`: same script auto-generates `docker/signing-key` and sets `SIGNING_KEY_PATH`

### Development vs Production
- Development: Hot reload, detailed logging, permissive CORS
- Production: Optimized build, restricted CORS, minimal logging