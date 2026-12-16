# Azure Managed HSM module

Dedicated NestJS module: `apps/app/src/azure-managed-hsm/`. Optional device-custody backend for EUBW / WSCD. Default **disabled**.

Branch guide: `docs/azure-managed-hsm-integration.md`. Product plan: `../company-wallet/docs/research/eubw/eubw-azure-hsm-plan.md`.

## Enable / configure

| Variable | Purpose |
|---|---|
| `AZURE_MANAGED_HSM_ENABLED` | `true`/`false`. If unset, enabled when URL is set |
| `AZURE_MANAGED_HSM_URL` | `https://{name}.managedhsm.azure.net` (not `*.vault.azure.net`) |
| `AZURE_MANAGED_HSM_KEY_PREFIX` | Optional Azure key-name prefix (`[A-Za-z0-9-]*`) |

Helm: `keyService.azureManagedHsm.{enabled,url,keyPrefix,workloadIdentity.*}` → deployment env.

Register: `AzureManagedHsmModule.forRoot()` in `app.module.ts`. Check `AzureManagedHsmService.isEnabled()` before use. Azure SDK clients are lazy (no credential until a call).

Auth: `DefaultAzureCredential` (AKS workload identity preferred; local `az login` or client secret env vars).

Test doubles via Nest tokens: `AZURE_MANAGED_HSM_CREDENTIAL`, `AZURE_MANAGED_HSM_KEY_CLIENT`, `AZURE_MANAGED_HSM_CRYPTO_FACTORY`.

## Layout

| File | Role |
|---|---|
| `azure-managed-hsm.module.ts` | `forRoot()` dynamic module |
| `azure-managed-hsm.config.ts` | env/options → config; URL + prefix validation |
| `azure-managed-hsm.service.ts` | create / sign-digest / delete / attestation |
| `azure-managed-hsm.mapper.ts` | JWK + attestation serialization (no SDK side effects) |
| `azure-managed-hsm.types.ts` / `.constants.ts` | types + DI tokens |

## Azure API map

**Packages:** `@azure/identity`, `@azure/keyvault-keys` (≥4.10 for `getKeyAttestation`; lockfile has 4.11).

| Need | SDK | Notes |
|---|---|---|
| Create ES256 | `createKey(name, KnownKeyTypes.ECHSM, { curve: P256, keyOps })` | Prefer `EC-HSM` / `RSA-HSM` |
| Create PS256 | `createKey(name, KnownKeyTypes.RSAHSM, { keySize: 4096, keyOps })` | |
| Public key | `getKey` / create response `key` JWK | Private never returned |
| Sign | `CryptographyClient.sign("ES256"\|"PS256", digest)` | **Sign-hash only** — app SHA-256s first; 32-byte digest |
| Delete | `beginDeleteKey` + poll | Soft-delete; purge = ops/retention |
| Attestation | `getKeyAttestation(name, { version? })` | blobs + cert PEM for Marvell/Microsoft chain |

**Not supported:** Ed25519/OKP; private key export; BWUA/SKA JWT minting (attestation is evidence only).

**RBAC (data plane):** Crypto User (sign) + Crypto Officer (create/delete).

## Attestation hand-out

`POST /attestation` — body `AttestationRequestDto` (`identifier`, `secrets`, optional `refresh`).

Both backends return `AzureManagedHsmAttestationEvidence` (`key` + `attributes.attestation` with `certificatePemFile`, `privateKeyAttestation`, `publicKeyAttestation`).

**Azure Managed HSM**

1. `authorizeKeyAccess` (decrypt `authProof`)
2. If cached `attestation` and not `refresh` → return cache (`refreshed: false`)
3. Else `AzureManagedHsmService.getKeyAttestation(azureKeyName, version)` → persist → return (`refreshed: true`)

Requires HSM module enabled for live fetch. Generate/custody wiring that creates HSM rows is still next.

**Software**

Same response shape. `SoftwareKeyAttestationService` derives a P-256 signing key with HKDF from the mounted signing secret only (`SecretService.deriveMountedSecret`, info `software-key-attestation-signing-key-v1`). Blobs are canonical JSON plus a 64-byte P-1363 signature. The nonce is RFC 6979, so the same secret and statement always yield the same certificate and blobs. `attributes.attestation.version` is `EECC-SW-1`. The certificate subject is `key-service software attestation` (self-signed). It does not chain to Marvell or Microsoft. Statements set `exportable: true` and `backend: software`. Code: `software-key-attestation.ts`, `software-attestation-certificate.ts`, `software-attestation-sign.ts`.

## Integration status

- Module + Helm env wiring: done
- `POST /attestation` hand-out: done
- `EncryptedKey` columns + migration for HSM metadata: started
- `KeyBackend` generate/sign + export refusal: next
