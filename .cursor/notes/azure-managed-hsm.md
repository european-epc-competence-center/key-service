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

Register: `AzureManagedHsmModule.forRoot()` from `KeyBackendsModule` (always registered so cached attestation still works). Check `AzureManagedHsmService.isEnabled()` before use. `@azure/identity` and `@azure/keyvault-keys` load only through `azure-managed-hsm.sdk.ts` when an enabled call must construct a real credential or client. Type-only SDK imports stay in mapper/constants/service. Test doubles skip the load.

Auth: `DefaultAzureCredential` (AKS workload identity preferred; local `az login` or client secret env vars).

Test doubles via Nest tokens: `AZURE_MANAGED_HSM_CREDENTIAL`, `AZURE_MANAGED_HSM_KEY_CLIENT`, `AZURE_MANAGED_HSM_CRYPTO_FACTORY`.

## Layout

| File | Role |
|---|---|
| `azure-managed-hsm.module.ts` | `forRoot()` dynamic module |
| `azure-managed-hsm.config.ts` | env/options → config; URL + prefix validation |
| `azure-managed-hsm.service.ts` | create / sign-digest / delete / attestation |
| `azure-managed-hsm.sdk.ts` | on-demand `import()` of Azure identity and Key Vault keys |
| `azure-managed-hsm.backend.ts` | `KeyBackend` adapter over the Azure service; extends shared `HsmKeyBackend` |
| `azure-managed-hsm.mapper.ts` | JWK + attestation serialization (no SDK side effects) |
| `azure-managed-hsm.types.ts` / `.constants.ts` | types + DI tokens; HSM key-type string constants |

Shared contract: `apps/app/src/key-backends/`. Software custody: `apps/app/src/software-keys/`.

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

All backends return `KeyAttestationEvidence` (`key` + `attributes.attestation` with `certificatePemFile`, `privateKeyAttestation`, `publicKeyAttestation`). `AzureManagedHsmAttestationEvidence` is an alias of that type.

**Azure Managed HSM**

1. `authorizeKeyAccess` (decrypt `authProof`)
2. If cached `attestation` and not `refresh` → return cache (`refreshed: false`)
3. Else `AzureManagedHsmService.getKeyAttestation(azureKeyName, version)` → persist → return (`refreshed: true`)

Requires HSM module enabled for live fetch. Generate/custody wiring that creates HSM rows is still next.

**Software**

Same response shape. `SoftwareKeyAttestationService` derives a P-256 signing key with HKDF from the mounted signing secret only (`SecretService.deriveMountedSecret`, info `software-key-attestation-signing-key-v1`). Blobs are canonical JSON plus a 64-byte P-1363 signature. The nonce is RFC 6979, so the same secret and statement always yield the same certificate and blobs. `attributes.attestation.version` is `EECC-SW-1`. The certificate subject is `key-service software attestation` (self-signed). It does not chain to Marvell or Microsoft. Statements set `exportable: false` and `backend: software`. Software attestation is opt-in (`SOFTWARE_KEY_ATTESTATION_ENABLED`); when it is on, `/export` is refused. Code: `apps/app/src/software-keys/software-key-attestation.ts`, `software-attestation-certificate.ts`, `software-attestation-sign.ts`.

## Integration status

- Module + Helm env wiring: done
- `POST /attestation` hand-out: done
- `EncryptedKey` columns + migration for HSM metadata: done
- `KEY_BACKEND` generate/sign/delete + export refusal: done (Azure and Google)
- Shared `KeyBackend` + software module: done (`apps/app/src/key-backends/`, `apps/app/src/software-keys/`)
- Only one backend may be active; software attestation is opt-in and disables `/export`
- Google Cloud HSM backend: see [google-cloud-hsm.md](./google-cloud-hsm.md)

## Testing without a Managed HSM pool

Managed HSM Standard B1 is ~$3.20/hour (~$2.3k/month). Soft-delete cannot be turned off; a deleted pool still bills until **purged**. Do not enable purge protection on a test pool. Set retention to 7 days. Azure Cloud HSM is more expensive and uses a different API.

`getKeyAttestation` (Marvell + Microsoft chain) exists only on real Managed HSM. Emulators and Key Vault Premium cannot produce that evidence.

EUBW / WE BUILD CS-05 key attestation is a **wallet-provider SKA JWT** (`attested_keys`, `key_storage` `iso_18045_high`, HSM `certification` URL, `key_storage_status`), signed with a CIR 2024/2980 listed cert. Azure HSM attestation is only evidence the provider checks before minting that SKA. Local emulators (Floci AZ, Lowkey Vault, Locally) are software key stores: no WSCD, no Marvell chain, no SKA. Lab-only, same class as SoftHSM.

| Goal | Option | Cost | Fits current code? |
|---|---|---|---|
| Unit / CI | Nest DI mocks (`AZURE_MANAGED_HSM_KEY_CLIENT`, `CRYPTO_FACTORY`) | $0 | Yes |
| SDK create/sign/delete | Local emulator (Floci AZ, Lowkey Vault, Locally) | $0 | No: URL must be `https://*.managedhsm.azure.net`; SDK needs HTTPS + challenge override or DNS pin |
| Live Azure create/sign | Key Vault **Premium** `EC-HSM` / `RSA-HSM` | ~$5 per used ECC/RSA-4096 key / month | No: URL is `*.vault.azure.net`; no attestation |
| Live Azure create/sign (cheapest) | Key Vault **Standard** software `EC` / `RSA` | cents | No: URL + key types (`EC` not `EC-HSM`) |
| Real attestation | Short-lived Managed HSM, capture fixtures, purge | ~$3.20/hour | Yes |

Recommended split: mocks for CI; emulator or Premium vault for SDK/auth/sign; one short real HSM smoke test only when attestation must be proven. Software `POST /attestation` (`EECC-SW-1`) covers the HTTP evidence shape without Azure.

## Non-Azure WSCD options

EUBW is not adopted; no vendor is certified as an EUBW wallet. Annex still needs WSCA+WSCD. EUDI CIR 2024/2981 (applied where appropriate) wants WSCD at LoA High / AVA_VAN.5; remote-HSM PPs point at EN 419 221-5. An HSM is only the device; the provider still mints the SKA.

| Option | Custody | Attestation | EU-relevant cert | Notes |
|---|---|---|---|---|
| Thales Luna 7 / Luna Cloud HSM | PKCS#11 | PKC (CMS) | CC EAL4+ EN 419 221-5, QSCD | Best on-prem; Ed25519 possible |
| Entrust nShield 5s | PKCS#11 | yes | CC EAL4+ EN 419 221-5, QSCD | On-prem |
| Utimaco CryptoServer | PKCS#11 | no (PKI Consortium) | CC EAL4+ EN 419 221-5, QSCD | On-prem; weaker remote proof |
| Google Cloud HSM | Cloud KMS API | yes (Marvell) | FIPS 140-3 L3; no public EN 419 221-5 for the service | Closest cloud analogue to Azure |
| AWS CloudHSM | PKCS#11 | no usable remote KA | FIPS 140-3 L3 (Marvell LS2) | Awkward for SKA evidence |
| OVHcloud Cloud HSM | PKCS#11 | vendor-dependent | Luna FIPS L3; EU operator | Beta; sovereignty play |
| Azure Key Vault Premium / AWS KMS | limited HSM | no | FIPS | Not full WSCD |
| SoftHSM / Vault Transit | software | no | none | Lab only |

Azure Managed HSM: Marvell LS2 is CC/eIDAS QSCD certified; Microsoft also claims A-SIT QSCD for the service. That is QSCD/trust-service evidence, not an EUBW wallet certificate.

## API compatibility (Google / OVH)

None of these APIs match Azure Key Vault (`KeyClient` / `CryptographyClient`, `*.managedhsm.azure.net`).

| Need | Azure Managed HSM | Google Cloud HSM | OVHcloud KMS | OVHcloud Cloud HSM |
|---|---|---|---|---|
| Protocol | REST Key Vault | Cloud KMS REST/gRPC (`@google-cloud/kms`) | Regional REST `https://{region}.okms.ovh.net` | PKCS#11 v2.40 native `.so` |
| Create ES256 | `EC-HSM` P-256 | `EC_SIGN_P256_SHA256` + `protectionLevel: HSM` | `type: EC`, `curve: P-256`, `protectionLevel: HSM` | `C_GenerateKeyPair` P-256 |
| Sign | digest, ES256 → P1363 | `asymmetricSign` digest; ECDSA is **DER** | `POST .../sign` `alg: ES256`, `isdigest` | `CKM_ECDSA` / `CKM_ECDSA_SHA256` |
| Public key | JWK in `getKey` | PEM via `getPublicKey` | JWK/PEM via `GET .../servicekey/{id}?format=jwk` | `C_GetAttributeValue` |
| Delete | soft-delete poller | schedule destroy (default 30d) | deactivate then `DELETE` | `C_DestroyObject` |
| Attestation | `getKeyAttestation` Azure JSON | `CryptoKeyVersion.attestation` gzip Marvell + Google/Cavium PEMs | none documented | none documented |
| Auth | Entra / `DefaultAzureCredential` | Google ADC / workload identity | PAT or service-account Bearer | IAM token as PKCS#11 PIN |

Google is the closest cloud analogue (HSM + attestation) but needs a new adapter and format mapping. OVH KMS REST is easier for create/sign/delete, weaker for attestation. OVH Cloud HSM is a different integration class (native lib, Linux, token refresh, beta).
