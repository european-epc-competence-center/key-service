# Google Cloud HSM module

Dedicated NestJS module: `apps/app/src/google-cloud-hsm/`. Optional device-custody backend. Default **disabled**. `GoogleCloudHsmBackend` extends shared `HsmKeyBackend` and implements the `KeyBackend` contract (`apps/app/src/key-backends/`).

API: Cloud KMS (`@google-cloud/kms`), not Azure Key Vault. Docs: create key, algorithms, asymmetricSign, getPublicKey, attestation, destroy.

## Enable / configure

| Variable | Purpose |
|---|---|
| `KEY_BACKEND` | `software` (default) \| `azure-managed-hsm` \| `google-cloud-hsm`. Only one backend; HSM enable flags must match |
| `SOFTWARE_KEY_ATTESTATION_ENABLED` | Software-only. Default false. When true, `/export` is refused |
| `GOOGLE_CLOUD_HSM_ENABLED` | `true`/`false`. If unset, enabled when project + location + key ring are set |
| `GOOGLE_CLOUD_HSM_PROJECT_ID` | Cloud project |
| `GOOGLE_CLOUD_HSM_LOCATION` | KMS location, e.g. `europe-west3` |
| `GOOGLE_CLOUD_HSM_KEY_RING` | Existing key ring (service does not create rings) |
| `GOOGLE_CLOUD_HSM_KEY_PREFIX` | Optional cryptoKeyId prefix (`[A-Za-z0-9_-]*`) |
| `GOOGLE_CLOUD_HSM_PROTECTION_LEVEL` | `hsm` (default) or `hsm-single-tenant` |
| `GOOGLE_CLOUD_HSM_SINGLE_TENANT_INSTANCE` | Required for single-tenant |
| ADC | `GOOGLE_APPLICATION_CREDENTIALS` or GKE workload identity |

Helm: `keyService.keyBackend`, `keyService.googleCloudHsm.*`.

Register: `GoogleCloudHsmModule.forRoot()` from `KeyBackendsModule` (always registered so cached attestation still works). `@google-cloud/kms` loads only through `google-cloud-hsm.sdk.ts` when an enabled call must construct a real client. Test doubles skip the load.

Test double: Nest token `GOOGLE_CLOUD_HSM_KMS_CLIENT`.

## API map

| Need | Cloud KMS | Notes |
|---|---|---|
| Create ES256 | `createCryptoKey` `ASYMMETRIC_SIGN` + `EC_SIGN_P256_SHA256` + `protectionLevel: HSM` | Poll version until `ENABLED` |
| Create PS256 | `RSA_SIGN_PSS_4096_SHA256` | |
| Public key | `getPublicKey` → PEM → JWK | CRC32C checked when present |
| Sign | `asymmetricSign` with `digest.sha256` | ES256 response is **DER** → convert to P1363 |
| Delete | `destroyCryptoKeyVersion` | Schedules destruction (default 30d restore window) |
| Attestation | `getCryptoKeyVersion.attestation` | gzip Marvell blob + Cavium/Google PEM chains; mapped into the shared evidence shape |

**Not supported:** Ed25519 on HSM (`EC_SIGN_ED25519` is software-only); software `protectionLevel`; private key export.

Official refs: [algorithms](https://cloud.google.com/kms/docs/algorithms), [create CryptoKey](https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys/create), [asymmetricSign](https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign), [getPublicKey](https://cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/getPublicKey), [attestations](https://cloud.google.com/kms/docs/attest-key), [integrity CRC32C](https://cloud.google.com/kms/docs/data-integrity-guidelines). SDK: `@google-cloud/kms` 6.5.1 (`enums: String`).

Node samples: [google-cloud-kms/samples](https://github.com/googleapis/google-cloud-node/tree/main/packages/google-cloud-kms/samples) are GAPIC stubs (`generated/v1/*.js`). Working snippets live in [nodejs-docs-samples/kms](https://github.com/GoogleCloudPlatform/nodejs-docs-samples/tree/main/kms): `createKeyAsymmetricSign.js`, `createKeyHsm.js`, `signAsymmetric.js`, `getPublicKey.js`, `getKeyVersionAttestation.js`, `destroyKeyVersion.js`, `verifyAsymmetricEc.js`, `verifyAsymmetricRsa.js`.

## Storage

`EncryptedKey.googleKeyId` (version resource name) + `googleKeyName` (cryptoKeyId). `authProof` same as Azure. `encryptedPrivateKey` null.

## Spec notes that affect this adapter

- `CryptoKey.primary` is only populated for `ENCRYPT_DECRYPT`. Asymmetric keys omit it. Create falls back to `cryptoKeyVersions/1`. `resolveVersionName` still reads `primary` when no version is passed. Production delete/attest pass the stored version from `googleKeyId`.
- Asymmetric versions start `PENDING_GENERATION` (enum 5) and become `ENABLED` (enum 1). Poll window is 20 × 250 ms.
- `cryptoKeyBackend` belongs on `CryptoKey` for `HSM_SINGLE_TENANT` (`projects/*/locations/*/singleTenantHsmInstances/*`).
- Sign with `digest.sha256` (32 bytes). ECDSA signatures are DER; JWT/DI need IEEE P1363. RSA-PSS salt length equals the digest (32 bytes for PS256).
- Integrity: send `digestCrc32c`; require `verifiedDigestCrc32c`; check `signatureCrc32c`, `pemCrc32c`, and response `name`. Handwritten `signAsymmetric.js` / `getPublicKey.js` require those checks. Current code checks CRC32C when present and treats `verifiedDigestCrc32c === false` as failure; it skips a missing signature/PEM checksum and does not compare `name`.
- Attestation: `getCryptoKeyVersion.attestation` (`CAVIUM_V1_COMPRESSED` / `CAVIUM_V2_COMPRESSED`, gzip Marvell blob, `caviumCerts` / `googleCardCerts` / `googlePartitionCerts`). REST comments still say protection level `HSM`; the verification guide covers multi-tenant and single-tenant. Adapter maps the blob into the Azure-shaped evidence fields and does not verify the chain.
- Destroy schedules `DESTROY_SCHEDULED` (default 30 days). CryptoKeys themselves are not deleted.

## Live inventory (this workspace)

No live Cloud HSM is configured here: `gcloud` is absent, Helm/chart defaults leave Google HSM disabled, the AKS `key-service` deploy has no `GOOGLE_CLOUD_HSM_*` env, and the local test DB has no `google-cloud-hsm` rows.

## Integration status

- Module + Helm + generate/sign/delete/export refusal/attestation: done
- `GoogleCloudHsmBackend` implements shared `KeyBackend` (`apps/app/src/key-backends/`)
- Create/sign/public-key/algorithm mapping matches Cloud KMS for ES256 and PS256
- Client construction, path helpers, `createCryptoKey` / `asymmetricSign` / `getPublicKey` / `getCryptoKeyVersion` / `destroyCryptoKeyVersion` match the Node samples
- Remaining spec gaps: asymmetric `primary`, full CRC32C/`name` checks from `signAsymmetric.js` and `getPublicKey.js`, attestation verification, key-prefix length vs 63-char `cryptoKeyId`
