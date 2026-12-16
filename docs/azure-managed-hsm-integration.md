# Azure Managed HSM — key-service implementation guide

Branch target: this repository (`key-service`). Company-wallet stays a client of the existing HTTP API.

Product / EUBW context (read-only for this branch):  
`../company-wallet/docs/research/eubw/eubw-azure-hsm-plan.md`

---

## 1. Goal of the branch

Add an optional key backend that creates and uses **non-exportable** signing keys in **Azure Key Vault Managed HSM**, while keeping the current software path as default.

| Keep | Change |
|---|---|
| HTTP surface: `POST /generate`, `/sign/*`, `/delete`, `/export`, `/import` | Internal `KeyBackend` for generate / unlock-for-sign / delete |
| Multi-secret authorization on every sensitive call | HSM keys: secrets authorize; they do not unwrap a private key |
| Ed25519 + ES256 + PS256 on software backend | HSM backend: **ES256 and PS256 only** (no Ed25519) |
| PostgreSQL as key registry | Rows for HSM keys store **Azure `kid` + public key**, not private ciphertext |

---

## 2. Architecture

```text
AppController
    → AppService
        → JwtSigningService / DataIntegritySigningService
            → KeyService.getKeyPair(id, secrets)  →  KeyPair { signer() }
        → KeyService.generateKeyPair / deleteKey / exportKey / importKey
                │
                ▼
         KeyBackend (interface)
            ├── SoftwareKeyBackend     (today’s Node generate + SecretService AES-GCM)
            └── AzureManagedHsmBackend (@azure/keyvault-keys → Managed HSM)
```

**Do not** put the Azure SDK in company-wallet. **Do not** decrypt HSM private keys into Node (there are none to decrypt).

### Why `signer()` is the integration point

Today both JWT and Data Integrity do:

```ts
const keyPair = await this.keyService.getKeyPair(identifier, secrets, publicIdentifier);
const signer = await keyPair.signer();
await signer.sign({ data: … });
```

See:

- `apps/app/src/signing-services/jwt-signing.service.ts` (`signJwtVerifiable`, `signProofOfPossession`)
- `apps/app/src/signing-services/data-integrity-signing.service.ts` (`keyPair.signer()` + cryptosuite)

For HSM keys, `getKeyPair` must still return a `KeyPair` whose `signer().sign({ data })` calls Azure. Call sites stay unchanged.

---

## 3. Azure API you will call

**Endpoint:** `https://{hsm-name}.managedhsm.azure.net`  
(Not `*.vault.azure.net` — that is standard Key Vault.)

**Packages:**

```bash
npm install @azure/identity @azure/keyvault-keys
```

**Auth:** `DefaultAzureCredential` (AKS workload identity in prod; `az login` or client secret env vars for local).

### 3.1 Lifecycle — `KeyClient`

```ts
import { DefaultAzureCredential } from "@azure/identity";
import { KeyClient, CryptographyClient } from "@azure/keyvault-keys";

const credential = new DefaultAzureCredential();
const keyClient = new KeyClient(process.env.AZURE_MANAGED_HSM_URL!, credential);

// Create ES256 key (P-256) — private material never leaves the HSM
const key = await keyClient.createKey(azureKeyName, "EC", {
  curve: "P-256",
  keyOps: ["sign", "verify"],
});
// key.id = https://{hsm}.managedhsm.azure.net/keys/{name}/{version}
// key.key = JsonWebKey public parameters (kty, crv, x, y)

// Optional PS256
await keyClient.createKey(azureKeyName, "RSA", {
  keySize: 4096,
  keyOps: ["sign", "verify"],
});

const loaded = await keyClient.getKey(azureKeyName); // public only
await keyClient.beginDeleteKey(azureKeyName);        // then purge per retention policy
```

### 3.2 Sign — `CryptographyClient`

Managed HSM **signs a digest**, not an arbitrary message:

```ts
const crypto = new CryptographyClient(key.id!, credential);
const digest = sha256(messageBytes); // 32 bytes for ES256
const { result: signature } = await crypto.sign("ES256", digest);
// signature: Uint8Array (IEEE P1363 r||s for ES256; verify against jose / multibase expectations)
```

| JOSE / product alg | Azure `sign` algorithm | Digest |
|---|---|---|
| ES256 | `"ES256"` | SHA-256 of message |
| PS256 | `"PS256"` | SHA-256 of message |

**Spike required:** confirm whether Digital Bazaar `ecdsa-rdfc-2019` / JWT paths pass **pre-hashed** bytes into `signer.sign` or raw message bytes. Implement `signer.sign` so that what Azure receives is exactly the digest Azure expects. Golden-vector test: sign with HSM, verify with public JWK via `jose` / local verifier.

### 3.3 Attestation (Phase A nice-to-have / Phase B)

```bash
az keyvault key get-attestation --hsm-name <name> --name <key-name> -f attestation.json
```

Validate with Microsoft’s script (Marvell + Microsoft chain). Persist attestation blob or URI on the key row for later SKA minting. Not required to merge the first generate/sign PR, but design the row to hold it.

### 3.4 What Azure will not do

- No Ed25519 / OKP on Managed HSM (stable).
- No private key export (`BACKUP`/`RESTORE` only inside Managed HSM).
- No BWUA/SKA JWT — that is a later provider-signing feature.

---

## 4. Suggested file layout

```text
apps/app/src/azure-managed-hsm/   # dedicated Nest module (done)
  azure-managed-hsm.module.ts    # AzureManagedHsmModule.forRoot()
  azure-managed-hsm.service.ts   # KeyClient / CryptographyClient / attestation
  azure-managed-hsm.config.ts    # ENABLED / URL / KEY_PREFIX
apps/app/src/key-services/
  key.service.ts                 # orchestrates; selects backend (next)
  key-storage.service.ts         # PG access (HSM columns started)
  secret.service.ts              # software encrypt + HSM auth proof
  key-export.service.ts          # refuse HSM keys
  backends/                      # planned KeyBackend adapters
    key-backend.ts
    software-key-backend.ts
    azure-managed-hsm-backend.ts # uses AzureManagedHsmService
  entities/
    encrypted-key.entity.ts      # backend / azure* / authProof / attestation
migrations/
  <timestamp>-AddKeyBackendColumns.ts
```

---

## 5. Database changes

Extend `EncryptedKey` (`apps/app/src/key-services/entities/encrypted-key.entity.ts`):

| Column | Type | Software | Azure HSM |
|---|---|---|---|
| `backend` | `varchar` default `'software'` | `software` | `azure-managed-hsm` |
| `encryptedPrivateKey` | `text` nullable | required ciphertext | **null** |
| `encryptedPublicKey` | `text` | keep (or store public plaintext — see below) | public JWK/multibase (encrypt with secrets **or** vault-only; pick one and document) |
| `azureKeyId` | `text` nullable | null | full versioned key URI (`key.id`) |
| `azureKeyName` | `varchar` nullable | null | HSM key name (for delete/attestation) |
| `authProof` | `text` nullable | unused | ciphertext proving knowledge of `secrets` (see §6) |

Migration: make `encryptedPrivateKey` nullable; add new columns; backfill `backend = 'software'`.

**Public key storage recommendation:** on generate, return the verification method as today. In DB, store public key **encrypted with the same secrets** as today for software keys so retrieve still needs secrets; for HSM, either the same or encrypt public material with vault secret only so ops can list public keys. Simplest for the first PR: same secret-gated encrypt for public key + separate `authProof`.

---

## 6. Authorization without a private key (HSM)

Software path today: decrypting `encryptedPrivateKey` with `secrets` + vault secret **is** the proof.

HSM path: there is nothing to decrypt. Still require `secrets` on every sign/delete.

**Recommended first implementation (`authProof`):**

1. On `generate` (HSM): create a random 32-byte `capability`.  
   `authProof = secretService.encrypt(capability, secrets)` (vault secret still mixed in by `SecretService`).  
   Do **not** store `capability` in plaintext.
2. On `sign` / `delete`: `secretService.decrypt(authProof, secrets)` must succeed (same failed-attempt cache as `retrieveKey`). Then call Azure.
3. Wrong secrets → same failure modes as today (`KeyException` / `TooManyFailedAttemptsException`).

This preserves the company-wallet multi-controller / user-key-file model without changing the HTTP contract (`secrets: string[]` on every DTO).

---

## 7. `KeyBackend` interface (sketch)

```ts
export type KeyBackendId = "software" | "azure-managed-hsm";

export interface GenerateBackendResult {
  backend: KeyBackendId;
  publicKeyMultibaseOrJwk: string | object;
  azureKeyId?: string;
  azureKeyName?: string;
  /** Private material only for software; omit for HSM */
  privateKeyMultibaseOrJwk?: string | object;
}

export interface KeyBackend {
  readonly id: KeyBackendId;

  supports(signatureType: SignatureType): boolean;

  generate(
    signatureType: SignatureType,
    keyFormat: KeyType,
    identifier: string,
    secrets: string[],
  ): Promise<GenerateBackendResult>;

  /**
   * Return a KeyPair whose signer() performs the crypto.
   * Software: local multibase key.
   * Azure: signer calls CryptographyClient.sign.
   */
  getKeyPair(
    row: EncryptedKey,
    secrets: string[],
    publicIdentifier: string,
  ): Promise<KeyPair>;

  delete(row: EncryptedKey, secrets: string[]): Promise<void>;
}
```

`KeyService` becomes:

1. Resolve backend from config **and** (for existing keys) `row.backend`.
2. `generateKeyPair`: choose backend → generate → persist row → return verification method (reuse `toVerificationMethod`; HSM has no secret key — build VM from public only).
3. `getKeyPair`: load row → `backend.getKeyPair`.
4. `exportKey`: if `row.backend !== 'software'` → `BadRequestException` / domain exception “HSM-backed keys cannot be exported”.
5. `importKey`: always software backend (or reject when default backend is Azure-only).

---

## 8. Azure `signer()` adapter (sketch)

```ts
async function azureEs256Signer(
  azureKeyId: string,
  credential: TokenCredential,
): Promise<{ sign: (options: { data: string | Uint8Array }) => Promise<Uint8Array> }> {
  const crypto = new CryptographyClient(azureKeyId, credential);
  return {
    sign: async ({ data }) => {
      const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
      const digest = createHash("sha256").update(bytes).digest(); // confirm vs cryptosuite!
      const { result } = await crypto.sign("ES256", digest);
      return result!;
    },
  };
}
```

Wire into `getKeyPair` for HSM rows:

```ts
return {
  id: publicIdentifier,
  controller: publicIdentifier.split("#")[0],
  publicKey: publicKeyMultibase,
  privateKey: "", // never used; keep type happy or widen RawKeypair.privateKey to optional for HSM
  keyType,
  signatureType: SignatureType.ES256,
  signer: () => azureEs256Signer(row.azureKeyId, credential),
  verifier: () => localVerifierFromPublic(publicKeyMultibase), // optional
};
```

Prefer widening types so `privateKey` is optional when `backend === 'azure-managed-hsm'` instead of empty string.

---

## 9. Config and Helm

### Environment

| Variable | Example | Required when |
|---|---|---|
| `AZURE_MANAGED_HSM_ENABLED` | `true` \| `false` | optional; if unset, enabled when URL is set |
| `AZURE_MANAGED_HSM_URL` | `https://myhsm.managedhsm.azure.net` | when HSM module enabled |
| `AZURE_MANAGED_HSM_KEY_PREFIX` | `cw-` | optional; prefix Azure key names |
| Azure identity | Workload identity / `AZURE_CLIENT_ID` + federated token | when HSM module enabled |
| `KEY_BACKEND` | `software` \| `azure-managed-hsm` | planned for KeyService switch (default `software`) |

Dedicated Nest module: `apps/app/src/azure-managed-hsm/` (`AzureManagedHsmModule.forRoot()`, `AzureManagedHsmService`). Disabled by default; Azure SDK clients are lazy.

`SIGNING_KEY_PATH` / vault wrapping secret: still required for software keys and for `authProof` encryption. HSM private keys do not use it.

### Generate request behaviour

When `KEY_BACKEND=azure-managed-hsm`:

- `signatureType` `Ed25519` / `ED25519_2020` → **400** with clear message: use software backend or ES256.
- `ES256` / `PS256` → Azure createKey.

Optional later: per-request `backend` override; **not** needed for the first branch.

### Helm (`helm/values.yaml`)

Under `keyService` (wired into `helm/templates/deployment.yaml`):

```yaml
azureManagedHsm:
  enabled: false
  url: ""          # https://{name}.managedhsm.azure.net
  keyPrefix: ""
  workloadIdentity:
    enabled: false
    clientId: ""   # sets AZURE_CLIENT_ID when enabled
```

Document Managed HSM local RBAC: key-service identity = **Crypto User** (+ Officer if it creates/deletes keys).

---

## 10. Azure key naming

Azure key names: alphanumeric and `-`.

Map wallet `identifier` (often `did:web:…#key-1`) to a stable name:

```ts
function toAzureKeyName(prefix: string, identifier: string): string {
  const hash = createHash("sha256").update(identifier).digest("hex").slice(0, 32);
  return `${prefix}${hash}`; // e.g. cw-a1b2… 
}
```

Store both `azureKeyName` and full `azureKeyId` (versioned). Signing must use the **versioned** `kid` so rotation does not silently move you to a new version unless intended.

---

## 11. Implementation order (PR-sized)

### PR1 — Scaffold (no Azure account required for unit tests)

1. Add nullable columns + `backend` via migration.
2. Introduce `KeyBackend` interface; move current logic into `SoftwareKeyBackend` without behaviour change.
3. `KEY_BACKEND` config; default software.
4. All existing tests green.

### PR2 — Azure backend

1. Add deps `@azure/identity`, `@azure/keyvault-keys`.
2. Implement `AzureManagedHsmBackend` (generate ES256, getKeyPair signer, delete).
3. Reject Ed25519 on Azure backend; reject `/export` for HSM rows.
4. `authProof` authorize path.
5. Integration test behind a flag (`AZURE_MANAGED_HSM_URL` set) or recorded mocks.

### PR3 — Signing correctness

1. Golden vectors: HSM ES256 JWT verify with `jose`.
2. Golden vectors: Data Integrity `ecdsa-rdfc-2019` verify with public multibase.
3. Fix digest/raw byte handling from the spike.
4. Optional: PS256 path.

### PR4 — Attestation hook

1. Fetch attestation after create; store JSON or blob reference.
2. **Done:** `POST /attestation` with `identifier` + `secrets` (+ optional `refresh`) hands out cached or live Managed HSM attestation, and the same evidence shape for software keys (signed locally from the mounted signing secret; version `EECC-SW-1`). Provider SKA minting is still later / company-wallet plan.

---

## 12. Test plan

| Test | How |
|---|---|
| Software regression | Existing unit + e2e unchanged with `KEY_BACKEND=software` |
| Azure generate rejects Ed25519 | Unit with mocked KeyClient |
| Azure generate ES256 | Mock `createKey` → row has `azureKeyId`, null private |
| Sign with wrong secrets | `authProof` decrypt fails; failed-attempt cache increments |
| Sign with good secrets | Mock `CryptographyClient.sign` → JWT/DI success |
| Export HSM key | Expect 4xx |
| Delete | Mock `beginDeleteKey` + row removed |
| Live smoke (manual) | Real Managed HSM in Azure subscription; workload identity or SP |

Do not commit real HSM names, tenant IDs, or secrets.

---

## 13. Local / Azure setup checklist (for the implementer)

1. Create Managed HSM in Azure; activate security domain; assign your SP / user **Crypto Officer** + **Crypto User**.
2. `az login` / configure `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` for local, **or** use Azure CLI credential via `DefaultAzureCredential`.
3. Export `AZURE_MANAGED_HSM_URL=https://<name>.managedhsm.azure.net`.
4. Keep `/run/secrets/signing-key` (or `SIGNING_KEY_PATH`) for `SecretService` / `authProof`.
5. Run key-service with `KEY_BACKEND=azure-managed-hsm`.
6. `POST /generate` with ES256 → confirm key appears in Azure portal; confirm DB row has no private ciphertext.
7. Sign a VC; verify with public key from the generate response.

---

## 14. Explicit non-goals for this branch

- Company-wallet UI / Azure SDK.
- Provider SKA / BWUA JWT minting (use attestation output only as stored evidence).
- Ed25519 in Managed HSM.
- Replacing Vault-mounted wrapping secret with HSM for software keys (separate concern).
- Changing company-wallet HTTP contracts.

---

## 15. Acceptance criteria

- [ ] `KEY_BACKEND=software`: full existing suite passes.
- [ ] `KEY_BACKEND=azure-managed-hsm`: ES256 generate stores `azureKeyId`, `encryptedPrivateKey` null.
- [ ] Sign VC JWT and (if in PR3) DI proof; verify with public key only.
- [ ] Wrong `secrets` cannot sign.
- [ ] `POST /export` on HSM key fails.
- [ ] Ed25519 generate on Azure backend fails clearly.
- [ ] No private key material from Azure in logs.

---

## 16. Quick reference — current call chain to touch

| File | Role |
|---|---|
| `apps/app/src/app.controller.ts` | HTTP entry (unchanged contract) |
| `apps/app/src/app.service.ts` | Dispatches sign/generate/delete/export |
| `apps/app/src/key-services/key.service.ts` | **Main orchestration** — backend switch |
| `apps/app/src/key-services/key-storage.service.ts` | PG load/store — nullable private, new fields |
| `apps/app/src/key-services/secret.service.ts` | Vault wrap + `authProof` |
| `apps/app/src/key-services/key-export.service.ts` | Guard HSM |
| `apps/app/src/signing-services/jwt-signing.service.ts` | Uses `getKeyPair` → `signer()` |
| `apps/app/src/signing-services/data-integrity-signing.service.ts` | Uses `getKeyPair` → `signer()` |
| `apps/app/src/key-services/entities/encrypted-key.entity.ts` | Schema |
| `helm/templates/deployment.yaml` / `values.yaml` | Env for backend + HSM URL |
