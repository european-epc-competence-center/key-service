---
title: "JOSE Algorithm Roadmap"
subtitle: "Potential migration away from Ed25519 and ES256"
author:
  - "Christian Fries^[European EPC Competence Center GmbH]"
date: "December 2026"
numbersections: true
lang: en
documentclass: article
geometry: "left=2.5cm,right=2.5cm,top=2.5cm,bottom=2.5cm"
toc: true
header-includes:
  - \usepackage{fancyhdr}
  - \pagestyle{fancy}
  - \fancyhf{}
  - \fancyhead[L]{\nouppercase{\leftmark}}
  - \fancyhead[R]{\thepage}
  - \renewcommand{\headrulewidth}{0.4pt}
---

This is a potential roadmap. The service keeps issuing Ed25519, ES256, and PS256. No stage below is scheduled work.

# Source

[draft-jones-jose-update-alg-recommendations-00](https://www.ietf.org/archive/id/draft-jones-jose-update-alg-recommendations-00.html) (Mike Jones, John Bradley, Orie Steele, 7 December 2026) proposes to mark selected JOSE and COSE algorithms and curves as Deprecated. It is an individual Internet-Draft. It expires 10 June 2027 and is not an RFC. IANA has not applied it.

The draft says what to stop using. It points at [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) (ML-DSA for JOSE and COSE) as the example of a replacement, and at CNSA 2.0 and the December 2026 NSA post-quantum actions as the reason. The `-00` text has no key-size section. The abstract mentions key sizes; the body only deprecates algorithms and curves.

The draft ranks threats as follows.

1. Key agreement is the most urgent, because traffic recorded today can be decrypted later.
2. Long-lived signing keys, such as issuer keys, come next.
3. Keys bound to one device or one presentation are less urgent.

This service does no elliptic-curve key agreement. Its keys sign credentials, presentations, and proofs of possession, so they sit in the second tier. One generation API serves all of those uses.

# What the draft would deprecate here

| Draft entry | This service |
| --- | --- |
| JOSE `Ed25519`, curve `Ed25519` | `SignatureType.ED25519_2020` (`"Ed25519"`). Keys from `@digitalbazaar/ed25519-multikey`. Data Integrity cryptosuite `eddsa-rdfc-2022`. |
| JOSE `ES256`, curve `P-256` | `SignatureType.ES256`. `KeyService.generateEcdsaMultikey` passes `curve: 'P-256'`. Data Integrity cryptosuite `ecdsa-rdfc-2019`, which hashes P-256 with SHA-256. |
| JOSE/COSE `ES256K`, curve `secp256k1` | Absent. `@digitalbazaar/ecdsa-multikey` does not generate `P-256K`. |
| Curve `X25519`, and ECDH on P-256 or X25519 | Absent. Export, storage, and request encryption are symmetric. |

`JwtSigningService` copies `keyPair.signatureType` into the JWS `alg` header for `vc+jwt`, `vp+jwt`, and `openid4vci-proof+jwt`. `POST /sign/raw` signs with the same keys. `GenerateRequestDto` allow-lists `SignatureType` in `apps/app/src/types/key-types.enum.ts`.

# What the draft leaves in place

These stay as they are, including if the draft is later approved.

- **PS256.** RSA-PSS with SHA-256. `@eecc/rsa-multikey` defaults to a 4096-bit modulus. Data Integrity cryptosuite `rsa-rdfc-2025`. The sentence the draft would delete from RFC 7519 recommended `RS256` and `ES256`. `PS256` is a different algorithm and stays registered. It is still a classical signature, so it is not the post-quantum destination.
- **Key export.** Compact JWE with `PBES2-HS512+A256KW` and `A256GCM` (`apps/app/src/key-services/key-export.service.ts`). The protected header already copies `signatureType` and `keyType`.
- **Key storage.** AES-256-GCM with PBKDF2 (`SecretService`).
- **Request encryption.** AES-256-GCM (`PayloadEncryptionService`).
- **SD-JWT.** `AppService` still returns "Signed SD-JWT (not implemented)". There is no algorithm to move.

AES-256 is the CNSA 2.0 symmetric algorithm. `signatureType` is a string column on the key entity, so a new algorithm name does not need a schema migration. An existing Ed25519 or P-256 row cannot be rewritten into another algorithm. Credentials signed with those keys are reissued under a new key.

# Destination

[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) registers three JOSE algorithms. The key type is `AKP`. The private key is a 32-byte seed.

| JOSE `alg` | NIST category | Public key | Signature |
| --- | --- | --- | --- |
| `ML-DSA-44` | 2 | 1312 bytes | 2420 bytes |
| `ML-DSA-65` | 3 | 1952 bytes | 3309 bytes |
| `ML-DSA-87` | 5 | 2592 bytes | 4627 bytes |

CNSA 2.0 approves **ML-DSA-87** for signatures. ML-DSA-44 and ML-DSA-65 are below that parameter set. For this service the target algorithm is `ML-DSA-87`, because the keys are long-lived issuer keys.

`jose` 6.2.18, already a dependency, can generate all three (`generateKeyPair`). The JWS `alg` has to be the registered name, because this code sets `alg` from `signatureType`. A new enum value would therefore be `"ML-DSA-87"`.

Verifiers and OpenID4VCI profiles that allow-list `Ed25519` and `ES256` will reject that `alg` until they implement RFC 9964. That interoperability gap is the reason to add the algorithm beside the current ones, and to keep signing with stored Ed25519 and ES256 keys until those credentials are reissued.

# Data Integrity gap

JWT can move first, because `jose` already implements RFC 9964. Data Integrity cannot follow the same parameter yet.

The W3C [Quantum-Resistant Cryptosuites](https://www.w3.org/TR/vc-di-quantum-resistant-1.0/) note is a First Public Working Draft (16 June 2026) and says not to use it in production. The published text defines `mldsa44-rdfc-2024`. The [editor's draft](https://w3c.github.io/vc-di-quantum-resistant/) also names `mldsa65-rdfc-2024` (SHA-384). It lists ML-DSA-87 key sizes and does not define an `mldsa87-rdfc-2024` cryptosuite.

Digital Bazaar publishes `@digitalbazaar/mldsa44-rdfc-2024-cryptosuite` and `@digitalbazaar/mldsa-multikey`. No ML-DSA-65 or ML-DSA-87 cryptosuite package was found. ML-DSA-44 is the parameter CNSA 2.0 does not accept for signatures.

`DataIntegritySigningService` already switches cryptosuite on `signatureType` (`eddsa-rdfc-2022`, `ecdsa-rdfc-2019`, `rsa-rdfc-2025`). A future suite plugs in at that same branch. Until a production cryptosuite exists for ML-DSA-87, Data Integrity proofs stay on the current three suites.

# Classical bridge

`@digitalbazaar/ecdsa-multikey` can generate `P-384`, and `ecdsa-rdfc-2019` hashes P-384 with SHA-384. The JOSE name is `ES384`. P-384, P-521, Ed448, and the `PS*` algorithms are absent from the draft's deprecation tables. CNSA 1.0 used P-384 as its classical signature curve. A cryptographically relevant quantum computer breaks P-384 the same way it breaks P-256.

`ES384` is an interoperability step for a verifier that cannot check ML-DSA and can check P-384. It is not the destination of this roadmap. Ed448 is in the same position. Raising PS256's hash to PS384 would match the CNSA SHA-384 floor; `@eecc/rsa-multikey` currently fixes `alg` to `PS256`, and RSA remains classical.

SLH-DSA and Falcon appear in the same W3C draft at category 1. CNSA 2.0's general signature algorithm is ML-DSA-87. Its firmware signatures are LMS, which does not fit this credential signer.

# Stages

Each stage leaves Ed25519, ES256, and PS256 working. Later stages depend on verifiers, not on a date in the draft.

## Keep the current algorithms

No code change. `POST /generate` continues to accept `Ed25519`, `ES256`, and `PS256`. Signing, export, and import of those keys stay as they are. This document is the only artifact.

## Add ML-DSA-87 for JWT and raw signing

Add `SignatureType` value `"ML-DSA-87"` and thread it through the same path ES256 uses today.

- `GenerateRequestDto` picks the new value up from the enum.
- `KeyService.generateKeyPair` / `getKeyPair` generate and reload an `AKP` key (32-byte seed) via `jose`.
- `JwtSigningService` already writes `alg` from `signatureType`, so `vc+jwt`, `vp+jwt`, and `openid4vci-proof+jwt` carry `ML-DSA-87` once the key type exists.
- `POST /sign/raw` uses `keyPair.signer()` and needs a signer for the new type.
- Export and import already copy `signatureType` into the JWE header. `alg` and `enc` of that JWE stay `PBES2-HS512+A256KW` and `A256GCM`.
- Stored Ed25519 and ES256 keys remain signable.

Ship this only when at least one consumer can verify RFC 9964. Until then the new type would produce credentials those consumers reject.

## Add a Data Integrity cryptosuite for the same parameter

Wait for a production `mldsa87` RDFC cryptosuite, then add it beside `eddsa-rdfc-2022` in `DataIntegritySigningService`.

If that suite does not appear and `mldsa65-rdfc-2024` does, the Data Integrity parameter would be ML-DSA-65 while JWT stays on ML-DSA-87. Those are different `signatureType` values. Prefer one parameter across both proof formats so a generated key can sign either `jwt` or `data-integrity`.

The experimental W3C draft and the ML-DSA-44 package are not a production stage.

## Offer ES384 only if a verifier requires a classical curve

Optional, and separate from the ML-DSA work. Generate `curve: 'P-384'` through the existing ECDSA libraries, with JOSE `alg` `ES384` and cryptosuite `ecdsa-rdfc-2019`. Use it when a consumer cannot verify ML-DSA and can verify P-384. Leave P-256 generation in place until that consumer has moved.

## Stop issuing new Ed25519 and ES256 keys

After consumers accept `ML-DSA-87`, reject those two values on `POST /generate`. Keep `POST /sign`, `POST /export`, and `POST /import` working for keys already stored, so existing credentials can still be renewed or presented until they are reissued. Removing verification of historical proofs is a verifier concern; this service is the signer.

# References

- [draft-jones-jose-update-alg-recommendations-00](https://www.ietf.org/archive/id/draft-jones-jose-update-alg-recommendations-00.html)
- [RFC 9964, ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964)
- [RFC 9864, fully-specified JOSE algorithms, including `Ed25519`](https://www.rfc-editor.org/rfc/rfc9864)
- [W3C Quantum-Resistant Cryptosuites v1.0 (FPWD)](https://www.w3.org/TR/vc-di-quantum-resistant-1.0/)
- [W3C Quantum-Resistant Cryptosuites, editor's draft](https://w3c.github.io/vc-di-quantum-resistant/)
- [W3C Data Integrity ECDSA Cryptosuites](https://www.w3.org/TR/vc-di-ecdsa/) (`ecdsa-rdfc-2019` covers P-256 and P-384)
- [CNSA Suite](https://www.nsa.gov/Resources/CNSA-Suite/) (CNSA 2.0 signature parameter ML-DSA-87; AES-256 for symmetric encryption)
