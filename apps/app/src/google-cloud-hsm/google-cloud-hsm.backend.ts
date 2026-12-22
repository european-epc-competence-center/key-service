import { Injectable } from "@nestjs/common";
import { HsmKeyBackend } from "../key-backends/hsm-backend";
import { throwGoogleUnavailable } from "../key-backends/key-backend.errors";
import { KeyBackendId } from "../types/key-backend.enum";
import { versionFromGoogleKeyId } from "./google-cloud-hsm.mapper";
import { GoogleCloudHsmService } from "./google-cloud-hsm.service";

@Injectable()
export class GoogleCloudHsmBackend extends HsmKeyBackend {
  constructor(google: GoogleCloudHsmService) {
    super({
      id: KeyBackendId.GOOGLE_CLOUD_HSM,
      vendorLabel: "Google HSM",
      isEnabled: () => google.isEnabled(),
      throwUnavailable: throwGoogleUnavailable,
      toKeyName: (identifier) => google.toKeyName(identifier),
      createSigningKey: (name, algorithm) =>
        google.createSigningKey(name, algorithm),
      signMessage: (keyId, algorithm, bytes) =>
        google.signMessage(keyId, algorithm, bytes),
      deleteRemote: (row) =>
        google.deleteKey(
          row.googleKeyName as string,
          versionFromGoogleKeyId(row.googleKeyId)
        ),
      fetchAttestation: (row) =>
        google.getKeyAttestation(
          row.googleKeyName as string,
          versionFromGoogleKeyId(row.googleKeyId)
        ),
      keyIdFromRow: (row) => row.googleKeyId,
      keyNameFromRow: (row) => row.googleKeyName,
      storedIds: (created) => ({
        googleKeyId: created.keyId,
        googleKeyName: created.name,
      }),
    });
  }
}
