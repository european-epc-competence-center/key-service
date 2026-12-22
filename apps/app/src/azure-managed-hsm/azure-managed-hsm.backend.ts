import { Injectable } from "@nestjs/common";
import { HsmKeyBackend } from "../key-backends/hsm-backend";
import { throwAzureUnavailable } from "../key-backends/key-backend.errors";
import { KeyBackendId } from "../types/key-backend.enum";
import { AzureManagedHsmService } from "./azure-managed-hsm.service";

@Injectable()
export class AzureManagedHsmBackend extends HsmKeyBackend {
  constructor(azure: AzureManagedHsmService) {
    super({
      id: KeyBackendId.AZURE_MANAGED_HSM,
      vendorLabel: "Azure HSM",
      isEnabled: () => azure.isEnabled(),
      throwUnavailable: throwAzureUnavailable,
      toKeyName: (identifier) => azure.toKeyName(identifier),
      createSigningKey: (name, algorithm) =>
        azure.createSigningKey(name, algorithm),
      signMessage: (keyId, algorithm, bytes) =>
        azure.signMessage(keyId, algorithm, bytes),
      deleteRemote: (row) => azure.deleteKey(row.azureKeyName as string),
      fetchAttestation: (row) =>
        azure.getKeyAttestation(
          row.azureKeyName as string,
          versionFromAzureKeyId(row.azureKeyId)
        ),
      keyIdFromRow: (row) => row.azureKeyId,
      keyNameFromRow: (row) => row.azureKeyName,
      storedIds: (created) => ({
        azureKeyId: created.keyId,
        azureKeyName: created.name,
      }),
    });
  }
}

export function versionFromAzureKeyId(
  azureKeyId: string | null
): string | undefined {
  if (!azureKeyId) {
    return undefined;
  }
  const parts = azureKeyId.split("/").filter(Boolean);
  // …/keys/{name}/{version}
  if (parts.length < 2 || parts[parts.length - 2] === "keys") {
    return undefined;
  }
  return parts[parts.length - 1];
}
