import { Module } from "@nestjs/common";
import { AzureManagedHsmModule } from "../azure-managed-hsm/azure-managed-hsm.module";
import { GoogleCloudHsmModule } from "../google-cloud-hsm/google-cloud-hsm.module";
import { SoftwareKeysModule } from "../software-keys/software-keys.module";
import { KeyBackendRegistry } from "./key-backend.registry";

/**
 * Wires software and optional HSM custody backends behind KeyBackendRegistry.
 * HSM adapter modules stay registered so cached attestation still works when
 * an HSM is offline. Vendor SDKs load only when an enabled backend constructs
 * a real client.
 */
@Module({
  imports: [
    SoftwareKeysModule,
    AzureManagedHsmModule.forRoot(),
    GoogleCloudHsmModule.forRoot(),
  ],
  providers: [KeyBackendRegistry],
  exports: [KeyBackendRegistry, SoftwareKeysModule],
})
export class KeyBackendsModule {}
