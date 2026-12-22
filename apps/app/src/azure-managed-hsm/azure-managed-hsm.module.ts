import { DynamicModule, Module } from "@nestjs/common";
import { AZURE_MANAGED_HSM_CONFIG } from "./azure-managed-hsm.constants";
import { loadAzureManagedHsmConfig } from "./azure-managed-hsm.config";
import { AzureManagedHsmBackend } from "./azure-managed-hsm.backend";
import { AzureManagedHsmService } from "./azure-managed-hsm.service";
import { AzureManagedHsmModuleOptions } from "./azure-managed-hsm.types";

/**
 * Optional Azure Key Vault Managed HSM integration.
 *
 * Register once from `KeyBackendsModule`:
 *
 * ```ts
 * AzureManagedHsmModule.forRoot() // reads AZURE_MANAGED_HSM_* env
 * // or
 * AzureManagedHsmModule.forRoot({ enabled: true, url: "https://….managedhsm.azure.net" })
 * ```
 *
 * When disabled (default), `AzureManagedHsmService.isEnabled()` is false,
 * Azure SDK packages are not imported, and clients are not constructed.
 */
@Module({})
export class AzureManagedHsmModule {
  static forRoot(options: AzureManagedHsmModuleOptions = {}): DynamicModule {
    const config = loadAzureManagedHsmConfig(options);
    return {
      module: AzureManagedHsmModule,
      providers: [
        { provide: AZURE_MANAGED_HSM_CONFIG, useValue: config },
        AzureManagedHsmService,
        AzureManagedHsmBackend,
      ],
      exports: [
        AzureManagedHsmService,
        AzureManagedHsmBackend,
        AZURE_MANAGED_HSM_CONFIG,
      ],
    };
  }
}
