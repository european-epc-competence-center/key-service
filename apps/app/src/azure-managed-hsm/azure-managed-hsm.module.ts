import { DynamicModule, Module } from "@nestjs/common";
import { AZURE_MANAGED_HSM_CONFIG } from "./azure-managed-hsm.constants";
import { loadAzureManagedHsmConfig } from "./azure-managed-hsm.config";
import { AzureManagedHsmService } from "./azure-managed-hsm.service";
import { AzureManagedHsmModuleOptions } from "./azure-managed-hsm.types";

/**
 * Optional Azure Key Vault Managed HSM integration.
 *
 * Register once from `AppModule`:
 *
 * ```ts
 * AzureManagedHsmModule.forRoot() // reads AZURE_MANAGED_HSM_* env
 * // or
 * AzureManagedHsmModule.forRoot({ enabled: true, url: "https://….managedhsm.azure.net" })
 * ```
 *
 * When disabled (default), `AzureManagedHsmService.isEnabled()` is false and
 * Azure SDK clients are not constructed until a call is attempted (which throws).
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
      ],
      exports: [AzureManagedHsmService, AZURE_MANAGED_HSM_CONFIG],
    };
  }
}
