import { DynamicModule, Module } from "@nestjs/common";
import { GOOGLE_CLOUD_HSM_CONFIG } from "./google-cloud-hsm.constants";
import { loadGoogleCloudHsmConfig } from "./google-cloud-hsm.config";
import { GoogleCloudHsmBackend } from "./google-cloud-hsm.backend";
import { GoogleCloudHsmService } from "./google-cloud-hsm.service";
import { GoogleCloudHsmModuleOptions } from "./google-cloud-hsm.types";

/**
 * Optional Google Cloud HSM integration (Cloud KMS, protection level HSM).
 *
 * Register once from `KeyBackendsModule`:
 *
 * ```ts
 * GoogleCloudHsmModule.forRoot() // reads GOOGLE_CLOUD_HSM_* env
 * ```
 *
 * When disabled (default), `GoogleCloudHsmService.isEnabled()` is false,
 * `@google-cloud/kms` is not imported, and the KMS client is not constructed.
 */
@Module({})
export class GoogleCloudHsmModule {
  static forRoot(options: GoogleCloudHsmModuleOptions = {}): DynamicModule {
    const config = loadGoogleCloudHsmConfig(options);
    return {
      module: GoogleCloudHsmModule,
      providers: [
        { provide: GOOGLE_CLOUD_HSM_CONFIG, useValue: config },
        GoogleCloudHsmService,
        GoogleCloudHsmBackend,
      ],
      exports: [
        GoogleCloudHsmService,
        GoogleCloudHsmBackend,
        GOOGLE_CLOUD_HSM_CONFIG,
      ],
    };
  }
}
