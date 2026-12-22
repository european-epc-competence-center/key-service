import {
  ArgumentMetadata,
  Injectable,
  PipeTransform,
  Type,
} from "@nestjs/common";
import { EncryptedPayloadDto } from "../types/encrypted-payload.dto";
import { validateRequestDto } from "./validate-request-dto";

/**
 * Validates request bodies when the controller parameter type is a TypeScript union
 * (e.g. `GenerateRequestDto | EncryptedPayloadDto`). Nest's global ValidationPipe
 * cannot resolve unions (runtime metatype becomes `Object`), so validation would
 * be skipped without this pipe.
 *
 * Encrypted requests (`encryptedData`) are validated as {@link EncryptedPayloadDto};
 * otherwise the provided plain DTO class is used. After decryption, AppService
 * validates the inner payload against the plain DTO.
 */
@Injectable()
export class RequestBodyValidationPipe implements PipeTransform {
  constructor(private readonly dto: Type<object>) {}

  async transform(value: unknown, metadata: ArgumentMetadata): Promise<object> {
    if (metadata.type !== "body") {
      return value as object;
    }

    const isEncrypted =
      value !== null &&
      typeof value === "object" &&
      Object.prototype.hasOwnProperty.call(value, "encryptedData");

    const metatype = isEncrypted ? EncryptedPayloadDto : this.dto;
    return validateRequestDto(metatype, value);
  }
}
