import { BadRequestException, Type } from "@nestjs/common";
import { plainToInstance } from "class-transformer";
import { validate, ValidationError } from "class-validator";

export const REQUEST_VALIDATION_OPTIONS = {
  whitelist: true,
  forbidNonWhitelisted: true,
  stopAtFirstError: false,
};

function flattenErrors(errors: ValidationError[]): string[] {
  const messages: string[] = [];
  for (const error of errors) {
    if (error.constraints) {
      messages.push(...Object.values(error.constraints));
    }
    if (error.children?.length) {
      messages.push(...flattenErrors(error.children));
    }
  }
  return messages;
}

/**
 * Instantiates `dto` from `value` and enforces class-validator rules.
 * Used by the request pipe and again after decrypting an encrypted payload.
 */
export async function validateRequestDto<T extends object>(
  dto: Type<T>,
  value: unknown
): Promise<T> {
  const object = plainToInstance(dto, value ?? {});
  const errors = await validate(object, REQUEST_VALIDATION_OPTIONS);

  if (errors.length > 0) {
    throw new BadRequestException({
      message: flattenErrors(errors),
      error: "Bad Request",
      statusCode: 400,
    });
  }

  return object;
}
