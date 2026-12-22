import { BadRequestException } from "@nestjs/common";
import { GenerateRequestDto } from "../types/request.dto";
import { validateRequestDto } from "./validate-request-dto";

describe("validateRequestDto", () => {
  const valid = {
    secrets: ["secret1"],
    identifier: "test-key",
    signatureType: "Ed25519",
    keyType: "JsonWebKey",
  };

  it("returns a DTO instance for a valid payload", async () => {
    const result = await validateRequestDto(GenerateRequestDto, valid);
    expect(result).toBeInstanceOf(GenerateRequestDto);
    expect(result.identifier).toBe("test-key");
  });

  it("rejects extra properties", async () => {
    await expect(
      validateRequestDto(GenerateRequestDto, { ...valid, extra: true })
    ).rejects.toBeInstanceOf(BadRequestException);
  });

  it("rejects a decrypted payload that is missing required fields", async () => {
    await expect(
      validateRequestDto(GenerateRequestDto, { identifier: "test-key" })
    ).rejects.toBeInstanceOf(BadRequestException);
  });
});
