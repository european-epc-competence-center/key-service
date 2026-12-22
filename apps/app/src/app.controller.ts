import {
  Controller,
  Post,
  Param,
  Body,
  ParseEnumPipe,
} from "@nestjs/common";
import { AppService } from "./app.service";
import { SignType } from "./types/sign-types.enum";
import {
  AttestationRequestDto,
  ExportKeyRequestDto,
  GenerateRequestDto,
  ImportKeyRequestDto,
  KeyRequestDto,
  RawSignRequestDto,
  SignRequestDto,
} from "./types/request.dto";
import { EncryptedPayloadDto } from "./types/encrypted-payload.dto";
import { RequestBodyValidationPipe } from "./pipes/request-body-validation.pipe";

@Controller()
export class AppController {
  constructor(private readonly appService: AppService) {}

  @Post("sign/vc/:type")
  async signCredential(
    @Param("type", new ParseEnumPipe(SignType)) type: SignType,
    @Body(new RequestBodyValidationPipe(SignRequestDto))
    body: SignRequestDto | EncryptedPayloadDto
  ) {
    return await this.appService.signCredential(type, body);
  }

  @Post("sign/vp/:type")
  async signPresentation(
    @Param("type", new ParseEnumPipe(SignType)) type: SignType,
    @Body(new RequestBodyValidationPipe(SignRequestDto))
    body: SignRequestDto | EncryptedPayloadDto
  ) {
    return await this.appService.signPresentation(type, body);
  }

  @Post("sign/pop/:type")
  async signProofOfPossession(
    @Param("type", new ParseEnumPipe(SignType)) type: SignType,
    @Body(new RequestBodyValidationPipe(SignRequestDto))
    body: SignRequestDto | EncryptedPayloadDto
  ) {
    return await this.appService.signProofOfPossession(type, body);
  }

  @Post("sign/raw")
  async signRaw(
    @Body(new RequestBodyValidationPipe(RawSignRequestDto))
    body: RawSignRequestDto | EncryptedPayloadDto
  ) {
    return await this.appService.signRaw(body);
  }

  @Post("generate")
  generateKey(
    @Body(new RequestBodyValidationPipe(GenerateRequestDto))
    body: GenerateRequestDto | EncryptedPayloadDto
  ) {
    return this.appService.generateKey(body);
  }

  @Post("delete")
  deleteKey(
    @Body(new RequestBodyValidationPipe(KeyRequestDto))
    body: KeyRequestDto | EncryptedPayloadDto
  ) {
    return this.appService.deleteKey(body);
  }

  /**
   * Hand out key attestation for an authorized key.
   * Body: `identifier`, `secrets`, optional `refresh`.
   * Software keys are signed by this service. HSM keys come from Azure or Google.
   */
  @Post("attestation")
  getKeyAttestation(
    @Body(new RequestBodyValidationPipe(AttestationRequestDto))
    body: AttestationRequestDto | EncryptedPayloadDto
  ) {
    return this.appService.getKeyAttestation(body);
  }

  @Post("export")
  exportKey(
    @Body(new RequestBodyValidationPipe(ExportKeyRequestDto))
    body: ExportKeyRequestDto | EncryptedPayloadDto
  ) {
    return this.appService.exportKey(body);
  }

  @Post("import")
  importKey(
    @Body(new RequestBodyValidationPipe(ImportKeyRequestDto))
    body: ImportKeyRequestDto | EncryptedPayloadDto
  ) {
    return this.appService.importKey(body);
  }
}
