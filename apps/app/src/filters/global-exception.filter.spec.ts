import {
  ArgumentsHost,
  BadRequestException,
  HttpException,
  HttpStatus,
} from "@nestjs/common";
import { GlobalExceptionFilter } from "./global-exception.filter";

function hostWith(response: { status: jest.Mock; json: jest.Mock }): ArgumentsHost {
  return {
    switchToHttp: () => ({
      getResponse: () => response,
      getRequest: () => ({ url: "/generate?x=1", path: "/generate", method: "POST" }),
    }),
  } as unknown as ArgumentsHost;
}

describe("GlobalExceptionFilter", () => {
  const filter = new GlobalExceptionFilter();

  it("returns HttpException messages for client errors", () => {
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });
    filter.catch(new BadRequestException("Identifier is required"), hostWith({ status, json }));

    expect(status).toHaveBeenCalledWith(400);
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        statusCode: 400,
        message: "Identifier is required",
        path: "/generate",
      })
    );
  });

  it("joins validation message arrays", () => {
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });
    filter.catch(
      new BadRequestException({
        message: ["secrets required", "identifier required"],
        error: "Bad Request",
        statusCode: 400,
      }),
      hostWith({ status, json })
    );

    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        message: "secrets required; identifier required",
      })
    );
  });

  it("hides unexpected error details from the client", () => {
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });
    filter.catch(
      new Error("connect ECONNREFUSED 10.0.0.5:5432"),
      hostWith({ status, json })
    );

    expect(status).toHaveBeenCalledWith(500);
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        statusCode: 500,
        message: "Internal server error",
        type: "InternalServerError",
      })
    );
    expect(JSON.stringify(json.mock.calls[0][0])).not.toContain("ECONNREFUSED");
  });

  it("hides 5xx HttpException details from the client", () => {
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });
    filter.catch(
      new HttpException("Signing key file missing at /run/secrets/signing-key", HttpStatus.INTERNAL_SERVER_ERROR),
      hostWith({ status, json })
    );

    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        message: "Internal server error",
        type: "InternalServerError",
      })
    );
  });
});
