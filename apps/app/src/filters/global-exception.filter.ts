import {
  ExceptionFilter,
  Catch,
  ArgumentsHost,
  HttpException,
  HttpStatus,
} from "@nestjs/common";
import { GenericApiResponse } from "../types/generic-api-response.interface";
import { logError } from "../utils/log/logger";
import { getAppVersion } from "../utils/version.util";

@Catch()
export class GlobalExceptionFilter implements ExceptionFilter {
  private readonly serviceName = "key-service";
  private readonly serviceVersion =
    process.env.SERVICE_VERSION || getAppVersion();

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse();
    const request = ctx.getRequest();

    let status: HttpStatus;
    let message: string;
    let type: string;

    if (exception instanceof HttpException) {
      status = exception.getStatus();
      message = this.httpExceptionMessage(exception);
      type = exception.constructor.name;
    } else if (exception instanceof Error) {
      status = HttpStatus.INTERNAL_SERVER_ERROR;
      message = exception.message || "Internal server error";
      type = exception.constructor.name;
    } else {
      status = HttpStatus.INTERNAL_SERVER_ERROR;
      message = "Unknown error occurred";
      type = "UnknownError";
    }

    const path = this.requestPath(request);

    logError(`Error ${status}: ${message}`, {
      type,
      path,
      method: request.method,
      stack: exception instanceof Error ? exception.stack : undefined,
    });

    // 5xx responses must not leak internals (stack traces, driver messages, paths).
    if (status >= HttpStatus.INTERNAL_SERVER_ERROR) {
      message = "Internal server error";
      type = "InternalServerError";
    }

    const errorResponse: GenericApiResponse = {
      timestamp: new Date().toISOString(),
      status: HttpStatus[status],
      statusCode: status,
      type,
      message,
      path,
      artifact: this.serviceName,
      version: this.serviceVersion,
    };

    response.status(status).json(errorResponse);
  }

  private httpExceptionMessage(exception: HttpException): string {
    const exceptionResponse = exception.getResponse();

    if (typeof exceptionResponse === "string") {
      return exceptionResponse;
    }
    if (typeof exceptionResponse === "object" && exceptionResponse !== null) {
      const responseObj = exceptionResponse as {
        message?: string | string[];
        error?: string;
      };
      if (Array.isArray(responseObj.message)) {
        return responseObj.message.join("; ");
      }
      return responseObj.message || responseObj.error || exception.message;
    }
    return exception.message;
  }

  private requestPath(request: { path?: string; url?: string }): string {
    if (typeof request.path === "string" && request.path.length > 0) {
      return request.path;
    }
    return (request.url ?? "").split("?")[0] ?? "";
  }
}
