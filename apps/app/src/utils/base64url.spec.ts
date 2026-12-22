import {
  bytesToBase64Url,
  utf8OrBytesToBase64Url,
} from "./base64url";

describe("base64url helpers", () => {
  it("leaves Azure-style strings unchanged", () => {
    expect(bytesToBase64Url("already")).toBe("already");
    expect(bytesToBase64Url(undefined)).toBeUndefined();
    expect(bytesToBase64Url(Buffer.from("hi+/=world"))).toMatch(
      /^[A-Za-z0-9_-]+$/
    );
  });

  it("utf8-encodes Google-style strings", () => {
    expect(utf8OrBytesToBase64Url("pem")).toBe(
      Buffer.from("pem", "utf8").toString("base64url")
    );
  });
});
