import { buildCorsConfig } from "./cors.config";

describe("buildCorsConfig", () => {
  it("disables CORS by default", () => {
    expect(buildCorsConfig({})).toEqual({ enabled: false });
  });

  it("requires an origin allowlist when CORS is enabled", () => {
    expect(() => buildCorsConfig({ CORS_ENABLED: "true" })).toThrow(
      /CORS_ORIGINS/
    );
  });

  it("rejects a wildcard origin", () => {
    expect(() =>
      buildCorsConfig({ CORS_ENABLED: "true", CORS_ORIGINS: "*" })
    ).toThrow(/wildcard/);
  });

  it("allowlists explicit origins", () => {
    const config = buildCorsConfig({
      CORS_ENABLED: "true",
      CORS_ORIGINS: "https://wallet.example, https://admin.example",
      CORS_CREDENTIALS: "true",
    });

    expect(config.enabled).toBe(true);
    expect(config.options?.origin).toEqual([
      "https://wallet.example",
      "https://admin.example",
    ]);
    expect(config.options?.credentials).toBe(true);
  });
});
