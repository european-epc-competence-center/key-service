import { ConfigurationException } from "../types/custom-exceptions";
import {
  isJsonLdExternalContextFetchEnabled,
  JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV,
} from "./jsonld-context.config";

describe("isJsonLdExternalContextFetchEnabled", () => {
  it("defaults to allowed when unset or empty", () => {
    expect(isJsonLdExternalContextFetchEnabled({})).toBe(true);
    expect(
      isJsonLdExternalContextFetchEnabled({
        [JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV]: "",
      })
    ).toBe(true);
    expect(
      isJsonLdExternalContextFetchEnabled({
        [JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV]: "  ",
      })
    ).toBe(true);
  });

  it("accepts true-like values", () => {
    for (const value of ["true", "TRUE", "1", "yes", "on"]) {
      expect(
        isJsonLdExternalContextFetchEnabled({
          [JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV]: value,
        })
      ).toBe(true);
    }
  });

  it("accepts false-like values", () => {
    for (const value of ["false", "FALSE", "0", "no", "off"]) {
      expect(
        isJsonLdExternalContextFetchEnabled({
          [JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV]: value,
        })
      ).toBe(false);
    }
  });

  it("rejects invalid values", () => {
    expect(() =>
      isJsonLdExternalContextFetchEnabled({
        [JSONLD_FETCH_EXTERNAL_CONTEXTS_ENV]: "maybe",
      })
    ).toThrow(ConfigurationException);
  });
});
