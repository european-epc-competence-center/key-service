import { ConfigurationException } from "../types/custom-exceptions";
import {
  parseEnabledFlag,
  parsePositiveInt,
  trimConfigValue,
} from "./env";

describe("env helpers", () => {
  it("parses boolean flags and empty defaults", () => {
    expect(parseEnabledFlag(undefined, "FLAG", false)).toBe(false);
    expect(parseEnabledFlag(" YES ", "FLAG", false)).toBe(true);
    expect(parseEnabledFlag("off", "FLAG", true)).toBe(false);
    expect(parseEnabledFlag(undefined, "FLAG", undefined)).toBeUndefined();
  });

  it("rejects unknown flag values", () => {
    expect(() => parseEnabledFlag("maybe", "FLAG", false)).toThrow(
      ConfigurationException
    );
  });

  it("parses positive integers with a fallback", () => {
    expect(parsePositiveInt("12", 3)).toBe(12);
    expect(parsePositiveInt("0", 3)).toBe(3);
    expect(parsePositiveInt("nope", 3)).toBe(3);
    expect(parsePositiveInt(undefined, 3)).toBe(3);
  });

  it("trims option values before env values", () => {
    expect(trimConfigValue(" a ", "b")).toBe("a");
    expect(trimConfigValue(undefined, " b ")).toBe("b");
    expect(trimConfigValue(undefined, undefined)).toBe("");
  });
});
