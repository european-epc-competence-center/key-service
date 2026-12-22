import { ConfigurationException } from "../types/custom-exceptions";

const TRUE_FLAGS = ["1", "true", "yes", "on"];
const FALSE_FLAGS = ["0", "false", "no", "off"];

/** Parse a boolean env flag. Empty values use `emptyValue`. */
export function parseEnabledFlag(
  value: string | undefined,
  name: string,
  emptyValue: boolean
): boolean;
export function parseEnabledFlag(
  value: string | undefined,
  name: string,
  emptyValue: undefined
): boolean | undefined;
export function parseEnabledFlag(
  value: string | undefined,
  name: string,
  emptyValue: boolean | undefined
): boolean | undefined {
  if (value == null || value.trim() === "") {
    return emptyValue;
  }
  const normalized = value.trim().toLowerCase();
  if (TRUE_FLAGS.includes(normalized)) {
    return true;
  }
  if (FALSE_FLAGS.includes(normalized)) {
    return false;
  }
  throw new ConfigurationException(`Invalid ${name} "${value}". Use true/false.`);
}

/** Positive integer env value, or `fallback` when missing or invalid. */
export function parsePositiveInt(
  value: string | undefined,
  fallback: number
): number {
  const parsed = parseInt(value ?? "", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

/** Trim `options` first, then env, then empty string. */
export function trimConfigValue(
  option: string | undefined,
  envValue: string | undefined
): string {
  return (option ?? envValue ?? "").trim();
}
