import { KeyBackendRegistry } from "./key-backend.registry";
import { SoftwareKeyBackend } from "../software-keys/software-key.backend";
import { SoftwareKeyService } from "../software-keys/software-key.service";
import { KeyBackendId } from "../types/key-backend.enum";
import {
  ConfigurationException,
  UnsupportedException,
} from "../types/custom-exceptions";

describe("KeyBackendRegistry", () => {
  const software = new SoftwareKeyBackend(
    new SoftwareKeyService(),
    { attest: jest.fn() } as any
  );

  afterEach(() => {
    delete process.env.KEY_BACKEND;
  });

  it("returns the software backend by default", () => {
    const registry = new KeyBackendRegistry(software);
    expect(registry.forGenerate().id).toBe(KeyBackendId.SOFTWARE);
    expect(registry.forRow(KeyBackendId.SOFTWARE).id).toBe(
      KeyBackendId.SOFTWARE
    );
  });

  it("throws when the Azure backend is requested but not registered", () => {
    process.env.KEY_BACKEND = "azure-managed-hsm";
    const registry = new KeyBackendRegistry(software);
    expect(() => registry.forGenerate()).toThrow(ConfigurationException);
  });

  it("throws when the Google backend is requested but not registered", () => {
    process.env.KEY_BACKEND = "google-cloud-hsm";
    const registry = new KeyBackendRegistry(software);
    expect(() => registry.forGenerate()).toThrow(ConfigurationException);
  });

  it("rejects an unknown stored backend", () => {
    const registry = new KeyBackendRegistry(software);
    expect(() => registry.resolve("other")).toThrow(UnsupportedException);
  });
});
