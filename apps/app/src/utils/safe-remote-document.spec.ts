import { lookup } from "dns/promises";
import {
  assertSafeHttpsUrl,
  fetchSafeRemoteJson,
  ipfsPathFromUrl,
  isPrivateIp,
} from "./safe-remote-document";

jest.mock("dns/promises", () => ({
  lookup: jest.fn(),
}));

const lookupMock = lookup as jest.MockedFunction<typeof lookup>;

describe("safe remote JSON-LD fetch", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    lookupMock.mockResolvedValue([{ address: "1.1.1.1", family: 4 }] as never);
  });

  afterEach(() => {
    global.fetch = originalFetch;
    jest.clearAllMocks();
  });

  it("classifies private addresses", () => {
    expect(isPrivateIp("127.0.0.1")).toBe(true);
    expect(isPrivateIp("10.0.0.8")).toBe(true);
    expect(isPrivateIp("192.168.1.1")).toBe(true);
    expect(isPrivateIp("169.254.169.254")).toBe(true);
    expect(isPrivateIp("1.1.1.1")).toBe(false);
  });

  it("rejects non-HTTPS and local URLs", () => {
    expect(() => assertSafeHttpsUrl("http://example.com/ctx")).toThrow(/HTTPS/);
    expect(() => assertSafeHttpsUrl("https://localhost/ctx")).toThrow(/not allowed/);
    expect(() => assertSafeHttpsUrl("https://127.0.0.1/ctx")).toThrow(/not allowed/);
    expect(() =>
      assertSafeHttpsUrl("https://user:pass@example.com/ctx")
    ).toThrow(/credentials/);
  });

  it("rejects unsafe IPFS paths", () => {
    expect(() => ipfsPathFromUrl("ipfs://../etc/passwd")).toThrow(/invalid/);
    expect(ipfsPathFromUrl("ipfs://bafybeigdyrzt5example/context.jsonld")).toBe(
      "bafybeigdyrzt5example/context.jsonld"
    );
  });

  it("refuses hosts that resolve to a private address", async () => {
    lookupMock.mockResolvedValue([{ address: "10.1.2.3", family: 4 }] as never);
    await expect(
      fetchSafeRemoteJson("https://metadata.example/latest")
    ).rejects.toThrow(/not allowed/);
  });

  it("fetches a public HTTPS document without following redirects", async () => {
    const remoteDoc = { "@context": { remote: "https://remote.example#" } };
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: { get: () => null },
      arrayBuffer: async () => Buffer.from(JSON.stringify(remoteDoc)),
    }) as unknown as typeof fetch;

    await expect(
      fetchSafeRemoteJson("https://remote.example/ctx")
    ).resolves.toEqual(remoteDoc);

    expect(global.fetch).toHaveBeenCalledWith(
      expect.any(URL),
      expect.objectContaining({ redirect: "manual" })
    );
  });

  it("follows an HTTPS redirect to another public host", async () => {
    const remoteDoc = { "@context": { remote: "https://remote.example#" } };
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 302,
        headers: { get: (name: string) => (name === "location" ? "https://cdn.example/ctx.jsonld" : null) },
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: { get: () => null },
        arrayBuffer: async () => Buffer.from(JSON.stringify(remoteDoc)),
      }) as unknown as typeof fetch;

    await expect(
      fetchSafeRemoteJson("https://remote.example/ctx")
    ).resolves.toEqual(remoteDoc);
    expect(global.fetch).toHaveBeenCalledTimes(2);
  });

  it("refuses a redirect onto a loopback address", async () => {
    global.fetch = jest.fn().mockResolvedValue({
      ok: false,
      status: 302,
      headers: {
        get: (name: string) =>
          name === "location" ? "https://127.0.0.1/secret" : null,
      },
    }) as unknown as typeof fetch;

    await expect(
      fetchSafeRemoteJson("https://remote.example/ctx")
    ).rejects.toThrow(/not allowed/);
  });
});
