import { lookup } from "dns/promises";
import { DocumentLoaderService } from "./document-loader.service";
import { JsonLdContextCache } from "./jsonld-context-cache";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

jest.mock("dns/promises", () => ({
  lookup: jest.fn(),
}));

const lookupMock = lookup as jest.MockedFunction<typeof lookup>;

describe("DocumentLoaderService", () => {
  let tempDir: string;
  const originalFetch = global.fetch;
  const originalFetchFlag = process.env.JSONLD_FETCH_EXTERNAL_CONTEXTS;

  beforeEach(() => {
    delete process.env.JSONLD_FETCH_EXTERNAL_CONTEXTS;
    JsonLdContextCache.reset();
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "doc-loader-"));
    fs.writeFileSync(
      path.join(tempDir, "manifest.json"),
      JSON.stringify({
        "https://example.com/static-context": "static.jsonld",
      })
    );
    fs.writeFileSync(
      path.join(tempDir, "static.jsonld"),
      JSON.stringify({ "@context": { static: "https://example.com#" } })
    );
    JsonLdContextCache.load([tempDir]);
    lookupMock.mockResolvedValue([{ address: "1.1.1.1", family: 4 }] as never);
  });

  afterEach(() => {
    JsonLdContextCache.reset();
    fs.rmSync(tempDir, { recursive: true, force: true });
    global.fetch = originalFetch;
    if (originalFetchFlag === undefined) {
      delete process.env.JSONLD_FETCH_EXTERNAL_CONTEXTS;
    } else {
      process.env.JSONLD_FETCH_EXTERNAL_CONTEXTS = originalFetchFlag;
    }
    jest.clearAllMocks();
  });

  it("resolves persistent contexts without fetching", async () => {
    const fetchMock = jest.fn();
    global.fetch = fetchMock as unknown as typeof fetch;

    const loader = await DocumentLoaderService.getDocumentLoader();
    const result = await loader("https://example.com/static-context");

    expect(result.document).toEqual({
      "@context": { static: "https://example.com#" },
    });
    expect(result.tag).toBe("static");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("fetches unknown contexts when not in the persistent cache", async () => {
    const remoteDoc = { "@context": { remote: "https://remote.example#" } };
    global.fetch = jest.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: { get: () => null },
      arrayBuffer: async () => Buffer.from(JSON.stringify(remoteDoc)),
    }) as unknown as typeof fetch;

    const loader = await DocumentLoaderService.getDocumentLoader();
    const result = await loader("https://remote.example/ctx");

    expect(result.document).toEqual(remoteDoc);
    expect(global.fetch).toHaveBeenCalledWith(
      expect.any(URL),
      expect.objectContaining({ redirect: "manual" })
    );
  });

  it("does not fetch HTTP or loopback context URLs", async () => {
    const fetchMock = jest.fn();
    global.fetch = fetchMock as unknown as typeof fetch;

    const loader = await DocumentLoaderService.getDocumentLoader();
    const httpResult = await loader("http://remote.example/ctx");
    const localResult = await loader("https://127.0.0.1/ctx");

    expect(httpResult.document).toBeUndefined();
    expect(localResult.document).toBeUndefined();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("does not fetch unknown contexts when external fetch is disabled", async () => {
    process.env.JSONLD_FETCH_EXTERNAL_CONTEXTS = "false";
    const fetchMock = jest.fn();
    global.fetch = fetchMock as unknown as typeof fetch;

    const loader = await DocumentLoaderService.getDocumentLoader();
    const persistent = await loader("https://example.com/static-context");
    const remote = await loader("https://remote.example/ctx");

    expect(persistent.document).toEqual({
      "@context": { static: "https://example.com#" },
    });
    expect(remote.document).toBeUndefined();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
