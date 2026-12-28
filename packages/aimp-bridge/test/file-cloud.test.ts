import { afterEach, expect, it, vi } from "vitest";
import {
  cloudCheck, cloudGet, cloudGrant, cloudPut, grantGet, grantPut, isCloudGrant,
  type CloudConfig,
} from "../src/file-cloud.ts";

const config: CloudConfig = {
  kind: "s3", account: "1".repeat(32), bucket: "example-test",
  accessKeyId: "testaccess", secretAccessKey: "fixture-only",
};
const key = "a".repeat(64);
const signal = new AbortController().signal;
const data = Buffer.from("sample");
const origin = "https://" + config.account + ".r2.cloudflarestorage.com";

function stub() {
  const send = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", send);
  return send;
}
afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

it("checks connectivity with a signed HEAD on a random key, without listing or creating objects", async () => {
  const send = stub();
  send.mockResolvedValueOnce(new Response(null, { status: 404 }))
    .mockResolvedValueOnce(new Response(null, { status: 200 }));
  for (let i = 0; i < 2; i++) {
    expect(await cloudCheck(config, signal)).toEqual({ code: "ready" });
    const [input, init] = send.mock.calls[i]!;
    const url = new URL(String(input));
    expect(url.origin).toBe(origin);
    expect(url.pathname).toMatch(/^\/example-test\/aimp-v1\/[0-9a-f]{64}$/);
    expect(url.searchParams.get("X-Amz-Expires")).toBe("60");
    expect(url.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
    expect(init).toMatchObject({ method: "HEAD", redirect: "manual", body: undefined });
  }
  expect(send.mock.calls[0]![0]).not.toBe(send.mock.calls[1]![0]);
});

it("grants an immutable PUT and independent GET without exposing the signing secret", async () => {
  const send = stub();
  const put = await cloudGrant(config, key, "PUT", 300);
  const get = await cloudGrant(config, key, "GET", 300);
  for (const url of [put, get]) {
    expect(new URL(url).pathname).toBe("/example-test/aimp-v1/" + key);
    expect(new URL(url).searchParams.get("X-Amz-Expires")).toBe("300");
    expect(url).not.toContain(config.secretAccessKey);
  }
  expect(isCloudGrant(get, "GET")).toBe(true);
  expect(isCloudGrant(put, "PUT")).toBe(true);
  expect(isCloudGrant(put, "GET")).toBe(false);
  expect(isCloudGrant(get, "PUT")).toBe(false);
  send.mockResolvedValueOnce(new Response(null, { status: 200 }))
    .mockResolvedValueOnce(new Response("sample"));
  await grantPut(put, data, signal);
  expect(send.mock.calls[0]![1]).toMatchObject({
    method: "PUT", redirect: "manual", headers: { "If-None-Match": "*" },
  });
  expect(new URL(put).searchParams.get("X-Amz-SignedHeaders")).toBe("host;if-none-match");
  expect(await grantGet(get, data.length, signal)).toEqual(data);
  expect(send.mock.calls[1]![1]).toMatchObject({ method: "GET", redirect: "manual" });
});

it("rejects forged origins, noncanonical keys, unknown parameters and expired grants before fetching", async () => {
  const send = stub();
  vi.useFakeTimers();
  const url = await cloudGrant(config, key, "GET", 30);
  for (const forged of [
    url.replace("https://", "http://"), url.replace(origin, origin + ".example.com"),
    url.replace(origin, origin + "@example.com"), url.replace(origin, origin + ":8443"),
    url.replace("example-test", "../example-test"), url.replace(key, "%2f" + key),
    url.replace("aimp-v1/", "other/"), url.replace("example-test", "UPPERCASE"),
    url + "&X-Amz-Expires=100", url + "#fragment", url.replace(key, key.toUpperCase()),
  ]) {
    expect(isCloudGrant(forged, "GET")).toBe(false);
    await expect(grantGet(forged, 32, signal)).rejects.toThrow(/^denied$/);
  }
  vi.advanceTimersByTime(30_001);
  await expect(grantGet(url, 32, signal)).rejects.toThrow(/^expired$/);
  await expect(cloudGrant(config, key, "GET", 86_401)).rejects.toThrow(/^expired$/);
  await expect(cloudGrant(config, key, "GET", 0)).rejects.toThrow(/^expired$/);
  await expect(cloudGet(config, "../bad", 32, signal)).rejects.toThrow(/^integrity_failed$/);
  expect(await cloudCheck({ ...config, account: "foo.example" }, signal)).toEqual({ code: "unconfigured" });
  expect(send).not.toHaveBeenCalled();
});

it("rejects excess, partial and truncated objects, including responses without Content-Length", async () => {
  const send = stub();
  send.mockResolvedValueOnce(new Response("sample", { headers: { "Content-Length": "7" } }))
    .mockResolvedValueOnce(new Response("sample"))
    .mockResolvedValueOnce(new Response("part", { status: 206 }))
    .mockResolvedValueOnce(new Response("part", { headers: { "Content-Length": "6" } }))
    .mockResolvedValueOnce(new Response("part", { headers: { "Content-Length": "1" } }));
  for (const limit of [6, 5, 6, 6, 6]) {
    await expect(cloudGet(config, key, limit, signal)).rejects.toThrow(/^integrity_failed$/);
  }
  await expect(cloudPut(config, key, Buffer.alloc(0), signal)).rejects.toThrow(/^quota$/);
  await expect(cloudPut(config, key, Buffer.alloc(40 * 1024 * 1024 + 1), signal)).rejects.toThrow(/^quota$/);
  expect(send).toHaveBeenCalledTimes(5);
});

it("maps object absence separately from failures and never repeats an ambiguous write", async () => {
  const send = stub();
  send.mockResolvedValueOnce(new Response(null, { status: 404 }))
    .mockResolvedValueOnce(new Response("private provider detail", { status: 412 }))
    .mockRejectedValueOnce(new Error("private URL or provider detail"));
  expect(await cloudGet(config, key, 16, signal)).toBeNull();
  await expect(cloudPut(config, key, data, signal)).rejects.toThrow(/^integrity_failed$/);
  await expect(cloudPut(config, key, data, signal)).rejects.toThrow(/^unknown$/);
  expect(send).toHaveBeenCalledTimes(3);
});

it("sanitizes denials and redirects, distinguishing network and timeout errors", async () => {
  const send = stub();
  for (const [status, code] of [[403, "denied"], [307, "denied"], [429, "quota"], [503, "unavailable"]] as const) {
    send.mockResolvedValueOnce(new Response("private provider detail", { status, headers: { Location: "https://example.com" } }));
    expect(await cloudCheck(config, signal)).toEqual({ code });
  }
  send.mockRejectedValueOnce(new TypeError("query string", { cause: { code: "ECONNREFUSED" } }));
  expect(await cloudCheck(config, signal)).toEqual({ code: "refused" });
  expect(await cloudCheck(config, AbortSignal.abort())).toEqual({ code: "timeout" });
  expect(send).toHaveBeenCalledTimes(5);
});
