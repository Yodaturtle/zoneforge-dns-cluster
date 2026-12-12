import { describe, expect, it } from "vitest";
import { acmeCredentialsBlock } from "$features/federation/acme";

describe("credentials block for DNS Multi", () => {
  it("names the provider httpreq and the three lego variables in fixed order", () => {
    const block = acmeCredentialsBlock({
      endpoint: "https://dns.example.org/api/v1/acme/httpreq",
      username: "acme-abcdefghijklmnop",
      password: "zfac_secret",
    });
    expect(block.split("\n")).toEqual([
      "dns_multi_provider = httpreq",
      "HTTPREQ_ENDPOINT=https://dns.example.org/api/v1/acme/httpreq",
      "HTTPREQ_USERNAME=acme-abcdefghijklmnop",
      "HTTPREQ_PASSWORD=zfac_secret",
    ]);
  });
});
