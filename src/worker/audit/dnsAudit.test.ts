import { describe, expect, it, vi } from "vitest";
import { auditDns, normalizeTxtData } from "./dnsAudit";

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/dns-json" },
  });
}

describe("auditDns (Cloudflare DoH posture inspector)", () => {
  it("normalizes multi-chunk quoted TXT strings cleanly", () => {
    expect(
      normalizeTxtData('"v=spf1 include:_spf.google.com " "-all"'),
    ).toBe("v=spf1 include:_spf.google.com -all");
  });

  it("evaluates optimal SPF (-all), DMARC (p=reject), CAA, and DNSSEC (AD=true)", async () => {
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const name = url.searchParams.get("name");
      const type = url.searchParams.get("type");

      if (name === "hardened.example" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          AD: true,
          Answer: [
            {
              name: "hardened.example.",
              type: 16,
              data: '"v=spf1 include:_spf.cloudflare.com -all"',
            },
          ],
        });
      }

      if (name === "_dmarc.hardened.example" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          AD: true,
          Answer: [
            {
              name: "_dmarc.hardened.example.",
              type: 16,
              data: '"v=DMARC1; p=reject; sp=reject; adkim=s"',
            },
          ],
        });
      }

      if (name === "hardened.example" && type === "CAA") {
        return jsonResponse({
          Status: 0,
          AD: true,
          Answer: [
            {
              name: "hardened.example.",
              type: 257,
              data: '0 issue "letsencrypt.org"',
            },
          ],
        });
      }

      throw new Error(`Unexpected DoH query: ${url.toString()}`);
    });

    const dns = await auditDns("hardened.example", { fetchFn: mockFetch });

    expect(dns.spf.policy).toBe("hardfail");
    expect(dns.spf.recordCount).toBe(1);
    expect(dns.dmarc.policy).toBe("reject");
    expect(dns.caa.status).toBe("present");
    expect(dns.caa.records).toEqual(['0 issue "letsencrypt.org"']);
    expect(dns.dnssec).toEqual({ status: "validated", adFlag: true });
  });

  it("detects SPF ~all (softfail), DMARC p=none, missing CAA, and AD=false", async () => {
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const name = url.searchParams.get("name");
      const type = url.searchParams.get("type");

      if (name === "soft.example" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          AD: false,
          Answer: [
            { name: "soft.example.", type: 16, data: '"v=spf1 mx ~all"' },
          ],
        });
      }

      if (name === "_dmarc.soft.example" && type === "TXT") {
        return jsonResponse({
          Status: 0,
          AD: false,
          Answer: [
            {
              name: "_dmarc.soft.example.",
              type: 16,
              data: '"v=DMARC1; p=none; rua=mailto:dmarc@soft.example"',
            },
          ],
        });
      }

      return jsonResponse({ Status: 0, AD: false });
    });

    const dns = await auditDns("soft.example", { fetchFn: mockFetch });

    expect(dns.spf.policy).toBe("softfail");
    expect(dns.dmarc.policy).toBe("none");
    expect(dns.caa.status).toBe("missing");
    expect(dns.dnssec).toEqual({ status: "not_validated", adFlag: false });
  });

  it("detects unsafe SPF +all and duplicate SPF records", async () => {
    const passAllFetch: typeof fetch = vi.fn(async (input) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      if (url.searchParams.get("type") === "TXT" && url.searchParams.get("name") === "open.example") {
        return jsonResponse({
          Status: 0,
          AD: false,
          Answer: [{ name: "open.example.", type: 16, data: '"v=spf1 +all"' }],
        });
      }
      return jsonResponse({ Status: 0, AD: false });
    });

    const openDns = await auditDns("open.example", { fetchFn: passAllFetch });
    expect(openDns.spf.policy).toBe("pass_all");

    const duplicateFetch: typeof fetch = vi.fn(async (input) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      if (url.searchParams.get("type") === "TXT" && url.searchParams.get("name") === "dup.example") {
        return jsonResponse({
          Status: 0,
          AD: false,
          Answer: [
            { name: "dup.example.", type: 16, data: '"v=spf1 include:a.example -all"' },
            { name: "dup.example.", type: 16, data: '"v=spf1 include:b.example ~all"' },
          ],
        });
      }
      return jsonResponse({ Status: 0, AD: false });
    });

    const dupDns = await auditDns("dup.example", { fetchFn: duplicateFetch });
    expect(dupDns.spf.policy).toBe("multiple");
    expect(dupDns.spf.recordCount).toBe(2);
  });

  it("degrades gracefully when DoH queries fail or time out", async () => {
    const failingFetch: typeof fetch = vi.fn(async () => {
      throw new Error("network failure");
    });

    const dns = await auditDns("offline.example", { fetchFn: failingFetch });
    expect(dns.spf.policy).toBe("error");
    expect(dns.dmarc.policy).toBe("error");
    expect(dns.caa.status).toBe("error");
    expect(dns.dnssec.status).toBe("error");
  });
});
