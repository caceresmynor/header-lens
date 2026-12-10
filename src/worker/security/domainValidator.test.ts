import { describe, expect, it } from "vitest";
import { validateDomain } from "./domainValidator";

describe("validateDomain (anti-SSRF)", () => {
  describe("valid public FQDNs", () => {
    it("accepts a plain lowercase domain", () => {
      expect(validateDomain("example.com")).toEqual({
        ok: true,
        domain: "example.com",
      });
    });

    it("trims surrounding whitespace, strips https:// scheme, and lowercases", () => {
      expect(validateDomain("   HTTPS://Sub.Example.COM/   ")).toEqual({
        ok: true,
        domain: "sub.example.com",
      });
    });

    it("strips optional http:// scheme and trailing DNS root dot", () => {
      expect(validateDomain("http://API.Cloudflare.com.")).toEqual({
        ok: true,
        domain: "api.cloudflare.com",
      });
    });

    it("accepts multi-level domains with digits and internal hyphens", () => {
      expect(validateDomain("edge-01.security-lab.co.uk")).toEqual({
        ok: true,
        domain: "edge-01.security-lab.co.uk",
      });
    });

    it("accepts valid ASCII punycode domains and IDN TLDs", () => {
      expect(validateDomain("xn--mnchen-3ya.de")).toEqual({
        ok: true,
        domain: "xn--mnchen-3ya.de",
      });
      expect(validateDomain("example.xn--p1ai")).toEqual({
        ok: true,
        domain: "example.xn--p1ai",
      });
    });
  });

  describe("literal IPv4 and IPv6 rejection", () => {
    it("rejects standard dotted-quad IPv4 addresses (loopback, private, metadata, public)", () => {
      for (const ip of [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "8.8.8.8",
        "http://127.0.0.1/",
      ]) {
        const result = validateDomain(ip);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("IP_LITERAL_NOT_ALLOWED");
        }
      }
    });

    it("rejects hexadecimal IPv4 encodings", () => {
      for (const ip of ["0x7f000001", "0x7f.0.0.1", "0x7f.0x00.0x00.0x01"]) {
        const result = validateDomain(ip);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("IP_LITERAL_NOT_ALLOWED");
        }
      }
    });

    it("rejects octal and decimal integer IPv4 encodings", () => {
      for (const ip of ["0177.0.0.1", "017700000001", "2130706433", "127.1"]) {
        const result = validateDomain(ip);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("IP_LITERAL_NOT_ALLOWED");
        }
      }
    });

    it("rejects IPv6 literals (bracketed, bare, and IPv4-mapped)", () => {
      for (const ip of [
        "[::1]",
        "http://[::1]/",
        "::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "[2001:db8::1]",
      ]) {
        const result = validateDomain(ip);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("IP_LITERAL_NOT_ALLOWED");
        }
      }
    });
  });

  describe("localhost and reserved suffixes", () => {
    it("rejects localhost", () => {
      const result = validateDomain("http://localhost");
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("LOCALHOST_NOT_ALLOWED");
      }
    });

    it("rejects .localhost, .local, .internal, .lan, and .home.arpa suffixes", () => {
      for (const host of [
        "app.localhost",
        "printer.local",
        "metadata.google.internal",
        "router.lan",
        "nas.home.arpa",
        "server.localdomain",
      ]) {
        const result = validateDomain(host);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("RESERVED_SUFFIX_NOT_ALLOWED");
        }
      }
    });
  });

  describe("ports, credentials, schemes, paths, and queries", () => {
    it("rejects explicit ports", () => {
      for (const input of [
        "example.com:8080",
        "https://example.com:443",
        "example.com:80",
      ]) {
        const result = validateDomain(input);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("PORT_NOT_ALLOWED");
        }
      }
    });

    it("rejects embedded userinfo credentials (user@host)", () => {
      for (const input of [
        "admin@example.com",
        "https://user:pass@example.com",
        "https://example.com@127.0.0.1",
      ]) {
        const result = validateDomain(input);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("CREDENTIALS_NOT_ALLOWED");
        }
      }
    });

    it("rejects unsupported schemes and protocol-relative URLs", () => {
      for (const input of [
        "ftp://example.com",
        "file:///etc/passwd",
        "gopher://example.com",
        "javascript:alert(1)",
        "//example.com",
      ]) {
        const result = validateDomain(input);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("UNSUPPORTED_SCHEME");
        }
      }
    });

    it("rejects non-root paths, path traversal, queries, and fragments", () => {
      for (const input of [
        "https://example.com/admin",
        "https://example.com/../../etc/passwd",
        "https://example.com/?next=http://127.0.0.1",
        "example.com?foo=bar",
        "https://example.com#section",
      ]) {
        const result = validateDomain(input);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("PATH_OR_QUERY_NOT_ALLOWED");
        }
      }
    });

    it("rejects backslashes, percent-encoding, control chars, whitespace, and non-ASCII bypasses", () => {
      for (const input of [
        "example.com\\@127.0.0.1",
        "example.com%2f127.0.0.1",
        "example .com",
        "example.com\r\nX-Injected: true",
        "127\u30020\u30020\u30021",
      ]) {
        const result = validateDomain(input);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("INVALID_CHARACTERS");
        }
      }
    });
  });

  describe("domain structure and TLD checks", () => {
    it("rejects empty or whitespace-only input", () => {
      const result = validateDomain("   ");
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("EMPTY_INPUT");
      }
    });

    it("rejects domains without a valid TLD", () => {
      for (const input of ["intranet", "my-server", "example.123", "example.a"]) {
        const result = validateDomain(input);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("INVALID_TLD");
        }
      }
    });

    it("rejects malformed labels, consecutive dots, leading/trailing hyphens, and oversized inputs", () => {
      const oversizedLabel = `${"a".repeat(64)}.com`;
      const oversizedDomain = `${"a".repeat(50)}.${"b".repeat(50)}.${"c".repeat(50)}.${"d".repeat(50)}.${"e".repeat(50)}.com`;

      for (const input of [
        "-bad.example.com",
        "bad-.example.com",
        "a..b.com",
        ".example.com",
        "bad_label.example.com",
        oversizedLabel,
      ]) {
        const result = validateDomain(input);
        expect(result.ok).toBe(false);
        if (!result.ok) {
          expect(result.code).toBe("INVALID_DOMAIN_FORMAT");
        }
      }

      const tooLong = validateDomain(oversizedDomain);
      expect(tooLong.ok).toBe(false);
      if (!tooLong.ok) {
        expect(tooLong.code).toBe("INPUT_TOO_LONG");
      }
    });
  });
});
