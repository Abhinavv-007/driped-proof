import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import {
  canonicalizeDkimBody,
  canonicalizeDkimHeaders,
  dkimBase64,
  dkimUtf8,
  dohResolveTxt,
  verifyDkim
} from "../src/index.js";

const NOW = 2_000_000_000;
const ED_SEED = Uint8Array.from({ length: 32 }, (_value, index) => index + 1);

interface SignedFixture {
  raw: Uint8Array;
  record: string;
}

async function makeEdFixture(
  options: {
    body?: string;
    now?: number;
    expiry?: number;
    bodyLength?: number;
    subject?: string;
  } = {}
): Promise<SignedFixture> {
  const body = dkimUtf8(options.body ?? "The message body.\r\n");
  const time = options.now ?? NOW;
  const expiry = options.expiry ?? time + 3600;
  const bodyMode = "relaxed" as const;
  const canonicalBody = canonicalizeDkimBody(body, bodyMode);
  const length = options.bodyLength;
  const signedBody = length === undefined ? canonicalBody : canonicalBody.slice(0, length);
  const bodyHash = dkimBase64(sha256(signedBody));
  const header = [
    "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;",
    ` d=example.test; s=mail; t=${time}; x=${expiry}; h=from:subject;`,
    ...(length === undefined ? [] : [` l=${length};`]),
    ` bh=${bodyHash}; b=`
  ].join("\r\n");
  const unsigned = dkimUtf8(
    `${header}\r\nFrom: User <user@example.test>\r\nSubject: ${options.subject ?? "Test"}\r\n\r\n${options.body ?? "The message body.\r\n"}`
  );
  const signingBytes = canonicalizeDkimHeaders(unsigned, ["from", "subject"], "relaxed");
  const signature = ed25519.sign(sha256(signingBytes), ED_SEED);
  const raw = dkimUtf8(
    `${header}${dkimBase64(signature)}\r\nFrom: User <user@example.test>\r\nSubject: ${options.subject ?? "Test"}\r\n\r\n${options.body ?? "The message body.\r\n"}`
  );
  return {
    raw,
    record: `v=DKIM1; k=ed25519; p=${dkimBase64(ed25519.getPublicKey(ED_SEED))}`
  };
}

async function makeRsaFixture(modulusLength: number): Promise<SignedFixture> {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength,
      publicExponent: Uint8Array.of(1, 0, 1),
      hash: "SHA-256"
    },
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;
  const body = dkimUtf8("RSA message.\r\n");
  const hash = dkimBase64(sha256(canonicalizeDkimBody(body, "relaxed")));
  const header =
    `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.test; s=rsa; ` +
    `t=${NOW}; x=${NOW + 3600}; h=from:subject; bh=${hash}; b=`;
  const unsigned = dkimUtf8(
    `${header}\r\nFrom: User <user@example.test>\r\nSubject: RSA\r\n\r\nRSA message.\r\n`
  );
  const signingBytes = canonicalizeDkimHeaders(unsigned, ["from", "subject"], "relaxed");
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, keyPair.privateKey, signingBytes)
  );
  const raw = dkimUtf8(
    `${header}${dkimBase64(signature)}\r\nFrom: User <user@example.test>\r\nSubject: RSA\r\n\r\nRSA message.\r\n`
  );
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey));
  return { raw, record: `v=DKIM1; k=rsa; p=${dkimBase64(publicKey)}` };
}

describe("DKIM verification", () => {
  it("verifies the RFC 8463 Ed25519-SHA256 signed-message example", async () => {
    const raw = dkimUtf8(
      [
        "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;",
        " d=football.example.com; i=@football.example.com;",
        " q=dns/txt; s=brisbane; t=1528637909; h=from : to :",
        " subject : date : message-id : from : subject : date;",
        " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;",
        " b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus",
        " Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
        "From: Joe SixPack <joe@football.example.com>",
        "To: Suzie Q <suzie@shopping.example.net>",
        "Subject: Is dinner ready?",
        "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)",
        "Message-ID: <20030712040037.46341.5F8J@football.example.com>",
        "",
        "Hi.",
        "",
        "We lost the game.  Are you hungry yet?",
        "",
        "Joe.",
        ""
      ].join("\r\n")
    );
    const result = await verifyDkim(raw, {
      now: 1_528_637_910,
      resolveTxt: async () => ({
        records: ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="],
        ad: true
      })
    });
    expect(result.result).toBe("pass");
    expect(result.domain).toBe("football.example.com");
    expect(result.dnssec).toBe(true);
  });

  it("verifies the RFC 8463 RSA-SHA256 signed-message example", async () => {
    const raw = dkimUtf8(
      [
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;",
        " d=football.example.com; i=@football.example.com;",
        " q=dns/txt; s=test; t=1528637909; h=from : to : subject :",
        " date : message-id : from : subject : date;",
        " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;",
        " b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3",
        " DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz",
        " dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=",
        "From: Joe SixPack <joe@football.example.com>",
        "To: Suzie Q <suzie@shopping.example.net>",
        "Subject: Is dinner ready?",
        "Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)",
        "Message-ID: <20030712040037.46341.5F8J@football.example.com>",
        "",
        "Hi.",
        "",
        "We lost the game.  Are you hungry yet?",
        "",
        "Joe.",
        ""
      ].join("\r\n")
    );
    const result = await verifyDkim(raw, {
      now: 1_528_637_910,
      resolveTxt: async () => ({
        records: [
          "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB"
        ],
        ad: true
      })
    });
    expect(result.result).toBe("pass");
  });

  it("verifies self-generated Ed25519 and RSA signatures", async () => {
    const ed = await makeEdFixture();
    expect(
      (
        await verifyDkim(ed.raw, {
          now: NOW,
          resolveTxt: async () => ({ records: [ed.record], ad: false })
        })
      ).result
    ).toBe("pass");

    const rsa = await makeRsaFixture(2048);
    expect(
      (
        await verifyDkim(rsa.raw, {
          now: NOW,
          resolveTxt: async () => ({ records: [rsa.record], ad: false })
        })
      ).result
    ).toBe("pass");
  });

  it("rejects tampering, expired signatures, and multiple From headers", async () => {
    const fixture = await makeEdFixture();
    const options = {
      now: NOW,
      resolveTxt: async () => ({ records: [fixture.record], ad: false })
    };
    const tamperedBody = dkimUtf8(
      new TextDecoder().decode(fixture.raw).replace("The message body.", "A changed body.")
    );
    const tamperedHeader = dkimUtf8(
      new TextDecoder().decode(fixture.raw).replace("Subject: Test", "Subject: Changed")
    );
    expect((await verifyDkim(tamperedBody, options)).result).toBe("fail");
    expect((await verifyDkim(tamperedHeader, options)).result).toBe("fail");

    const expired = await makeEdFixture({ now: NOW - 1000, expiry: NOW - 1 });
    const expiredResult = await verifyDkim(expired.raw, {
      now: NOW,
      resolveTxt: async () => ({ records: [expired.record], ad: false })
    });
    expect(expiredResult).toMatchObject({ result: "fail", reason: "signature_expired" });

    const duplicateFrom = dkimUtf8(
      `${new TextDecoder().decode(fixture.raw).replace("Subject:", "From: other@example.test\r\nSubject:")}`
    );
    expect((await verifyDkim(duplicateFrom, options)).reason).toBe("multiple_from_headers");
  });

  it("requires explicit permission for l= partial-body signatures and flags weak RSA keys", async () => {
    const partial = await makeEdFixture({ bodyLength: 5 });
    const options = {
      now: NOW,
      resolveTxt: async () => ({ records: [partial.record], ad: false })
    };
    expect((await verifyDkim(partial.raw, options)).result).toBe("fail");
    expect(await verifyDkim(partial.raw, { ...options, partialBody: true })).toMatchObject({
      result: "pass",
      warnings: ["partial_body_l_tag"]
    });

    const weak = await makeRsaFixture(1024);
    const result = await verifyDkim(weak.raw, {
      now: NOW,
      resolveTxt: async () => ({ records: [weak.record], ad: false })
    });
    expect(result.result).toBe("pass");
    expect(result.warnings).toContain("rsa_key_below_2048_bits");
  });

  it("reports resolver failures and DNSSEC from DNS-over-HTTPS", async () => {
    const fixture = await makeEdFixture();
    expect(
      await verifyDkim(fixture.raw, {
        now: NOW,
        resolveTxt: async () => {
          throw new Error("offline");
        }
      })
    ).toMatchObject({ result: "temperror", reason: "dns_lookup_failed" });
    const resolved = await dohResolveTxt(
      "mail._domainkey.example.test",
      async () =>
        new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [{ data: '"v=DKIM1; k=ed25519; " "p=abc="' }]
          }),
          { status: 200 }
        )
    );
    expect(resolved).toEqual({ records: ["v=DKIM1; k=ed25519; p=abc="], ad: true });
  });
});
