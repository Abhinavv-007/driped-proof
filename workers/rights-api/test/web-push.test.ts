import { describe, expect, it } from "vitest";
import { allowedPushEndpoint, deriveWebPushKeyMaterial, vapidToken } from "../src/web-push.js";

const decoder = new TextDecoder();

function decode(value: string): Uint8Array {
  const normalized = value.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(`${normalized}${"=".repeat((4 - (normalized.length % 4)) % 4)}`);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function encode(value: Uint8Array): string {
  let binary = "";
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function join(value: string): string {
  return value.replace(/\s+/gu, "");
}

describe("Web Push", () => {
  it("matches the RFC 8291 P-256 and aes128gcm test vector", async () => {
    const asPublic = decode(
      join(
        "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIg Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
      )
    );
    const uaPublic = decode(
      join(
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV- JvLexhqUzORcx aOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
      )
    );
    const uaPrivate = decode("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94");
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      {
        kty: "EC",
        crv: "P-256",
        x: encode(uaPublic.slice(1, 33)),
        y: encode(uaPublic.slice(33, 65)),
        d: encode(uaPrivate),
        ext: true,
        key_ops: ["deriveBits"]
      },
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"]
    );
    const publicKey = await crypto.subtle.importKey(
      "raw",
      asPublic,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
    const sharedSecret = new Uint8Array(
      await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256)
    );
    expect(encode(sharedSecret)).toBe("kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs");
    const material = await deriveWebPushKeyMaterial(
      sharedSecret,
      decode("BTBZMqHH6r4Tts7J_aSIgg"),
      decode("DGv6ra1nlYgDCS1FRnbzlw"),
      uaPublic,
      asPublic
    );
    expect(encode(material.contentEncryptionKey)).toBe("oIhVW04MRdy2XN9CiKLxTg");
    expect(encode(material.nonce)).toBe("4h_95klXJ5E_qnoN");
    const key = await crypto.subtle.importKey(
      "raw",
      material.contentEncryptionKey,
      { name: "AES-GCM" },
      false,
      ["encrypt"]
    );
    const plaintext = new Uint8Array([
      ...new TextEncoder().encode("When I grow up, I want to be a watermelon"),
      2
    ]);
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: material.nonce }, key, plaintext)
    );
    expect(encode(ciphertext)).toBe(
      "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1Vh jVkHsUoEsbI_0LpXMuGvnzQ".replace(
        /\s/gu,
        ""
      )
    );
  });

  it("limits endpoints to HTTPS push-service hosts", () => {
    expect(allowedPushEndpoint("https://fcm.googleapis.com/fcm/send/token")).not.toBeNull();
    expect(allowedPushEndpoint("http://fcm.googleapis.com/fcm/send/token")).toBeNull();
    expect(allowedPushEndpoint("https://127.0.0.1/push")).toBeNull();
  });

  it("signs a VAPID token for the endpoint origin with at most twelve hours of validity", async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify"
    ]);
    const privateKey = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
    const now = 1_800_000_000;
    const jwt = await vapidToken(
      "https://fcm.googleapis.com/send/example",
      {
        VAPID_PRIVATE_KEY: encode(privateKey),
        VAPID_SUBJECT: "mailto:configured-operator@example.invalid"
      },
      now
    );
    const [header, claims, signature] = jwt.split(".");
    expect(header).toBeDefined();
    expect(signature).toBeDefined();
    const payload = JSON.parse(decoder.decode(decode(claims ?? ""))) as {
      aud: string;
      exp: number;
    };
    expect(payload.aud).toBe("https://fcm.googleapis.com");
    expect(payload.exp).toBe(now + 12 * 60 * 60);
  });
});
