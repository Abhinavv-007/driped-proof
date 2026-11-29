import { env } from "cloudflare:test";
import { beforeEach } from "vitest";

beforeEach(async () => {
  const registry = env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
  await registry.setR2Budget({
    writesFrozen: false,
    readsFrozen: false,
    reasons: [],
    storageBytes: 0,
    classA: 0,
    classB: 0,
    checkedAt: Date.now()
  });
});
