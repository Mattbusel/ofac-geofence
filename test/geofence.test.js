import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createGeofence, check, parseIp, coverage, fetchRegions, UPGRADE_URL } from "../src/index.js";

const data = JSON.parse(readFileSync(new URL("../data/country.json", import.meta.url)));
const firstHost = (cidr) => { const [a] = cidr.split("/"); return a.includes(":") ? a.replace(/::$/, "::1") : a.replace(/\.0$/, ".1"); };

test("parseIp handles v4, v6, mapped, junk", () => {
  assert.deepEqual(parseIp("1.2.3.4"), { family: 4, n: 16909060 });
  assert.equal(parseIp("::ffff:1.2.3.4").family, 4);
  assert.equal(parseIp("2001:db8::1").family, 6);
  assert.equal(parseIp("256.1.1.1"), null);
  assert.equal(parseIp("nope"), null);
  assert.equal(parseIp("1::2::3"), null);
});

test("free tier blocks Iran, North Korea, Cuba (v4 and v6)", async () => {
  const gf = await createGeofence({ key: null });
  for (const [cc, region] of [["IR", "iran"], ["KP", "north-korea"], ["CU", "cuba"]]) {
    const ip = firstHost(data.countries[cc].v4[0]);
    assert.equal(gf.check(ip).blocked, true, cc);
    assert.equal(gf.check(ip).region, region);
    if (data.countries[cc].v6.length) assert.equal(gf.check(firstHost(data.countries[cc].v6[0])).region, region);
  }
  assert.equal(gf.check("175.45.176.10").region, "north-korea");
  assert.equal(gf.check("::ffff:175.45.176.10").region, "north-korea");
});

test("free tier flags Russian/Ukrainian space for a region check, does not block it", async () => {
  const gf = await createGeofence({ key: null });
  const r = gf.check("5.3.41.7"); // Simferopol per operator data, registered RU
  assert.equal(r.blocked, false);
  assert.equal(r.regionCheck, "required");
  assert.equal(r.upgrade, UPGRADE_URL);
  const us = gf.check("8.8.8.8");
  assert.equal(us.blocked, false);
  assert.equal(us.regionCheck, undefined);
  assert.equal(gf.check("garbage").valid, false);
});

test("region tier blocks Crimea / DNR / LNR lists", async () => {
  const gf = await createGeofence({ regions: { crimea: ["5.3.41.0/24"], lnr: ["185.149.196.0/22"], dnr: ["2a00:1:2::/48"] } });
  assert.equal(gf.check("5.3.41.7").region, "crimea");
  assert.equal(gf.check("185.149.199.255").region, "lnr");
  assert.equal(gf.check("2a00:1:2:ffff::9").region, "dnr");
  assert.equal(gf.check("5.3.42.1").regionCheck, undefined); // region tier: no upsell note
});

test("fetchRegions verifies sha256 and sends the key", async () => {
  const files = { "crimea.ipv4.txt": "5.3.41.0/24\n", "dnr.ipv4.txt": "# c\n31.133.64.0/20\n", "lnr.ipv4.txt": "185.149.196.0/22\n" };
  const manifest = { built_at: "2026-12-13T00:00:00Z", files: Object.fromEntries(Object.entries(files).map(([k, v]) => [k, { sha256: createHash("sha256").update(v).digest("hex") }])) };
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("base64");
  const mbody = JSON.stringify(manifest);
  let sig = sign(null, Buffer.from(mbody), privateKey).toString("base64");
  const seen = [];
  const fake = async (url, { headers }) => {
    seen.push(headers.authorization);
    const name = url.split("/").pop();
    if (name === "manifest.json") return { ok: true, text: async () => mbody };
    if (name === "manifest.json.sig") return { ok: true, text: async () => sig };
    return { ok: true, text: async () => files[name] };
  };
  const gf = await createGeofence({ key: "k1", fetch: fake, feedBase: "https://x/v1/geofence", publicKey: pub });
  assert.equal(gf.feed.tier, "region");
  assert.equal(gf.check("31.133.70.1").region, "dnr");
  assert.ok(seen.every((h) => h === "Bearer k1"));
  const bad = async (url, o) => { const r = await fake(url, o); return url.endsWith("lnr.ipv4.txt") ? { ok: true, text: async () => "1.1.1.0/24\n" } : r; };
  await assert.rejects(fetchRegions({ key: "k1", fetch: bad, base: "https://x", publicKey: pub }), /sha256 mismatch/);
  await assert.rejects(fetchRegions({ key: "k1", fetch: fake, base: "https://x" }), /bad manifest signature/); // wrong key
  sig = sign(null, Buffer.from(mbody + " "), privateKey).toString("base64");
  await assert.rejects(fetchRegions({ key: "k1", fetch: fake, base: "https://x", publicKey: pub }), /bad manifest signature/);
});

test("one-shot check and coverage", async () => {
  assert.equal((await check("175.45.176.1")).blocked, true);
  assert.deepEqual(coverage().covers, ["iran", "north-korea", "cuba"]);
  assert.ok(coverage().notCovered.length === 3);
  assert.match(coverage().excluded.syria, /no longer in effect/);
});
