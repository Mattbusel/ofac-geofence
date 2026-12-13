// ofac-geofence: IP checks against OFAC comprehensively sanctioned jurisdictions.
// Free tier: country level (Iran, North Korea, Cuba) from RIR delegated stats, bundled.
// Region feed (key): Crimea/Sevastopol, so-called DNR and LNR, built daily from RIR registry data and
// RFC 8805 operator geofeeds. Country-level GeoIP cannot place these regions: most Crimean space is
// registered to Russia, and occupied-territory networks often geolocate to cities deep inside Russia.
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, verify } from "node:crypto";

export const UPGRADE_URL = "https://tensorust.com/geofence";
export const FEED_BASE = "https://feed.tensorust.com/v1/geofence";
const COUNTRY_REGION = { IR: "iran", KP: "north-korea", CU: "cuba" };
const PAID_REGIONS = ["crimea", "dnr", "lnr"];
const OPTIONAL_REGIONS = ["dnr-ambiguous"];
// Ed25519 key that signs the region feed manifest (manifest.json.sig).
export const FEED_PUBLIC_KEY = "W14eQfueWDCMOs8md5fXewlNSDA5UQnmk7rmkUM4Qzc=";
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
function verifyManifest(body, sigB64, pubB64) {
  const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(pubB64, "base64")]), format: "der", type: "spki" });
  return verify(null, Buffer.from(body), key, Buffer.from(sigB64.trim(), "base64"));
}

// ---------- IP parsing ----------
function v4(ip) {
  const p = ip.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const s of p) {
    if (!/^\d{1,3}$/.test(s)) return null;
    const x = Number(s);
    if (x > 255) return null;
    n = n * 256 + x;
  }
  return n;
}
function v6(ip) {
  let s = ip.toLowerCase();
  const pct = s.indexOf("%");
  if (pct >= 0) s = s.slice(0, pct);
  if (s.includes(".")) {
    // embedded IPv4 tail
    const i = s.lastIndexOf(":");
    const tail = v4(s.slice(i + 1));
    if (tail === null) return null;
    s = s.slice(0, i + 1) + ((tail >>> 16) & 0xffff).toString(16) + ":" + (tail & 0xffff).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null;
  const groups = [...head, ...Array(fill).fill("0"), ...tail];
  if (groups.length !== 8) return null;
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}
/** Parse an IP string. Returns {family:4, n:number} | {family:6, n:bigint} | null. IPv4-mapped IPv6 maps to 4. */
export function parseIp(ip) {
  if (typeof ip !== "string") return null;
  ip = ip.trim();
  if (ip.includes(":")) {
    const n = v6(ip);
    if (n === null) return null;
    if (n >> 32n === 0xffffn) return { family: 4, n: Number(n & 0xffffffffn) };
    return { family: 6, n };
  }
  const n = v4(ip);
  return n === null ? null : { family: 4, n };
}
function cidrRange(c) {
  const [addr, lenS] = c.split("/");
  const len = Number(lenS);
  const p = parseIp(addr);
  if (!p) throw new Error("bad cidr " + c);
  if (p.family === 4) {
    const size = 2 ** (32 - len);
    return { family: 4, a: p.n, b: p.n + size - 1 };
  }
  const size = 1n << BigInt(128 - len);
  return { family: 6, a: p.n, b: p.n + size - 1n };
}

// ---------- range index ----------
class RangeIndex {
  constructor() { this.v4 = []; this.v6 = []; }
  add(cidr, label) {
    const r = cidrRange(cidr);
    (r.family === 4 ? this.v4 : this.v6).push([r.a, r.b, label]);
  }
  seal() {
    const cmp = (x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0);
    this.v4.sort(cmp); this.v6.sort(cmp);
    return this;
  }
  find(p) {
    const arr = p.family === 4 ? this.v4 : this.v6;
    let lo = 0, hi = arr.length - 1, hit = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (arr[mid][0] <= p.n) { hit = mid; lo = mid + 1; } else hi = mid - 1;
    }
    // ranges can nest (registry text vs geofeed); scan back a little for a containing range
    for (let i = hit; i >= 0 && i > hit - 64; i--) if (arr[i][0] <= p.n && p.n <= arr[i][1]) return arr[i][2];
    return null;
  }
}

let FREE;
function freeData() {
  if (!FREE) FREE = JSON.parse(readFileSync(new URL("../data/country.json", import.meta.url), "utf8"));
  return FREE;
}

function buildIndexes(regionLists) {
  const data = freeData();
  const sanctioned = new RangeIndex();
  for (const [cc, fam] of Object.entries(data.countries))
    for (const c of [...fam.v4, ...fam.v6]) sanctioned.add(c, COUNTRY_REGION[cc]);
  for (const [region, cidrs] of Object.entries(regionLists || {}))
    for (const c of cidrs) sanctioned.add(c, region);
  const watch = new RangeIndex();
  for (const fam of Object.values(data.watch)) for (const c of [...fam.v4, ...fam.v6]) watch.add(c, "ru-ua");
  return { sanctioned: sanctioned.seal(), watch: watch.seal() };
}

/**
 * Create a geofence.
 * @param {object} [opts]
 * @param {string} [opts.key] Region-feed key (env TENSORUST_GEOFENCE_KEY). Without it, country level only.
 * @param {boolean} [opts.includeAmbiguous] Also block "Donetsk, RU-ROS" geofeed ranges (default false).
 * @param {Record<string,string[]>} [opts.regions] Pre-fetched region lists {crimea:[cidr..], dnr:[..], lnr:[..]}.
 * @param {string} [opts.feedBase] Override the feed URL.
 * @param {Function} [opts.fetch] fetch implementation (default globalThis.fetch).
 * @param {string|null} [opts.publicKey] Manifest signing key (base64 raw Ed25519); null skips the signature check.
 */
export async function createGeofence(opts = {}) {
  const key = opts.key ?? (typeof process !== "undefined" ? process.env.TENSORUST_GEOFENCE_KEY : undefined);
  let regions = opts.regions || null;
  let feed = { tier: regions ? "region" : "country", version: null };
  if (!regions && key) {
    const res = await fetchRegions({ key, base: opts.feedBase, fetch: opts.fetch, includeAmbiguous: opts.includeAmbiguous,
                                    ...(opts.publicKey !== undefined ? { publicKey: opts.publicKey } : {}) });
    regions = res.regions; feed = { tier: "region", version: res.version };
  }
  const idx = buildIndexes(regions);
  const regionTier = feed.tier === "region";
  return {
    feed,
    /** Check one IP. */
    check(ip) {
      const p = parseIp(ip);
      if (!p) return { ip, valid: false, blocked: false };
      const region = idx.sanctioned.find(p);
      if (region) return { ip, valid: true, blocked: true, region, tier: feed.tier };
      const inRuUa = idx.watch.find(p) !== null;
      if (inRuUa && !regionTier)
        return { ip, valid: true, blocked: false, region: null, tier: "country", regionCheck: "required",
                 note: "Russian/Ukrainian-registered address: Crimea, DNR and LNR need the region feed", upgrade: UPGRADE_URL };
      return { ip, valid: true, blocked: false, region: null, tier: feed.tier };
    },
  };
}

/** Fetch the region feed (Crimea, DNR, LNR) with a key; verifies sha256 against the manifest. */
export async function fetchRegions({ key, base = FEED_BASE, fetch: f = globalThis.fetch, includeAmbiguous = false,
                                    publicKey = FEED_PUBLIC_KEY }) {
  const headers = { authorization: `Bearer ${key}`, "user-agent": "ofac-geofence/0.1" };
  const mres = await f(`${base}/latest/manifest.json`, { headers });
  if (!mres.ok) throw new Error(`region feed: manifest HTTP ${mres.status}`);
  const body = await mres.text();
  if (publicKey) {
    const sres = await f(`${base}/latest/manifest.json.sig`, { headers });
    if (!sres.ok) throw new Error(`region feed: signature HTTP ${sres.status}`);
    if (!verifyManifest(body, await sres.text(), publicKey)) throw new Error("region feed: bad manifest signature");
  }
  const manifest = JSON.parse(body);
  const want = includeAmbiguous ? [...PAID_REGIONS, ...OPTIONAL_REGIONS] : PAID_REGIONS;
  const regions = {};
  for (const r of want) {
    const meta = manifest.files?.[`${r}.ipv4.txt`];
    const res = await f(`${base}/latest/${r}.ipv4.txt`, { headers });
    if (!res.ok) throw new Error(`region feed: ${r} HTTP ${res.status}`);
    const text = await res.text();
    if (meta?.sha256 && createHash("sha256").update(text).digest("hex") !== meta.sha256)
      throw new Error(`region feed: sha256 mismatch for ${r}`);
    regions[r] = text.split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
  }
  return { version: manifest.built_at || null, regions };
}

/** One-shot check with the free country-level data. */
let DEFAULT;
export async function check(ip) {
  DEFAULT ??= createGeofence({ key: null });
  return (await DEFAULT).check(ip);
}

/** What the current tier does and does not cover. */
export function coverage(tier = "country") {
  return tier === "region"
    ? { covers: ["iran", "north-korea", "cuba", ...PAID_REGIONS], excluded: { syria: freeData().meta.excluded.SY } }
    : { covers: ["iran", "north-korea", "cuba"], notCovered: freeData().meta.not_covered_free, upgrade: UPGRADE_URL,
        excluded: { syria: freeData().meta.excluded.SY } };
}
