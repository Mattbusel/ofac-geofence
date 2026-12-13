# ofac-geofence

IP checks against OFAC comprehensively sanctioned jurisdictions.

| Tier | Covers | Source |
|---|---|---|
| Free (bundled) | Iran, North Korea, Cuba, IPv4 and IPv6 | RIR delegated-extended stats (AFRINIC, APNIC, ARIN, LACNIC, RIPE NCC) |
| Region feed (key) | + Crimea/Sevastopol, so-called DNR, so-called LNR; daily, Ed25519-signed | RIR data, RFC 8805 operator geofeeds, DB-IP Lite (CC BY 4.0) |

Country-level GeoIP cannot place the occupied regions. In DB-IP Lite (Dec 2026), 98% of Crimean IPv4 is coded
country **RU**, so a block on country codes misses it. Luhansk ISPs that publish RFC 8805 geofeeds (e.g. AS39728,
AS48882) declare 52,736 IPv4 in Lugansk/Krasnodon that the same database places in Novosibirsk, Rostov or Irkutsk.
On the free tier, Russian- and Ukrainian-registered addresses return `regionCheck: "required"` instead of a false "allowed".

Syria is not included: the OFAC Syria Sanctions Program is no longer in effect (EO 14312, 2025).

```js
import { createGeofence } from "ofac-geofence";

const gf = await createGeofence();            // free tier
gf.check("175.45.176.10"); // { blocked: true, region: "north-korea", tier: "country", ... }
gf.check("5.3.41.7");      // { blocked: false, regionCheck: "required", upgrade: "https://tensorust.com/geofence" }

const pro = await createGeofence({ key: process.env.TENSORUST_GEOFENCE_KEY }); // region feed
pro.check("5.3.41.7");     // { blocked: true, region: "crimea", tier: "region" }
```

Options: `key`, `includeAmbiguous` (also block "Donetsk, RU-ROS" geofeed rows; Donetsk in Rostov Oblast is a real
Russian town, so this tier is opt-in), `regions` (self-hosted lists), `publicKey` (manifest signing key), `fetch`.

Region feed and keys: https://tensorust.com/geofence

This package is a technical control, not legal advice.
