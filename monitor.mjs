import { Resolver } from "node:dns/promises";
import tls from "node:tls";

import assert from "node:assert/strict";
const domain = "invictusredstorm.com",
  dns = new Resolver({ timeout: 4000, tries: 2 });
const jobs = [];
function check(name, fn) {
  jobs.push(
    (async () => {
      try {
        return { name, ...(await fn()) };
      } catch (e) {
        return { name, state: "UNKNOWN", detail: e.code || e.name };
      }
    })(),
  );
}
function cert(days) {
  return {
    state:
      days <= 7
        ? "URGENT"
        : days <= 14
          ? "WARNING"
          : days <= 30
            ? "NOTICE"
            : "OK",
    days,
  };
}
function vendor(data, filter) {
  assert.ok(
    data.components?.length &&
      Array.isArray(data.incidents) &&
      Array.isArray(data.scheduled_maintenances),
  );
  const selected = data.components.filter((c) => filter.test(c.name));
  assert.ok(selected.length && selected.every((c) => c.status));
  const issues = selected
    .filter((c) => c.status !== "operational")
    .map((c) => [c.name, c.status]);
  const linked = data.incidents.filter((i) =>
    i.components?.some((c) => selected.some((x) => x.id && x.id === c.id)),
  );
  return {
    state:
      issues.length || linked.length
        ? "REVIEW"
        : data.incidents.length
          ? "ADVISORY"
          : "OK",
    issues,
    linked: linked.map((i) => i.name),
    providerIncidents: data.incidents.map((i) => [i.name, i.status]),
    maintenance: data.scheduled_maintenances.map((i) => [
      i.name,
      i.scheduled_for,
    ]),
  };
}
function record(values, pattern) {
  const n = values.filter((v) => pattern.test(v)).length;
  return { state: n === 1 ? "PRESENT" : "REVIEW", matchingRecords: n };
}
if (process.argv.includes("--test")) {
  const sample = {
    components: [{ name: "Domain Manager", status: "operational" }],
    incidents: [],
    scheduled_maintenances: [],
  };
  assert.equal(vendor(sample, /Domain/).state, "OK");
  sample.components[0].status = "partial_outage";
  assert.equal(vendor(sample, /Domain/).state, "REVIEW");
  sample.components[0] = {
    name: "Domain Manager",
    id: "a",
    status: "operational",
  };
  sample.incidents = [{ name: "Other service", components: [{ id: "b" }] }];
  assert.equal(vendor(sample, /Domain/).state, "ADVISORY");
  sample.incidents[0].components = [{ id: "a" }];
  assert.equal(vendor(sample, /Domain/).state, "REVIEW");
  assert.throws(() => vendor(sample, /Other/));
  assert.throws(() => vendor({}, /./));
  assert.deepEqual(
    [7, 14, 30, 31].map((d) => cert(d).state),
    ["URGENT", "WARNING", "NOTICE", "OK"],
  );
  assert.equal(record(["v=spf1", "v=spf1"], /^v=spf1/).state, "REVIEW");
  assert.equal(record([], /^v=spf1/).state, "REVIEW");
  console.log("Offline checks passed");
  process.exit(0);
}
for (const host of [
  domain,
  "www." + domain,
  "cards." + domain,
  "connect." + domain,
  "admin." + domain,
]) {
  check("HTTPS " + host, async () => {
    const r = await fetch("https://" + host, {
      redirect: "manual",
      signal: AbortSignal.timeout(12000),
    });
    await r.body?.cancel();
    const loc = r.headers.get("location");
    return {
      state:
        r.status === 200
          ? "REACHABLE"
          : r.status >= 300 &&
              r.status < 400 &&
              loc &&
              new URL(loc, r.url).protocol === "https:"
            ? "REDIRECT"
            : "REVIEW",
      http: r.status,
    };
  });
}
for (const host of [
  domain,
  "www." + domain,
  "cards." + domain,
  "connect." + domain,
  "admin." + domain,
  "status." + domain,
]) {
  check(
    "TLS " + host,
    () =>
      new Promise((resolve, reject) => {
        const s = tls.connect({ host, servername: host, port: 443 }, () => {
          const days = Math.floor(
            (Date.parse(s.getPeerCertificate().valid_to) - Date.now()) /
              86400000,
          );
          s.destroy();
          Number.isFinite(days) ? resolve(cert(days)) : reject(Error());
        });
        s.setTimeout(10000, () => s.destroy(Error("timeout")));
        s.on("error", reject);
      }),
  );
}
for (const [name, host, re] of [
  ["Wix", "status.wix.com", /./],
  [
    "GoDaddy",
    "status.godaddy.com",
    /^Domain (Registration|Manager|Transfers|Services)$/i,
  ],
  ["Cloudflare", "www.cloudflarestatus.com", /DNS|Workers|Pages|Access|D1|KV/i],
]) {
  check(name, async () => {
    const r = await fetch("https://" + host + "/api/v2/summary.json", {
      signal: AbortSignal.timeout(12000),
    });
    if (!r.ok) throw Error();
    return vendor(await r.json(), re);
  });
}
check("MX", async () => {
  const mx = await dns.resolveMx(domain);
  return {
    state:
      mx.length &&
      mx.every((m) =>
        /^(smtp\.google\.com|(?:alt[1-4]\.)?aspmx\.l\.google\.com)\.?$/i.test(
          m.exchange,
        ),
      )
        ? "PRESENT"
        : "REVIEW",
    mx,
  };
});
for (const [name, host, re] of [
  ["SPF", domain, /^v=spf1(?:\s|$)/i],
  ["DMARC", "_dmarc." + domain, /^v=DMARC1\s*;/i],
  [
    "DKIM",
    (process.env.DKIM_SELECTOR || "google") + "._domainkey." + domain,
    /(?:^|;)\s*p=\s*[a-z0-9+/]+/i,
  ],
]) {
  check(name, async () => ({
    ...record(
      (await dns.resolveTxt(host)).map((x) => x.join("")),
      re,
    ),
    host,
  }));
}
check("Google Workspace", async () => {
  const r = await fetch(
    "https://www.google.com/appsstatus/dashboard/incidents.json",
    { signal: AbortSignal.timeout(15000) },
  );
  if (!r.ok) throw Error();
  const items = await r.json();
  assert.ok(Array.isArray(items) && items.every((x) => x.begin));
  const active = items.filter((x) => !x.end);
  return {
    state: active.length ? "ADVISORY" : "OK",
    issues: [],
    providerIncidents: active.map((x) => [
      x.external_desc || x.service_name || "Workspace incident",
      "active",
    ]),
    maintenance: [],
  };
});
const results = await Promise.all(jobs);

console.table(
  results.map(({ name, state, days, http, detail }) => ({
    name,
    state,
    value: days ?? http ?? detail ?? "",
  })),
);

for (const r of results.filter((x) => x.issues)) {
  console.log(
    "Provider details " + JSON.stringify(r).replaceAll("##[", "## ["),
  );
  if (r.state !== "OK")
    console.log(
      "::warning::" +
        r.name +
        " " +
        r.state +
        " - see provider details. Invictus impact unconfirmed.",
    );
}
const attention = results.filter(
  (r) =>
    !["PRESENT", "REACHABLE", "REDIRECT", "OK", "ADVISORY"].includes(r.state) &&
    !(r.issues && r.state === "REVIEW"),
);
console.log("Checks failing this run:", attention.length);
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { update } from "./history.mjs";
const file = "out/status.json";
const notices = existsSync("notices.json")
  ? JSON.parse(readFileSync("notices.json"))
  : [];
const previous = existsSync(file) ? JSON.parse(readFileSync(file)) : null;
writeFileSync(
  file,
  JSON.stringify(update(previous, results, notices, Date.now())),
);
if (attention.length) writeFileSync("needs-review", "1");
