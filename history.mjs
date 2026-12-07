export const labels = [
  "Website redirect",
  "Main website",
  "Digital cards",
  "Connect sign-in",
  "Admin sign-in",
];
export function update(prev, results, notices, now) {
  if (prev && (!prev.days || !prev.events || !(prev.at < now)))
    throw Error("Invalid or newer history");
  if (
    !Array.isArray(notices) ||
    notices.some(
      (n) =>
        !n.title ||
        !Array.isArray(n.updates) ||
        !n.updates.length ||
        n.updates.some((u) => !Number.isFinite(Date.parse(u.at)) || !u.text),
    )
  )
    throw Error("Check notices.json");
  const rows = results.filter((r) => r.name.startsWith("HTTPS "));
  if (rows.length !== 5) throw Error("Expected five HTTPS checks");
  const current = rows.map((r, i) => ({
    name: labels[i],
    http: r.http || null,
    ok: ["REACHABLE", "REDIRECT"].includes(r.state),
  }));
  const day = new Date(now).toISOString().slice(0, 10),
    cut = Date.parse(day) - 89 * 86400000;
  const days = Object.fromEntries(
    Object.entries(prev?.days || {}).filter(([d]) => Date.parse(d) >= cut),
  );
  const counts = (days[day] ??= labels.map(() => [0, 0]));
  const events = (prev?.events || []).filter((e) => !e.end || e.end >= cut);
  current.forEach((r, i) => {
    counts[i][0] += Number(r.ok);
    counts[i][1]++;
    let e = events.find((x) => x.name === r.name && !x.end);
    if (!r.ok && !e) events.unshift({ name: r.name, start: now });
    if (r.ok && e) e.end = now;
  });
  const providers = results
    .filter((r) =>
      ["Google Workspace", "Wix", "GoDaddy", "Cloudflare"].includes(r.name),
    )
    .map((r) => ({
      name: r.name,
      state: r.state,
      incidents: r.providerIncidents || [],
      maintenance: r.maintenance || [],
    }));
  const certificates = results
    .filter((x) => x.name.startsWith("TLS "))
    .map(({ name, days, state }) => ({ name, days, state }));
  return {
    certificates,
    at: now,
    current,
    days,
    events,
    providers,
    notices: notices.map((n) => ({
      title: n.title,
      resolved: n.resolved === true,
      updates: n.updates.map(({ at, text }) => ({ at, text })),
    })),
  };
}
