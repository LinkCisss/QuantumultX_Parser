const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const script = fs.readFileSync(path.join(__dirname, "../Scripts/ip-quality-check.js"), "utf8");
const core = require("../Scripts/ip-quality-check.js");
const key = "ip-quality-v1-state";
const now = Date.now();
const expires = now + 60000;
const record = { score: 85, country: "US", blocked: false, expires };

async function run(options = {}) {
  const {
    variables, policies, selected, cache, response, source = script, params, server, servers, phoneCache,
    backend, labelState,
  } = options;
  const actions = [];
  const requests = [];
  const notices = [];
  const logs = [];
  const prefs = new Map(cache ? [[key, JSON.stringify(cache)]] : []);
  const phoneKey = "ip-quality-phone-v1-cache";
  const labelKey = "ip-quality-phone-v1-labels";
  if (phoneCache) prefs.set(phoneKey, JSON.stringify(phoneCache));
  if (labelState) prefs.set(labelKey, JSON.stringify(labelState));
  const results = [];
  await vm.runInNewContext(source, {
    ...(backend ? { $request: backend } : {}),
    $environment: { params, variables: { token: "test-gateway", ...variables } },
    $prefs: {
      valueForKey: (k) => prefs.get(k),
      setValueForKey: (v, k) => prefs.set(k, v),
      removeValueForKey: (k) => prefs.delete(k),
    },
    $configuration: {
      sendMessage: async ({ action, content }) => {
        actions.push({ action, content });
        if (action === "get_server_description") return { ret: { [content]: servers?.[content] || server || "" } };
        if (action === "get_customized_policy") return { ret: policies };
        if (action === "get_policy_state") return { ret: selected || {} };
        return { ret: {} };
      },
    },
    $task: {
      fetch: async (request) => {
        requests.push(request);
        return response(request);
      },
    },
    $notify: (...args) => notices.push(args),
    $done: (output) => results.push(output),
    console: { log: (line) => logs.push(line) },
  });
  assert.equal(results.length, 1);
  assert.equal(prefs.has("ip-quality-v1-lock"), false);
  assert.equal(prefs.has("ip-quality-phone-v1-lock"), false);
  assert.equal(logs.some((line) => line.includes("test-gateway")), false);
  return {
    actions, requests, notices, logs, output: results[0],
    rows: JSON.parse(prefs.get(key) || "{}").rows,
    phoneCache: JSON.parse(prefs.get(phoneKey) || "{}"),
    labelState: JSON.parse(prefs.get(labelKey) || "{}"),
  };
}

test("missing, expired or malformed evidence is unknown", () => {
  for (const bad of [null, { ...record, score: NaN }, { ...record, blocked: null }, { ...record, expires: now }]) {
    assert.equal(core.assess([record, bad], now).score, null);
  }
  assert.equal(core.assess([record, { ...record, country: "SG" }], now).eligible, false);
  assert.equal(core.assess([record, { ...record, blocked: true }], now).eligible, false);
  assert.equal(core.assess([record, record], now).score, 95);
});

test("keeps a healthy selection and returns no target without a candidate", () => {
  const makeRow = (name, country, latency) => ({ name, country, latency, eligible: true, expires, probed: now });
  const rows = [makeRow("US-A", "US", 20), makeRow("SG-A", "SG", 5)];
  assert.equal(core.choose(rows, "SG-A", now), "SG-A");
  assert.equal(core.choose(rows, "JP-A", now), "US-A");
  assert.equal(core.choose(rows, "SG-A", expires), null);
});

test("probes named servers, sends deduplicated IPv4 and IPv6 directly, and keeps switching off", async () => {
  const { actions, requests, rows } = await run({
    policies: { IP质量候选: { candidates: ["节点 A", "节点 B", "节点 A", "DIRECT", "其他组"] }, 其他组: {} },
    response: ({ url }) => {
      if (url.startsWith("https://api.")) return { statusCode: 200, body: "8.8.8.8" };
      if (url.startsWith("https://api6.")) return { statusCode: 200, body: "2001:4860:4860::8888" };
      return { statusCode: 200, body: JSON.stringify({ records: {
        "8.8.8.8": record, "2001:4860:4860::8888": record,
      } }) };
    },
  });
  assert.deepEqual(actions.map((entry) => entry.action), ["get_customized_policy", "get_policy_state"]);
  assert.deepEqual(requests.slice(0, 4).map((r) => r.opts.policy), ["节点 A", "节点 A", "节点 B", "节点 B"]);
  assert.equal(requests[4].url, "http://127.0.0.1:8765/v1/reputation");
  assert.equal(requests[4].opts.policy, "direct");
  assert.equal(requests[4].headers.Authorization, "Bearer test-gateway");
  assert.deepEqual(JSON.parse(requests[4].body).ips, ["8.8.8.8", "2001:4860:4860::8888"]);
  assert.equal(rows["节点 A"].score, 95);
});

test("rejects cleartext LAN URLs before making any network call", async () => {
  const { actions, requests, notices } = await run({ variables: { gateway: "http://192.168.1.10:8765" } });
  assert.equal(actions.length + requests.length, 0);
  assert.equal(notices.length, 1);
});

test("does not reuse cached reputation after an observed IP change", async () => {
  const { rows } = await run({
    policies: { IP质量候选: { candidates: ["A"] } },
    cache: { version: 2, rows: { A: { ...record, eligible: true, ip4: "8.8.8.8", ip6: null, probed: 0 } } },
    response: ({ url }) => {
      if (url.startsWith("https://api.")) return { statusCode: 200, body: "1.1.1.1" };
      if (url.startsWith("https://api6.")) return { statusCode: 500, body: "" };
      return { statusCode: 200, body: '{"records":{}}' };
    },
  });
  assert.equal(rows.A.ip4, "1.1.1.1");
  assert.equal(rows.A.score, null);
  assert.equal(rows.A.eligible, false);
});

test("cached report shows expired reputation as unknown and makes no requests", async () => {
  const { actions, requests, output } = await run({
    variables: { mode: "report" },
    cache: { version: 2, rows: { A: { ...record, name: "A", expires: now - 60000 } } },
  });
  assert.equal(actions.length + requests.length, 0);
  assert.match(output.message, /未知.*已过期/);
});

const phoneScript = script
  .replace('  mode: "probe",', '  mode: "phone",')
  .replace('  ipinfoToken: "",', '  ipinfoToken: "test-phone-ipinfo",')
  .replace('  abuseipdbKey: "",', '  abuseipdbKey: "test-phone-abuse",')
  .replace('  scamalyticsUser: "",', '  scamalyticsUser: "test-phone-scam-user",')
  .replace('  scamalyticsKey: "",', '  scamalyticsKey: "test-phone-scam",');
const phoneNode = "🇺🇸 美国 E01 IPv6双栈 Gemini";
const ipv4 = "8.8.8.8";
const ipv6 = "2001:4860:4860::8888";
const ipv6Expanded = "2001:4860:4860:0:0:0:0:8888";

function phoneFixture({ url }) {
  const endpoint = new URL(url);
  const json = (value) => ({ statusCode: 200, body: JSON.stringify(value) });
  if (endpoint.hostname === "api.ipify.org") return { statusCode: 200, body: ipv4 };
  if (endpoint.hostname === "api6.ipify.org") return { statusCode: 200, body: ipv6 };
  if (endpoint.hostname === "api.ipinfo.io") {
    const ip = endpoint.pathname.split("/").at(-1);
    return json({ ip: ip === ipv6 ? ipv6Expanded : ip, country_code: "US" });
  }
  if (endpoint.hostname === "api.abuseipdb.com") {
    const ip = endpoint.searchParams.get("ipAddress");
    return json({ data: {
      ipAddress: ip, isPublic: true, countryCode: "US", usageType: "Fixed Line ISP", abuseConfidenceScore: 0,
    } });
  }
  if (endpoint.hostname === "api11.scamalytics.com") {
    const ip = endpoint.searchParams.get("ip");
    return json({ scamalytics: {
      ip: ip === ipv6 ? ipv6Expanded : ip, status: "ok", mode: "live", scamalytics_score: "0",
    } });
  }
  throw Error("Unexpected destination");
}

const phoneTask = {
  source: phoneScript,
  params: phoneNode,
  server: "anytls=fixture.invalid:443, password=test-server-secret",
  variables: { apply: "1", gateway: "https://gateway.invalid" },
  response: phoneFixture,
};

test("phone uses the tapped node, validates dual stack and calls only official providers", async () => {
  const { actions, requests, output, rows, phoneCache } = await run(phoneTask);
  assert.deepEqual(actions, [{ action: "get_server_description", content: phoneNode }]);
  assert.equal(requests.length, 8);
  assert.deepEqual(requests.slice(0, 2).map((r) => r.opts.policy), [phoneNode, phoneNode]);
  for (const { url, headers, opts } of requests.slice(2)) {
    const endpoint = new URL(url);
    assert.equal(endpoint.protocol, "https:");
    assert.equal(opts.policy, "direct");
    assert.equal(opts.redirection, false);
    assert.equal(opts["skip-cert-verify"], false);
    if (endpoint.hostname === "api.ipinfo.io") {
      assert.equal(headers.Authorization, "Bearer test-phone-ipinfo");
      assert.equal(endpoint.search, "");
    } else if (endpoint.hostname === "api.abuseipdb.com") {
      assert.equal(headers.Key, "test-phone-abuse");
      assert.equal(endpoint.searchParams.get("maxAgeInDays"), "90");
      assert.equal(endpoint.searchParams.has("key"), false);
    } else {
      assert.equal(endpoint.hostname, "api11.scamalytics.com");
      assert.equal(endpoint.pathname, "/v3/test-phone-scam-user/");
      assert.equal(endpoint.searchParams.get("key"), "test-phone-scam");
    }
  }
  assert.match(output.message, /优质 100/);
  assert.ok(output.message.includes(ipv6));
  assert.equal(rows, undefined);
  assert.equal(phoneCache[ipv4].record.score, 90);
  assert.doesNotMatch(JSON.stringify({ output, phoneCache }), /test-phone|test-server-secret/);
});

test("the phone cache avoids repeated provider requests and retains valid fraud data after a refresh", async () => {
  const first = await run(phoneTask);
  const cached = await run({ ...phoneTask, phoneCache: first.phoneCache });
  assert.equal(cached.requests.length, 2);
  assert.match(cached.output.message, /优质 100/);
  for (const entry of Object.values(first.phoneCache)) entry.record.expires = Date.now() - 1;
  const refreshed = await run({ ...phoneTask, phoneCache: first.phoneCache });
  assert.equal(refreshed.requests.length, 6);
  assert.equal(refreshed.requests.some(({ url }) => url.includes("scamalytics")), false);
  assert.match(refreshed.output.message, /优质 100/);
});

test("phone redacts failed requests and withholds a score when evidence is missing", async () => {
  const result = await run({
    ...phoneTask,
    response: (request) => {
      if (new URL(request.url).hostname === "api11.scamalytics.com") throw Error(request.url);
      return phoneFixture(request);
    },
  });
  assert.match(result.output.message, /未知[\s\S]*Scamalytics 无法访问/);
  assert.doesNotMatch(JSON.stringify([result.output, result.logs, result.phoneCache]), /test-phone|api11\.scamalytics/);
});

test("phone does not probe the default route when the chosen node does not exist", async () => {
  const result = await run({ ...phoneTask, server: "" });
  assert.match(result.output.message, /找不到节点/);
  assert.equal(result.requests.length, 0);
});

const access = "fixture-only-labels-key-at-least-32-chars";
const labelPath = "/ip-quality/v1/" + access + "/servers";
const labelScript = phoneScript
  .replace('  mode: "phone",', '  mode: "phone-labels",')
  .replace('  accessKey: "",', '  accessKey: "' + access + '",');
const labelGroup = "IP质量原节点";
const labelServer = "anytls=fixture.invalid:443, password=fixture-node-password, tag=" + phoneNode + ", udp-relay=true";
const labelTask = {
  source: labelScript,
  policies: { [labelGroup]: { candidates: [phoneNode] } },
  response: phoneFixture,
};
const authorized = { path: labelPath, headers: { Host: "127.0.0.1:9999" }, method: "GET" };

test("registers a node once and returns a native subscription with its rated name", async () => {
  const registration = await run({
    ...labelTask, params: phoneNode, servers: { [phoneNode]: "\n" + labelServer + "\n" },
  });
  assert.deepEqual(registration.actions.map(({ action }) => action), ["get_customized_policy", "get_server_description"]);
  assert.match(registration.output.message, /已登记 1 \/ 1 个节点/);
  assert.doesNotMatch(JSON.stringify([registration.output, registration.logs]), /fixture-node-password|test-phone/);

  const response = await run({ ...labelTask, backend: authorized, labelState: registration.labelState });
  assert.equal(response.output.status, "HTTP/1.1 200 OK");
  assert.equal(response.output.headers["Cache-Control"], "no-store");
  assert.equal(response.output.body, labelServer.replace(phoneNode, phoneNode + " | 🟢 优质 100") + "\n");
  assert.equal(response.actions.length + response.requests.length, 0);
});

test("labels endpoint requires the local host, private path and a read request", async () => {
  const labelState = {
    version: 1,
    nodes: { [phoneNode]: { definition: labelServer, score: 95, expires: Date.now() + 60_000 } },
  };
  for (const backend of [
    { ...authorized, headers: { Host: "192.0.2.1:9999" } },
    { ...authorized, path: "/ip-quality/v1/guess/servers" },
    { ...authorized, method: "POST" },
  ]) {
    const { output } = await run({ ...labelTask, backend, labelState });
    assert.equal(output.status, "HTTP/1.1 404 Not Found");
    assert.equal(output.body, "");
  }
  const { output } = await run({ ...labelTask, backend: authorized });
  assert.equal(output.status, "HTTP/1.1 503 Service Unavailable");
});

test("scheduled ratings refresh only registered original nodes and hide stale scores", async () => {
  const labelState = {
    version: 1,
    nodes: { [phoneNode]: { definition: labelServer, score: 95, expires: Date.now() - 1 } },
  };
  const stale = await run({ ...labelTask, backend: authorized, labelState });
  assert.match(stale.output.body, /Gemini \| ⚪ 未知/);
  const scheduled = await run({ ...labelTask, labelState });
  assert.deepEqual(scheduled.actions, [{ action: "get_customized_policy", content: labelGroup }]);
  assert.deepEqual(scheduled.requests.slice(0, 2).map((r) => r.opts.policy), [phoneNode, phoneNode]);
  assert.equal(scheduled.labelState.nodes[phoneNode].score, 100);
  assert.equal(scheduled.output, undefined);

  const removed = await run({
    ...labelTask, labelState: scheduled.labelState, policies: { [labelGroup]: { candidates: [] } },
  });
  assert.equal(removed.requests.length, 0);
  assert.deepEqual(removed.labelState.nodes, {});
});

test("one registration can add multiple originals, reusing provider lookups for a shared exit", async () => {
  const other = "🇺🇸 美国 E05 IPv6双栈 Gemini";
  const clone = phoneNode + " | 🟢 优质 95";
  const malformed = "Malformed server";
  const registered = await run({
    ...labelTask,
    params: phoneNode,
    policies: { [labelGroup]: { candidates: [phoneNode, other, clone, malformed] } },
    servers: {
      [phoneNode]: labelServer,
      [other]: labelServer.replace(phoneNode, other),
      [malformed]: labelServer + "\n" + labelServer,
    },
  });
  assert.match(registered.output.message, /已登记 2 \/ 3 个节点/);
  assert.deepEqual(Object.keys(registered.labelState.nodes), [phoneNode, other]);
  assert.equal(registered.requests.length, 10);
  assert.equal(registered.actions.some(({ content }) => content === clone), false);
});

test("one group action registers 146 nodes and scheduled scoring advances in six-node batches", async () => {
  const names = Array.from({ length: 146 }, (_, i) => "节点 " + (i + 1));
  const options = {
    ...labelTask,
    policies: { [labelGroup]: { candidates: [...names, "套餐通知"] } },
  };
  const first = await run({
    ...options,
    params: names[0],
    servers: Object.fromEntries(names.map((name) => [name, labelServer.replace(phoneNode, name)])),
  });
  assert.match(first.output.message, /已登记 146 \/ 146 个节点/);
  assert.equal(Object.values(first.labelState.nodes).filter((node) => node.score === 100).length, 6);
  const next = await run({ ...options, labelState: first.labelState, phoneCache: first.phoneCache });
  assert.equal(next.requests.length, 12);
  assert.equal(Object.values(next.labelState.nodes).filter((node) => node.score === 100).length, 12);
  const feed = await run({ ...options, labelState: next.labelState, backend: authorized });
  assert.equal(feed.output.body.trim().split("\n").length, 146);
  assert.match(feed.output.body, /节点 12 \| 🟢 优质 100/);
  assert.match(feed.output.body, /节点 13 \| ⚪ 未知/);
});
