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
  const { variables, policies, selected, cache, response } = options;
  const actions = [];
  const requests = [];
  const notices = [];
  const logs = [];
  const prefs = new Map(cache ? [[key, JSON.stringify(cache)]] : []);
  const results = [];
  await vm.runInNewContext(script, {
    $environment: { variables: { token: "test-gateway", ...variables } },
    $prefs: {
      valueForKey: (k) => prefs.get(k),
      setValueForKey: (v, k) => prefs.set(k, v),
      removeValueForKey: (k) => prefs.delete(k),
    },
    $configuration: {
      sendMessage: async ({ action, content }) => {
        actions.push({ action, content });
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
  assert.equal(logs.some((line) => line.includes("test-gateway")), false);
  return { actions, requests, notices, rows: JSON.parse(prefs.get(key) || "{}").rows, output: results[0] };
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
