// Configure phone modes only in a private, on-device script copy.
const localConfig = {
  gateway: "http://127.0.0.1:8765",
  token: "",
  apply: "0",
  mode: "probe",
};

const phoneConfig = {
  node: "",
  ipinfoToken: "",
  abuseipdbKey: "",
  scamalyticsUser: "",
  scamalyticsKey: "",
};

const phoneLabelsConfig = {
  accessKey: "",
};
const phoneCacheKey = "ip-quality-phone-v1-cache";
const phoneLockKey = "ip-quality-phone-v1-lock";
const phoneLabelsKey = "ip-quality-phone-v1-labels";
const phoneLabelsGroup = "IP质量原节点";
const phoneLabelSuffix = / \| (?:⚪ 未知|(?:🟢 优质|🔵 良好|🟡 一般|🟠 风险|🔴 高危|⚠️ 异常) \d{1,3})$/u;

function qualityCore() {
  const regions = ["US", "SG", "JP", "TW", "KR", "CA", "AU"];
  const minutes = { US: 3, SG: 3, JP: 3, TW: 5, KR: 5, CA: 15, AU: 15 };
  const label = (n) => {
    if (n == null) return "⚪ 未知";
    const band = n >= 90 ? "🟢 优质" : n >= 80 ? "🔵 良好" : n >= 60 ? "🟡 一般" : n >= 40 ? "🟠 风险" : "🔴 高危";
    return band + " " + n;
  };
  function assess(records, now) {
    const valid = (r) => r && Number.isFinite(r.expires) && r.expires > now &&
      Number.isFinite(r.score) && r.score >= 0 && r.score <= 100 &&
      typeof r.country === "string" && /^[A-Z]{2}$/.test(r.country) &&
      typeof r.blocked === "boolean";
    if (!records.length || !records.every(valid)) {
      return { score: null, country: null, eligible: false, reason: "信誉资料缺失或过期" };
    }
    const country = records[0].country;
    const consistent = records.every((r) => r.country === country);
    const score = Math.min(100, Math.round(Math.min(...records.map((r) => r.score)) +
      (records.length > 1 && consistent ? 10 : 5)));
    let reason = "";
    if (!consistent) reason = "双栈地区不一致";
    else if (records.some((r) => r.blocked)) reason = "信誉或地区异常";
    else if (!regions.includes(country)) reason = "非自动选择地区";
    else if (score < 80) reason = "低于80分";
    return { score, country: consistent ? country : null, eligible: !reason, reason };
  }
  function choose(rows, current, now) {
    const valid = rows.filter((r) => r.eligible && r.expires > now &&
      r.probed > now - 16 * 60000 && r.latency >= 0);
    if (valid.some((r) => r.name === current)) return current;
    valid.sort((a, b) => regions.indexOf(a.country) - regions.indexOf(b.country) ||
      a.latency - b.latency || b.score - a.score || a.name.localeCompare(b.name));
    return valid.length ? valid[0].name : null;
  }
  return { regions, minutes, label, assess, choose };
}

function parseIP(body, version) {
  const ip = String(body).trim().toLowerCase();
  if (version === 4 && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip) &&
      ip.split(".").every((part) => Number(part) <= 255 && String(Number(part)) === part)) {
    return ip;
  }
  if (version === 6 && ip.includes(":")) {
    const halves = ip.split("::");
    const parts = halves.flatMap((half) => half ? half.split(":") : []);
    if (parts.every((part) => /^[0-9a-f]{1,4}$/.test(part)) &&
        ((halves.length === 1 && parts.length === 8) || (halves.length === 2 && parts.length < 8))) {
      return ip;
    }
  }
  throw Error("Invalid IP");
}

function validGateway(url) {
  return /^https:\/\/[\w.-]+(?::\d+)?(?:\/[^\s?#]*)?$/i.test(url) ||
    /^http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?(?:\/[^\s?#]*)?$/i.test(url);
}

function qxFetch(url, policy, extra = {}) {
  return $task.fetch({
    url, ...extra,
    opts: { policy, redirection: false, "skip-cert-verify": false, "auto-cookie": false },
  });
}

async function request(url, policy, extra) {
  const result = await qxFetch(url, policy, extra);
  if (result.statusCode !== 200) throw Error("HTTP " + result.statusCode);
  return result.body;
}

async function probeExit(name) {
  const start = Date.now();
  const v4 = request("https://api.ipify.org/", name)
    .then((body) => ({ ip: parseIP(body, 4), ms: Date.now() - start })).catch(() => null);
  const v6 = request("https://api6.ipify.org/", name)
    .then((body) => parseIP(body, 6)).catch(() => null);
  const [ipv4, ipv6] = await Promise.all([v4, v6]);
  return { name, ip4: ipv4?.ip || null, ip6: ipv6, latency: ipv4?.ms ?? -1 };
}

function comparableIP(value) {
  if (typeof value !== "string") throw Error("Invalid IP");
  if (!value.includes(":")) return parseIP(value, 4);
  const [left, right] = parseIP(value, 6).split("::");
  const parts = left ? left.split(":") : [];
  const tail = right ? right.split(":") : [];
  return [...parts, ...Array(8 - parts.length - tail.length).fill("0"), ...tail]
    .map((part) => parseInt(part, 16).toString(16)).join(":");
}

class PhoneLookupError extends Error {}

async function phoneProvider(name, url, decode, headers = {}) {
  let response;
  try {
    response = await qxFetch(url, "direct", { headers: { Accept: "application/json", ...headers } });
  } catch (_) {
    throw new PhoneLookupError(name + " 无法访问");
  }
  if (response?.statusCode !== 200) {
    const status = response?.statusCode;
    throw new PhoneLookupError(name + (Number.isInteger(status) ? " HTTP " + status : " 响应异常"));
  }
  try {
    return decode(JSON.parse(response.body));
  } catch (_) {
    throw new PhoneLookupError(name + " 响应异常");
  }
}

function validRisk(value) {
  return Number.isInteger(value) && value >= 0 && value <= 100;
}

async function phoneLookup(ip, cache, now) {
  const key = comparableIP(ip);
  const item = cache[key] || (cache[key] = {});
  if (item.record?.expires > now) return item.record;
  const country = await phoneProvider("IPinfo", "https://api.ipinfo.io/lite/" + ip, (geo) => {
    if (comparableIP(geo.ip) !== key || geo.bogon === true ||
        typeof geo.country_code !== "string" || !/^[A-Z]{2}$/.test(geo.country_code)) {
      throw Error("Invalid geolocation");
    }
    return geo.country_code;
  }, { Authorization: "Bearer " + phoneConfig.ipinfoToken });
  const abuse = phoneProvider(
    "AbuseIPDB", "https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=" + encodeURIComponent(ip),
    ({ data }) => {
      if (comparableIP(data.ipAddress) !== key || data.isPublic !== true || !validRisk(data.abuseConfidenceScore)) {
        throw Error("Invalid abuse data");
      }
      return data;
    },
    { Key: phoneConfig.abuseipdbKey },
  );
  let scam = item.scam;
  if (!(scam?.expires > now) || !validRisk(scam?.risk)) {
    const host = "https://api11.scamalytics.com/v3/";
    const url = host + encodeURIComponent(phoneConfig.scamalyticsUser) + "/?key=" +
      encodeURIComponent(phoneConfig.scamalyticsKey) + "&ip=" + encodeURIComponent(ip);
    scam = phoneProvider("Scamalytics", url, ({ scamalytics: data }) => {
      const raw = data.scamalytics_score;
      const risk = typeof raw === "string" && /^[0-9]{1,3}$/.test(raw) ? Number(raw) : raw;
      if (data.status !== "ok" || (data.mode ?? "live") !== "live" ||
          comparableIP(data.ip) !== key || !validRisk(risk)) {
        throw Error("Invalid fraud data");
      }
      return risk;
    }).then((risk) => {
      item.scam = { risk, expires: Date.now() + 48 * 3600000 };
      return item.scam;
    });
  }
  const [abuseResult, scamResult] = await Promise.allSettled([abuse, scam]);
  if (scamResult.status === "rejected") throw scamResult.reason;
  if (abuseResult.status === "rejected") throw abuseResult.reason;
  const data = abuseResult.value;
  const risk = scamResult.value.risk;
  const history = data.abuseConfidenceScore;
  const agree = country === data.countryCode;
  const usage = data.usageType;
  const network = usage === "Fixed Line ISP" || usage === "Mobile ISP" ? 10 : usage ? 5 : 0;
  const rawScore = 35 * (1 - risk / 100) + 25 * (1 - history / 100) + (agree ? 20 : 0) + network;
  const lower = Math.floor(rawScore);
  // Match the gateway's Python round() for scores exactly halfway between two integers.
  const score = rawScore - lower === 0.5 && lower % 2 === 0 ? lower : Math.round(rawScore);
  const blocked = !agree || risk >= 80 || history >= 80 || data.isTor === true;
  item.record = { score, country, blocked, expires: Math.min(now + 8 * 3600000, scamResult.value.expires) };
  return item.record;
}

function phoneConfigured() {
  const { node, ...credentials } = phoneConfig;
  return Object.values(credentials).every((value) => typeof value === "string" && /^[A-Za-z0-9._~-]+$/.test(value));
}

function readPhonePrefs(key) {
  try {
    return JSON.parse($prefs.valueForKey(key) || "{}");
  } catch (_) {
    return {};
  }
}

async function ratePhoneNodes(core, names, now) {
  const observations = await Promise.all(names.map(probeExit));
  const saved = readPhonePrefs(phoneCacheKey);
  const cache = Object.fromEntries(Object.entries(saved || {}).filter(([, item]) =>
    item?.record?.expires > now || item?.scam?.expires > now));
  const lookups = new Map();
  for (const { ip4, ip6 } of observations) {
    for (const ip of [ip4, ip6].filter(Boolean)) {
      const key = comparableIP(ip);
      if (!lookups.has(key)) {
        lookups.set(key, phoneLookup(ip, cache, now).then(
          (record) => ({ record }),
          (error) => ({ failure: error instanceof PhoneLookupError ? error.message : "信誉查询失败" }),
        ));
      }
    }
  }
  const results = await Promise.all(observations.map(async ({ name, ip4, ip6 }) => {
    const ips = [ip4, ip6].filter(Boolean);
    const checks = await Promise.all(ips.map((ip) => lookups.get(comparableIP(ip))));
    const evidence = checks.map((result) => result.record);
    const rating = core.assess(evidence, Date.now());
    const failures = checks.map((result) => result.failure).filter(Boolean);
    const blocked = evidence.some((record) => record?.blocked) || (rating.score !== null && rating.country === null);
    const warning = !rating.country || blocked ? rating.reason : "";
    const details = failures.length ? [...new Set(failures)].join("，") : !ips.length ? "出口探测失败" : warning;
    const expires = rating.score === null ? 0 : Math.min(...evidence.map((record) => record.expires));
    return { name, ip4, ip6, details, score: rating.score, country: rating.country, blocked, expires };
  }));
  $prefs.setValueForKey(JSON.stringify(cache), phoneCacheKey);
  return results;
}

async function verifiedPhoneNode(name) {
  const result = await $configuration.sendMessage({ action: "get_server_description", content: name });
  if (result?.error || typeof result?.ret?.[name] !== "string") {
    throw new PhoneLookupError("请从节点的操作菜单运行，并确认 QX 隧道已开启。");
  }
  if (!result.ret[name]) throw new PhoneLookupError("找不到节点：" + name);
  return result.ret[name];
}

async function qxPhone(core) {
  const title = "手机 IP 质量";
  const show = (message) => $done({ title, message });
  const { node } = phoneConfig;
  const name = typeof $environment.params === "string" && $environment.params ? $environment.params : node;
  if (!name) return show("请从节点的操作菜单运行 IP 质量。");
  if (!phoneConfigured()) return show("请在手机本地脚本中配置三家查询凭据。");
  const now = Date.now();
  if (Number($prefs.valueForKey(phoneLockKey) || 0) > now - 60000) return show("正在检测，请稍后再试。");
  $prefs.setValueForKey(String(now), phoneLockKey);
  let message;
  try {
    // Verify the exact tag so a missing node can't be mistaken for its default route.
    await verifiedPhoneNode(name);
    const [{ ip4, ip6, score, country, details }] = await ratePhoneNodes(core, [name], now);
    message = [
      name, core.label(score) + (country ? " · " + country : ""),
      "IPv4 " + (ip4 || "未观测"), "IPv6 " + (ip6 || "未观测"), details,
    ].filter(Boolean).join("\n");
  } catch (error) {
    message = error instanceof PhoneLookupError ? error.message : "检测失败，请确认 QX 隧道已开启。";
  } finally {
    $prefs.removeValueForKey(phoneLockKey);
  }
  show(message);
}

function phoneLabelsPath() {
  const key = phoneLabelsConfig.accessKey;
  return /^[A-Za-z0-9_-]{32,}$/.test(key) ? "/ip-quality/v1/" + key + "/servers" : "";
}

// Preserve the original connection fields and replace only the matching tag field.
function ratedPhoneNode(definition, name, suffix) {
  if (typeof definition !== "string" || /[\x00-\x1f\x7f]/.test(definition) ||
      !/^[a-z][a-z0-9-]*\s*=\s*\S/i.test(definition)) return null;
  const tags = [...definition.matchAll(/(,\s*tag\s*=\s*)([^,]+)(?=,|$)/gi)];
  if (tags.length !== 1 || tags[0][2].trim() !== name) return null;
  return definition.replace(tags[0][0], () => tags[0][1] + name + suffix);
}

function phoneLabelsSubscription(core) {
  const respond = (status, body = "") => $done({
    status: "HTTP/1.1 " + status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", Connection: "Close" },
    body,
  });
  const path = phoneLabelsPath();
  const host = Object.entries($request.headers || {}).find(([key]) => key.toLowerCase() === "host")?.[1];
  const method = String($request.method || "GET").toUpperCase();
  if (!path || $request.path !== path || !/^127\.0\.0\.1(?::\d{1,5})?$/.test(host || "") ||
      (method !== "GET" && method !== "HEAD")) {
    return respond("404 Not Found");
  }

  const now = Date.now();
  const state = readPhonePrefs(phoneLabelsKey);
  const nodes = state?.version === 1 ? state.nodes : null;
  const lines = Object.entries(nodes || {}).map(([name, node]) => {
    const fresh = node?.expires > now && validRisk(node.score);
    const label = fresh && node.blocked ? "⚠️ 异常 " + node.score : core.label(fresh ? node.score : null);
    return ratedPhoneNode(node?.definition, name, " | " + label);
  }).filter(Boolean);
  return lines.length ? respond("200 OK", lines.join("\n") + "\n") : respond("503 Service Unavailable");
}

async function qxPhoneLabels(core) {
  const interactive = typeof $environment.params === "string" && !!$environment.params;
  const finish = (message) => $done(interactive ? { title: "节点名评分", message } : undefined);
  if (!phoneLabelsPath() || !phoneConfigured()) return finish("请检查本机评分脚本的凭据和访问标识。");
  const now = Date.now();
  if (Number($prefs.valueForKey(phoneLockKey) || 0) > now - 60000) return finish("正在检测，请稍后再试。");
  $prefs.setValueForKey(String(now), phoneLockKey);
  let message;
  try {
    const result = await $configuration.sendMessage({ action: "get_customized_policy", content: phoneLabelsGroup });
    const candidates = result?.ret?.[phoneLabelsGroup]?.candidates;
    if (result?.error || !Array.isArray(candidates)) throw new PhoneLookupError("请先添加 IP质量原节点 策略组。");
    const names = [...new Set(candidates)].filter((name) => typeof name === "string" && name &&
      !phoneLabelSuffix.test(name) && !/官网|剩余|流量|到期|套餐|通知/.test(name));
    const previous = readPhonePrefs(phoneLabelsKey);
    const nodes = Object.create(null);
    for (const name of names) {
      const saved = previous?.version === 1 && previous.nodes?.[name];
      if (saved?.definition && ratedPhoneNode(saved.definition, name, "")) nodes[name] = saved;
    }
    const save = () => $prefs.setValueForKey(JSON.stringify({ version: 1, nodes }), phoneLabelsKey);

    if (interactive) {
      // An interrupted first registration resumes with the nodes still missing.
      const unregistered = names.filter((name) => !nodes[name]);
      const register = unregistered.length ? unregistered : names;
      for (let index = 0; index < register.length; index += 8) {
        const batch = register.slice(index, index + 8);
        const found = await Promise.allSettled(batch.map(verifiedPhoneNode));
        for (const [offset, match] of found.entries()) {
          const name = batch[offset];
          const definition = match.status === "fulfilled" ? match.value.trim() : "";
          if (ratedPhoneNode(definition, name, "")) {
            if (nodes[name]?.definition !== definition) nodes[name] = { definition, expires: 0 };
          } else {
            delete nodes[name];
          }
        }
        save();
      }
    }
    // Background tasks can read the group but cannot read server descriptions.
    const next = Object.keys(nodes)
      .filter((name) => interactive || now - (nodes[name].checked || 0) >= 25 * 60000)
      .sort((a, b) => (nodes[a].checked || 0) - (nodes[b].checked || 0)).slice(0, 6);
    const ratings = next.length ? await ratePhoneNodes(core, next, now) : [];
    const checked = Date.now();
    for (const rating of ratings) {
      const { name, score, blocked, expires } = rating;
      Object.assign(nodes[name], { score, blocked, checked, expires: Math.min(expires, checked + 30 * 60000) });
    }
    save();
    const count = Object.keys(nodes).length;
    message = count ? "已登记 " + count + " / " + names.length + " 个节点。后台会分批测分。刷新「IP质量评分」订阅查看名称。" :
      "没有可登记的原节点，请核对 IP质量原节点 策略组。";
  } catch (error) {
    message = error instanceof PhoneLookupError ? error.message : "节点评分失败，请检查 QX 隧道。";
    if (!interactive) console.log("节点名评分：" + message);
  } finally {
    $prefs.removeValueForKey(phoneLockKey);
  }
  finish(message);
}

async function qxMain(core) {
  const key = "ip-quality-v1-state";
  const lock = "ip-quality-v1-lock";
  const now = Date.now();
  const opts = { ...localConfig, ...$environment.variables };
  const gateway = String(opts.gateway).replace(/\/+$/, "");
  const token = opts.token;
  const apply = opts.apply === "1";
  const groups = ["AI服务", "Gemini"];
  const candidateGroup = "IP质量候选";

  let saved = {};
  try {
    saved = JSON.parse($prefs.valueForKey(key) || "{}");
  } catch (_) {
    // An invalid cache is rebuilt by the next probe.
  }
  const rows = Object.assign(Object.create(null), saved?.version === 2 ? saved.rows : null);

  const read = async (action, content) => {
    const message = content === undefined ? { action } : { action, content };
    const result = await $configuration.sendMessage(message);
    if (!result || result.error || !result.ret || typeof result.ret !== "object") {
      throw Error("QX API: " + action);
    }
    return result.ret;
  };
  if (opts.mode === "report") {
    const lines = Object.values(rows)
      .sort((a, b) => (b.score ?? -1) - (a.score ?? -1))
      .map((r) => {
        const expired = r.score != null && r.expires <= now;
        return [
          r.name, core.label(expired ? null : r.score), r.country || "?",
          r.ip4 || "IPv4 未观测", r.ip6 || "IPv6 未观测",
          expired ? "已过期" : r.reason,
        ].filter(Boolean).join(" | ");
      });
    $done({ title: "IP 纯净度（缓存）", message: lines.join("\n") || "暂无检测结果" });
    return;
  }
  if (!validGateway(gateway) || typeof token !== "string" || !/^[A-Za-z0-9._~-]+$/.test(token)) {
    $notify("IP质量未配置", "", "请填写私有网关地址和网关令牌。");
    $done();
    return;
  }
  if (Number($prefs.valueForKey(lock) || 0) > now - 90000) {
    $done();
    return;
  }
  $prefs.setValueForKey(String(now), lock);
  try {
    const all = await read("get_customized_policy");
    const pool = all[candidateGroup];
    if (!Array.isArray(pool?.candidates)) throw Error("缺少 IP质量候选 策略组");
    const builtIns = ["direct", "reject", "reject-tinygif", "reject-img", "reject-dict", "proxy"];
    const names = [...new Set(pool.candidates)].filter((name) => typeof name === "string" &&
      name && !Object.prototype.hasOwnProperty.call(all, name) && !builtIns.includes(name.toLowerCase()));
    if (!names.length) throw Error("没有候选节点");

    const current = await read("get_policy_state");
    const leaf = (path) => Array.isArray(path) && path.length > 1 ? path[path.length - 1] : null;
    const selected = new Set(groups.map((group) => leaf(current[group])).filter((name) => names.includes(name)));
    const due = (name) => {
      const row = rows[name];
      if (!row) return true;
      const interval = selected.has(name) ? 1 : (core.minutes[row.country] || 15);
      return now - row.probed >= interval * 60000 || row.expires <= now;
    };
    const batchSize = Math.max(1, Math.min(8, Math.trunc(Number(opts.batch)) || 6));
    const batch = names.filter(due).sort((a, b) => Number(selected.has(b)) - Number(selected.has(a)) ||
      (rows[a]?.probed || 0) - (rows[b]?.probed || 0)).slice(0, batchSize);
    const observations = await Promise.all(batch.map(probeExit));
    const ips = [...new Set(observations.flatMap((x) => [x.ip4, x.ip6]).filter(Boolean))];
    let records = {};
    if (ips.length) {
      try {
        const raw = await request(gateway + "/v1/reputation", "direct", {
          method: "POST",
          headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
          body: JSON.stringify({ ips }),
        });
        records = JSON.parse(raw)?.records || {};
      } catch (_) {
        console.log("IP质量: 信誉网关请求失败");
      }
    }
    const probed = Date.now();
    for (const observation of observations) {
      const { name, ip4, ip6 } = observation;
      const old = rows[name];
      const evidence = [ip4, ip6].filter(Boolean).map((ip) => records[ip]);
      const assessment = core.assess(evidence, probed);
      if (!ip4) {
        assessment.eligible = false;
        assessment.reason = ip6 ? "仅观测到 IPv6" : "出口探测失败";
      }
      const unchanged = old && old.ip4 === ip4 && old.ip6 === ip6;
      if (assessment.score === null && unchanged && old.expires > probed && Number.isFinite(old.score)) {
        rows[name] = { ...old, ...observation, probed };
        continue;
      }
      const expires = assessment.score == null ? 0 : Math.min(...evidence.map((r) => r.expires));
      rows[name] = { ...observation, ...assessment, probed, expires };
    }
    for (const name of Object.keys(rows)) {
      if (!names.includes(name)) delete rows[name];
    }
    $prefs.setValueForKey(JSON.stringify({ version: 2, rows }), key);

    if (apply) {
      const latest = await read("get_policy_state");
      const updates = {};
      const unavailable = [];
      for (const group of groups) {
        const members = all[group]?.candidates;
        if (!Array.isArray(members) || !Array.isArray(latest[group])) continue;
        if (JSON.stringify(latest[group]) !== JSON.stringify(current[group])) continue;
        const old = leaf(latest[group]);
        const next = core.choose(Object.values(rows).filter((r) => members.includes(r.name)), old, Date.now());
        if (next === null) unavailable.push(group);
        else if (next !== old) updates[group] = next;
      }
      if (Object.keys(updates).length) {
        await read("set_policy_state", updates);
        $notify("IP质量策略更新", "", Object.entries(updates).map(([group, node]) => group + " → " + node).join("\n"));
      }
      if (unavailable.length) $notify("IP质量暂无合格节点", "", unavailable.join("、"));
    }
    console.log("IP质量: 探测 " + observations.length + " / " + names.length +
      "，已缓存 " + Object.keys(rows).length + "，自动切换 " + (apply ? "开启" : "关闭"));
  } catch (error) {
    console.log("IP质量任务失败: " + (error.message || "未知错误"));
  } finally {
    $prefs.removeValueForKey(lock);
    $done();
  }
}

if (typeof module !== "undefined" && module.exports) module.exports = qualityCore();
else if (localConfig.mode === "phone") qxPhone(qualityCore());
else if (localConfig.mode === "phone-labels") {
  if (typeof $request === "undefined") qxPhoneLabels(qualityCore());
  else phoneLabelsSubscription(qualityCore());
}
else qxMain(qualityCore());
