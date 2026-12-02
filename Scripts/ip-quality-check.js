// For a local QX script copy, fill in only the private gateway URL and token.
const localConfig = {
  gateway: "http://127.0.0.1:8765",
  token: "",
  apply: "0",
  mode: "probe",
};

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
  const request = async (url, policy, extra = {}) => {
    const res = await $task.fetch({
      url, ...extra, opts: { policy, redirection: false, "skip-cert-verify": false, "auto-cookie": false },
    });
    if (res.statusCode !== 200) throw Error("HTTP " + res.statusCode);
    return res.body;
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
    const probe = async (name) => {
      const start = Date.now();
      const v4 = request("https://api.ipify.org/", name)
        .then((body) => ({ ip: parseIP(body, 4), ms: Date.now() - start })).catch(() => null);
      const v6 = request("https://api6.ipify.org/", name)
        .then((body) => parseIP(body, 6)).catch(() => null);
      const [ipv4, ipv6] = await Promise.all([v4, v6]);
      return { name, ip4: ipv4?.ip || null, ip6: ipv6, latency: ipv4?.ms ?? -1 };
    };

    const observations = await Promise.all(batch.map(probe));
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
else qxMain(qualityCore());
