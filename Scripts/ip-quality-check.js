// IP quality V1 - independent QX task; no provider secrets.
function qualityCore(){
  const regions=["US","SG","JP","TW","KR","CA","AU"];
  const minutes={US:3,SG:3,JP:3,TW:5,KR:5,CA:15,AU:15};
  function label(n){return n==null?"⚪ 未知":(n>=90?"🟢 优质 ":n>=80?"🔵 良好 ":n>=60?"🟡 一般 ":n>=40?"🟠 风险 ":"🔴 高危 ")+n}
  function assess(records,now){
    if(!records.length||records.some(r=>!r||r.expires<=now||typeof r.score!=="number"))return {score:null,eligible:false,country:null,reason:"信誉资料缺失或过期"};
    const country=records[0].country;
    const consistent=records.every(r=>r.country===country);
    const score=Math.max(0,Math.min(100,Math.round(Math.min(...records.map(r=>r.score))+(records.length>1&&consistent?10:5))));
    const eligible=consistent&&regions.includes(country)&&records.every(r=>!r.blocked)&&score>=80;
    return {score,country,eligible,reason:!consistent?"双栈地区不一致":records.some(r=>r.blocked)?"信誉或地区异常":!regions.includes(country)?"非自动选择地区":score<80?"低于80分":""};
  }
  function choose(rows,current,now){
    const valid=rows.filter(r=>r.eligible&&r.expires>now&&r.probed>now-16*60000&&r.latency>=0);
    if(valid.some(r=>r.name===current))return current;
    valid.sort((a,b)=>regions.indexOf(a.country)-regions.indexOf(b.country)||a.latency-b.latency||b.score-a.score||a.name.localeCompare(b.name));
    return valid.length?valid[0].name:"reject";
  }
  return {regions,minutes,label,assess,choose};
}
async function qxMain(core){
  const key="ip-quality-v1-state",lock="ip-quality-v1-lock",now=Date.now();
  const opts=$environment.variables||{};
  const gateway=(opts.gateway||"").replace(/\/+$/,"");
  const token=opts.token||"";
  const apply=opts.apply==="1";
  const manual=opts.mode==="report";
  const groups=["AI服务","Gemini"];
  const candidateGroup="IP质量候选";
  let state;
  try{state=JSON.parse($prefs.valueForKey(key)||"{}")}catch(_){state={}}
  state.rows=state.rows||{};
  const read=async(action,content)=>{
    const res=await $configuration.sendMessage({action,content});
    if(!res||res.error||!res.ret)throw Error("QX API: "+action);
    return res.ret;
  };
  const request=async(url,policy,extra={})=>{
    const res=await $task.fetch({url,...extra,opts:{policy,redirection:false,"skip-cert-verify":false,"auto-cookie":false}});
    if(res.statusCode!==200)throw Error("HTTP "+res.statusCode);
    return res.body;
  };
  const finish=(title,msg)=>{
    if(manual)$done({title,message:msg});
    else{$notify(title,"",msg);$done()}
  };
  const report=()=>{
    const rows=Object.values(state.rows).sort((a,b)=>(b.score??-1)-(a.score??-1));
    return rows.length?rows.map(r=>r.name+" | "+core.label(r.score)+" | "+(r.country||"?")+(r.ip4?" | "+r.ip4:"")+(r.ip6?" / "+r.ip6:" / IPv6未观测")+(r.reason?" | "+r.reason:"")+(r.expires<=Date.now()?" | 已过期":"")).join("\n"):"暂无检测结果";
  };
  if(manual){$done({title:"IP 纯净度（缓存）",message:report()});return}
  if(!/^https?:\/\/[^/?#]+(?:\/[^?#]*)?$/.test(gateway)||!token){finish("IP质量未配置","需要配置私有信誉网关；没有评分时不会自动判定优质。");return}
  if(Number($prefs.valueForKey(lock)||0)>now-90000){$done();return}
  $prefs.setValueForKey(String(now),lock);
  try{
    const all=await read("get_customized_policy");
    const pool=all[candidateGroup];
    if(!pool||!Array.isArray(pool.candidates)||groups.some(g=>!all[g]||!Array.isArray(all[g].candidates)))throw Error("缺少静态策略组");
    const names=[...new Set(pool.candidates)].filter(n=>typeof n==="string"&&!Object.hasOwn(all,n)&&!["direct","reject","proxy"].includes(n));
    if(!names.length)throw Error("没有候选节点");
    const current=await read("get_policy_state");
    const selected=groups.map(g=>{const p=current[g];return Array.isArray(p)?p[p.length-1]:null}).filter(n=>names.includes(n));
    const regionFromName=n=>/美国|🇺🇸/.test(n)?"US":/新加坡|🇸🇬/.test(n)?"SG":/日本|🇯🇵/.test(n)?"JP":/台湾|台灣|🇹🇼/.test(n)?"TW":/韩国|韓國|🇰🇷/.test(n)?"KR":/加拿大|🇨🇦/.test(n)?"CA":/澳大利亚|澳洲|🇦🇺/.test(n)?"AU":null;
    const due=n=>{
      const row=state.rows[n],country=row?.country||regionFromName(n);
      if(!row)return true;
      const interval=selected.includes(n)?1:(core.minutes[country]||15);
      return now-row.probed>=interval*60000||row.expires<=now;
    };
    // Always recheck current AI exits first, then oldest eligible-region candidates.
    const pending=names.filter(due).sort((a,b)=>(Number(selected.includes(b))-Number(selected.includes(a)))||((state.rows[a]?.probed||0)-(state.rows[b]?.probed||0)));
    const batch=pending.slice(0,Math.max(2,Math.min(8,Number(opts.batch)||6)));
    const probe=async(name)=>{
      const start=Date.now();
      const parse=(s,v6)=>{const ip=String(s).trim();if(v6?!/^[0-9a-f:]+$/i.test(ip)||!ip.includes(":"):!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip))throw Error("Invalid IP");return ip};
      const p4=request("https://api.ipify.org/",name).then(s=>({ip:parse(s,false),ms:Date.now()-start})).catch(()=>null);
      const p6=request("https://api6.ipify.org/",name).then(s=>parse(s,true)).catch(()=>null);
      const [v4,v6]=await Promise.all([p4,p6]);
      return {name,ip4:v4?.ip||null,ip6:v6,latency:v4?.ms??-1};
    };
    const observations=await Promise.all(batch.map(probe));
    const ips=[...new Set(observations.flatMap(x=>[x.ip4,x.ip6]).filter(Boolean))];
    let records={};
    if(ips.length){
      try{const raw=await request(gateway+"/v1/reputation","direct",{method:"POST",headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({ips})});records=JSON.parse(raw).records||{}}catch(_){records={}}
    }
    for(const x of observations){
      const old=state.rows[x.name];
      const unchanged=old&&old.ip4===x.ip4&&old.ip6===x.ip6;
      const ipsNow=[x.ip4,x.ip6].filter(Boolean);
      const fresh=ipsNow.map(ip=>records[ip]);
      const cacheOK=unchanged&&old.expires>now&&old.score!=null;
      const a=x.ip4?core.assess(fresh,now):{score:null,eligible:false,country:null,reason:"IPv4探测失败"};
      if(a.score===null&&cacheOK&&x.ip4){state.rows[x.name]={...old,...x,probed:Date.now()};continue}
      state.rows[x.name]={...x,...a,probed:Date.now(),expires:a.score==null?0:Math.min(...fresh.map(r=>r.expires))};
    }
    for(const n of Object.keys(state.rows))if(!names.includes(n))delete state.rows[n];
    $prefs.setValueForKey(JSON.stringify(state),key);
    if(apply){
      const updates={};
      for(const g of groups){
        const path=current[g],old=Array.isArray(path)?path[path.length-1]:null;
        const members=all[g].candidates;
        const next=core.choose(Object.values(state.rows).filter(r=>members.includes(r.name)),old,Date.now());
        if(next!==old&&members.includes(next))updates[g]=next;
      }
      if(Object.keys(updates).length){
        await read("set_policy_state",updates);
        $notify("IP质量策略更新","",Object.entries(updates).map(([g,n])=>g+" → "+n).join("\n"));
      }
    }
    console.log("IP质量: 探测 "+observations.length+" / "+names.length+"，已缓存 "+Object.keys(state.rows).length+"，自动切换 "+(apply?"开启":"关闭"));
  }catch(e){console.log("IP质量任务失败: "+String(e.message||e));}
  finally{$prefs.removeValueForKey(lock);$done()}
}
if(typeof module!=='undefined'&&module.exports){module.exports=qualityCore()}else{qxMain(qualityCore())}
