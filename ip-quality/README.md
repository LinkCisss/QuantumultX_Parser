# Quantumult X IP 质量检测

这个任务通过指定节点观察 IPv4 和 IPv6 出口。iPhone 可直接查三家信誉来源并在本机缓存。Mac 模式通过私有网关查询。评分表示出口 IP 信誉和地区一致性。访问 ChatGPT 或 Gemini 仍需单独实测。

## iPhone 独立使用

1. 单独复制 `Scripts/ip-quality-check.js` 为 `ip-quality-phone.js`。在本机副本把 `localConfig.mode` 设为 `"phone"`，在 `phoneConfig` 中填写四个认证字段。可将 `node` 留空，节点名称会由 QX 操作菜单传入。
2. 将副本放进「我的 iPhone → Quantumult X → Scripts」。在独立测试配置的 `[task_local]` 加一行。

```ini
event-interaction ip-quality-phone.js, tag=IP质量, img-url=text.magnifyingglass.system, enabled=true
```

3. 开启 QX 隧道，从某个节点的操作菜单点「IP质量」。同一次任务显示 IPv4、IPv6 和评分。该模式只有手动检测。

手机直接调用三家供应商的 HTTPS 接口，每个 IP 的完整评分缓存 8 小时，Scamalytics 分数最多复用 48 小时。账号额度仍由所有使用同一凭据的设备共用。本地副本含凭据，应放在设备本地并私下传输。Scamalytics 要求在发往其官方 HTTPS 接口的查询参数中传递密钥，分享 QX 网络日志前应去掉这类请求地址。若供应商失败，结果显示未知及对应的简短错误。该模式使用 v1.0.30 build 691 起提供的 `get_server_description` 来确认节点标签。

## iPhone 节点名称显示评分

在独立测试配置里保留原订阅。试用时把评分放在新订阅「IP质量评分」里。效果类似 `🇺🇸 美国 E01 IPv6双栈 Gemini | 🟢 优质 95`。测速仍显示 QX 自己测出的延迟。

1. 在已填写三家凭据的本机脚本副本中，把 `localConfig.mode` 改为 `"phone-labels"`。另存为 `ip-quality-labels.js`，放进「我的 iPhone → Quantumult X → Scripts」。为 `phoneLabelsConfig.accessKey` 生成至少 32 位随机字符，只使用英文字母、数字、下划线或连字符。下方两处 `REPLACE_WITH_PRIVATE_KEY` 都使用这个值。
2. 在手机 QX 开启「HTTP Backend」，监听地址设为 `127.0.0.1`，端口 `9999`。在测试配置的对应段落添加以下内容。已有段落时只追加段落内的行。

```ini
[policy]
static=IP质量原节点, server-tag-regex=^🇺🇸 美国 E01 IPv6双栈 Gemini$

[task_local]
event-interaction ip-quality-labels.js, tag=登记评分节点, img-url=text.magnifyingglass.system, enabled=true
*/5 * * * * ip-quality-labels.js, tag=自动检测评分, enabled=true

[http_backend]
ip-quality-labels.js, tag=评分本机订阅, path=^/ip-quality/v1/REPLACE_WITH_PRIVATE_KEY/servers$, enabled=true

[server_remote]
http://127.0.0.1:9999/ip-quality/v1/REPLACE_WITH_PRIVATE_KEY/servers, tag=IP质量评分, update-interval=600, opt-parser=false, enabled=true
```

3. 开启 QX 隧道及计划任务，从 E01 原节点的操作菜单点一次「登记评分节点」。看到登记成功后，更新「IP质量评分」订阅一次，确认列表中出现带后缀的节点。扩大 `server-tag-regex` 的匹配范围后，重新登记一次即可批量纳入其他原节点。

每次计划任务最多检测两个已登记的原节点，评分在本机订阅刷新时写入节点名称。脚本在已超过 30 分钟未获得有效探测、或任一证据不全时给出未知标签。QX 可读取的完整节点描述只在交互任务里取得，因此机场更换节点连接参数后需要重新登记。评分订阅只在设备回环地址响应，需要正确的访问标识。它会返回用于导入节点的连接参数，私下保存脚本和配置。自动切换在此模式下关闭。

## 在 Mac 启动网关

需要 Python 3.9 或更新版本，无需安装 Python 包。在仓库根目录运行以下命令。启动脚本从进程环境读取凭据，建议将 SQLite 数据库放在仓库外的私有目录。

```zsh
umask 077
mkdir -p "$HOME/.qx-ip-quality"
chmod 700 "$HOME/.qx-ip-quality"
read -rs 'IPINFO_TOKEN?IPinfo Token: '; printf '\n'
read -rs 'ABUSEIPDB_KEY?AbuseIPDB Key: '; printf '\n'
read -rs 'SCAMALYTICS_USER?Scamalytics 用户名: '; printf '\n'
read -rs 'SCAMALYTICS_KEY?Scamalytics Key: '; printf '\n'
export IPINFO_TOKEN ABUSEIPDB_KEY SCAMALYTICS_USER SCAMALYTICS_KEY
export IPQ_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export IPQ_DB="$HOME/.qx-ip-quality/reputation.sqlite3"
export IPQ_BIND=127.0.0.1 IPQ_PORT=8765
python3 ip-quality/gateway.py
```

也可以先将这些环境变量保存在仓库外、权限为 `0600` 的私有 shell 文件中，再用 `source` 载入。QX 只需要独立的 `IPQ_TOKEN` 和网关地址。IPinfo 与 AbuseIPDB 的凭据走 HTTPS 请求头。Scamalytics v3 要求用户名在路径、密钥在查询参数中，只有网关会向该供应商的 HTTPS 地址提交它们。网关拒绝重定向，关闭常规请求日志，并用固定错误码报告上游失败。

网关默认缓存评分 8 小时，并在 48 小时内复用同一 IP 的 Scamalytics 评分。AbuseIPDB 与 Scamalytics 的本地请求上限分别由 `ABUSE_DAILY_LIMIT` 和 `SCAM_MONTHLY_LIMIT` 设置，默认每天 900 次、每月 4500 次，按 UTC 计数。上限可按实际套餐调低。

## 验证本机请求

如果使用私有环境文件，在运行下方验证代码的终端也载入它。如果只使用上面的交互式启动命令，可在同一个终端暂时让网关在后台运行，以便验证代码继承 `IPQ_TOKEN`。

```bash
python3 - <<'PY'
import http.client
import json
import os

conn = http.client.HTTPConnection("127.0.0.1", 8765, timeout=12)
conn.request(
    "POST", "/v1/reputation", json.dumps({"ips": ["8.8.8.8"]}),
    {"Authorization": "Bearer " + os.environ["IPQ_TOKEN"], "Content-Type": "application/json"},
)
response = conn.getresponse()
print("HTTP", response.status)
print(response.read().decode())
conn.close()
PY
```

未授权请求应返回 `401`。授权请求返回 `200`，其中 `records` 是按请求 IP 索引的有效评分，`errors` 是查询失败、供应商限额或证据异常等固定错误码。单个 IP 需要有三家有效数据才产生评分。

## 在独立 QX 测试配置中运行

1. 将 `Scripts/ip-quality-check.js` 复制到 QX 能访问的本地 Scripts 文件夹。只在本地脚本副本开头填写网关的 `gateway` 和独立的网关 `token`，保持 `apply: "0"`。首次试跑可填 `batch: "1"`。
2. 在独立测试配置中准备名为 `IP质量候选` 的策略组，先放一个已知节点的真实标签。读模式只要求这一组。脚本会跳过嵌套策略组和内置直连、拒绝及代理策略。
3. 在测试配置的 `[task_local]` 中加下方的手动任务。启动 QX 隧道，再手动运行探测。可另存一份脚本为 `ip-quality-report.js`，将其 `mode` 改成 `"report"`，保留空令牌，用第二个任务查看缓存。

```ini
event-interaction ip-quality-check.js, tag=IP质量探测, enabled=true
event-interaction ip-quality-report.js, tag=IP质量缓存, enabled=true
```

手动试跑通过后，可把探测任务换成每分钟一次的定时任务，例如 `* * * * * ip-quality-check.js, tag=IP质量探测, enabled=true`。报告任务仍为手动。IPv6 探测超时或没有响应时会标为未观测。仅有 IPv6 结果的节点可显示评分，但不会进入自动选择名单。

QX 用 `$task.fetch({ opts: { policy } })` 指定节点，访问网关时策略固定为 `direct`。`$configuration.sendMessage` 的 `get_policy_state` 返回策略路径数组，末项是实际节点。`get_customized_policy` 的官方示例展示了调用与 `ret` 包装，脚本沿用本仓库已有策略任务中使用的 `ret[组名].candidates` 结构。应在目标设备上确认该结构以及实际出站路由。若以后启用 `apply: "1"`，`AI服务` 与 `Gemini` 中参与切换的组必须为静态策略组，且节点需是组的直接成员。

## 网关模式的访问地址

- Mac 的终端能访问 `http://127.0.0.1:8765`。Mac 版 QX 是否也能访问本机网关，取决于隧道对本机地址的处理，可在 QX 的请求日志中检查。
- iPhone 上的 `127.0.0.1` 指向 iPhone。手机需要能访问 Mac 的私有网络地址。可在同一局域网或受控私有网络上给网关配置一个受信任的 HTTPS 反向代理，代理再转发到 Mac 的 `127.0.0.1:8765`。脚本只允许本机回环走 HTTP。手机侧需要信任证书，且受 Wi-Fi 客户端隔离、Mac 防火墙、QX 隧道路由和 Mac 休眠影响。

## 本地回归测试

```bash
python3 -B -m unittest discover -s ip-quality -v
node --test ip-quality/ip-quality-check.test.js
```

接口参考：

- [Quantumult X 配置 API](https://github.com/crossutility/Quantumult-X/blob/master/sample-configuration-api.js)
- [Quantumult X 指定出站策略](https://github.com/crossutility/Quantumult-X/blob/master/sample-fetch-opts-policy.js)
- [Quantumult X 任务配置](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)
- [Quantumult X 本地 HTTP Backend](https://github.com/crossutility/Quantumult-X/blob/master/sample-backend.js)
- [IPinfo Lite](https://ipinfo.io/developers/lite-api) 和 [认证方式](https://ipinfo.io/developers#authentication)
- [AbuseIPDB v2](https://docs.abuseipdb.com/#check-endpoint)
- [Scamalytics v3](https://docs.scamalytics.com/ip-fraud-risk-api/v3/)
