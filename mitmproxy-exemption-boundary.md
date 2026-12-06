# 连接豁免判定的安全边界与修复说明

本文件记录 `ignore_hosts` / `allow_hosts` 连接豁免判定中“伪造名称绕过后续策略”
问题的分析、修复边界、各代理模式下的行为矩阵与测试覆盖。

- 修复位置：`mitmproxy/addons/next_layer.py`（`NextLayer._ignore_connection`
  及新增的名称一致性辅助函数）
- 测试位置：`test/mitmproxy/addons/test_next_layer.py`
- 适用版本：mitmproxy 13.0.0.dev（任务分支 `task/871`）

---

## 1. 问题背景

企业部署 mitmproxy 进行统一策略审计时，常把使用**证书钉扎（Certificate
Pinning）**的站点加入 `ignore_hosts`：这些连接不做 MITM 解密，由
`TCPLayer`/`UDPLayer(ignore=True)` 原样转发（不产生 flow、不触发后续
HTTP/TLS 策略 addon），否则钉扎校验会失败。

`ignore_hosts` 是“拦截黑名单/豁免名单”：默认所有连接都被拦截，命中正则的
连接被豁免。`allow_hosts` 语义相反，是“拦截白名单”：只有命中的连接才被
拦截，其余全部豁免转发。

旧实现把所有能拿到的名称拼成一个扁平列表，然后对**任意一个**来源做
`re.search` 匹配：

```python
hostnames = [peername, server.address, Host 头, ClientHello SNI, client.sni, ...]
# ignore: 任一 hostname 命中任一 ignore 正则 => 豁免
# allow : 只要任一 hostname 命中任一 allow 正则 => 允许拦截
```

这些名称来源的可信度完全不同。客户端可以在**真实目标地址不变**的情况下，
任意伪造 ClientHello SNI 或 HTTP Host 头。于是攻击者可以：

1. 让连接的真实目标是策略要求拦截/审计的主机（例如 `policy-target.example`
   的 IP 或 CONNECT 权威名）；
2. 在 ClientHello SNI / Host 中填入企业已豁免的钉扎站点名
   （例如 `pinned.example.com`）；
3. 旧逻辑仅凭伪造名称命中 `ignore_hosts` 正则，就把整条连接判定为豁免，
   返回 `TCPLayer(ignore=True)` 裸转发，后续所有策略层（HTTP 解析、
   请求/响应钩子、过滤、阻断、审计）全部被绕过。

`allow_hosts` 方向存在对称问题：伪造一个命中白名单的 SNI/Host，会让
真实目标不在白名单内的连接被错误地纳入 MITM 拦截。

仓库中既有的两个参数化用例 `sni mismatch`（`ignore_hosts`，目标
`decoy`、SNI `example.com`，旧期望 `True`）与 `allow: sni mismatch`
（`allow_hosts`，同样组合，旧期望 `False`）实际上把该脆弱行为固化成了
预期，本次修复同时纠正了这两个期望。

---

## 2. 标识符的信任边界（按代理模式）

豁免判定发生在 `NextLayer._next_layer` 的第 1 步，早于任何协议层组装。
判定时可用的标识符及其来源、可伪造性如下：

| 标识符 | 含义 | 来源 / 赋值位置 | 客户端可伪造？ | 信任级别 |
| --- | --- | --- | --- | --- |
| `Server.peername` | 与上游实际建立的 `(ip, port)` | `proxy/server.py` 连接建立后由 socket `peername` 填入 | 否（内核/socket） | 权威 |
| `Server.address`（regular/upstream） | CONNECT 权威 / 绝对 URL / SOCKS 目标 `(host, port)` | `proxy/layers/http/__init__.py:779` 等，取自客户端请求 | 名称本身由客户端给出，但它就是代理**实际连接**的目标 | 目标锚点 |
| `Server.address`（reverse） | `--mode reverse:SPEC` 的固定上游 | `proxy/layers/modes.py:70` 由运维配置的 `ReverseMode.address` 填入 | 否（运维配置） | 权威 |
| `Server.address`（transparent） | `SO_ORIGINAL_DST` 原始重定向目标 | `proxy/mode_servers.py:197-209`（`platform.original_addr`） | 否（内核重定向） | 权威（通常为 IP） |
| `Server.address`（wireguard/local/tun） | 隧道/本地重定向流的 `remote_endpoint` | `proxy/mode_servers.py:210-216` | 否（Rust 重定向/WG 栈） | 权威（通常为 IP） |
| WireGuard 内置 DNS `("10.0.0.53", 53)` | WG 客户端配置的 DNS | 特判，见 `_ignore_connection` 开头 | — | 权威，强制处理 |
| HTTP `Host` 头 | 客户端声明的 HTTP 权威名 | 从首段明文请求字节解析 | **是** | 客户端声明 |
| ClientHello SNI（TLS/DTLS/QUIC） | 客户端声明的 TLS 服务器名 | 从首批字节现场解析 | **是** | 客户端声明 |
| `Client.sni` | 已与客户端完成 TLS 握手后记录的 SNI | `proxy/layers/tls.py:581` | 是（与同一 ClientHello 同源） | 客户端声明 |

关键结论：**目标地址（`Server.address` / `Server.peername`）是连接真实
去向的锚点；SNI/Host/`client.sni` 只是客户端对“我想访问谁”的声明，
可任意伪造。** 旧实现把两者放在同一平面做“任意命中”，破坏了信任边界。

---

## 3. 修复设计

### 3.1 权威锚点 + 一致性闸门

`_ignore_connection` 现在把候选标识符分成两组：

1. **`destination_hosts`（权威组，始终参与匹配）**
   - `context.server.peername` 的 `ip:port`；
   - `context.server.address` 的 `host:port`。
   并从 `Server.address` 的主机部分推导 `destination_name`：
   若它不是 IP 字面量，则规范化（小写、去除末尾根点 `.`）后作为
   “权威目标主机名”。

2. **`asserted_hosts`（客户端声明组，需通过一致性闸门）**
   - HTTP Host 头、现场解析的 ClientHello SNI、`context.client.sni`；
   - 每个声明名先经 `_asserted_name_is_consistent` 校验：
     - 若权威目标是 **IP 字面量**（transparent / wireguard / local / tun
       的典型形态，或 CONNECT 直接给 IP），不存在可比较的目标主机名，
       则声明名作为“唯一可用的主机名信号”放行——这保留了这些模式下
       依据 SNI/Host 豁免钉扎站点的既有能力；
     - 若权威目标是**主机名**（regular/upstream 的 CONNECT 权威、reverse
       的 spec 主机名、SOCKS 域名等），声明名规范化后必须与
       `destination_name` **规范相等**；不一致则拒绝该声明名参与匹配，
       并记录 `warning` 日志（含声明名、权威目标、客户端地址），便于
       企业发现伪造尝试。

匹配正则语义保持不变：仍以 `re.search(pattern, "host:port",
re.IGNORECASE)` 对最终候选串做子串匹配（`regex_matches_any`），因此
用户既有正则（含 `^...$`、端口、IP 段）的匹配行为不变。`NeedsMoreData`
延迟判定、`_get_host_header`/`_get_client_hello` 的解析顺序与异常传播、
WireGuard DNS 特判、`show_ignored_hosts`、allow+ignore 组合顺序均保持。

新增模块级辅助函数：`canonical_host`、`is_ip_literal`、
`authority_hostname`、`regex_matches_any`，均有独立单测。

### 3.2 `ignore_hosts` 与 `allow_hosts` 的不对称安全失配行为

两个选项的默认方向相反，因此“失配时的安全行为”也分别落到各自策略的
默认锚点上，而不是共用一个“可能放行”的结果：

| 选项 | 策略含义 | 名称一致（合法钉扎） | 名称与权威目标失配（伪造） | 失配后的安全结果 |
| --- | --- | --- | --- | --- |
| `ignore_hosts` | 豁免名单：默认拦截，命中才豁免 | 权威名或一致声明名命中 → `True`（豁免裸转发），钉扎应用正常 | 伪造名被丢弃；权威目标不命中 → `False` | **fail-closed 到拦截**：进入 TLS/HTTP 拦截栈，后续策略照常执行，伪造名不能换取豁免 |
| `allow_hosts` | 拦截白名单：默认豁免，命中才拦截 | 权威名或一致声明名命中 → `False`（允许拦截） | 伪造名被丢弃；权威目标不命中白名单 → `True` | **保持白名单的限制性默认**：连接被豁免转发，伪造名不能把非白名单目标伪装成“允许拦截” |
| 两者同时配置 | 先过 allow 闸门，再过 ignore 豁免 | 与旧组合语义一致 | 伪造名既不能过 allow 闸门，也不能触发 ignore | 按 allow 默认处理（`True`） |

简言之：

- 对 `ignore_hosts`，**豁免是特权**，失配时不得授予；
- 对 `allow_hosts`，**拦截是特权**，失配时不得授予。

这保证了任何客户端可伪造的名称都无法改变“权威目标地址”所对应的策略
结论。

---

## 4. 各模式行为矩阵（测试覆盖）

新增 `test_exemption_decision_forge_matrix`（28 个参数组合）、
`test_udp_forged_sni_consistency`（DTLS/QUIC 3 例）、
`test_exemption_mismatch_is_logged`、辅助函数单测，以及 4 个
`_next_layer` 层栈后果测试。矩阵按模式 × 可伪造输入通道 × 一致/失配 ×
选项组织，关键结论：

| 模式 | 权威目标形态 | 覆盖的可伪造输入 | 合法一致豁免 | 伪造失配 |
| --- | --- | --- | --- | --- |
| regular | CONNECT 权威 `host:port`（名或 IP） | ClientHello SNI、Host 头、`client.sni` | 一致 → ignore 命中豁免 / allow 命中拦截 | 名目标失配 → ignore 不豁免（进入 `ServerTLSLayer`+`ClientTLSLayer` 拦截栈）；allow 失配 → 忽略（`TCPLayer(flow=None)`） |
| upstream | CONNECT 目标 `host:port`（经上游代理） | ClientHello SNI | 同上 | 同上（`upstream:http://...` 模式解析） |
| transparent | 内核原始目标，典型为 IP | ClientHello SNI、Host 头 | IP 目标 + 钉扎 SNI/Host → 仍按名称豁免（保留合法钉扎）；IP 正则命中 → 权威豁免 | 名目标构造下的 SNI 失配同样被闸门拒绝；IP 目标下单通道伪造的残留边界见 §5 |
| reverse | `reverse:SPEC` 的运维固定 `host:port` | ClientHello SNI、Host、DTLS/QUIC SNI | SNI 与 spec 目标一致 → 豁免 | 伪造 SNI/Host 与 spec 目标不一致 → ignore 不豁免，`_setup_reverse_proxy` 组装完整 MITM 栈（含 `HttpLayer`） |
| WireGuard | WG 流 `remote_endpoint`，典型 IP；DNS `10.0.0.53:53` 特判 | ClientHello SNI（TCP TLS）、DTLS/QUIC SNI（UDP）、Host | 一致名称豁免保留；IP 正则权威豁免保留 | UDP DTLS/QUIC 伪造 SNI 对名目标失配 → 不豁免；`10.0.0.53:53` 在 `ignore_hosts=[".+"]` 下仍走 `DNSLayer` |
| local | 本地重定向器 `remote_endpoint`，典型 IP | Host 头、ClientHello SNI | 一致 Host/SNI 豁免保留；IP 正则权威豁免保留 | 与 transparent/WG 同一闸门逻辑 |

层栈后果测试明确断言修复后的实际走向：

- `test_mismatch_keeps_interception_stack_regular`：regular  Post-CONNECT
  决策中 CONNECT 目标为 `policy-target.example`、内层 SNI 伪造为
  `pinned.example.com` 且配置 `ignore_hosts=[pinned...]` 时，
  `_next_layer` 返回 `ServerTLSLayer`、栈顶为 `ClientTLSLayer`，
  且不存在 `flow is None` 的忽略 `TCPLayer`——后续策略不会被绕过。
- `test_mismatch_keeps_interception_stack_reverse`：reverse HTTPS 下
  伪造 SNI 失配时组装 `ServerTLSLayer/ClientTLSLayer/HttpLayer` 完整
  拦截栈。
- `test_consistent_pinning_grants_ignored_tcp_layer_transparent`：
  transparent 下 IP 目标 + 一致钉扎 SNI 仍返回 `TCPLayer(ignore=True)`
  且 `flow is None`——合法钉扎豁免被保留。
- `test_allow_mismatch_falls_back_to_ignored_layer_regular`：allow 白名单
  下伪造 SNI 不能放行异目标，返回 `TCPLayer(ignore=True, flow=None)`。

测试有效性经过变异验证：临时把一致性闸门改为恒放行（等价旧的
“任意名称命中”逻辑）后，新增的 18 个安全相关测试全部失败，恢复修复后
全部通过。

---

## 5. 修复边界与已知残留限制

本次修复的边界是**连接豁免判定本身的名称一致性**，不改变代理数据面、
TLS 握手、DNS 解析或 addon 策略框架。明确不在本次范围内、也无法仅靠
该同步判定点彻底消除的残留面：

1. **IP 目标的透明类模式（transparent / WireGuard / local / TUN）中，
   目标地址是 IP，没有“权威主机名”可与 SNI/Host 做相等比较。**
   此时 SNI/Host 仍是客户端声明、可伪造的唯一名称信号；若攻击者连接
   某 IP 并把 SNI 伪造成已豁免的钉扎域名，纯本地判定无法在不做
   名称→IP 关联（DNS 解析/缓存）的情况下区分“该 IP 确属钉扎站点”
   与“伪造 SNI 指向其他 IP”。本次修复**保留**了这条既有能力以避免
   破坏合法钉扎豁免（也是官方文档 `howto/ignore-domains` 记载的
   transparent 模式行为）。
   - 纵深防御建议（与既有选项文档一致）：在透明/WG/local 部署中优先
     使用**权威 IP（段）正则**配置 `ignore_hosts`/`allow_hosts`
     （如 `--ignore-hosts 17\.178\.\d+\.\d+:443`），IP 候选直接来自
     内核/重定向/WG，不受伪造名称影响；本次修复保证 IP 命中始终基于
     权威地址，且不会被矛盾的声明名干扰。
   - 若后续要彻底闭合 IP 模式的 SNI 伪造，需要在豁免判定中引入
     异步的名称→地址校验（DNS 解析结果与 `peername`/原始目标 IP 比对，
     或复用 mitmproxy DNS 栈/缓存），并处理 `NeedsMoreData` 式异步
     延迟与 CDN/多 IP 场景；这属于独立的架构增强，不应混入本次最小
     修复。

2. **regular/upstream 模式的首个决策点（收到 CONNECT/绝对 URL 时，
   `Server.address` 尚未由 HTTP 层设置）仍不评估 Host/SNI**，因此
   “regular 模式明文 HTTP/CONNECT 首包不被 `ignore_hosts` 忽略”这一
   既有文档限制保持不变（单连接可复用多目标，见
   `docs/src/content/howto/ignore-domains.md` 脚注）。HTTPS 的豁免
   决策发生在 CONNECT 之后、内层 ClientHello 到达的第二个
   `next_layer` 决策点，此时 `Server.address` 已是 CONNECT 权威名，
   一致性闸门完整生效。

3. 正则仍是宽松的 `re.search` 子串匹配（历史语义）。一致性闸门解决的是
   “**哪个名称来源有资格参与判定**”，不改变用户正则自身的宽窄；
   企业仍应按教程使用 `^...$`、转义点号、带端口的精确模式。

4. 日志中的冲突告警为 `warning` 级；不改变连接处理结果之外的任何状态。

---

## 6. 变更文件与验证

变更文件：

- `mitmproxy/addons/next_layer.py`
  - 新增 `import ipaddress`；
  - 新增 `canonical_host` / `is_ip_literal` / `authority_hostname` /
    `regex_matches_any` 辅助函数；
  - 重写 `NextLayer._ignore_connection`：权威目标组 + 一致性闸门后的
    声明名组 + 分选项的安全失配判定；
  - 新增 `NextLayer._asserted_name_is_consistent` 静态方法（含告警）。
- `test/mitmproxy/addons/test_next_layer.py`
  - 纠正两个固化旧脆弱行为的参数化期望（`sni mismatch` → 不忽略；
    `allow: sni mismatch` → 回退忽略）；
  - 新增 `make_client_hello_with_sni` / `make_http_get` 测试构造器；
  - 新增模式×伪造输入矩阵、UDP（DTLS/QUIC）一致性测试、告警测试、
    辅助函数单测、层栈后果测试。
- `mitmproxy-exemption-boundary.md`：本文件。
- `docs/src/content/howto/ignore-domains.md`、`CHANGELOG.md`：同步
  说明安全失配语义与本次修复。

验证（使用项目规定的 `uv run`）：

- `uv run pytest test/mitmproxy/addons/test_next_layer.py -q`
  → 126 passed；
- `uv run ruff check` 与 `uv run ruff format --check`（改动文件）通过；
- `uv run mypy`（全包 289 个源文件）Success；
- 变异测试：禁用一致性闸门后 18 个新增安全测试如预期失败，恢复后通过；
- 回归：`uv run pytest test/mitmproxy/addons/ test/mitmproxy/proxy/ -q`
  （结果见任务执行记录）。

## 7. 结论

修复后，连接豁免判定以**不可伪造的目标地址为锚**：客户端声明的 SNI/Host
只有在与权威目标主机名一致时才能参与 `ignore_hosts`/`allow_hosts` 匹配；
失配时 `ignore_hosts` fail-closed 到拦截与后续策略，`allow_hosts`
fallback 到白名单的限制性豁免默认。证书钉扎站点在名称一致的合法流量上的
豁免（含 transparent/WireGuard/local 下基于 SNI/Host 与权威 IP 正则的
两类合法路径）完整保留。
