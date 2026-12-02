# Claude Desktop 防直连 Kill-Switch（Windows）

> 给在中国大陆用 Claude 的人：确保代理挂掉的那一刻，Claude 是**断掉**，而不是**悄悄用你家宽带 IP 直连 Anthropic**。

**目录：** [宣传片](#宣传片) · [问题](#这个问题长什么样) · [谁需要](#谁需要这个) · [核心思路](#核心思路只在物理网卡上拦) · [快速开始](#快速开始十分钟版) · [完整版](#完整版) · [怎么证明生效](#怎么证明它真的生效) · [会漏的方案](#那些看起来对但其实会漏的方案) · [覆盖边界](#覆盖不到什么) · [文件说明](#文件说明) · [测试状态](#测试与验证状态) · [一句话总结](#一句话总结)

---

## 宣传片

https://github.com/user-attachments/assets/1ffc8d86-5a00-4b0b-b767-7b0c28f1ff80

50 秒，无配音。片子里的日志、终端输出和规则名都取自这个仓库。

---

## 这个问题长什么样

大部分人以为「代理挂了 = 用不了」。实际情况是：

**代理挂了 = 应用可能直接连出去，而且连得上，不报错。**

下面是一次真实测试的防火墙日志。测试方法是：关掉系统代理、结束代理进程、让隧道网卡消失（也就是代理崩溃时的真实状态），然后打开 Claude Desktop。

```
2026-08-15 19:58:24  DROP TCP  192.168.x.x → 160.79.104.10:443
2026-08-15 19:58:24  DROP TCP  192.168.x.x → 160.79.104.10:443
2026-08-15 19:58:24  DROP TCP  192.168.x.x → 160.79.104.10:443
...
（12 秒内约 25 条，全部指向 160.79.104.10:443）
```

`160.79.104.10` 就是 `api.anthropic.com` / `claude.ai`。

**12 秒，25 次直连尝试。** 如果没有这套规则，这 25 次每一次都会成功 —— 从中国大陆访问 Anthropic 的服务器在网络层是通的，TCP 和 TLS 都能建立，只是内容层面会被拒绝。也就是说：

- Anthropic 那边会记录到你的大陆家宽 IP
- 你这边**不会收到任何提示**
- 等你发现的时候，账号可能已经被标记了

这就是「静默泄漏」。你的代理越稳定，你越不会去检查它。

---

## 谁需要这个

- 在中国大陆用 Claude Desktop / Claude Code，靠代理访问
- 代理客户端偶尔会崩（v2rayN、Clash、sing-box 都会）
- 在意账号安全，不想赌运气

## 谁不需要

- 不在需要代理的地区
- 用的是路由器级/网关级代理，本机根本没有直连出口
- 非 Windows 用户（本仓库只提供 Windows 实现；macOS 可使用下方独立实现，Linux 需要用 nftables 等机制另行实现）

## 其他平台实现

- **macOS**：[W0gdx/claude-killswitch-macos](https://github.com/W0gdx/claude-killswitch-macos) — 基于 `pf + launchd`，按目的地址过滤；支持检查、安装/升级、验证和卸载，并已完成 IPv4/TCP 诱饵真机验证。与本仓库 Windows 完整版按进程过滤的保护范围不同，具体边界见其 README。

---

## 核心思路：只在物理网卡上拦

这是整套方案能成立的关键，也是它跟「一刀切封掉 Claude」的区别。

所有规则都加上 `-InterfaceAlias (Get-NetAdapter -Physical).Name`，也就是**只作用在网线和 WiFi 上**：

```mermaid
flowchart LR
    C[Claude]
    C -->|"代理正常"| R[回环 / TUN]
    R --> P[代理程序]
    C -->|"代理挂掉"| W[物理网卡]
    W -->|"BLOCK"| X[丢弃]
    W -.->|"无规则"| A[Anthropic]
```

**结果是：日常零感知，代理一断立刻断。**

这个设计顺带解决了几个很烦的问题：

- **扩展 / MCP 还能不能上网？** 能，走隧道。只有隧道断了才没网。不会被降级成只能 localhost。
- **会不会误伤局域网、打印机、Tailscale？** 不会。规则的地址集里排除了回环、RFC1918、100.64/10（Tailscale CGNAT）、链路本地。
- **改配置会不会把自己锁死？** 不会。所有规则一条命令全撤。

---

## 快速开始（十分钟版）

先确认你要哪一层：

```mermaid
flowchart TD
    Q[你现在需要哪一层？] --> B[只挡 Anthropic 已知网段]
    Q --> F[连第三方遥测和未知地址也要挡]
    Q --> D[只做诊断，不改规则]
    B --> B1[基础版：01-basic.ps1]
    F --> F1[完整版：02-full-install.ps1]
    D --> D1[00-check / 04-network-audit / 05-coverage]
```

用**管理员身份**打开 PowerShell，然后：

```powershell
# 1. 先体检（只读，不改任何东西）
.\scripts\00-check.ps1

# 2. 装基础防护（3~4 条规则，Claude 客户端更新无需维护）
.\scripts\01-basic.ps1

# 3. 验证它真的会开火（用诱饵地址，全程不碰 Anthropic）
.\scripts\03-verify.ps1

# 4. 装完 / Claude 更新后，只读核对覆盖（可选但推荐）
.\scripts\05-coverage.ps1
```

**先跑 `00-check.ps1`。** 它会告诉你：你是什么代理模式、有哪些物理网卡、IPv6 是不是漏的、有没有已经脱靶的旧规则；还会核对 Windows 防火墙本身是否开启、已装的规则是否真的在生效存储（ActiveStore）里、是否覆盖当前**全部**物理网卡——插了新网卡（USB 网卡 / 扩展坞）而旧规则没绑上，体检会直接告诉你。它也会解析 Anthropic 与 Sift 等已知端点，标出哪些在官方网段里、哪些按目的地拦不住。这套方案的所有正确性都建立在「先量后写」上，别抄了就跑。

基础版做了两件事：

| 规则 | 作用 |
|---|---|
| 挡住 Anthropic 已知服务入站网段 | `160.79.104.0/23`、`153.61.224.0/22`、`2607:6bc0::/48`、`2607:6bc0:11::/48`，**所有程序**都不能从物理网卡直连过去 |
| （可选）挡住全部 IPv6 出公网 | 大部分 TUN 代理**不承载 IPv6**。今天你可能没有 IPv6 所以没事，换个网络（校园网、热点、新路由器）可能突然就有了，那一刻 IPv6 流量完全绕过隧道。`00-check.ps1` 会告诉你你属于哪种情况 |

其中 `2607:6bc0:11::/48` 是从 [AS399358 的 BGP 路由信息](https://bgp.he.net/AS399358) 补充的 IPv6 范围；官方 IP 文档当前只列出 `2607:6bc0::/48`。

规则不依赖 Claude 客户端版本；Anthropic 官方 IP 列表变化时需要更新。**大部分人到这里就够了。**

### 已安装旧版？补上新增 IPv4 网段

Anthropic 当前公布的入站 IPv4 包含 `153.61.224.0/22`。如果之前安装过旧版，只要更新仓库，然后在**管理员 PowerShell** 中运行：

```powershell
.\scripts\00-check.ps1
.\scripts\01-basic.ps1
.\scripts\00-check.ps1
```

新版对 `153.61.224.0/22` 单独创建一条规则，保留旧规则，不需要先卸载。`01-basic.ps1` 对已存在的同名规则先做健康检查（启用、出站、Block、地址覆盖、覆盖当前全部物理网卡）：**同名但被禁用 / 地址被改 / 缺新网卡绑定的规则，会被 `Set-NetFirewallRule` 原地修复**——不删旧规则，中间没有裸奔窗口。最后一次体检应显示两个 IPv4 网段都已拦截。安装前请确认代理正在正常运行。

官方列表同时列出了 `153.61.208.0/20` 作为 **Anthropic 向外发起请求时的源地址**（例如调用外部 MCP），它不是本工具所需的客户端连接目的地范围。具体列表以 [官方文档](https://platform.claude.com/docs/en/api/ip-addresses) 为准。

---

## 可选：DNS / UDP / STUN 网络体检

提供一份**只读的独立网络诊断**，检查 DNS 配置、HTTP 代理出口与独立 UDP/STUN 出口。它不会创建防火墙规则、修改 mihomo / Mesl 配置、设置时区、安装任务，也不会自动把 STUN 端口强制导向某个代理组。

```powershell
# 默认只查看网卡和 DNS 配置（不发起外部探针请求）
.\scripts\04-network-audit.ps1

# 可选：通过显式 HTTP 代理与独立 UDP socket 比较两个 IPv4 出口
.\scripts\04-network-audit.ps1 -ProxyUrl 'http://127.0.0.1:10808' -ProbeStun
```

`-ProxyUrl` 是 HTTP 代理端口示例，请替换为自己客户端真实的 HTTP/mixed 监听端口；它不是 SOCKS5 端口。两条探针分别访问 `api4.ipify.org` 和 `stun.l.google.com:19302`；STUN 服务器可能看到你的真实出口 IP，故只在传入 `-ProbeStun` 后才发送请求。

| 退出码 | 精确含义 |
|---|---|
| `0` | HTTP 代理 IPv4 出口与独立 UDP/STUN 所见 IPv4 相同；**只说明这两次探针一致** |
| `1` | 两者不同，UDP 可能绕过代理，需要检查 TUN / UDP 路由；不同代理策略也可能使用不同出口 |
| `2` | 未开启双探针，或任一探针失败、超时、响应无效；**未验证** |

DNS 服务器列表说明操作系统的配置，无法证明浏览器、代理客户端或应用是否使用 DoH、远端 DNS 或明文 DNS；WebRTC 需要在实际浏览器中单独验证。STUN **超时、没有候选地址、格式错误都归入未验证**。

这份体检只比较 HTTP 代理出口与独立 UDP/STUN 出口，**不检查 Sift / Datadog / Sentry 等第三方遥测端点**。后者由 `05-coverage.ps1` 做只读 DNS 核对，不发起连接。

---

## 完整版

基础版按**目的地**拦，只覆盖 Anthropic 自己的 IP 段。但 Claude 的流量不只在 Anthropic 网段里：

- 网页端加载的 `s-cdn.anthropic.com/s.js` 是 Sift 托管的浏览器信标，当前 DNS 是 CNAME → `b-0.hexagon-cdn.com` → `34.54.194.141`（Google Cloud），不在 Anthropic 官方网段里。它影响的是浏览器里的 claude.ai / platform.claude.com，不等于桌面端原生程序的设备标识。
- Claude Code CLI 的错误上报走 Sentry 和 Datadog，端点托管在 Google Cloud / AWS 网段（例如 `34.149.x.x` / `2600:1901::`），同样不在 Anthropic 网段里。
- 早前 README 记录过 `statsig.anthropic.com` → `34.36.57.103`；2026-11-23 复核时该域名在权威 DNS 返回 NXDOMAIN，旧 IP 不能再当作固定地址。完整版不依赖具体域名，所以不受影响。

完整版补上按**进程**拦的一层：把 Claude 全家（Desktop 包内程序、扩展进程、Claude Code CLI）从物理网卡上封掉**所有公网地址**，不看目的地。

为什么要封到「所有公网地址」：代理掉线时 CLI 连不上 API 这件事本身会触发错误上报（`tengu_streaming_error` 一类事件，带 `device_id` 和 `account_uuid`），等于「拦截动作自己制造泄露」。按进程封一层不看目的地，这类侧信道全部关死；Sift / Sentry / Datadog 换哪个 IP 都不影响。

```powershell
.\scripts\02-full-install.ps1
```

它会：

1. 扫出所有 Claude 相关的可执行文件，逐个建规则
2. 装一个计划任务，负责在 Claude 更新后自动补规则（经 `wscript` 隐藏窗口启动，不会弹控制台）

### 关于 MSIX 更新的竞态

Claude Desktop 是商店 MSIX 包，程序路径带版本号：

```
C:\Program Files\WindowsApps\Claude_1.30096.1.0_x64__pzs8sxrjxfjjc\app\Claude.exe
```

**它一更新，按路径写的规则就全部脱靶，而且没有任何提示。** 这不是理论问题 —— 本项目就是在发现某台机器上四条「看起来很漂亮」的规则因为版本从 `1.17377` 跳到 `1.30096` 而全部失效之后写的。

解决办法不是事后追赶，是**提前预置**：

Windows 在真正替换文件**几小时前**就会把新版本的完整包名写进事件日志：

```
事件 855：... is updating to Claude_1.28929.0.0_x64__pzs8sxrjxfjjc
事件 574：新的首选版本为：Claude_1.28929.0.0_x64__pzs8sxrjxfjjc
事件 638：程序包未更新，因为受影响的应用仍在运行    ← 更新会等 Claude 关闭
事件 617：已成功更新程序包 ...
```

所以重建脚本会：

- 被事件 574 / 855 触发 → 从日志里读出**还不存在**的新路径，**提前**建好规则（防火墙接受指向不存在文件的规则）
- 被事件 617 触发 → 重新扫描真实目录，补上任何新出现的程序
- 另有登录时和每 10 分钟的兜底触发

### 重建脚本是「只增不删」的

这一点很重要。常见写法是「删掉旧规则 → 重新扫描 → 建新规则」，那中间有一个窗口是**旧保护已经删了，新保护还没建**。如果扫描那一步出错，就永久裸奔了。

本项目的重建脚本**从不删除任何规则**。指向已删除路径的规则是无害的，留着就留着。任何一步失败都保持现状并写日志。

### 单用户限制

计划任务绑定的是**安装者**的账号（SID + 交互会话令牌）：只有安装者登录时，任务才会触发，规则才会自动重建。安装者注销后，这台机器上其他用户使用、更新 Claude 都不会自动补规则 —— **已建好的规则仍然生效**，但新版本的程序路径不在保护范围内。多用户机器上，每个需要保护的用户要各自安装一次。

### 临时停用 / 恢复自动重建

排查网络问题时，可能需要先确认某个现象是不是这些规则引起的。用管理员身份打开 PowerShell，然后：

```powershell
# 停用：已建好的规则全部保留，照常生效
Disable-ScheduledTask -TaskName 'Claude KS Rebuild'

# 恢复
Enable-ScheduledTask -TaskName 'Claude KS Rebuild'
```

停用期间规则仍然在生效，只是新版本的程序路径不会被自动补上。恢复后下一次触发就会补齐；想立刻补就跑一次 `.\scripts\02-full-install.ps1`。

从旧版升级也一样：重新运行 `02-full-install.ps1` 会就地替换计划任务定义和安装目录里的脚本（`schtasks /Create /F`），不需要先卸载。

---

## Sift、第三方遥测与桌面端 / 网页端边界（2026-11 复核）

Claude 的网页端除了 Anthropic 自己的接口，还会加载第三方风控与分析组件。最值得知道的是 Sift：

- `claude.ai` 和 `platform.claude.com` 的页面会加载 `s-cdn.anthropic.com/s.js`。它名义上是 Anthropic 子域名，DNS 实际是 CNAME → `b-0.hexagon-cdn.com`，由反欺诈公司 Sift 托管。2026-11-23 在本机用 DoH 复核：`s-cdn.anthropic.com` → `b-0.hexagon-cdn.com` → `34.54.194.141`（Google Cloud），不在 Anthropic 官方网段内。本机系统解析器会把 CNAME 压平成 A 记录，直接 `Resolve-DnsName` 看不到 CNAME；这是解析器行为，不代表记录不存在。
- 据 [riba2534 的 2026-11 研究](https://x.com/riba2534/status/2124194803575607364)（代码分析 + 沙箱实测），该脚本在页面路径每变化一次时上报约 79 个字段、约 1.2 KB 的 1×1 GIF。内容包括账户 UUID（明文）、当前完整 URL 和页面标题、`__ssid` cookie、canvas / WebGL / 音频 / CPU 核数 / 内存 / 屏幕等指纹，以及 webdriver、无痕、篡改检测信号。它不监听键盘鼠标、不读剪贴板、不拿硬件序列号；清 cookie 只会换掉随机会话 ID，74 个稳定字段不变。所以它是「浏览器安装级」识别，不是机器码级。
- 同一研究指出，Anthropic 原生客户端默认使用「随机生成、存在文件里的安装 ID」，不是硬件机器码。桌面端的主要关联面仍是账户和出口 IP；Sift 的浏览器指纹主要针对网页端。
- 研究还指出 claude.ai 网页端有 Datadog RUM、Segment、GrowthBook 等分析 / 开关组件；它们不属于风控。Anthropic 的子处理者清单把 Sift 列为 "Fraud and abuse detection"，覆盖除 Claude for Government 外的产品。精确主机随版本和配置变化，本项目不硬编码。
- 上面这些细节里，**本仓库实测的是当前 DNS 链**；79 个字段、证书归属、登录态上报内容来自第三方研究，其中「登录后随对话上报账户 UUID / 对话 URL」只有代码证据、没有登录抓包。我们只把它当作风险证据，不把它写成已复现事实。

这对 kill-switch 意味着什么：

| 场景 | 基础版（按目的地） | 完整版（按进程） |
|---|---|---|
| Claude 桌面端 / CLI → Anthropic 官方网段 | ✅ | ✅ |
| Claude 桌面端 / CLI → Sift / Sentry / Datadog 等第三方地址 | ❌ 不在 Anthropic 网段 | ✅ 封 Claude 程序的全部公网目的地 |
| 浏览器 → claude.ai | ⚠️ 只封 Anthropic 网段；页面本身打不开 | ❌ 不覆盖浏览器进程 |
| 浏览器 → Sift CDN | ❌ 共享 CDN，不在 Anthropic 网段 | ❌ 不覆盖浏览器进程 |

所以：

- 想关掉 Claude 程序自己的第三方遥测侧信道，用完整版。它不看域名和 IP，Sift 换 CDN / 换地址都不影响。
- 完整版按 Claude 可执行文件路径封。只要网页内容在 Claude 自己的进程树里渲染（当前 Electron 包如此），它也在覆盖内；如果未来客户端改用独立的 WebView2 宿主，这条规则不会自动覆盖那个进程，需要用 `05-coverage.ps1` 重新核对。
- 浏览器里的 claude.ai 不在完整版保护范围内。代理挂掉时不要继续用已打开的 claude.ai 页面；基础版只能保证新的 Anthropic 请求打不开，不能保证页面里已经加载的第三方信标不出去。
- 本项目**不会**按 `s-cdn.anthropic.com` 或 Sift 的解析 IP 建阻断规则。原因：`b-0.hexagon-cdn.com` 是 Sift 客户的共享 CDN（研究记录同一张证书还覆盖 OpenTable、Razorpay、DigitalOcean 等客户），IP 动态；按域名写防火墙规则遇到 DoH 会 fail-open，hosts 又会被代理绕过。这类规则误伤大、验证不了，只会制造虚假的安全感。可靠的做法是按进程封，或者不把浏览器留在 claude.ai 页面。

`.\scripts\05-coverage.ps1` 可以只读核对：官方端点是否仍在基础版网段内、完整版是否覆盖当前所有 Claude 程序、Sift 端点解析到哪里。它不连接这些地址，也不改规则。退出码 `0` = 已安装层健康，`1` = 发现覆盖缺口，`2` = 无法完整核对。

---

## 怎么证明它真的生效

**这是最容易被跳过、也最不该跳过的一步。**

> 加了规则，然后 Claude 还能正常用 —— 这**不能**说明规则生效了。
> 规则一条都没匹配上的时候，现象是一模一样的。

`03-verify.ps1` 用一个诱饵地址做正向验证，全程不碰 Anthropic：

1. 加一条主机路由，把与 Claude 无关的测试地址（默认解析 `example.com` 的 IPv4）强制走物理网卡；curl 保留网站域名完成正常 TLS 握手
2. 测基线 → 应该**通**
3. 加一条构造上和正式规则完全一样、只是目标换成诱饵的规则
4. 再测 → 应该**不通**
5. 换成「按程序」的规则，只封 `curl.exe`，做一组严格的 A/B：
   - **先**用 curl 测一次（还没有规则）→ 必须**成功**
   - 加规则后，用**完全相同的命令**再测一次 → 必须**失败**
   - 同一时刻用另一个程序访问同一地址 → 必须**仍然通**

第 5 步的三个条件缺一不可。特别是那个 baseline：**不能靠「curl 退出码非零」来推断被阻断** —— 证书错误、TLS 握手失败、目标端口不说 HTTPS，都会让退出码非零，那样会得到假阳性。只有「同一个程序、同一条命令，加规则前成功、加规则后失败」才是证据。如果 baseline 本身就失败，脚本会报**「无法验证」**并退出码 `2`，不会当成通过。测试不需要关闭 Claude 代理，也不会访问 Anthropic。

可选的 `-TestAnthropic` 有门禁保护：前面的诱饵测试有失败项、`Claude-KS` 规则未安装、或检测到 Claude 相关进程还在运行（那条 /32 主机路由影响整机所有进程，不只是探针）时，这一步会被跳过或拒绝执行，退出码 `2`——拿不到 WFP 归因证据时也只报「无法证明」，不会把「目标不通」当成「被你的规则挡住了」。第一次跑还是建议用无参数版本，把机制先证明出来。

完整的零泄漏验证流程（包括怎么安全地做「拔掉代理」这种危险测试）见 **[docs/verification.md](docs/verification.md)**。核心思路是：**先架一层临时的全机阻断，再故意破坏代理**，这样无论被测的规则是真是假，都不可能产生一次真实的直连。

注意这两件事不是一回事：这层护栏保证的是**「不会漏」**，保证不了**「证明正式规则命中」**。两者重叠时 Windows 只报告其中一个来源，护栏会盖掉归因。区别和补救办法见 [docs/verification.md](docs/verification.md) 的「关键限制：护栏一立起来，就证明不了正式规则」。

---

## 那些看起来对、但其实会漏的方案

这些是做这个项目时逐个验证掉的。如果你问 AI 怎么做这件事，它大概率会给你其中之一。

### ❌ 用 `-Package` / AppContainer 包 SID 绑定应用

看起来完美：MSIX 应用有稳定的包标识，不受版本路径影响。

**但 Claude Desktop 是 `Windows.FullTrustApplication`，不跑在 AppContainer 里。** Windows 过滤平台（WFP）对非 AppContainer 进程会把包 SID 设成 NULL SID，所以 `-Package <SID>` 的规则**根本匹配不上**。

旁证：Windows 自己给 Claude 建的防火墙规则，全都是按**路径**写的，`Package` 字段是空的。如果包身份对这个应用可用，系统不会需要逐个 exe 写路径规则。

### ❌ 用 `-RemoteAddress Internet4,Internet6` 关键字

语法合法，文档也确实支持给关键字加 `4` / `6` 限定地址族。

**但 `Internet` / `Intranet` 这两个关键字的含义由「网络隔离策略」定义**，普通家用机上 `HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkIsolation` 是空的，这个关键字实际展开成什么地址集合，你查不出来、也验证不了。

更糟的是 PowerShell 对 `-RemoteAddress` 没有取值校验 —— 关键字写错不会报错，只会生成一条**匹配不到任何东西的规则**。对一个「失败必须很吵」的方案来说，这是最差的选择。

**本项目用显式网段。** 不好看，但可以逐条核对。

### ❌ 把地址段拼成一个字符串传给 `-RemoteAddress`

```powershell
# 错的：看着是 7 段，实际只写进去 1 段
$ranges = '1.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,100.128.0.0-126.255.255.255,...'
New-NetFirewallRule -DisplayName x -Direction Outbound -Action Block -RemoteAddress $ranges ...
```

`-RemoteAddress` 收的是**数组**。传一个逗号拼接的字符串进去，它不报错、也不替你拆，只保留**第一段**，其余静默丢弃。

2026-11 实测：这样建出来的规则，`(Get-NetFirewallRule ... | Get-NetFirewallAddressFilter).RemoteAddress` 只剩 `1.0.0.0-9.255.255.255` 一段。规则是 Block、也启用了，看着一切正常，实际只覆盖 1/7 的地址空间 —— 又是一个安静的 fail-open。

**正确写法**（本项目全部脚本都是这个写法）：

```powershell
$ranges = @(
    '1.0.0.0-9.255.255.255'
    '11.0.0.0-100.63.255.255'
    '100.128.0.0-126.255.255.255'
    # ...
)
New-NetFirewallRule -DisplayName x -Direction Outbound -Action Block -RemoteAddress $ranges ...
```

**装完回读，段数对不上就是没写全**：

```powershell
Get-NetFirewallRule -Group <你的组名> | Get-NetFirewallAddressFilter |
    ForEach-Object { "{0} 段" -f @($_.RemoteAddress).Count }
```

### ❌ 用 Dynamic Keyword / FQDN 规则

Windows 11 确实支持按域名写防火墙规则（`New-NetFirewallDynamicKeywordAddress -AutoResolve`）。

**但微软文档明确写了：规则如果只包含尚未解析的 AutoResolve 对象，规则不会被执行。** 而且 IP 要等到系统「观察到 DNS 查询」才会填充。

如果你的代理用 DoH 解析、或者应用走 HTTP 代理由远端解析域名，本机可能**永远观察不到那次 DNS 查询** —— 规则永远是空的，永远不执行。这是文档级别的 fail-open，不能当安全边界。

### ❌ 用 hosts 文件把域名指到黑洞

覆盖不全（子域名、新域名），而且很多代理客户端用自己的 DNS（比如 DoH），根本不读 hosts —— 既伤不到代理，也帮不上忙。

### ❌ 按域名或解析 IP 封 Sift / Statsig / Sentry

`b-0.hexagon-cdn.com` 是 Sift 客户的共享 CDN；`sentry.io`、Datadog intake 也是共享 SaaS。按解析 IP 写规则会误伤同 CDN 上的其他站点，IP 一变规则就脱靶。按域名写防火墙规则要依赖系统观察到 DNS 查询，代理用 DoH 时永远观察不到；hosts 又会被代理绕过。这两条都不可验证，本项目不采用。完整版的按进程封不依赖这些地址，是更可靠的边界。

### ❌ 只封 IPv4

Anthropic 有 IPv6（`2607:6bc0::10`）。而大部分 TUN 代理不承载 IPv6。今天没有 IPv6 不代表明天没有。

### ❌ 只封 TCP

QUIC 走 UDP/443。本项目所有规则都不指定 `-Protocol`。

### ❌ 只封 `Claude.exe`

Claude Desktop 包内还有 `cowork-svc.exe`、`chrome-native-host.exe` 等；扩展 / MCP 进程跑在**包目录之外**（`%APPDATA%\Claude\Claude Extensions\...`）；Claude Code 是另一个程序——npm 安装的 CLI 位于 `<npm prefix>\node_modules\@anthropic-ai\claude-code\bin\claude.exe`（路径不带版本号，npm 升级原地覆盖，不会脱靶），原生安装则在 `~\.local\bin\claude.exe`。重建脚本会从用户 `.npmrc` 的 `prefix=`、npm 默认全局位置和 `npm prefix -g` 三条线索找到它。

另外还有两个 Desktop 带出来的运行时，路径带版本号、每次升级都换：Code 标签页自带的 Claude Code（`%LOCALAPPDATA%\Claude-Data\claude_<publisher>\claude-code\...`，只扫 `claude-code` 子目录，不碰同目录下的 `scratch-workspaces`）和 MSIX 重定向的 NativeHost 副本（`%LOCALAPPDATA%\Packages\Claude_<pfn>\LocalCache\Roaming\Claude-NativeHost\...`）。这两个位置在 2026-12 的 issue #6 之后已纳入发现清单。

---

## 覆盖不到什么

诚实地说清楚边界：

| 情况 | 覆盖 |
|---|---|
| 已知程序 → 已知地址 | ✅ 基础版 + 完整版 |
| 已知程序 → **未知/新增**地址 | ✅ 完整版（按进程封，不看目的地） |
| 已知程序 → 第三方遥测地址（Sift / Sentry / Datadog） | ✅ 完整版（按进程）；❌ 基础版（不在 Anthropic 网段） |
| 已知程序 → 第三方登录 / 人机验证（WorkOS SSO、Cloudflare Turnstile、hCaptcha） | ✅ 完整版（按进程）；❌ 基础版（不在 Anthropic 网段） |
| **未知程序** → 已知地址 | ✅ 基础版（按目的地封，不看程序） |
| **未知程序 → 未知地址** | ❌ **没有覆盖** |
| MCP 服务器子进程（`claude_desktop_config.json` 里配置的 `node` / `python` / `uvx` 等） | ⚠️ 可执行文件不在 Claude 目录内，完整版不覆盖；访问 Anthropic 网段时仍受基础版拦截，访问其他地址等同「未知程序 → 未知地址」 |
| 浏览器 → claude.ai / Sift 信标 | ⚠️ 基础版只封 Anthropic 网段；完整版不覆盖浏览器进程 |
| DNS 查询本身（域名暴露给本地 / 运营商 DNS） | ❌ 不在本项目范围；`04-network-audit.ps1` 只描述配置，不改变 DNS |
| 原生客户端的随机安装 ID / 账户关联 | ❌ 不在本项目范围；本工具只处理 IP 直连 |
| 系统时区 / locale 等应用层环境特征 | ❌ 不经过网络，不在本项目范围。Claude Code 会读取系统时区，见 [anthropics/claude-code#67120](https://github.com/anthropics/claude-code/issues/67120) |

`00-check.ps1` / `05-coverage.ps1` 会逐个解析已知的第三方端点，并统计其中有几个不在 Anthropic 官方网段内（即基础版覆盖不到）。这份清单只收录在当前 Claude Desktop / Claude Code 程序里实际出现过的主机名，只用于诊断，不会据此生成阻断规则。

「未知程序 → 未知地址」这一格只能靠「物理网卡默认拒绝 + 只放行代理程序」这种全机 kill-switch 来关。那个方案的代价是：开机到启动代理之间整机没网、代理节点变了会把自己锁在外面。本项目**不包含**它，因为对大多数人不划算。如果你想要，思路在 [docs/verification.md](docs/verification.md) 里有描述（临时全机墙那一节就是它的临时版本）。

桌面端和网页端要分开看：研究显示 Anthropic 原生客户端用的是随机安装 ID，不是硬件机器码；网页端 Sift 指纹针对的是浏览器环境。kill-switch 管的是「代理挂了不要从大陆 IP 直连」，不是「让账号在 Anthropic 侧不可关联」。换账户、换浏览器、换网络这些关联面，不在防火墙规则能解决的范围里。

另外：

- 这一切的前提是 **Windows 防火墙本身正常工作**。防火墙被关掉就什么都没了。
- 它保证「不会从大陆 IP 直连」，**保证不了「你走的是哪个节点」**。后者要靠你自己的习惯（切节点前先完全退出 Claude —— 关窗口不等于退出，它在托盘里还连着，切节点会带着账号换 IP）。
- Anthropic 的 IP 段可能变化。当前值来自 [Anthropic 官方文档](https://platform.claude.com/docs/en/api/ip-addresses)，写在 `scripts/01-basic.ps1` 顶部，建议偶尔核对。

---

## 卸载

```powershell
.\scripts\99-uninstall.ps1
```

删掉全部规则和计划任务，回到什么都没装的状态。规则都在 Windows 防火墙的 PersistentStore 里，删除即完全恢复，不留残留配置。

---

## 文件说明

| 文件 | 作用 |
|---|---|
| `scripts/00-check.ps1` | 环境体检，**只读**，什么都不改（含防火墙 profile、ActiveStore、网卡覆盖、Anthropic/Sift 端点解析） |
| `scripts/01-basic.ps1` | 基础防护：按目的地封 Anthropic 网段；同名不健康的规则原地修复 |
| `scripts/02-full-install.ps1` | 完整防护：按进程封 + 装自动重建任务 |
| `scripts/02-full-rebuild.ps1` | 被计划任务调用的重建脚本（只增不删） |
| `scripts/ks-lib.ps1` | 共享判断函数库（规则健康判定、门禁、清理），被主脚本和测试引用 |
| `scripts/03-verify.ps1` | 诱饵验证，证明规则真的会开火 |
| `scripts/04-network-audit.ps1` | 可选的只读 DNS、HTTP 代理出口与独立 UDP/STUN 诊断 |
| `scripts/05-coverage.ps1` | 只读覆盖核对：ActiveStore 生效性、基础/完整规则对当前 Claude 程序、Anthropic 与 Sift 端点的覆盖，带退出码 |
| `scripts/ks-stun.ps1` | 严格解析 STUN 应答（包含事务 ID 校验与 IPv4/IPv6 地址） |
| `scripts/99-uninstall.ps1` | 全部撤销（先停计划任务再删规则） |
| `docs/verification.md` | 完整的零泄漏验证流程 |
| `tests/run-tests.ps1` | 回归测试（纯 mock，不碰真实防火墙） |

---

## 测试与验证状态

```powershell
# 单元测试：纯内存 mock，不加载主脚本、不碰真实防火墙
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\run-tests.ps1
```

- **单元测试**：155 条断言全绿。覆盖规则健康四场景（禁用 / 改地址 / 缺新网卡 / 健康）、`-TestAnthropic` 门禁与退出码语义、发现源失败传播、路由按完整身份清理、安装目录 ACL 判定、STUN IPv4/IPv6 解析与畸形应答，以及新增的 CIDR / 点分掩码判定、端点目录、IPv4+IPv6 进程覆盖和覆盖退出码语义。
- **真机验证**（2026-11，Windows 11 + sing-box TUN + v2rayN，WLAN）：诱饵 A/B（按目的地、按程序）实测开火；`-TestAnthropic` 在 Claude CLI 存活时实测拒绝执行（退出码 `2`）；同名规则缺网卡绑定实测被 `Set-NetFirewallRule` 原地修复；测试路由按完整身份清理、零残留。IPv6 / UDP/QUIC 路径与拔插头端到端测试未在本机做。
- **只读覆盖核对**（2026-11-23，Windows 11 / PowerShell 5.1）：实测 `s-cdn.anthropic.com` CNAME → `b-0.hexagon-cdn.com` → `34.54.194.141`，`statsig.anthropic.com` 权威 DNS 返回 NXDOMAIN；`05-coverage.ps1` 能从自定义 npm prefix 的 `.npmrc` 发现 CLI，把缺失网段、防火墙 profile 关闭、WindowsApps 枚举失败分别归类为覆盖缺口或无法完整核对，不会报假成功。该环境不满足阻断类验证的前置条件，本次未执行 03-verify 的实测部分。

---

## License

MIT

---

## 一句话总结

> 你的担心不是洁癖。代理挂掉的时候，Claude 真的会去直连，而且很积极 —— 20 秒内 30 次。
> 区别只在于，那 30 次是留在防火墙日志里，还是留在 Anthropic 的访问记录里。
