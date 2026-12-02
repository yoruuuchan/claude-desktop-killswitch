<#
    Claude 防直连 —— 环境体检

    这是一个【只读】脚本：不创建、不修改、不删除任何东西。
    跑完它你会知道：
      · 你现在是什么代理模式
      · 哪些是物理网卡（规则会绑在这些上面）
      · IPv6 是不是一个正在敞开的漏洞
      · 有没有已经脱靶的旧规则
      · Anthropic 与 Sift 等已知端点解析到哪里
      · 该不该装、装哪一档

    不需要管理员权限。
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'

function Section($t) {
    Write-Host ''
    Write-Host ('─' * 70) -ForegroundColor DarkGray
    Write-Host "  $t" -ForegroundColor Cyan
    Write-Host ('─' * 70) -ForegroundColor DarkGray
}
function Ok($t)   { Write-Host "  [ 好 ] $t" -ForegroundColor Green }
function Warn($t) { Write-Host "  [注意] $t" -ForegroundColor Yellow }
function Bad($t)  { Write-Host "  [问题] $t" -ForegroundColor Red }
function Info($t) { Write-Host "         $t" -ForegroundColor Gray }

$findings = [System.Collections.Generic.List[string]]::new()

# Shared pure helpers (address sets, endpoint catalog, batched filter reads).
. (Join-Path $PSScriptRoot 'ks-lib.ps1')

Write-Host ''
Write-Host '  Claude 防直连 —— 环境体检（只读，不会改动任何东西）' -ForegroundColor White


# ---------------------------------------------------------------- 网卡 ----
Section '1. 网卡'

$phys = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
          Where-Object { $_.Status -ne 'Not Present' })
if ($phys.Count -eq 0) {
    Bad '找不到任何物理网卡。这套方案没法用。'
    $findings.Add('NO_PHYSICAL')
} else {
    Ok "物理网卡（规则会绑在这些名字上）：$(($phys.Name) -join '、')"
    foreach ($a in $phys) {
        Info ("· {0} — {1} — {2}" -f $a.Name, $a.Status, $a.InterfaceDescription)
    }
}

$virt = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin $phys.Name -and $_.Status -eq 'Up' })
if ($virt.Count -gt 0) {
    Info ''
    Info '虚拟网卡（隧道 / 虚拟机，规则不会碰它们）：'
    foreach ($a in $virt) { Info ("· {0} — {1}" -f $a.Name, $a.InterfaceDescription) }
}


# ------------------------------------------------------------ 代理模式 ----
Section '2. 你现在是什么代理模式'

$ieKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$ie = Get-ItemProperty $ieKey -ErrorAction SilentlyContinue
$sysProxyOn = ($ie.ProxyEnable -eq 1)
if ($sysProxyOn) {
    Ok "系统代理：已开启  →  $($ie.ProxyServer)"
} else {
    Info '系统代理：未开启'
}

# 实际去哪个网卡出网？这是最准的判断方式
$tunActive = $false
$egressName = $null
try {
    $r = Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Select-Object -First 1
    $egress = Get-NetAdapter -ifIndex $r.InterfaceIndex -ErrorAction SilentlyContinue
    $egressName = $egress.Name
    if ($egressName -and $egressName -notin $phys.Name) {
        $tunActive = $true
        Ok "IPv4 出口网卡：$egressName  →  这是隧道（TUN 模式生效中）"
    } else {
        Info "IPv4 出口网卡：$egressName  →  物理网卡（没有 TUN 接管）"
    }
} catch {
    Bad '算不出 IPv4 出口路由，可能当前完全没有网络。'
}

$proxyProcs = @(Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.ProcessName -match 'v2ray|xray|sing-?box|clash|mihomo|nekoray|hysteria|tun2socks' })
if ($proxyProcs.Count -gt 0) {
    Ok "检测到代理进程：$((($proxyProcs.ProcessName) | Sort-Object -Unique) -join '、')"
} else {
    Warn '没有检测到常见的代理进程。'
}

if (-not $sysProxyOn -and -not $tunActive) {
    Bad '既没有系统代理，也没有 TUN 接管 —— 你现在是【直连】状态。'
    Info '这种情况下装规则，结果就是 Claude 直接用不了。'
    Info '请先把代理跑起来，确认能正常用 Claude，再回来装。'
    $findings.Add('NO_PROXY')
}


# -------------------------------------------------------------- IPv6 ----
Section '3. IPv6 —— 最容易被忽略的漏洞'

$v6Egress = $null
$hasV6Internet = $false
try {
    $r6 = Find-NetRoute -RemoteIPAddress '2606:4700:4700::1111' -ErrorAction Stop | Select-Object -First 1
    $v6Egress = (Get-NetAdapter -ifIndex $r6.InterfaceIndex -ErrorAction SilentlyContinue).Name
    $hasV6Internet = $true
} catch {
    $hasV6Internet = $false
}

if (-not $hasV6Internet) {
    Ok '当前没有 IPv6 出网路由 —— 现在不会从 IPv6 漏。'
    if ($tunActive) {
        Warn "但这是运气不是设计：换个能下发 IPv6 的网络（校园网、手机热点、新路由器），"
        Info  '  IPv6 流量很可能完全绕过隧道直连。'
        Info  '  建议装基础防护时加上 -BlockAllIPv6，今天零代价，将来救命。'
        $findings.Add('V6_RECOMMEND_BLOCK')
    }
} else {
    if ($v6Egress -and $v6Egress -notin $phys.Name) {
        Ok "IPv6 出口网卡：$v6Egress  →  也走隧道，没有漏。"
    } else {
        Bad "IPv6 出口网卡：$v6Egress  →  物理网卡！IPv6 流量【正在绕过隧道】。"
        Info '这就是一个正在敞开的直连通道，强烈建议 -BlockAllIPv6。'
        $findings.Add('V6_LEAKING')
    }
}


# ------------------------------------------- Anthropic 与第三方端点 ----
Section '4. Anthropic 与第三方端点（只读）'

$anthroRanges = Get-KSAnthropicRanges
$officialPrefixes = @($anthroRanges.V4) + @($anthroRanges.V6)
$thirdPartyOutside = $false
foreach ($endpoint in (Get-KSKnownEndpoints)) {
    $dns = Get-KSEndpointDnsRecords -Name $endpoint.Name
    if (-not $dns.Resolved) {
        if ($endpoint.Category -eq 'Historical') {
            Warn ("{0,-34} 未解析 —— {1}" -f $endpoint.Name, $endpoint.Note)
        } else {
            Warn ("{0,-34} 未解析（无法判断它落在哪里）" -f $endpoint.Name)
        }
        continue
    }
    $cname = if ($dns.CNAME.Count -gt 0) { 'CNAME ' + ($dns.CNAME -join ' -> ') + ' -> ' } else { '' }
    $tag = switch (Get-KSAddressSetCoverage -IPAddresses $dns.IPAddresses -Prefixes $officialPrefixes) {
        'covered'     { '官方段内' }
        'not-covered' { '官方段外' }
        'partial'     { '部分官方段内' }
        default       { '未验证' }
    }
    Info ("{0,-34} {1}{2}  [{3}]" -f $endpoint.Name, $cname, ($dns.IPAddresses -join ', '), $tag)
    Info ("  {0}；{1}" -f $endpoint.Role, $endpoint.Note)
    if ($endpoint.Category -eq 'ThirdParty' -and $tag -ne '官方段内') { $thirdPartyOutside = $true }
}
Info ''
Info '基础版按目的地只封 Anthropic 官方网段。Sift 等第三方 CDN / 遥测地址不在其中；'
Info '完整版按进程封 Claude 程序的全部公网目的地，能覆盖 Claude 程序对这些地址的访问。'
Info '浏览器进程不在完整版范围内 —— 网页端的 Sift 信标需要单独评估，详见 README 与 05-coverage.ps1。'
if ($thirdPartyOutside) {
    Info 'Sift / Sentry / Datadog / 登录与人机验证等都是共享基础设施，解析 IP 会变；本项目不会按这些 IP 建阻断规则。'
}
Info ''
Info '本脚本【不会】去实际连接这些地址 —— 只做 DNS 解析，不发起 TCP / TLS。'


# ------------------------------------------------------- 现有规则 ----
Section '5. 现有的防火墙规则'

# 规则生效的前提是防火墙本身开着。任何一个 profile 关了，所有规则都是摆设。
try {
    foreach ($p in @(Get-NetFirewallProfile -ErrorAction Stop)) {
        if ($p.Enabled -ne $true) {
            Bad "防火墙 profile「$($p.Name)」未开启 —— 所有防火墙规则都不会生效。"
            $findings.Add('FW_PROFILE_OFF')
        }
    }
} catch {
    Info '无法读取防火墙 profile 状态，跳过这项检查。'
}

$ksRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Group -like 'Claude-KS*' })
$laudeRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match 'laude' -or $_.Group -like 'Claude-KS*' })

# 过滤器索引（ApplicationFilter 服务脱靶检测 —— 无论装没装本项目规则都要跑）。
$appById = Get-KSFilterIndex -FilterCommand 'Get-NetFirewallApplicationFilter' -Rules $laudeRules

if ($ksRules.Count -gt 0) {
    Ok "本项目的规则已安装：共 $($ksRules.Count) 条"
    $ksRules | Group-Object Group | ForEach-Object { Info ("  {0,-18} {1} 条" -f $_.Name, $_.Count) }

    $addrById = Get-KSFilterIndex -FilterCommand 'Get-NetFirewallAddressFilter' -Rules $ksRules
    $ifById   = Get-KSFilterIndex -FilterCommand 'Get-NetFirewallInterfaceFilter' -Rules $ksRules

    # Windows may return CIDR prefixes as dotted subnet masks; accept either representation.
    $blocked = @()
    foreach ($rule in $ksRules) {
        if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block') {
            continue
        }
        $af = $addrById[$rule.Name]
        if ($af) { $blocked += @($af.RemoteAddress) }
    }
    foreach ($cidr in $anthroRanges.V4) {
        if (Test-KSAddressCoverage -Expected @($cidr) -Actual $blocked) {
            Ok "IPv4 网段已拦截：$cidr"
        } else {
            Bad "IPv4 网段缺少有效阻断：$cidr"
            $findings.Add('V4_MISSING')
        }
    }
    foreach ($cidr in $anthroRanges.V6) {
        if (Test-KSAddressCoverage -Expected @($cidr) -Actual $blocked) {
            Ok "IPv6 网段已拦截：$cidr"
        } else {
            Bad "IPv6 网段缺少有效阻断：$cidr"
            $findings.Add('V6_MISSING')
        }
    }

    # 持久存储里有、但生效存储（ActiveStore）里没有的规则 = 现在没有生效
    # （被禁用，或被组策略压掉）。只看本地存储会把这些规则误报为「已安装」。
    $activeOk = $false
    $activeNames = @()
    try {
        $activeNames = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop |
            Where-Object { $_.Group -like 'Claude-KS*' } | Select-Object -ExpandProperty Name)
        $activeOk = $true
    } catch { }
    if (-not $activeOk) {
        Info '无法读取 ActiveStore（可能需要管理员权限），跳过生效性对照。'
    } else {
        foreach ($rule in $ksRules) {
            if ($activeNames -notcontains $rule.Name) {
                Bad "规则「$($rule.DisplayName)」在持久存储里，但不在生效存储（ActiveStore）中 —— 它现在没有生效。"
                $findings.Add('NOT_ACTIVE')
            }
        }
    }

    # 规则绑定的网卡必须覆盖当前全部物理网卡。新插的 USB 网卡 / 扩展坞不会
    # 被旧规则自动覆盖 —— 那是一个没人提醒的防护缺口。
    # 指向已不存在路径的旧规则除外（只增不删留下的，本来就无害，见下面的脱靶检测）。
    foreach ($rule in $ksRules) {
        $prog = $null
        $apf = $appById[$rule.Name]
        if ($apf) { $prog = $apf.Program }
        if ($prog -and $prog -ne 'Any' -and -not (Test-Path $prog)) { continue }
        $ifa = @()
        $iff = $ifById[$rule.Name]
        if ($iff) { $ifa = @($iff.InterfaceAlias) }
        $missingIf = @($phys.Name | Where-Object { $ifa -notcontains $_ })
        if ($missingIf.Count -gt 0) {
            Warn "规则「$($rule.DisplayName)」没有覆盖当前全部物理网卡（缺：$($missingIf -join '、')）"
            $findings.Add('IFACE_GAP')
        }
    }
} else {
    Info '本项目的规则：尚未安装'
}

# 脱靶检测。
# 关键是要区分两种情况，它们的含义完全相反：
#   · 本项目的规则指向旧路径 —— 正常。本项目只增不删，旧规则留着无害。
#   · 别人/你以前写的 Block 规则指向旧路径 —— 那些规则现在【一条都不生效】。
$staleMine = @()
$staleOther = @()
foreach ($r in $laudeRules) {
    $p = $null
    $apf = $appById[$r.Name]
    if ($apf) { $p = $apf.Program }
    if ($p -and $p -ne 'Any' -and -not (Test-Path $p)) {
        $item = [pscustomobject]@{ Rule = $r.DisplayName; Program = $p; Action = $r.Action }
        if ($r.Group -like 'Claude-KS*') { $staleMine += $item } else { $staleOther += $item }
    }
}

if ($staleMine.Count -gt 0) {
    Info ''
    Info "本项目有 $($staleMine.Count) 条规则指向旧版本路径 —— 这是正常的。"
    Info '本项目只增不删，旧规则留着无害，也避免了「拆旧墙时新墙还没建好」的窗口。'
}

$staleOtherBlock = @($staleOther | Where-Object { $_.Action -eq 'Block' })
if ($staleOtherBlock.Count -gt 0) {
    Write-Host ''
    Bad "发现 $($staleOtherBlock.Count) 条【非本项目】的 Block 规则指向已不存在的程序路径。"
    Info '如果这些是你以前手写的防护规则 —— 它们现在一条都不生效。'
    Info 'Claude 是 MSIX 商店应用，程序路径带版本号，一更新就全部脱靶，而且没有任何提示。'
    Info '这正是本项目要解决的问题。'
    $staleOtherBlock | Select-Object -First 5 | ForEach-Object {
        Info ("  · {0}" -f $_.Rule)
        Info ("      {0}" -f $_.Program)
    }
    if ($staleOtherBlock.Count -gt 5) { Info ("  … 还有 $($staleOtherBlock.Count - 5) 条") }
    $findings.Add('STALE_OTHER')
}


# ------------------------------------------------------------ 结论 ----
Section '结论'

if ($findings -contains 'V4_MISSING') {
    Bad '当前 IPv4 防护不完整。更新仓库脚本后重新运行 .\01-basic.ps1，补齐缺失网段。'
}

if ($findings -contains 'V6_MISSING') {
    Bad '当前 Anthropic IPv6 防护不完整。更新仓库脚本后重新运行 .\01-basic.ps1，补齐缺失网段。'
}

if ($findings -contains 'NOT_ACTIVE') {
    Bad '有规则在持久存储里但不在生效存储里（被禁用或被组策略压掉）。重新运行 .\01-basic.ps1 会原地修复。'
}

if ($findings -contains 'IFACE_GAP') {
    Bad '有规则没有覆盖当前全部物理网卡（新网卡 / 扩展坞？）。重新运行 .\01-basic.ps1 重新绑定。'
}

if ($findings -contains 'NO_PHYSICAL') {
    Bad '没有物理网卡，装不了。'
}
elseif ($findings -contains 'FW_PROFILE_OFF') {
    Bad 'Windows 防火墙没有全开。先把防火墙打开再装 —— 否则规则一条都不会生效。'
}
elseif ($findings -contains 'NO_PROXY') {
    Bad '请先把代理跑起来再装。现在装只会让 Claude 直接不能用。'
}
else {
    Write-Host ''
    Write-Host '  可以安装。建议：' -ForegroundColor White
    Write-Host ''
    if ($findings -contains 'V6_LEAKING' -or $findings -contains 'V6_RECOMMEND_BLOCK') {
        Write-Host '    .\01-basic.ps1 -BlockAllIPv6' -ForegroundColor Green
        Info '（加 -BlockAllIPv6 是因为上面第 3 节的检测结果）'
    } else {
        Write-Host '    .\01-basic.ps1' -ForegroundColor Green
    }
    Write-Host ''
    Info '装完请务必跑 .\03-verify.ps1 验证规则真的会开火 ——'
    Info '「加了规则而且没坏」不等于「规则生效了」，两者现象一模一样。'
    Write-Host ''
    Info '想更完整（覆盖 Anthropic 之外的第三方地址）再跑 .\02-full-install.ps1'
    Info '装完可跑 .\05-coverage.ps1 只读核对当前程序与第三方端点的覆盖情况。'
}
Write-Host ''
