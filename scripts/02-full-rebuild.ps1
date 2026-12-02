<#
    Claude 防直连 —— 按进程封的规则重建脚本

    这个脚本【不需要你手动跑】。02-full-install.ps1 会把它复制到
    C:\ProgramData\ClaudeKillSwitch\ 并注册成计划任务，由以下事件触发：

      · AppX 部署事件 574 / 855  → Claude 更新【前】几小时就预置好新路径的规则
      · AppX 部署事件 617        → 更新完成后重扫真实目录，补上新出现的程序
      · 用户登录
      · 每 10 分钟（兜底）

    ────────────────────────────────────────────────────────────────
    三个关键设计，改动前请先理解：

    1) 只增不删。
       常见写法是「删旧规则 → 重新扫描 → 建新规则」，那中间存在一个
       "旧保护已删、新保护未建" 的窗口。扫描那一步一旦出错就永久裸奔。
       本脚本从不删除任何规则。指向已删除路径的规则是无害的。

    2) 规则只作用在物理网卡上。
       隧道（TUN）和 Tailscale 的流量完全不受影响。只有当隧道消失、
       流量掉回网线/WiFi 时，规则才会生效。

    3) 目标发现不依赖运行身份。
       计划任务可能在无用户会话的上下文里跑，那时 Get-AppxPackage 返回空、
       $env:APPDATA 指向 systemprofile —— 只依赖这两者的发现逻辑会全灭
       （2026-09 实测：规则停止自动更新两个月没被发现）。所以发现只走
       文件系统可验证的路径：WindowsApps 直接扫、C:\Users 遍历、.npmrc 解析。
    ────────────────────────────────────────────────────────────────

    退出码：0 = 所有发现的目标都已覆盖；
            1 = 有目标未覆盖，或发现源读取失败 / 一个目标都没发现（看日志）。
    无论哪种情况，都不会删掉任何已存在的东西。
#>

$ErrorActionPreference = 'Stop'

# Shared pure-logic helpers (rule health check, create/skip/repair).
# 02-full-install.ps1 copies this file's sibling ks-lib.ps1 next to rebuild.ps1.
. (Join-Path $PSScriptRoot 'ks-lib.ps1')

$Group   = 'Claude-KS-App'
$LogDir  = 'C:\ProgramData\ClaudeKillSwitch'
$LogFile = Join-Path $LogDir 'rebuild.log'
$Stamp   = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
function Write-Log([string]$m) { "$Stamp $m" | Add-Content -Path $LogFile -Encoding UTF8 }

# 公网地址集合由 ks-lib 统一维护：排除回环、RFC1918、CGNAT 100.64/10
# （Tailscale 用这段）和链路本地，所以局域网、Tailscale、localhost 全部照常。
$public = Get-KSPublicAddressSets
$Public4 = $public.V4
$Public6 = $public.V6

$phys = @((Get-NetAdapter -Physical -ErrorAction SilentlyContinue |
            Where-Object { $_.Status -ne 'Not Present' }).Name)
if ($phys.Count -eq 0) {
    Write-Log 'ABORT: 看不到任何物理网卡，未做任何改动。'
    exit 1
}

# ============================================================ 发现目标 ====
# 发现逻辑不依赖「任务以哪个身份跑」。
# 踩过的坑（2026-09）：任务在无用户会话的上下文里执行时，Get-AppxPackage
# 返回空（Appx 包按用户注册），$env:APPDATA 又指向 systemprofile，
# 目标发现全灭 —— 规则停止自动更新两个月没人发现。
# 所以这里只用「文件系统就能验证」的探测：WindowsApps 直接扫、用户
# profile 遍历、.npmrc 解析，不依赖任何按用户注册的 API。

$targets = [System.Collections.Generic.List[string]]::new()

# 每个发现源都要记状态：ok（读到了）/ absent（确实没有）/ failed（读失败）。
# 任何 failed = 该源的覆盖范围未知 = 不能当成功上报（fail-open 是致命的）。
$sourceStatus = [System.Collections.Generic.List[object]]::new()
function Add-KSSourceStatus([string]$Source, [string]$Status) {
    $sourceStatus.Add([pscustomobject]@{ Source = $Source; Status = $Status })
}

# 所有真实用户的 profile 根（比 $env:USERPROFILE 可靠：SYSTEM 跑时它指向
# systemprofile；比 $env:APPDATA 可靠：S4U 会话里它可能为空）
$ev = $null
$userRoots = @((Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue -ErrorVariable ev |
    Select-Object -ExpandProperty FullName))
$userRoots += $env:USERPROFILE
$userRoots = @($userRoots | Sort-Object -Unique)
Add-KSSourceStatus 'user-profiles' $(if ($ev) { 'failed' } else { 'ok' })

# --- 1. Claude Desktop (MSIX)：Appx API + WindowsApps 直接扫描，两条腿走路 ---
$srcDesktop = 'absent'
try {
    $ev = $null
    $pkgs = @(Get-AppxPackage -Name Claude -AllUsers -ErrorAction SilentlyContinue -ErrorVariable ev)
    if ($ev) { $srcDesktop = 'failed' }
} catch { $srcDesktop = 'failed' }
try {
    $ev = $null
    $pkgs += @(Get-AppxPackage -Name Claude -ErrorAction SilentlyContinue -ErrorVariable ev)
    if ($ev) { $srcDesktop = 'failed' }
} catch { $srcDesktop = 'failed' }
$pkg  = $pkgs | Select-Object -First 1
$installLocs = @($pkgs | Where-Object InstallLocation |
    Select-Object -ExpandProperty InstallLocation -Unique)

# 兜底：直接扫 WindowsApps 里的 Claude_* 目录（管理员/SYSTEM 可读）。
# 不依赖包注册状态：卸载重装、注册表没跟上、跨用户上下文，都能发现。
$winApps = Join-Path $env:ProgramFiles 'WindowsApps'
if (Test-Path $winApps) {
    $ev = $null
    $installLocs += @(Get-ChildItem $winApps -Directory -Filter 'Claude_*' -ErrorAction SilentlyContinue -ErrorVariable ev |
        Select-Object -ExpandProperty FullName)
    if ($ev) { $srcDesktop = 'failed' }
}
foreach ($loc in ($installLocs | Sort-Object -Unique)) {
    $ev = $null
    Get-ChildItem $loc -Recurse -File -Filter *.exe -ErrorAction SilentlyContinue -ErrorVariable ev |
        ForEach-Object { $targets.Add($_.FullName) }
    if ($ev) { $srcDesktop = 'failed' }
    elseif ($srcDesktop -ne 'failed') { $srcDesktop = 'ok' }
}
$pfn = if ($pkg -and $pkg.PackageFamilyName) { $pkg.PackageFamilyName } else { 'Claude_pzs8sxrjxfjjc' }

# --- 2. 预置：从 AppX 部署日志里读出「即将安装」的包名 ---
# Windows 在真正替换文件几小时前就会把新版本的完整包名写进日志（事件 574 / 855），
# 而且不会在 Claude 运行时替换文件（事件 638）。所以我们可以在新程序还不存在的时候
# 就为它建好规则 —— 防火墙接受指向不存在路径的规则。这才是消除更新竞态的办法。

# MSIX 包全名的格式是   Name_Version_Architecture__PublisherId
# 架构可能是 x86 / x64 / arm / arm64 / neutral，不能写死。
# 从 PackageFamilyName 拆出 Name 和 PublisherId 来约束匹配（避免误伤日志里别的应用），
# 架构那一段保持开放，并且【从日志里原样提取完整包名】，不自己拼接。
$pkgName = $pfn -replace '_[^_]+$', ''
$pubId   = ($pfn -split '_')[-1]
$fullNameRx = '{0}_[0-9][0-9.]*_(?:x86|x64|arm|arm64|neutral)__{1}' -f
              [regex]::Escape($pkgName), [regex]::Escape($pubId)

# 未来的版本里该给哪些文件建规则？用【当前版本的相对路径】当模板，
# 比硬编码一串文件名准确，而且包结构变了会自动跟上。
$relTemplate = @()
if ($pkg -and $pkg.InstallLocation -and (Test-Path $pkg.InstallLocation)) {
    $base = $pkg.InstallLocation.TrimEnd('\')
    $ev = $null
    $relTemplate = @(
        Get-ChildItem $base -Recurse -File -Filter *.exe -ErrorAction SilentlyContinue -ErrorVariable ev |
            ForEach-Object { $_.FullName.Substring($base.Length).TrimStart('\') }
    )
    if ($ev) { $srcDesktop = 'failed' }
}
if ($relTemplate.Count -eq 0) {
    # 读不到当前包时的兜底清单
    $relTemplate = @(
        'app\claude.exe'
        'app\resources\chrome-native-host.exe'
        'app\resources\cowork-svc.exe'
        'app\resources\app.asar.unpacked\resources\github-mcp\github-mcp-server.exe'
    )
}
Add-KSSourceStatus 'desktop-package' $srcDesktop

$srcAppxLog = 'absent'
try {
    $ev = $null
    $appxEvents = Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-AppXDeploymentServer/Operational'
            StartTime = (Get-Date).AddDays(-14)
        } -MaxEvents 2000 -ErrorAction SilentlyContinue -ErrorVariable ev
    if ($ev) {
        # "No events were found" is a legitimate empty log (absent), not a read failure.
        $firstErr = @($ev)[0]
        if ($firstErr.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $srcAppxLog = 'failed' }
    }
    if ($appxEvents) {
        $srcAppxLog = 'ok'
        $appxEvents |
            ForEach-Object { [regex]::Matches($_.Message, $fullNameRx) } |
            ForEach-Object { $_.Value } |
            Sort-Object -Unique |
            ForEach-Object {
                $pkgRoot = Join-Path (Join-Path $env:ProgramFiles 'WindowsApps') $_
                foreach ($rel in $relTemplate) { $targets.Add((Join-Path $pkgRoot $rel)) }
            }
    }
} catch {
    $srcAppxLog = 'failed'
}
Add-KSSourceStatus 'appx-deploy-log' $srcAppxLog

# --- 3. 包目录之外的进程：扩展 / MCP（遍历所有用户 profile）---
$srcExt = 'absent'
foreach ($u in $userRoots) {
    @(
        (Join-Path $u 'AppData\Roaming\Claude\Claude Extensions')
        (Join-Path $u "AppData\Local\Packages\$pfn\LocalCache\Roaming\Claude\Claude Extensions")
        (Join-Path $u 'AppData\Roaming\Claude\claude-code')
    ) | ForEach-Object {
        if (Test-Path $_) {
            if ($srcExt -ne 'failed') { $srcExt = 'ok' }
            $ev = $null
            Get-ChildItem $_ -Recurse -File -Filter *.exe -ErrorAction SilentlyContinue -ErrorVariable ev |
                ForEach-Object { $targets.Add($_.FullName) }
            if ($ev) { $srcExt = 'failed' }
        }
    }
}

# --- 3b. Desktop 里带出来的运行时：Code 标签页的 Claude Code、NativeHost 副本 ---
# 这两个位置都不在 3 的目录清单里（2026-12 issue #6）：
#   · AppData\Local\Claude-Data\claude_<publisher>\claude-code\<版本>\<hash>\claude.exe
#   · AppData\Local\Packages\<pfn>\LocalCache\Roaming\Claude-NativeHost\<版本>\chrome-native-host.exe
# 路径带版本号，每次升级都会换目录，所以要当独立发现源：读失败必须 abort，
# 不能让 05-coverage 报出假的全覆盖。
$srcExtra = 'absent'
foreach ($u in $userRoots) {
    $claudeData = Join-Path $u 'AppData\Local\Claude-Data'
    $claudeDataDirs = @()
    if (Test-Path $claudeData) {
        $ev = $null
        $claudeDataDirs = @(Get-ChildItem $claudeData -Directory -Filter 'claude_*' -ErrorAction SilentlyContinue -ErrorVariable ev |
            Select-Object -ExpandProperty FullName)
        if ($ev) { $srcExtra = 'failed' }
    }
    $packages = Join-Path $u 'AppData\Local\Packages'
    $claudePackageDirs = @()
    if (Test-Path $packages) {
        $ev = $null
        $claudePackageDirs = @(Get-ChildItem $packages -Directory -Filter 'Claude_*' -ErrorAction SilentlyContinue -ErrorVariable ev |
            Select-Object -ExpandProperty FullName)
        if ($ev) { $srcExtra = 'failed' }
    }
    foreach ($dir in (Get-KSExtraClaudeScanDirs -ClaudeDataDirs $claudeDataDirs -ClaudePackageDirs $claudePackageDirs)) {
        if (Test-Path $dir) {
            if ($srcExtra -ne 'failed') { $srcExtra = 'ok' }
            $ev = $null
            Get-ChildItem $dir -Recurse -File -Filter *.exe -ErrorAction SilentlyContinue -ErrorVariable ev |
                ForEach-Object { $targets.Add($_.FullName) }
            if ($ev) { $srcExtra = 'failed' }
        }
    }
}
Add-KSSourceStatus 'claude-data-runtimes' $srcExtra

# --- 4. Claude Code CLI（npm 全局安装）---
# npm 装的 CLI 不在 Desktop 包里，也不在扩展目录里，必须单独找。
# 依据（对 claude.exe 2.1.322 的静态逆向，2026-11）：
#   · CLI 的错误上报走 Sentry / Datadog，端点在 Google Cloud 网段，
#     不在 Anthropic 网段里 —— 基础防护（按目的地）拦不住，必须按进程封。
#   · 二进制位于 <npm prefix>\node_modules\@anthropic-ai\claude-code\bin\claude.exe，
#     以及同包嵌套的平台包 claude-code-win32-x64\claude.exe（同一文件的硬链接）。
$cliCandidates = [System.Collections.Generic.List[string]]::new()
$srcCli = 'absent'
foreach ($u in $userRoots) {
    # a) 用户 .npmrc 里自定义的 prefix=（自定义安装盘的机器只有这里能查到）
    $npmrc = Join-Path $u '.npmrc'
    if (Test-Path $npmrc) {
        if ($srcCli -ne 'failed') { $srcCli = 'ok' }
        $ev = $null
        $npmrcLines = Get-Content $npmrc -ErrorAction SilentlyContinue -ErrorVariable ev
        if ($ev) { $srcCli = 'failed' }
        elseif ($npmrcLines) {
            foreach ($line in $npmrcLines) {
                if ($line -match '^\s*prefix\s*=\s*(.+?)\s*$') {
                    $cliCandidates.Add((Join-Path $Matches[1] 'node_modules\@anthropic-ai\claude-code'))
                }
            }
        }
    }
    # b) npm 默认全局位置
    $cliCandidates.Add((Join-Path $u 'AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code'))
    # b2) 全局 npmrc（<prefix>\etc\npmrc，默认 prefix 是 %APPDATA%\npm）里自定义的 prefix=
    $globalNpmrc = Join-Path $u 'AppData\Roaming\npm\etc\npmrc'
    if (Test-Path $globalNpmrc) {
        if ($srcCli -ne 'failed') { $srcCli = 'ok' }
        $ev = $null
        $globalNpmrcLines = Get-Content $globalNpmrc -ErrorAction SilentlyContinue -ErrorVariable ev
        if ($ev) { $srcCli = 'failed' }
        elseif ($globalNpmrcLines) {
            foreach ($line in $globalNpmrcLines) {
                if ($line -match '^\s*prefix\s*=\s*(.+?)\s*$') {
                    $cliCandidates.Add((Join-Path $Matches[1] 'node_modules\@anthropic-ai\claude-code'))
                }
            }
        }
    }
    # c) 原生安装器位置
    $cliCandidates.Add((Join-Path $u '.local\bin'))
}
# d) 机器级线索：NPM_CONFIG_PREFIX 环境变量和 nodejs 默认安装目录。
#    只做只读发现（拼路径 + Test-Path）——绝不在高权限任务上下文里执行
#    PATH 上找到的 npm：那等于让提权任务运行「低权限用户可替换的可执行文件」。
if ($env:NPM_CONFIG_PREFIX) {
    $cliCandidates.Add((Join-Path $env:NPM_CONFIG_PREFIX 'node_modules\@anthropic-ai\claude-code'))
}
$cliCandidates.Add((Join-Path $env:ProgramFiles 'nodejs\node_modules\@anthropic-ai\claude-code'))

foreach ($pkgDir in ($cliCandidates | Sort-Object -Unique)) {
    # wrapper 包的 bin（postinstall 已把真实二进制放进来）
    $bin = Join-Path $pkgDir 'bin\claude.exe'
    if (Test-Path $bin) {
        $targets.Add($bin)
        if ($srcCli -ne 'failed') { $srcCli = 'ok' }
    }
    # 嵌套的平台包（install.cjs 的复制来源，硬链接同源）
    $scoped = Join-Path $pkgDir 'node_modules\@anthropic-ai'
    if (Test-Path $scoped) {
        $ev = $null
        Get-ChildItem $scoped -Directory -Filter 'claude-code-*' -ErrorAction SilentlyContinue -ErrorVariable ev |
            ForEach-Object {
                $plat = Join-Path $_.FullName 'claude.exe'
                if (Test-Path $plat) {
                    $targets.Add($plat)
                    if ($srcCli -ne 'failed') { $srcCli = 'ok' }
                }
            }
        if ($ev) { $srcCli = 'failed' }
    }
    # e) 原生安装器的独立可执行文件
    if ($pkgDir -notmatch '@anthropic-ai') {
        $native = Join-Path $pkgDir 'claude.exe'
        if (Test-Path $native) {
            $targets.Add($native)
            if ($srcCli -ne 'failed') { $srcCli = 'ok' }
        }
    }
}
Add-KSSourceStatus 'claude-code-cli' $srcCli

$wanted = @($targets | Sort-Object -Unique)
# 「零目标」或「任何发现源读取失败」都不许继续：覆盖范围未知的“成功”是假成功。
# 已存在的规则保持不动（只增不删），本次不做任何改动。
$discoveryVerdict = Get-KSDiscoveryVerdict -SourceStatuses $sourceStatus -TargetCount $wanted.Count
if ($discoveryVerdict.Abort) {
    Write-Log ("ABORT: $($discoveryVerdict.Reason)，未做任何改动。来源状态：" +
        (($sourceStatus | ForEach-Object { "{0}={1}" -f $_.Source, $_.Status }) -join ' '))
    exit 1
}
Write-Log ("SOURCES: " + (($sourceStatus | ForEach-Object { "{0}={1}" -f $_.Source, $_.Status }) -join ' '))

# ====================================================== 创建（只增不删）====
# 同名 ≠ 有效：已存在的规则要做健康检查（启用 / 出站 / Block / Profile Any /
# 地址覆盖 / 程序路径精确一致 / 网卡覆盖当前全部物理网卡）。健康的跳过；
# 不健康的用 Set-NetFirewallRule 原地修复 —— 不删除任何东西，没有裸奔窗口；
# 缺失的才新建。

$allRules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
$added = 0
$repaired = 0
foreach ($exe in $wanted) {
    foreach ($fam in @(
            @{ Tag = 'v4'; Addr = $Public4 },
            @{ Tag = 'v6'; Addr = $Public6 })) {

        $name = "Claude KS App $($fam.Tag) - $exe"
        try {
            $result = Update-KSBlockRule -Name $name -Group $Group `
                -RemoteAddress $fam.Addr -InterfaceAlias $phys -Program $exe `
                -ExistingRules $allRules
            switch ($result.Action) {
                'created'  { $added++ }
                'repaired' { $repaired++ }
            }
        } catch {
            Write-Log "ERROR 处理规则失败 ${name}: $($_.Exception.Message)"
        }
    }
}

# ============================================================== 验证 ====
# 一条规则要同时满足：启用、出站、Block、Profile Any、程序路径精确一致、
# 地址集合覆盖期望值、网卡覆盖当前全部物理网卡。任何一项不满足都算未覆盖，
# 不能当成功上报 —— 对安全工具来说，fail-open 比失败本身更危险。

$rules = @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
$missing = @()
foreach ($exe in $wanted) {
    foreach ($fam in @(
            @{ Tag = 'v4'; Addr = $Public4 },
            @{ Tag = 'v6'; Addr = $Public6 })) {
        $name = "Claude KS App $($fam.Tag) - $exe"
        $rule = @($rules | Where-Object { $_.DisplayName -eq $name })
        $healthy = @($rule | Where-Object {
            Test-KSRuleHealth -Rule $_ -ExpectedRemoteAddress $fam.Addr `
                              -ExpectedProgram $exe -ExpectedInterfaceAlias $phys })
        if ($healthy.Count -eq 0) { $missing += "$($fam.Tag) $exe" }
    }
}

if ($missing.Count -gt 0) {
    Write-Log ("FAIL: 新增 $added 条，修复 $repaired 条，共 $($rules.Count) 条，$($missing.Count) 个目标未覆盖 -> " +
               ($missing -join ' | '))
    exit 1
}

Write-Log ("OK: 新增 $added 条，修复 $repaired 条，共 $($rules.Count) 条规则，覆盖 $($wanted.Count) 个程序，" +
           "网卡=$($phys -join ',')")
exit 0
