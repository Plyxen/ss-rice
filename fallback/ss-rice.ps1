#Requires -Version 5.1
<#
.SYNOPSIS
    ss-rice - read-only screenshare scanner for CS:GO / CS2 cheat traces on Windows.
.DESCRIPTION
    Covers legacy CS:GO (Steam app 4465480, csgo.exe) and CS2 (app 730, cs2.exe).
    Run it on the PC being checked, with the player watching.
    It only reads local data, changes nothing, sends nothing over the network,
    and writes one HTML report. Run it as administrator for the full set of checks.
    A clean report is not proof of a clean PC.
.PARAMETER Hours
    How far back "recent" goes for execution history, deletions and log events. Default 24.
.PARAMETER OutDir
    Folder for the HTML report. Default: the script's folder.
.PARAMETER GameProcess
    Process names (without .exe) treated as the game. Default: csgo, cs2.
.PARAMETER ExecAllocMB
    Size in MB from which a block of executable game memory outside any module is reported
    even when nothing else is wrong with it. Default 4. Raise it if a clean PC trips it.
.PARAMETER Yes
    Skip the consent prompt.
.PARAMETER NoOpen
    Do not open the report when the scan ends.
.PARAMETER NoWindow
    Do not show the progress window; the console lines still show every step and its time.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ss-rice.ps1 -Hours 48
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 720)][int]$Hours = 24,
    [string]$OutDir = '',
    [string[]]$GameProcess = @('csgo', 'cs2'),
    [ValidateRange(1, 4096)][int]$ExecAllocMB = 4,
    [switch]$Yes,
    [switch]$NoOpen,
    [switch]$NoWindow
)

$ErrorActionPreference = 'Stop'
$ToolVersion = '1.11'

# Windows PowerShell started from inside PowerShell 7 inherits that version's module folders and
# then cannot load its own built-in modules: every signature check fails and signed programs get
# reported as unsigned. The foreign folders are taken out of the search path for this run only.
$script:ForeignModuleDirs = 0
if ($PSVersionTable.PSEdition -ne 'Core' -and $env:PSModulePath) {
    $moduleDirs = @($env:PSModulePath -split ';' | Where-Object { $_ })
    $ownDirs = @($moduleDirs | Where-Object { $_ -notmatch '(?i)\\PowerShell\\|\\PowerShell$|\\Microsoft\.PowerShell_' })
    $script:ForeignModuleDirs = $moduleDirs.Count - $ownDirs.Count
    if ($script:ForeignModuleDirs -gt 0) { $env:PSModulePath = $ownDirs -join ';' }
}
$script:SigBroken = ''

# $PSScriptRoot is empty inside param() when the script is started with "powershell -File",
# so the default report folder is worked out here.
if (-not $OutDir) { $OutDir = $PSScriptRoot }
if (-not $OutDir) { $OutDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $OutDir) { $OutDir = (Get-Location).Path }

# ---------------------------------------------------------------------------
# Signatures. Edit these lists to add or remove names.
#   Strong       : names that are almost only used by cheats or injectors -> High
#   WeakBounded  : ambiguous words, matched only as a whole word          -> Medium
#   WeakAnywhere : generic cheat words, matched anywhere in a name        -> Medium
#   WeakPrefix   : words that only count at the start of a name           -> Medium
# A weak match on a file with a valid code signature is lowered to Info.
# ---------------------------------------------------------------------------
$Sig = @{
    Strong       = @('neverlose', 'nixware', 'aimware', 'gamesense', 'onetap', 'memesense',
                     'plaguecheat', 'interwebz', 'iniuria', 'pellix', 'exloader', 'legendware',
                     'ev0lve', 'rifk7', 'spirthack', 'kdmapper', 'extremeinjector',
                     'extreme injector', 'xenos64', 'xenos.exe',
                     'rawetrip', 'ilikefeet', 'cshskins', 'ryzextr', 'dunecore', 'sharkhack', 'exhack', 'en1gma',
                     'osiriscs2', 'yeahnot', 'fluidaim', 'csgosimple', 'undetek', 'ezfrags', 'interium',
                     'valthrun', 'aimstar', 'skript.gg', 'engineowning', 'hazedumper', 'sharpmonoinjector',
                     'cs2_external', 'cs2-external', 'familyhook', 'millionware', 'sobakware', 'dopium', 'vredux',
                     'inbaranium', 'banmemaybe', 'skeet.cc', 'dragonburn-kernel', 'dragonburn-kmd',
                     'dragonburn-usermode', 'osirisandextra', 'bakaware', 'templeware', 'templecheats', 'aegiscs2',
                     'pureliquid-cs2', 'titled-gui-cs2', 'potatoinjector', 'potato-injector',
                     'cs2-trusted-injector', 'cozinha_loader', 'aimtux', 'aqhaxcsgo', 'aqhax-csgo', 'mixsoftcfg',
                     'spyexternal', 'plagueware', 'haskihook', 'sakuracsgo', 'stuffwaffe', 'kaaba.su',
                     'skydome.pw', 'fecurity', 'aimyolo', 'supremacy-reborn', 'bartis_internal')
    WeakBounded  = @('midnight', 'fatality', 'primordial', 'plague', 'osiris', 'skeet', 'weave',
                     'xone', 'xenos', 'hack', 'hacks', 'bhop', 'esp',
                     'goesp', 'dexterion', 'dragonburn', 'vireless', 'compkiller', 'cs2-dumper', 'cs2_dumper',
                     'cs2-webradar', 'cs2_webradar', 'nullhooks')
    WeakAnywhere = @('cheat', 'aimbot', 'wallhack', 'triggerbot', 'injector', 'spoofer',
                     'bunnyhop', 'processhacker', 'process hacker', 'antiss', 'anti-ss', 'ssbypass',
                     'bypass', 'stringcleaner', 'tracecleaner', 'stealth-tool', 'selfdestruct', 'multihack')
    WeakPrefix   = @('loader')
    # Russian words as a regular expression (this file must stay plain ASCII, hence the codes):
    # "chit" (cheat) with its plural forms as a whole word, "inzhektor" (injector), "aimbot".
    WeakRussian  = '(?<![\u0400-\u04FF])\u0447\u0438\u0442(\u044B|\u043E\u0432|\u0435\u0440|\u0435\u0440\u044B)?(?![\u0400-\u04FF])|\u0438\u043D\u0436\u0435\u043A\u0442\u043E\u0440|\u0430\u0438\u043C\u0431\u043E\u0442'
    # Extra domain fragments checked against the DNS cache (the Strong list is checked too).
    Domains      = @('midnight.im', 'fatality.win', 'primordial.dev', 'skeet.cc', 'xone.fun',
                     'evolve.xyz', 'arctic.tech', 'clarity.tk', 'azura.uno')
    DomainsInfo  = @('unknowncheats', 'yougame.biz',
                     'guidedhacking.com', 'hackvshack.net', 'battlelog.co', 'skycheats.com', 'lavicheats.com',
                     'iwantcheats.net', 'cosmocheats.com', 'wallhax.com', 'cheatermad.com', 'cheater.fun',
                     'privatecheatz.com')
    # Signed-but-vulnerable drivers commonly abused to map cheat drivers.
    Drivers      = @('iqvw64e.sys', 'capcom.sys', 'gdrv.sys', 'dbutil_2_3.sys')
    # Paths containing these words are never treated as a Strong match
    # (SteelSeries ships a legitimate product called GameSense).
    Ignore       = @('steelseries')
    # Text looked for inside executable game memory that belongs to no module.
    MemMarkers   = @('dear imgui', 'imgui.ini', 'imgui_log.txt')
    MemGeneric   = @('aimbot', 'triggerbot', 'wallhack', 'ragebot', 'legitbot', 'antiaim', 'anti-aim',
                     'backtrack', 'skinchanger', 'bunnyhop', 'autostrafe', 'doubletap', 'fakelag',
                     'silent aim', 'spinbot', 'noflash', 'resolver')
    # File types the file scan looks at (folders are always checked by name).
    Extensions   = @('.exe', '.dll', '.sys', '.zip', '.rar', '.7z', '.msi', '.scr')
}

# Games covered: legacy CS:GO (Steam app 4465480, 32-bit csgo.exe) and CS2 (app 730, cs2.exe).
$GameAppIds = @('4465480', '730')

# ---------------------------------------------------------------------------
# Plumbing
# ---------------------------------------------------------------------------
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:FindingKeys = New-Object System.Collections.Generic.HashSet[string]
$script:Sections = [ordered]@{}
$script:Skipped = New-Object System.Collections.Generic.List[object]
$script:SigCache = @{}
$script:DeviceMap = @{}
$script:NativeOk = $false

$Now = Get-Date
$Since = $Now.AddHours(-$Hours)
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

function Join-Alternatives([string[]]$Words) {
    (($Words | ForEach-Object { [regex]::Escape($_) }) -join '|')
}
$script:ReStrong = New-Object regex ('(' + (Join-Alternatives $Sig.Strong) + ')'), 'IgnoreCase'
# "anticheat" / "anti-cheat" names are not matched by the generic words, nor are the DLLs of the SimpleInjector library.
$script:ReWeak = New-Object regex ('(?<![a-z])(' + (Join-Alternatives $Sig.WeakBounded) + ')(?![a-z])|(?<!anti[ _-]?)(?<!simple(?=injector\.(?:dll|integration|packaging)))(' +
    (Join-Alternatives $Sig.WeakAnywhere) + ')|^(' + (Join-Alternatives $Sig.WeakPrefix) + ')(?![a-z])|' + $Sig.WeakRussian), 'IgnoreCase'
$script:ReIgnore = New-Object regex ('(' + (Join-Alternatives $Sig.Ignore) + ')'), 'IgnoreCase'
$script:ReDomain = New-Object regex ('(' + (Join-Alternatives $Sig.Strong) + '|(?<![a-z0-9-])(?:' + (Join-Alternatives $Sig.Domains) + ')(?![a-z0-9-]))'), 'IgnoreCase'
$script:ReDomainInfo = New-Object regex ('(?<![a-z0-9-])(' + (Join-Alternatives $Sig.DomainsInfo) + ')(?![a-z0-9-])'), 'IgnoreCase'

function Format-Time($Value) {
    if ($Value -is [DateTime]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss') }
    return ''
}

function ConvertFrom-FileTimeSafe([long]$FileTime) {
    if ($FileTime -le 0) { return $null }
    try { return [DateTime]::FromFileTime($FileTime) } catch { return $null }
}

# Strong names are matched against the whole path, weak words only against the last part.
function Test-Name([string]$Text) {
    if (-not $Text) { return $null }
    $i = $Text.TrimEnd('\').LastIndexOf('\')
    # A clip, sound or picture named after a cheat is a recording or a screenshot, not a program,
    # so a match in the file name itself only counts as Info. A match in a folder name still counts.
    $media = $Text -match '(?i)\.(mp4|mkv|avi|mov|webm|flv|mp3|wav|ogg|png|jpe?g|gif|bmp|webp)$'
    $m = $script:ReStrong.Match($Text)
    if ($m.Success -and -not $script:ReIgnore.IsMatch($Text)) {
        $level = $(if ($media -and $m.Index -gt $i) { 'Info' } else { 'High' })
        return [pscustomobject]@{ Level = $level; Word = $m.Value.ToLower() }
    }
    $leaf = $Text
    if ($i -ge 0) { $leaf = $Text.Substring($i + 1) }
    $m = $script:ReWeak.Match($leaf)
    if ($m.Success) { return [pscustomobject]@{ Level = $(if ($media) { 'Info' } else { 'Medium' }); Word = $m.Value.ToLower() } }
    return $null
}

# Lowers a weak (Medium) match to Info when the file exists and carries a valid signature.
# Returns the level to use and a short signature note for the finding text.
function Resolve-Hit($Hit, [string]$Path) {
    $result = [pscustomobject]@{ Level = $Hit.Level; Note = '' }
    if ($Path -notmatch '(?i)^[a-z]:\\.*\.(exe|dll|sys)$') { return $result }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $result }
    $sig = Get-SigInfo $Path
    if ($sig.Status -eq 'Valid') {
        $result.Note = ' [signed: {0}]' -f $sig.Signer
        if ($Hit.Level -eq 'Medium') { $result.Level = 'Info' }
    }
    else { $result.Note = ' [signature: {0}]' -f $sig.Status }
    return $result
}

# The report is made to be sent to somebody, so passwords and tokens in launch options and command
# lines are taken out: "-netconpassword abc" becomes "-netconpassword (hidden)". Paths stay readable.
$script:SecretWords = New-Object regex '(?i)password|passwd|token|secret|api[-_]?key|setsteamaccount'
$script:SecretValue = New-Object regex (@'
(?ix)
(?<name>
    (?<![^\s"';?&=,]) [-+/] [^\s"';?&=,]*? (?:password|passwd|token|secret|api[-_]?key|setsteamaccount) [\w-]* ["']? [\s=:]+
  | (?:password|passwd|token|secret|api[-_]?key|setsteamaccount) [\w-]* ["']? \s* [=:] \s*
  | ; \s* password \s+
)
(?: "(?![^"]*:\\)[^"]*"? | '(?![^']*:\\)[^']*'? | (?![-+(])(?!\S*:\\)[^\s&;"',]+ )
'@)
function Hide-Secrets([string]$Text) {
    if (-not $script:SecretWords.IsMatch($Text)) { return $Text }
    return $script:SecretValue.Replace($Text, '${name}(hidden)')
}

function Add-Finding {
    param(
        [ValidateSet('High', 'Medium', 'Info')][string]$Severity,
        [string]$Check,
        [string]$Title,
        [string]$Detail = '',
        $When = $null
    )
    $Detail = Hide-Secrets $Detail
    $key = "$Check|$Title|$Detail"
    if (-not $script:FindingKeys.Add($key)) { return }
    $script:Findings.Add([pscustomobject]@{
            Severity = $Severity
            Check    = $Check
            Title    = $Title
            Detail   = $Detail
            When     = (Format-Time $When)
        })
}

function Add-Section([string]$Name, $Rows) {
    $list = @($Rows)
    for ($i = 0; $i -lt $list.Count; $i++) {
        if ($list[$i] -is [string]) { $list[$i] = Hide-Secrets $list[$i]; continue }
        if ($null -eq $list[$i]) { continue }
        foreach ($p in $list[$i].PSObject.Properties) {
            if ($p.Value -is [string] -and $p.IsSettable -and $script:SecretWords.IsMatch($p.Value)) { $p.Value = Hide-Secrets $p.Value }
        }
    }
    $script:Sections[$Name] = $list
}

function Add-Skip([string]$Check, [string]$Reason) {
    $script:Skipped.Add([pscustomobject]@{ Check = $Check; Reason = $Reason })
}

# ---------------------------------------------------------------------------
# Progress: step counter, time per step, and a small window with a bar.
# ---------------------------------------------------------------------------
# The list of steps is read from this file itself, so the counter needs no upkeep.
$script:CheckNames = @()
try {
    if ($PSCommandPath) {
        $script:CheckNames = @([regex]::Matches([IO.File]::ReadAllText($PSCommandPath), "(?m)^Invoke-Check '([^']+)'") |
            ForEach-Object { $_.Groups[1].Value })
    }
}
catch { }

# Seconds each step took on the PC this tool was written on. They only pace the bar and
# the time-left estimate, which is corrected by how fast this PC turns out to be.
$script:Typical = @{
    'Running processes'                                  = 13
    'Prefetch (programs that ran)'                       = 3
    'File and folder names'                              = 5
    'USN journal (deleted and renamed files)'            = 11
    'Program paths in system process memory'             = 4
    'Downloads and disguised programs'                   = 2
    'Startup programs and scheduled tasks'               = 3
    'Blocked tools, hidden drives and virtual machines'  = 2.5
    'Program contents'                                   = 5
    'Game folder files'                                  = 5
    'Tracking services'                                  = 3
}
function Get-TypicalSeconds([string]$Name) {
    if ($script:Typical.ContainsKey($Name)) { return [double]$script:Typical[$Name] }
    return 1.0
}

$script:StepNo = 0
$script:Timings = New-Object System.Collections.Generic.List[object]
# One short line per drive on when its Recycle Bin was last emptied, for the report's overview.
$script:BinSummary = New-Object System.Collections.Generic.List[object]
$script:ScanTimer = New-Object Diagnostics.Stopwatch
$script:Ui = [hashtable]::Synchronized(@{
        Step = 0; Total = $script:CheckNames.Count; Name = 'Starting'; Typical = 1.0
        Done = 0.0; TotalWeight = 1.0; StepStart = [DateTime]::UtcNow; Start = [DateTime]::UtcNow
        Close = $false; Title = "ss-rice $ToolVersion"
    })
$uiWeight = 0.0
foreach ($uiName in $script:CheckNames) { $uiWeight += (Get-TypicalSeconds $uiName) }
if ($uiWeight -gt 0) { $script:Ui.TotalWeight = $uiWeight }
$script:UiShell = $null

function Format-Span([double]$Seconds) {
    if ($Seconds -lt 60) { return ($Seconds.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) + ' s') }
    $whole = [long][Math]::Floor($Seconds)
    return ('{0} min {1:00} s' -f [long][Math]::Floor($whole / 60), ($whole % 60))
}

# Debug log: a text file next to the report, written line by line while the scan runs, so it
# is still there after a crash. It holds every step with its time, and every error, including
# the ones a check caught and carried on from (those never show on screen).
$script:LogPath = ''
function Write-Log([string]$Text) {
    if (-not $script:LogPath) { return }
    try {
        [IO.File]::AppendAllText($script:LogPath, ((Get-Date).ToString('HH:mm:ss.fff') + '  ' + (Hide-Secrets $Text) + "`r`n"), [Text.Encoding]::UTF8)
    }
    catch { }
}

# Writes a list of error records to the log, identical ones folded into one line with a count.
function Write-LogErrors($Records, [string]$Indent = '      ') {
    $groups = [ordered]@{}
    foreach ($r in @($Records)) {
        $kind = ''
        $line = 0
        $msg = ''
        if ($r -is [Management.Automation.ErrorRecord]) {
            if ($r.Exception) { $kind = $r.Exception.GetType().Name; $msg = [string]$r.Exception.Message }
            if ($r.InvocationInfo) { $line = $r.InvocationInfo.ScriptLineNumber }
        }
        elseif ($r -is [Exception]) { $kind = $r.GetType().Name; $msg = [string]$r.Message }
        else { $msg = [string]$r }
        $msg = ($msg -replace '\s+', ' ').Trim()
        if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) + '...' }
        $key = 'line {0} [{1}] {2}' -f $line, $kind, $msg
        if ($groups.Contains($key)) { $groups[$key] = [int]$groups[$key] + 1 } else { $groups[$key] = 1 }
    }
    $shown = 0
    foreach ($key in $groups.Keys) {
        if ($shown -ge 40) { Write-Log ($Indent + ('... and {0} more kinds of error' -f ($groups.Count - $shown))); break }
        Write-Log ($Indent + ('{0}x  {1}' -f $groups[$key], $key))
        $shown++
    }
}

# The window runs on its own thread and only reads the shared table above, so a slow
# step cannot freeze it. If it cannot be shown, the console lines still carry everything.
function Start-ProgressWindow {
    try {
        $rs = [runspacefactory]::CreateRunspace()
        $rs.ApartmentState = 'STA'
        $rs.ThreadOptions = 'ReuseThread'
        $rs.Open()
        $rs.SessionStateProxy.SetVariable('ui', $script:Ui)
        $shell = [powershell]::Create()
        $shell.Runspace = $rs
        [void]$shell.AddScript({
                Add-Type -AssemblyName System.Windows.Forms
                Add-Type -AssemblyName System.Drawing
                [System.Windows.Forms.Application]::EnableVisualStyles()
                $form = New-Object System.Windows.Forms.Form
                $form.Text = [string]$ui.Title + ' - scanning'
                $form.ClientSize = New-Object System.Drawing.Size 480, 150
                $form.FormBorderStyle = 'FixedDialog'
                $form.MaximizeBox = $false
                $form.StartPosition = 'CenterScreen'
                $form.Font = New-Object System.Drawing.Font 'Segoe UI', 9

                $lblStep = New-Object System.Windows.Forms.Label
                $lblStep.SetBounds(16, 14, 448, 20)
                $lblStep.Font = New-Object System.Drawing.Font 'Segoe UI', 9, ([System.Drawing.FontStyle]::Bold)
                $lblStep.AutoEllipsis = $true
                $bar = New-Object System.Windows.Forms.ProgressBar
                $bar.SetBounds(16, 42, 388, 22)
                $bar.Minimum = 0
                $bar.Maximum = 1000
                $bar.Style = 'Continuous'
                $lblPct = New-Object System.Windows.Forms.Label
                $lblPct.SetBounds(410, 40, 58, 26)
                $lblPct.Font = New-Object System.Drawing.Font 'Segoe UI', 12, ([System.Drawing.FontStyle]::Bold)
                $lblPct.TextAlign = 'MiddleRight'
                $lblPct.Text = '0%'
                $lblTime = New-Object System.Windows.Forms.Label
                $lblTime.SetBounds(16, 74, 448, 20)
                $lblNote = New-Object System.Windows.Forms.Label
                $lblNote.SetBounds(16, 104, 448, 36)
                $lblNote.ForeColor = [System.Drawing.SystemColors]::GrayText
                $lblNote.Text = 'The report opens by itself when the scan ends. Closing this window does not stop the scan.'
                $form.Controls.AddRange(@($lblStep, $bar, $lblPct, $lblTime, $lblNote))

                $clock = {
                    param([double]$s)
                    $w = [long][Math]::Floor($s)
                    '{0}:{1:00}' -f [long][Math]::Floor($w / 60), ($w % 60)
                }
                $timer = New-Object System.Windows.Forms.Timer
                $timer.Interval = 200
                $timer.Add_Tick({
                        try {
                            if ($ui.Close) { $timer.Stop(); $form.Close(); return }
                            $nowUtc = [DateTime]::UtcNow
                            $stepSec = ($nowUtc - [DateTime]$ui.StepStart).TotalSeconds
                            $allSec = ($nowUtc - [DateTime]$ui.Start).TotalSeconds
                            $typical = [Math]::Max([double]$ui.Typical, 0.5)
                            $inStep = $typical * [Math]::Min(0.95, $stepSec / $typical)
                            $doneW = [double]$ui.Done + $inStep
                            $totalW = [Math]::Max([double]$ui.TotalWeight, 1.0)
                            $frac = [Math]::Max(0.0, [Math]::Min(1.0, $doneW / $totalW))
                            $bar.Value = [int]($frac * 1000)
                            $pct = [int][Math]::Floor($frac * 100)
                            $lblPct.Text = "$pct%"
                            $form.Text = '{0} - scanning {1}%' -f $ui.Title, $pct
                            $lblStep.Text = 'Step {0} of {1}: {2}' -f $ui.Step, $ui.Total, $ui.Name
                            $left = ''
                            if ($doneW -ge 5) {
                                $speed = [Math]::Max(0.4, [Math]::Min(5.0, $allSec / $doneW))
                                $rest = ($totalW - $doneW) * $speed
                                if ($rest -lt 3) { $left = '     almost done' }
                                else { $left = '     roughly ' + (& $clock $rest) + ' left' }
                            }
                            $lblTime.Text = 'This step: {0}     Total: {1}{2}' -f (& $clock $stepSec), (& $clock $allSec), $left
                        }
                        catch { }
                    })
                $form.Add_Shown({ $timer.Start() })
                [System.Windows.Forms.Application]::Run($form)
                $timer.Dispose()
            })
        [void]$shell.BeginInvoke()
        $script:UiShell = $shell
        Write-Log 'Progress window: started.'
    }
    catch {
        $script:UiShell = $null
        Write-Log ('Progress window: could not be shown: ' + $_.Exception.Message)
    }
}

function Stop-ProgressWindow {
    if ($script:UiShell) {
        # Let the bar reach 100% for a moment before the window goes away.
        $script:Ui.Name = 'Writing the report'
        $script:Ui.Done = [double]$script:Ui.TotalWeight
        Start-Sleep -Milliseconds 600
    }
    $script:Ui.Close = $true
    if ($script:UiShell) {
        # The window closes itself on its next tick; give it a moment, then let go of the thread.
        Start-Sleep -Milliseconds 400
        try {
            Write-Log ('Progress window: state at the end: ' + $script:UiShell.InvocationStateInfo.State)
            if ($script:UiShell.InvocationStateInfo.Reason) { Write-Log ('Progress window: ' + $script:UiShell.InvocationStateInfo.Reason.Message) }
            # ReadAll does not wait; walking the list directly would block while the window is open.
            $uiErrors = @($script:UiShell.Streams.Error.ReadAll())
            if ($uiErrors.Count -gt 0) { Write-LogErrors $uiErrors }
        }
        catch { }
        try { $script:UiShell.Runspace.CloseAsync() } catch { }
        $script:UiShell = $null
    }
}

function Invoke-Check {
    param([string]$Name, [scriptblock]$Body, [switch]$NeedsAdmin)
    $script:StepNo++
    $ckTotal = [Math]::Max($script:CheckNames.Count, $script:StepNo)
    $ckLabel = '[{0,2}/{1}] {2}' -f $script:StepNo, $ckTotal, $Name
    $ckTypical = Get-TypicalSeconds $Name
    if ($NeedsAdmin -and -not $IsAdmin) {
        Write-Host ('{0,-58} skipped (needs administrator)' -f $ckLabel) -ForegroundColor DarkGray
        Add-Skip $Name 'Needs administrator rights.'
        $script:Timings.Add([pscustomobject]@{ Step = $script:StepNo; Check = $Name; Seconds = ''; Result = 'Skipped: needs administrator' })
        $script:Ui.TotalWeight = [Math]::Max(1.0, [double]$script:Ui.TotalWeight - $ckTypical)
        Write-Log ('STEP {0}/{1} {2}: skipped, needs administrator' -f $script:StepNo, $ckTotal, $Name)
        return
    }
    $ckFindings = $script:Findings.Count
    $ckSkips = $script:Skipped.Count
    $ckSections = $script:Sections.Count
    Write-Log ('STEP {0}/{1} {2}: start' -f $script:StepNo, $ckTotal, $Name)
    $global:Error.Clear()
    $script:Ui.Typical = $ckTypical
    $script:Ui.StepStart = [DateTime]::UtcNow
    $script:Ui.Name = $Name
    $script:Ui.Total = $ckTotal
    $script:Ui.Step = $script:StepNo
    try { $Host.UI.RawUI.WindowTitle = 'ss-rice - step {0} of {1} - {2}' -f $script:StepNo, $ckTotal, $Name } catch { }
    Write-Host ('{0,-58}' -f $ckLabel) -NoNewline
    $ckTimer = [Diagnostics.Stopwatch]::StartNew()
    $ckResult = 'Done'
    try { & $Body }
    catch {
        $ckResult = 'Failed: ' + $_.Exception.Message
        Add-Skip $Name $ckResult
        Write-Log ('   FAILED [{0}] {1}' -f $_.Exception.GetType().FullName, $_.Exception.Message)
        if ($_.InvocationInfo) { Write-Log ('   at line {0}: {1}' -f $_.InvocationInfo.ScriptLineNumber, ([string]$_.InvocationInfo.Line).Trim()) }
        if ($_.ScriptStackTrace) { Write-Log ('   stack: ' + ($_.ScriptStackTrace -replace '\r?\n', ' <- ')) }
    }
    $ckTimer.Stop()
    $ckSecs = $ckTimer.Elapsed.TotalSeconds
    # Errors the step caught by itself and carried on from. Most are ordinary (a file that is
    # locked, a drive that is not there), but this is where a quietly broken check shows up.
    $ckCaught = @($global:Error)
    if ($ckResult -ne 'Done' -and $ckCaught.Count -gt 0) { $ckCaught = @($ckCaught | Select-Object -Skip 1) }
    if ($ckCaught.Count -gt 0) {
        Write-Log ('   {0} error(s) were caught inside this step and it carried on:' -f $ckCaught.Count)
        [array]::Reverse($ckCaught)
        Write-LogErrors $ckCaught
    }
    $global:Error.Clear()
    Write-Log ('STEP {0}/{1} {2}: end, {3} s, {4} finding(s), {5} report section(s), {6} skip note(s), result: {7}' -f $script:StepNo, $ckTotal, $Name,
        $ckSecs.ToString('0.00', [Globalization.CultureInfo]::InvariantCulture), ($script:Findings.Count - $ckFindings),
        ($script:Sections.Count - $ckSections), ($script:Skipped.Count - $ckSkips), $ckResult)
    $ckColor = 'DarkGray'
    if ($ckSecs -ge 5) { $ckColor = 'Gray' }
    $ckTail = ''
    if ($ckResult -ne 'Done') { $ckColor = 'Yellow'; $ckTail = '   FAILED, see the report' }
    $ckPct = [int][Math]::Floor(100 * [Math]::Min(1.0, ([double]$script:Ui.Done + $ckTypical) / [Math]::Max([double]$script:Ui.TotalWeight, 1.0)))
    Write-Host (' {0,8}   {1,3}%   (total {2}){3}' -f (Format-Span $ckSecs), $ckPct, (Format-Span $script:ScanTimer.Elapsed.TotalSeconds), $ckTail) -ForegroundColor $ckColor
    $script:Timings.Add([pscustomobject]@{
            Step = $script:StepNo; Check = $Name
            Seconds = $ckSecs.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture); Result = $ckResult
        })
    $script:Ui.Done = [double]$script:Ui.Done + $ckTypical
}

function Get-SigInfo([string]$Path) {
    if ($script:SigCache.ContainsKey($Path)) { return $script:SigCache[$Path] }
    $r = [pscustomobject]@{ Status = 'Unknown'; Signer = '' }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $r.Status = [string]$s.Status
        if ($s.SignerCertificate) { $r.Signer = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
    }
    catch {
        $r.Status = 'Unreadable'
        # The signature command itself not working is a fault of this run, not of the file.
        if ($_.Exception -is [Management.Automation.CommandNotFoundException]) {
            $r.Status = 'Unknown'
            if (-not $script:SigBroken) { $script:SigBroken = [string]$_.Exception.Message }
        }
    }
    $script:SigCache[$Path] = $r
    return $r
}

function Get-EventsSafe([hashtable]$Filter, [int]$Max = 200) {
    try { return @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        throw
    }
}

function Convert-DevicePath([string]$Path) {
    foreach ($k in $script:DeviceMap.Keys) {
        if ($Path.StartsWith($k + '\', [StringComparison]::OrdinalIgnoreCase)) {
            return $script:DeviceMap[$k] + $Path.Substring($k.Length)
        }
    }
    return $Path
}

function Test-FileGone([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\') { return $false }
    try { return -not (Test-Path -LiteralPath $Path) } catch { return $false }
}

function ConvertFrom-Rot13([string]$Text) {
    $sb = New-Object System.Text.StringBuilder $Text.Length
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 65 -and $c -le 90) { $c = (($c - 65 + 13) % 26) + 65 }
        elseif ($c -ge 97 -and $c -le 122) { $c = (($c - 97 + 13) % 26) + 97 }
        [void]$sb.Append([char]$c)
    }
    return $sb.ToString()
}

# UserAssist writes well-known folders as an ID; this turns the ID back into the real path.
$script:KnownFolders = @{
    '{6D809377-6AF0-444B-8957-A3773F02200E}' = $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles })
    '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = ${env:ProgramFiles(x86)}
    '{905E63B6-C1BF-494E-B29C-65B732D3D21A}' = $env:ProgramFiles
    '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = (Join-Path $env:SystemRoot 'System32')
    '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}' = (Join-Path $env:SystemRoot 'SysWOW64')
    '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = $env:SystemRoot
    '{9E3995AB-1F9C-4F13-B827-48B24B6C7174}' = (Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned')
    '{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}' = [Environment]::GetFolderPath('CommonPrograms')
    '{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}' = [Environment]::GetFolderPath('Programs')
}
function Convert-KnownFolder([string]$Path) {
    $m = [regex]::Match($Path, '^(\{[0-9A-Fa-f-]{36}\})\\')
    if (-not $m.Success) { return $Path }
    $base = $script:KnownFolders[$m.Groups[1].Value]
    if (-not $base) { return $Path }
    return $base.TrimEnd('\') + $Path.Substring($m.Groups[1].Length)
}

# Who moved the system clock. After sleep, hibernation or a restart Windows itself (process 4) sets it
# forward from the hardware clock; the time service (svchost) corrects it now and then.
function Get-ClockSource([double]$DeltaSeconds, [string]$ProcessName, [string]$ProcessId) {
    if ($ProcessName -match '(?i)\\svchost\.exe$') { return 'service' }
    if ($ProcessId -eq '4' -and $DeltaSeconds -gt 0) { return 'wake' }
    return 'other'
}

# True for an autostart entry that carries the name of a company that always signs its programs.
function Test-FakeVendor([string]$Name, [string]$Target, [string]$Signature) {
    if ($Signature -ne 'NotSigned' -and $Signature -ne 'HashMismatch') { return $false }
    $leaf = $Name.Substring($Name.LastIndexOf('\') + 1)
    if ($leaf -match '(?i)^(GoogleUpdate|MicrosoftEdge|Microsoft Edge|OneDrive|NVIDIA|NvTm|WindowsDefender|Windows Defender|WindowsUpdate)') { return $true }
    return ($Target -match '(?i)\\(Google|Mozilla Firefox|NVIDIA Corporation|Microsoft\\(Edge|EdgeUpdate|OneDrive|Teams))\\')
}

# Module paths of a process. A 64-bit PowerShell cannot list the modules of a 32-bit
# process such as csgo.exe, so in that case the list is read through 32-bit PowerShell.
function Get-ModulePaths($Process) {
    $paths = @()
    $failure = ''
    try { $paths = @($Process.Modules | ForEach-Object { [string]$_.FileName }) }
    catch { $failure = $_.Exception.Message }
    if ($paths.Count -le 8 -and [Environment]::Is64BitProcess) {
        $ps32 = Join-Path $env:WINDIR 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
        if (Test-Path -LiteralPath $ps32) {
            $command = '(Get-Process -Id {0}).Modules | ForEach-Object {{ $_.FileName }}' -f $Process.Id
            $ErrorActionPreference = 'SilentlyContinue'
            $out = @(& $ps32 -NoProfile -NonInteractive -Command $command 2>$null)
            $ErrorActionPreference = 'Stop'
            $out = @($out | Where-Object { $_ -is [string] -and $_ -match '^[A-Za-z]:\\' })
            if ($out.Count -gt $paths.Count) { $paths = $out; $failure = '' }
        }
    }
    if ($paths.Count -le 8) {
        if (-not $failure) { $failure = 'only {0} modules were readable' -f $paths.Count }
        Add-Skip 'Game modules' ('Could not read the module list of {0}.exe: {1}' -f $Process.ProcessName, $failure)
    }
    return $paths
}

# Returns the text inside every  "Key" { ... }  block of a Valve VDF file.
function Get-VdfBlocks([string]$Text, [string]$Key) {
    $blocks = @()
    $re = New-Object regex ('"' + [regex]::Escape($Key) + '"\s*\{')
    foreach ($m in $re.Matches($Text)) {
        $start = $m.Index + $m.Length
        $i = $start
        $depth = 1
        while ($i -lt $Text.Length -and $depth -gt 0) {
            $c = $Text[$i]
            if ($c -eq '{') { $depth++ } elseif ($c -eq '}') { $depth-- }
            $i++
        }
        $blocks += $Text.Substring($start, $i - $start)
    }
    return $blocks
}

# Small native helper: overlay window enumeration and device path mapping.
try {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class SsNative
{
    public delegate bool EnumProc(IntPtr hwnd, IntPtr lparam);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }

    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr lparam);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")] static extern IntPtr GetWindowLongPtr64(IntPtr hwnd, int index);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] static extern int GetWindowLong32(IntPtr hwnd, int index);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr hwnd, StringBuilder text, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr hwnd, StringBuilder text, int max);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint QueryDosDeviceW(string device, StringBuilder target, int max);

    static long ExStyle(IntPtr hwnd)
    {
        if (IntPtr.Size == 8) { return GetWindowLongPtr64(hwnd, -20).ToInt64(); }
        return GetWindowLong32(hwnd, -20);
    }

    // Visible windows that are layered + click-through + always-on-top and at least 600x400.
    public static List<object[]> Overlays()
    {
        List<object[]> found = new List<object[]>();
        EnumWindows(delegate(IntPtr hwnd, IntPtr lparam)
        {
            if (!IsWindowVisible(hwnd)) { return true; }
            long ex = ExStyle(hwnd);
            bool layered = (ex & 0x80000) != 0;
            bool clickThrough = (ex & 0x20) != 0;
            bool topMost = (ex & 0x8) != 0;
            if (!(layered && clickThrough && topMost)) { return true; }
            RECT r;
            if (!GetWindowRect(hwnd, out r)) { return true; }
            int w = r.Right - r.Left;
            int h = r.Bottom - r.Top;
            if (w < 600 || h < 400) { return true; }
            uint pid;
            GetWindowThreadProcessId(hwnd, out pid);
            StringBuilder title = new StringBuilder(256);
            StringBuilder cls = new StringBuilder(256);
            GetWindowTextW(hwnd, title, title.Capacity);
            GetClassNameW(hwnd, cls, cls.Capacity);
            found.Add(new object[] { (int)pid, title.ToString(), cls.ToString(), w, h });
            return true;
        }, IntPtr.Zero);
        return found;
    }
}
'@
    $script:NativeOk = $true
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        $letter = $d.Name.TrimEnd('\')
        $sb = New-Object System.Text.StringBuilder 520
        if ([SsNative]::QueryDosDeviceW($letter, $sb, $sb.Capacity) -gt 0) {
            $script:DeviceMap[$sb.ToString()] = $letter
        }
    }
}
catch {
    Add-Skip 'Native helper' ('Could not compile; overlay check and device path mapping are off: ' + $_.Exception.Message)
}

# Second native helper: game memory scan, handle holders, USN journal reader.
$script:ScanOk = $false
try {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public class SsMemReport
{
    public string Error = "";
    public bool TimedOut;
    public bool ModulesKnown;
    public int ExecAllocations;
    public long ExecBytes;
    // { base, type, committedBytes, execBytes, protections, peInfo, strongHits, genericHits }
    public List<object[]> Allocations = new List<object[]>();
    // { base, committedBytes, mappedFile }
    public List<object[]> UnlistedImages = new List<object[]>();
}

public class SsHandleReport
{
    public string Error = "";
    public int OwnersNotInspected;
    // { ownerPid, accessMask }
    public List<object[]> Holders = new List<object[]>();
}

public class SsPrefetchReport
{
    public string Error = "";
    public int Version;
    public string ExeName = "";
    public int RunCount;
    // File times (UTC) of the last runs, newest first; up to 8.
    public List<long> RunTimes = new List<long>();
    // Every file the program opened in its first seconds, as "\VOLUME{..}\PATH" or "\DEVICE\..\PATH".
    public List<string> Files = new List<string>();
}

public class SsUsnReport
{
    public string Error = "";
    public string Mode = "";
    public long JournalId;
    public long Records;
    public bool Truncated;
    // Bytes of the journal that could not be read from disk and were stepped over.
    public long SkippedBytes;
    // Time of the oldest record still in the journal.
    public long FirstStamp;
    // { kind, fileTimeUtc, name, oldName, parentPath, isDir }
    public List<object[]> Items = new List<object[]>();
    // Items removed from a Recycle Bin: { fileTimeUtc, binFolderPath }
    public List<object[]> BinPurges = new List<object[]>();
}

public class SsStringReport
{
    public string Error = "";
    public bool TimedOut;
    public long BytesScanned;
    public List<string> Paths = new List<string>();
    // "name.exe|yyyy/MM/dd:HH:mm:ss" entries kept by the Diagnostic Policy Service
    public List<string> DpsEntries = new List<string>();
}

public static class SsScan
{
    const uint MEM_COMMIT = 0x1000;
    const uint MEM_PRIVATE = 0x20000;
    const uint MEM_MAPPED = 0x40000;
    const uint MEM_IMAGE = 0x1000000;
    static readonly IntPtr INVALID_HANDLE = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)]
    struct MBI
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FILE_ID_DESCRIPTOR
    {
        public uint Size;
        public uint Type;
        public long FileId;
        public long Pad;
    }

    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern int GetCurrentProcessId();
    [DllImport("kernel32.dll")] static extern int GetProcessId(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, IntPtr len);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, [Out] byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("psapi.dll", SetLastError = true)] static extern bool EnumProcessModulesEx(IntPtr h, [Out] IntPtr[] mods, int cb, out int needed, uint filter);
    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetMappedFileNameW(IntPtr h, IntPtr addr, StringBuilder name, int size);
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool DuplicateHandle(IntPtr srcProc, IntPtr src, IntPtr dstProc, out IntPtr dst, uint access, bool inherit, uint options);
    [DllImport("kernelbase.dll")] static extern bool CompareObjectHandles(IntPtr a, IntPtr b);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool DeviceIoControl(IntPtr h, uint code, IntPtr inBuf, int inSize, IntPtr outBuf, int outSize, out int returned, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenFileById(IntPtr volume, ref FILE_ID_DESCRIPTOR id, uint access, uint share, IntPtr sec, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetFinalPathNameByHandleW(IntPtr h, StringBuilder path, int len, uint flags);

    static IntPtr Ptr(long v)
    {
        if (IntPtr.Size == 8) { return new IntPtr(v); }
        return new IntPtr(unchecked((int)v));
    }

    static long Addr(IntPtr p)
    {
        if (IntPtr.Size == 8) { return p.ToInt64(); }
        return (long)(uint)p.ToInt32();
    }

    // ------------------------------------------------------------------
    // Memory scan: executable memory that belongs to no loaded module.
    // ------------------------------------------------------------------
    class Alloc
    {
        public long Base;
        public uint Type;
        public long Committed;
        public long ExecBytes;
        public string Prots = "";
        public List<long[]> Regions = new List<long[]>();
    }

    static bool IsExec(uint protect) { return (protect & 0xF0) != 0; }

    static string ProtName(uint protect)
    {
        switch (protect & 0xFF)
        {
            case 0x01: return "NA";
            case 0x02: return "R";
            case 0x04: return "RW";
            case 0x08: return "WC";
            case 0x10: return "X";
            case 0x20: return "RX";
            case 0x40: return "RWX";
            case 0x80: return "WCX";
        }
        return "?";
    }

    static string PeInfo(IntPtr h, long addr)
    {
        byte[] buf = new byte[0x1000];
        IntPtr got;
        if (!ReadProcessMemory(h, Ptr(addr), buf, new IntPtr(buf.Length), out got)) { return ""; }
        int n = (int)Addr(got);
        if (n < 0x200 || buf[0] != 0x4D || buf[1] != 0x5A) { return ""; }
        int lfanew = BitConverter.ToInt32(buf, 0x3C);
        if (lfanew <= 0 || lfanew > n - 0x100) { return "MZ header without a PE header"; }
        if (buf[lfanew] != 0x50 || buf[lfanew + 1] != 0x45 || buf[lfanew + 2] != 0 || buf[lfanew + 3] != 0) { return "MZ header without a PE header"; }
        ushort machine = BitConverter.ToUInt16(buf, lfanew + 4);
        ushort chars = BitConverter.ToUInt16(buf, lfanew + 22);
        uint sizeOfImage = BitConverter.ToUInt32(buf, lfanew + 24 + 56);
        string arch = machine == 0x14C ? "x86" : (machine == 0x8664 ? "x64" : "machine 0x" + machine.ToString("X"));
        string kind = (chars & 0x2000) != 0 ? "DLL" : "EXE";
        return "PE " + arch + " " + kind + ", image size " + (sizeOfImage / 1024) + " KB";
    }

    public static SsMemReport ScanMemory(int pid, string[] strongWords, string[] genericWords, int maxSeconds)
    {
        SsMemReport rep = new SsMemReport();
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero)
        {
            rep.Error = "OpenProcess failed (Win32 error " + Marshal.GetLastWin32Error() + ")";
            return rep;
        }
        try
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(maxSeconds);

            Dictionary<long, bool> moduleBases = new Dictionary<long, bool>();
            IntPtr[] mods = new IntPtr[4096];
            int needed;
            if (EnumProcessModulesEx(h, mods, mods.Length * IntPtr.Size, out needed, 3))
            {
                int n = Math.Min(needed / IntPtr.Size, mods.Length);
                for (int i = 0; i < n; i++) { moduleBases[Addr(mods[i])] = true; }
                rep.ModulesKnown = n > 0 && needed <= mods.Length * IntPtr.Size;
            }

            Dictionary<long, Alloc> allocs = new Dictionary<long, Alloc>();
            List<Alloc> order = new List<Alloc>();
            long addr = 0;
            IntPtr mbiSize = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            while (true)
            {
                if (IntPtr.Size == 4 && addr > 0xFFFFFFFFL) { break; }
                MBI m;
                if (VirtualQueryEx(h, Ptr(addr), out m, mbiSize) == IntPtr.Zero) { break; }
                long b = Addr(m.BaseAddress);
                long size = Addr(m.RegionSize);
                if (size <= 0) { break; }
                if (m.State == MEM_COMMIT)
                {
                    long ab = Addr(m.AllocationBase);
                    Alloc a;
                    if (!allocs.TryGetValue(ab, out a))
                    {
                        a = new Alloc();
                        a.Base = ab;
                        a.Type = m.Type;
                        allocs[ab] = a;
                        order.Add(a);
                    }
                    a.Committed += size;
                    if (IsExec(m.Protect)) { a.ExecBytes += size; }
                    string pn = ProtName(m.Protect);
                    if (("+" + a.Prots + "+").IndexOf("+" + pn + "+") < 0) { a.Prots = a.Prots.Length == 0 ? pn : a.Prots + "+" + pn; }
                    bool readable = (m.Protect & 0x101) == 0 && (m.Protect & 0xFF) != 0;
                    if (readable) { a.Regions.Add(new long[] { b, size }); }
                }
                long next = b + size;
                if (next <= addr) { break; }
                addr = next;
            }

            // Word patterns, lower-cased, as ASCII and UTF-16.
            List<string> words = new List<string>();
            foreach (string w in strongWords) { words.Add(w.ToLowerInvariant()); }
            foreach (string w in genericWords) { words.Add(w.ToLowerInvariant()); }
            List<byte[]> pats = new List<byte[]>();
            List<int>[] byFirst = new List<int>[256];
            for (int i = 0; i < words.Count; i++)
            {
                pats.Add(Encoding.ASCII.GetBytes(words[i]));
                pats.Add(Encoding.Unicode.GetBytes(words[i]));
            }
            for (int i = 0; i < pats.Count; i++)
            {
                if (pats[i].Length == 0) { continue; }
                byte f = pats[i][0];
                if (byFirst[f] == null) { byFirst[f] = new List<int>(); }
                byFirst[f].Add(i);
            }

            const int CHUNK = 1 << 20;
            const int OVER = 128;
            byte[] chunk = new byte[CHUNK];
            byte[] work = new byte[CHUNK + OVER];
            long globalBudget = 1024L * 1024 * 1024;

            foreach (Alloc a in order)
            {
                if (a.Type == MEM_IMAGE)
                {
                    if (rep.ModulesKnown && !moduleBases.ContainsKey(a.Base))
                    {
                        StringBuilder name = new StringBuilder(1024);
                        GetMappedFileNameW(h, Ptr(a.Base), name, name.Capacity);
                        rep.UnlistedImages.Add(new object[] { "0x" + a.Base.ToString("X"), a.Committed, name.ToString() });
                    }
                    continue;
                }
                if (a.ExecBytes == 0) { continue; }
                rep.ExecAllocations++;
                rep.ExecBytes += a.ExecBytes;

                string pe = "";
                bool[] found = new bool[words.Count];
                if (DateTime.UtcNow > deadline) { rep.TimedOut = true; }
                else
                {
                    int checkedRegions = 0;
                    foreach (long[] r in a.Regions)
                    {
                        if (checkedRegions++ >= 64) { break; }
                        pe = PeInfo(h, r[0]);
                        if (pe.Length > 0)
                        {
                            if (r[0] != a.Base) { pe += " at +0x" + (r[0] - a.Base).ToString("X"); }
                            break;
                        }
                    }

                    long allocBudget = 64L * 1024 * 1024;
                    foreach (long[] r in a.Regions)
                    {
                        long off = 0;
                        int carry = 0;
                        while (off < r[1] && allocBudget > 0 && globalBudget > 0)
                        {
                            if (DateTime.UtcNow > deadline) { rep.TimedOut = true; break; }
                            int want = (int)Math.Min((long)CHUNK, r[1] - off);
                            IntPtr got;
                            bool ok = ReadProcessMemory(h, Ptr(r[0] + off), chunk, new IntPtr(want), out got);
                            int n = ok ? (int)Addr(got) : 0;
                            off += want;
                            allocBudget -= want;
                            globalBudget -= want;
                            if (n <= 0) { carry = 0; continue; }
                            for (int i = 0; i < n; i++)
                            {
                                byte c = chunk[i];
                                if (c >= 0x41 && c <= 0x5A) { chunk[i] = (byte)(c | 0x20); }
                            }
                            Buffer.BlockCopy(chunk, 0, work, carry, n);
                            int total = carry + n;
                            for (int i = 0; i < total; i++)
                            {
                                List<int> lst = byFirst[work[i]];
                                if (lst == null) { continue; }
                                for (int k = 0; k < lst.Count; k++)
                                {
                                    int pi = lst[k];
                                    if (found[pi >> 1]) { continue; }
                                    byte[] p = pats[pi];
                                    if (i + p.Length > total) { continue; }
                                    int j = 1;
                                    while (j < p.Length && work[i + j] == p[j]) { j++; }
                                    if (j == p.Length) { found[pi >> 1] = true; }
                                }
                            }
                            carry = Math.Min(OVER, total);
                            Buffer.BlockCopy(work, total - carry, work, 0, carry);
                        }
                        if (rep.TimedOut) { break; }
                    }
                }

                StringBuilder strong = new StringBuilder();
                StringBuilder generic = new StringBuilder();
                for (int i = 0; i < words.Count; i++)
                {
                    if (!found[i]) { continue; }
                    StringBuilder target = i < strongWords.Length ? strong : generic;
                    if (target.Length > 0) { target.Append(", "); }
                    target.Append(words[i]);
                }
                string type = a.Type == MEM_PRIVATE ? "Private" : (a.Type == MEM_MAPPED ? "Mapped" : "0x" + a.Type.ToString("X"));
                rep.Allocations.Add(new object[] { "0x" + a.Base.ToString("X"), type, a.Committed, a.ExecBytes, a.Prots, pe, strong.ToString(), generic.ToString() });
            }
        }
        catch (Exception ex) { rep.Error = ex.GetType().Name + ": " + ex.Message; }
        finally { CloseHandle(h); }
        return rep;
    }

    // ------------------------------------------------------------------
    // Program paths left in the memory of a system process (explorer, DPS, PcaSvc ...).
    // ------------------------------------------------------------------
    static bool IsAsciiLetter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

    static bool BadPathChar(char c)
    {
        return c == '"' || c == '<' || c == '>' || c == '|' || c == '*' || c == '?' || c == ',' || c == ';' || c == '=';
    }

    static bool HasProgramExt(char[] run, int len)
    {
        for (int i = 0; i + 3 < len; i++)
        {
            if (run[i] != '.') { continue; }
            char a = (char)(run[i + 1] | 0x20);
            char b = (char)(run[i + 2] | 0x20);
            char c = (char)(run[i + 3] | 0x20);
            if ((a == 'e' && b == 'x' && c == 'e') || (a == 'd' && b == 'l' && c == 'l')) { return true; }
        }
        return false;
    }

    static void ProcessRun(char[] run, int len, Dictionary<string, bool> paths, Dictionary<string, bool> dps)
    {
        if (len < 8 || !HasProgramExt(run, len)) { return; }
        // Diagnostic Policy Service entry:  !!name.exe!yyyy/MM/dd:HH:mm:ss!
        if (run[0] == '!' && run[1] == '!')
        {
            int end = -1;
            for (int i = 2; i < len && i < 262; i++) { if (run[i] == '!') { end = i; break; } }
            if (end > 6 && end + 20 < len && run[end + 5] == '/' && run[end + 8] == '/' && run[end + 11] == ':' && run[end + 20] == '!')
            {
                string name = new string(run, 2, end - 2);
                if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && dps.Count < 20000)
                {
                    dps[name + "|" + new string(run, end + 1, 19)] = true;
                }
            }
        }
        for (int p = 0; p + 3 < len; p++)
        {
            if (run[p] != '.') { continue; }
            char a = (char)(run[p + 1] | 0x20);
            char b = (char)(run[p + 2] | 0x20);
            char c = (char)(run[p + 3] | 0x20);
            if (!((a == 'e' && b == 'x' && c == 'e') || (a == 'd' && b == 'l' && c == 'l'))) { continue; }
            if (p + 4 < len && (IsAsciiLetter(run[p + 4]) || (run[p + 4] >= '0' && run[p + 4] <= '9'))) { continue; }
            int start = -1;
            for (int q = p - 1; q >= 1 && q >= p - 260; q--)
            {
                char ch = run[q];
                if (BadPathChar(ch)) { break; }
                if (ch == ':' && IsAsciiLetter(run[q - 1]) && q + 1 < len && (run[q + 1] == '\\' || run[q + 1] == '/')
                    && (q - 1 == 0 || !IsAsciiLetter(run[q - 2])))
                {
                    start = q - 1;
                    break;
                }
            }
            if (start < 0)
            {
                // \Device\HarddiskVolumeN\... form (a volume without a drive letter)
                string whole = new string(run, 0, p + 4);
                int d = whole.LastIndexOf("\\Device\\HarddiskVolume", StringComparison.OrdinalIgnoreCase);
                if (d >= 0 && whole.Length - d <= 300 && whole.IndexOfAny(new char[] { '"', '<', '>', '|', '*', '?', ',' }, d) < 0)
                {
                    if (paths.Count < 200000) { paths[whole.Substring(d)] = true; }
                }
                continue;
            }
            if (p + 4 - start < 8) { continue; }
            string path = new string(run, start, p + 4 - start).Replace('/', '\\');
            if (paths.Count < 200000) { paths[path] = true; }
        }
    }

    public static SsStringReport ExtractPaths(int pid, int maxSeconds)
    {
        SsStringReport rep = new SsStringReport();
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero)
        {
            rep.Error = "OpenProcess failed (Win32 error " + Marshal.GetLastWin32Error() + ")";
            return rep;
        }
        try
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(maxSeconds);
            Dictionary<string, bool> paths = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, bool> dps = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            const int CHUNK = 1 << 20;
            byte[] chunk = new byte[CHUNK];
            char[] wide = new char[1024];
            char[] narrow = new char[1024];
            long budget = 3L * 1024 * 1024 * 1024;
            long addr = 0;
            IntPtr mbiSize = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            while (budget > 0)
            {
                if (IntPtr.Size == 4 && addr > 0xFFFFFFFFL) { break; }
                MBI m;
                if (VirtualQueryEx(h, Ptr(addr), out m, mbiSize) == IntPtr.Zero) { break; }
                long b = Addr(m.BaseAddress);
                long size = Addr(m.RegionSize);
                if (size <= 0) { break; }
                bool readable = m.State == MEM_COMMIT && m.Type == MEM_PRIVATE && (m.Protect & 0x101) == 0 && (m.Protect & 0xFF) != 0;
                if (readable)
                {
                    int wlen = 0;
                    int nlen = 0;
                    for (long off = 0; off < size && budget > 0; off += CHUNK)
                    {
                        if (DateTime.UtcNow > deadline) { rep.TimedOut = true; break; }
                        int want = (int)Math.Min((long)CHUNK, size - off);
                        IntPtr got;
                        bool ok = ReadProcessMemory(h, Ptr(b + off), chunk, new IntPtr(want), out got);
                        int n = ok ? (int)Addr(got) : 0;
                        budget -= want;
                        if (n <= 0) { wlen = 0; nlen = 0; continue; }
                        rep.BytesScanned += n;
                        // UTF-16 runs (even offsets; runs carry over chunk borders)
                        for (int i = 0; i + 1 < n; i += 2)
                        {
                            int unit = chunk[i] | (chunk[i + 1] << 8);
                            bool printable = (unit >= 0x20 && unit <= 0x7E) || (unit >= 0xA0 && unit <= 0x24F) || (unit >= 0x400 && unit <= 0x4FF);
                            if (printable) { if (wlen < wide.Length) { wide[wlen++] = (char)unit; } }
                            else { if (wlen >= 8) { ProcessRun(wide, wlen, paths, dps); } wlen = 0; }
                        }
                        // ASCII runs
                        for (int i = 0; i < n; i++)
                        {
                            byte c = chunk[i];
                            if (c >= 0x20 && c <= 0x7E) { if (nlen < narrow.Length) { narrow[nlen++] = (char)c; } }
                            else { if (nlen >= 8) { ProcessRun(narrow, nlen, paths, dps); } nlen = 0; }
                        }
                    }
                    if (wlen >= 8) { ProcessRun(wide, wlen, paths, dps); }
                    if (nlen >= 8) { ProcessRun(narrow, nlen, paths, dps); }
                }
                if (rep.TimedOut) { break; }
                long next = b + size;
                if (next <= addr) { break; }
                addr = next;
            }
            foreach (string k in paths.Keys) { rep.Paths.Add(k); }
            foreach (string k in dps.Keys) { rep.DpsEntries.Add(k); }
        }
        catch (Exception ex) { rep.Error = ex.GetType().Name + ": " + ex.Message; }
        finally { CloseHandle(h); }
        return rep;
    }

    // ------------------------------------------------------------------
    // Which processes hold an open handle to the target process.
    // ------------------------------------------------------------------
    static bool SameProcess(IntPtr handle, IntPtr target, int targetPid)
    {
        try { return CompareObjectHandles(handle, target); }
        catch (EntryPointNotFoundException) { return GetProcessId(handle) == targetPid; }
    }

    public static SsHandleReport HandleHolders(int targetPid)
    {
        SsHandleReport rep = new SsHandleReport();
        int myPid = GetCurrentProcessId();
        IntPtr hTarget = OpenProcess(0x1000, false, targetPid);
        if (hTarget == IntPtr.Zero)
        {
            rep.Error = "OpenProcess failed (Win32 error " + Marshal.GetLastWin32Error() + ")";
            return rep;
        }
        IntPtr buf = IntPtr.Zero;
        Dictionary<long, IntPtr> owners = new Dictionary<long, IntPtr>();
        try
        {
            int len = 1 << 22;
            int status;
            while (true)
            {
                buf = Marshal.AllocHGlobal(len);
                int ret;
                status = NtQuerySystemInformation(64, buf, len, out ret);
                if (status != unchecked((int)0xC0000004)) { break; }
                Marshal.FreeHGlobal(buf);
                buf = IntPtr.Zero;
                if (len >= (1 << 29)) { rep.Error = "Handle table is too large to read."; return rep; }
                len = Math.Max(len * 2, ret + (1 << 20));
            }
            if (status != 0) { rep.Error = "NtQuerySystemInformation failed (0x" + status.ToString("X8") + ")"; return rep; }

            int ps = IntPtr.Size;
            int entry = ps == 8 ? 40 : 28;
            int first = 2 * ps;
            long count = Addr(Marshal.ReadIntPtr(buf, 0));
            if (count < 0 || first + count * entry > len) { rep.Error = "Unexpected handle table size."; return rep; }

            long targetHandleValue = Addr(hTarget);
            int typeIndex = -1;
            for (long i = 0; i < count; i++)
            {
                int off = first + (int)i * entry;
                if (Addr(Marshal.ReadIntPtr(buf, off + ps)) != myPid) { continue; }
                if (Addr(Marshal.ReadIntPtr(buf, off + 2 * ps)) != targetHandleValue) { continue; }
                typeIndex = (ushort)Marshal.ReadInt16(buf, off + 3 * ps + 6);
                break;
            }
            if (typeIndex < 0) { rep.Error = "Could not determine the process object type index."; return rep; }

            Dictionary<long, uint> access = new Dictionary<long, uint>();
            Dictionary<long, bool> failed = new Dictionary<long, bool>();
            for (long i = 0; i < count; i++)
            {
                int off = first + (int)i * entry;
                if ((ushort)Marshal.ReadInt16(buf, off + 3 * ps + 6) != typeIndex) { continue; }
                long owner = Addr(Marshal.ReadIntPtr(buf, off + ps));
                if (owner == myPid || owner == targetPid) { continue; }
                IntPtr ho;
                if (!owners.TryGetValue(owner, out ho))
                {
                    ho = OpenProcess(0x40, false, (int)owner);
                    owners[owner] = ho;
                    if (ho == IntPtr.Zero) { failed[owner] = true; }
                }
                if (ho == IntPtr.Zero) { continue; }
                long hv = Addr(Marshal.ReadIntPtr(buf, off + 2 * ps));
                IntPtr dup;
                if (!DuplicateHandle(ho, Ptr(hv), GetCurrentProcess(), out dup, 0, false, 2)) { continue; }
                bool same = SameProcess(dup, hTarget, targetPid);
                CloseHandle(dup);
                if (!same) { continue; }
                uint granted = (uint)Marshal.ReadInt32(buf, off + 3 * ps);
                uint prev;
                access.TryGetValue(owner, out prev);
                access[owner] = prev | granted;
            }
            rep.OwnersNotInspected = failed.Count;
            foreach (KeyValuePair<long, uint> kv in access) { rep.Holders.Add(new object[] { (int)kv.Key, (long)kv.Value }); }
        }
        catch (Exception ex) { rep.Error = ex.GetType().Name + ": " + ex.Message; }
        finally
        {
            foreach (KeyValuePair<long, IntPtr> kv in owners) { if (kv.Value != IntPtr.Zero) { CloseHandle(kv.Value); } }
            if (buf != IntPtr.Zero) { Marshal.FreeHGlobal(buf); }
            CloseHandle(hTarget);
        }
        return rep;
    }

    // ------------------------------------------------------------------
    // USN change journal: deleted and renamed files.
    // ------------------------------------------------------------------
    static bool ContainsAny(string text, string[] words)
    {
        if (string.IsNullOrEmpty(text)) { return false; }
        foreach (string w in words)
        {
            if (text.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0) { return true; }
        }
        return false;
    }

    static string ExtOf(string name)
    {
        int i = name.LastIndexOf('.');
        if (i < 0) { return ""; }
        return name.Substring(i).ToLowerInvariant();
    }

    // Characters that make a file name look empty or different from what it is.
    static bool HasInvisible(string name)
    {
        foreach (char c in name)
        {
            if (c < 0x20 || c == 0x00A0 || c == 0x115F || c == 0x1160 || (c >= 0x2000 && c <= 0x200F) || (c >= 0x2028 && c <= 0x202F)
                || (c >= 0x205F && c <= 0x2064) || c == 0x2800 || c == 0x3000 || c == 0x3164 || c == 0xFEFF || c == 0xFFA0) { return true; }
        }
        return false;
    }

    static bool InList(string value, string[] list)
    {
        foreach (string s in list) { if (s == value) { return true; } }
        return false;
    }

    // drive: "C:"   exts: lower-case extensions with the dot, e.g. ".exe"
    [DllImport("ntdll.dll")]
    static extern uint RtlGetCompressionWorkSpaceSize(ushort format, out uint bufferSize, out uint fragmentSize);
    [DllImport("ntdll.dll")]
    static extern uint RtlDecompressBufferEx(ushort format, byte[] output, int outputSize, byte[] input, int inputSize, out int finalSize, byte[] workspace);

    // Reads one Prefetch file: which program it is, when it last ran, and every file it opened while starting.
    public static SsPrefetchReport ReadPrefetch(string path)
    {
        SsPrefetchReport rep = new SsPrefetchReport();
        try
        {
            byte[] raw = System.IO.File.ReadAllBytes(path);
            byte[] data = raw;
            // Windows 10 and 11 store the file compressed: "MAM", a format byte, the unpacked size, then the data.
            if (raw.Length > 12 && raw[0] == 0x4D && raw[1] == 0x41 && raw[2] == 0x4D)
            {
                int size = BitConverter.ToInt32(raw, 4);
                int skip = (raw[3] & 0x80) != 0 ? 12 : 8;
                if (size <= 0 || size > (64 << 20)) { rep.Error = "Unexpected unpacked size"; return rep; }
                ushort format = (ushort)(raw[3] & 0x0F);
                uint work, fragment;
                uint status = RtlGetCompressionWorkSpaceSize(format, out work, out fragment);
                if (status != 0) { rep.Error = "Workspace query failed (0x" + status.ToString("X8") + ")"; return rep; }
                byte[] packed = new byte[raw.Length - skip];
                Buffer.BlockCopy(raw, skip, packed, 0, packed.Length);
                data = new byte[size];
                int final;
                status = RtlDecompressBufferEx(format, data, size, packed, packed.Length, out final, new byte[work]);
                if (status != 0) { rep.Error = "Unpack failed (0x" + status.ToString("X8") + ")"; return rep; }
            }
            if (data.Length < 224 || data[4] != 0x53 || data[5] != 0x43 || data[6] != 0x43 || data[7] != 0x41)
            {
                rep.Error = "Not a Prefetch file";
                return rep;
            }
            rep.Version = BitConverter.ToInt32(data, 0);
            string exe = Encoding.Unicode.GetString(data, 16, 60);
            int nul = exe.IndexOf('\0');
            rep.ExeName = nul >= 0 ? exe.Substring(0, nul) : exe;

            int metricsOffset = BitConverter.ToInt32(data, 84);
            int namesOffset = BitConverter.ToInt32(data, 100);
            int namesSize = BitConverter.ToInt32(data, 104);
            int timesOffset = 128;
            int timesCount = 8;
            int countOffset = 208;
            if (rep.Version == 17) { timesOffset = 120; timesCount = 1; countOffset = 144; }
            else if (rep.Version == 23) { timesCount = 1; countOffset = 152; }
            else if (rep.Version >= 30 && metricsOffset != 304) { countOffset = 200; }
            for (int i = 0; i < timesCount; i++)
            {
                long stamp = BitConverter.ToInt64(data, timesOffset + i * 8);
                if (stamp > 0) { rep.RunTimes.Add(stamp); }
            }
            rep.RunCount = BitConverter.ToInt32(data, countOffset);

            if (namesOffset > 0 && namesSize > 0 && namesOffset + namesSize <= data.Length)
            {
                int start = namesOffset;
                int end = namesOffset + namesSize;
                for (int p = namesOffset; p + 1 < end; p += 2)
                {
                    if (data[p] == 0 && data[p + 1] == 0)
                    {
                        if (p > start) { rep.Files.Add(Encoding.Unicode.GetString(data, start, p - start)); }
                        start = p + 2;
                    }
                }
            }
        }
        catch (Exception ex) { rep.Error = ex.GetType().Name + ": " + ex.Message; }
        return rep;
    }

    // Full path of a folder given its file reference number, or "" when it no longer exists.
    static string ParentPath(IntPtr volume, long parent, Dictionary<long, string> cache)
    {
        string path;
        if (cache.TryGetValue(parent, out path)) { return path; }
        path = "";
        if (cache.Count < 5000)
        {
            FILE_ID_DESCRIPTOR id = new FILE_ID_DESCRIPTOR();
            id.Size = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR));
            id.Type = 0;
            id.FileId = parent;
            IntPtr hd = OpenFileById(volume, ref id, 0x80, 7, IntPtr.Zero, 0x02000000);
            if (hd != INVALID_HANDLE)
            {
                StringBuilder sb = new StringBuilder(1024);
                uint n = GetFinalPathNameByHandleW(hd, sb, sb.Capacity, 0);
                if (n > 0 && n < sb.Capacity)
                {
                    path = sb.ToString();
                    if (path.StartsWith("\\\\?\\")) { path = path.Substring(4); }
                }
                CloseHandle(hd);
            }
        }
        cache[parent] = path;
        return path;
    }

    public static SsUsnReport ReadUsn(string drive, long sinceFileTimeUtc, string[] exts, string[] programExts, string[] strongWords, int maxSeconds)
    {
        SsUsnReport rep = new SsUsnReport();
        uint readCode = 0x900BB;
        rep.Mode = "volume";
        IntPtr h = CreateFileW("\\\\.\\" + drive, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == INVALID_HANDLE)
        {
            int volumeError = Marshal.GetLastWin32Error();
            // Without administrator rights: any handle on the volume plus the unprivileged read code.
            h = CreateFileW(drive + "\\", 0x80000000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
            if (h == INVALID_HANDLE)
            {
                rep.Error = "Could not open " + drive + " (Win32 error " + volumeError + ", then " + Marshal.GetLastWin32Error() + ")";
                return rep;
            }
            readCode = 0x903AB;
            rep.Mode = "unprivileged";
        }
        IntPtr outBuf = IntPtr.Zero;
        IntPtr inBuf = IntPtr.Zero;
        try
        {
            const int OUT = 1 << 20;
            outBuf = Marshal.AllocHGlobal(OUT);
            inBuf = Marshal.AllocHGlobal(40);
            int returned;
            if (!DeviceIoControl(h, 0x900F4, IntPtr.Zero, 0, outBuf, 80, out returned, IntPtr.Zero))
            {
                rep.Error = "Query journal failed (Win32 error " + Marshal.GetLastWin32Error() + ")";
                return rep;
            }
            rep.JournalId = Marshal.ReadInt64(outBuf, 0);
            long firstUsn = Marshal.ReadInt64(outBuf, 8);
            long nextUsn = Marshal.ReadInt64(outBuf, 16);

            DateTime deadline = DateTime.UtcNow.AddSeconds(maxSeconds);
            Dictionary<long, string> oldNames = new Dictionary<long, string>();
            Dictionary<long, bool> replaced = new Dictionary<long, bool>();
            List<long> parents = new List<long>();
            List<long> binStamps = new List<long>();
            List<long> binParents = new List<long>();
            long start = firstUsn;
            int size = OUT;
            while (start < nextUsn)
            {
                if (DateTime.UtcNow > deadline) { rep.Truncated = true; break; }
                Marshal.WriteInt64(inBuf, 0, start);
                Marshal.WriteInt32(inBuf, 8, 0x3207);
                Marshal.WriteInt32(inBuf, 12, 0);
                Marshal.WriteInt64(inBuf, 16, 0);
                Marshal.WriteInt64(inBuf, 24, 0);
                Marshal.WriteInt64(inBuf, 32, rep.JournalId);
                if (!DeviceIoControl(h, readCode, inBuf, 40, outBuf, size, out returned, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 38) { break; }
                    // A damaged spot on disk fails every read that crosses it. Shrink the read to get
                    // as close as possible, then step over the damaged page and carry on.
                    if (err == 23 || err == 1117 || err == 483 || err == 1392)
                    {
                        if (size > 4096) { size = Math.Max(4096, size / 16); continue; }
                        long nextPage = (start + 4096) & ~4095L;
                        rep.SkippedBytes += nextPage - start;
                        if (rep.SkippedBytes > (64L << 20))
                        {
                            rep.Error = "Too much of the journal is unreadable (Win32 error " + err + ", mode " + rep.Mode + ")";
                            break;
                        }
                        start = nextPage;
                        continue;
                    }
                    rep.Error = "Read journal failed (Win32 error " + err + ", mode " + rep.Mode + ")";
                    break;
                }
                if (size < OUT) { size = Math.Min(OUT, size * 2); }
                if (returned <= 8) { break; }
                long following = Marshal.ReadInt64(outBuf, 0);
                int off = 8;
                while (off + 60 <= returned)
                {
                    int recLen = Marshal.ReadInt32(outBuf, off);
                    if (recLen < 60 || off + recLen > returned) { break; }
                    short major = Marshal.ReadInt16(outBuf, off + 4);
                    if (major == 2)
                    {
                        rep.Records++;
                        long frn = Marshal.ReadInt64(outBuf, off + 8);
                        long parent = Marshal.ReadInt64(outBuf, off + 16);
                        long stamp = Marshal.ReadInt64(outBuf, off + 32);
                        if (rep.FirstStamp == 0) { rep.FirstStamp = stamp; }
                        uint reason = (uint)Marshal.ReadInt32(outBuf, off + 40);
                        uint attrs = (uint)Marshal.ReadInt32(outBuf, off + 52);
                        int nameLen = (ushort)Marshal.ReadInt16(outBuf, off + 56);
                        int nameOff = (ushort)Marshal.ReadInt16(outBuf, off + 58);
                        string name = "";
                        if (nameOff + nameLen <= recLen) { name = Marshal.PtrToStringUni(IntPtr.Add(outBuf, off + nameOff), nameLen / 2); }
                        bool isDir = (attrs & 0x10) != 0;
                        bool closed = (reason & 0x80000000) != 0;
                        bool inWindow = stamp >= sinceFileTimeUtc;
                        string kind = null;
                        string oldName = "";
                        if ((reason & 0x1000) != 0) { oldNames[frn] = name; }
                        // "$I..." files are the index entries of the Recycle Bin; one is deleted for each item that leaves it.
                        if ((reason & 0x200) != 0 && closed && !isDir && name.Length >= 8 && name[0] == '$' && name[1] == 'I' && binStamps.Count < 200000)
                        {
                            binStamps.Add(stamp);
                            binParents.Add(parent);
                        }
                        if ((reason & 0x200) != 0 && closed)
                        {
                            bool wanted = isDir || InList(ExtOf(name), exts) || HasInvisible(name);
                            if (ContainsAny(name, strongWords) || (inWindow && wanted)) { kind = isDir ? "folder deleted" : "file deleted"; }
                        }
                        else if ((reason & 0x2000) != 0 && closed)
                        {
                            string previous;
                            if (oldNames.TryGetValue(frn, out previous))
                            {
                                oldNames.Remove(frn);
                                bool hidExtension = !isDir && ((InList(ExtOf(previous), programExts) && !InList(ExtOf(name), programExts)) || HasInvisible(name));
                                bool strong = ContainsAny(previous, strongWords) || ContainsAny(name, strongWords);
                                if (previous != name && (strong || (inWindow && hidExtension))) { kind = "renamed"; oldName = previous; }
                            }
                        }
                        // Existing program file whose content was overwritten in place (not a new download).
                        if (kind == null && closed && inWindow && !isDir && (reason & 0x7) != 0 && (reason & 0x3300) == 0
                            && InList(ExtOf(name), programExts) && !replaced.ContainsKey(frn))
                        {
                            replaced[frn] = true;
                            kind = "content replaced";
                        }
                        if (kind != null)
                        {
                            if (rep.Items.Count >= 20000) { rep.Truncated = true; }
                            else
                            {
                                rep.Items.Add(new object[] { kind, stamp, name, oldName, "", isDir });
                                parents.Add(parent);
                            }
                        }
                    }
                    off += recLen;
                }
                if (following <= start) { break; }
                start = following;
            }

            // Resolve parent folders that still exist. Recycle Bin folders go first so they always fit in the cache.
            Dictionary<long, string> cache = new Dictionary<long, string>();
            for (int i = 0; i < binStamps.Count; i++)
            {
                string binPath = ParentPath(h, binParents[i], cache);
                if (binPath.IndexOf("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    rep.BinPurges.Add(new object[] { binStamps[i], binPath });
                }
            }
            for (int i = 0; i < rep.Items.Count; i++)
            {
                rep.Items[i][4] = ParentPath(h, parents[i], cache);
            }
        }
        catch (Exception ex) { rep.Error = ex.GetType().Name + ": " + ex.Message; }
        finally
        {
            if (outBuf != IntPtr.Zero) { Marshal.FreeHGlobal(outBuf); }
            if (inBuf != IntPtr.Zero) { Marshal.FreeHGlobal(inBuf); }
            CloseHandle(h);
        }
        return rep;
    }
}
'@
    $script:ScanOk = $true
    # With administrator rights, also allow opening processes of other users and services.
    if ($IsAdmin) { try { [System.Diagnostics.Process]::EnterDebugMode() } catch { } }
}
catch {
    Add-Skip 'Scan helper' ('Could not compile; the memory, handle and USN journal checks are off: ' + $_.Exception.Message)
}

# Folders that normal users cannot write to. A program outside them could have been dropped by anyone.
$script:SystemAreas = @($env:WINDIR, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { $_.TrimEnd('\') }

function Test-SystemArea([string]$Path) {
    foreach ($area in $script:SystemAreas) {
        if ($Path.StartsWith($area + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Volume serial number -> drive letter, for the "\VOLUME{created-serial}\..." paths stored in Prefetch files.
$script:VolumeMap = @{}
foreach ($disk in @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue)) {
    if ($disk.VolumeSerialNumber) { $script:VolumeMap[$disk.VolumeSerialNumber.ToLower()] = $disk.DeviceID }
}

function Convert-PrefetchPath([string]$Path) {
    $m = [regex]::Match($Path, '^\\VOLUME\{[0-9a-fA-F]+-([0-9a-fA-F]{8})\}(\\.*)$')
    if (-not $m.Success) { return (Convert-DevicePath $Path) }
    $serial = $m.Groups[1].Value.ToLower()
    if ($script:VolumeMap.ContainsKey($serial)) { return $script:VolumeMap[$serial] + $m.Groups[2].Value }
    return '(volume {0}, not connected){1}' -f $serial, $m.Groups[2].Value
}

# Emits one Medium finding per item, or a single one per folder when more than three items share it,
# so that a build or an uninstall does not fill the list. Items carry Title, Folder, Name, Detail, When.
function Add-GroupedFindings([string]$Check, $Items, [int]$Cap) {
    $groups = @{}
    $order = @()
    foreach ($item in $Items) {
        $key = ($item.Title + '|' + $item.Folder).ToLower()
        if (-not $groups.ContainsKey($key)) { $groups[$key] = New-Object System.Collections.ArrayList; $order += $key }
        [void]$groups[$key].Add($item)
    }
    $count = 0
    foreach ($key in $order) {
        $members = $groups[$key]
        $first = $members[0]
        if ($members.Count -le 3) {
            foreach ($item in $members) {
                if ($count -lt $Cap) { Add-Finding Medium $Check $item.Title $item.Detail $item.When }
                $count++
            }
            continue
        }
        $names = @()
        foreach ($item in $members) { if ($names -notcontains $item.Name) { $names += $item.Name } }
        $latest = ($members | Sort-Object When | Select-Object -Last 1).When
        $sample = ($names | Select-Object -First 4) -join ', '
        $more = $(if ($names.Count -gt 4) { ' and {0} more' -f ($names.Count - 4) } else { '' })
        if ($count -lt $Cap) {
            Add-Finding Medium $Check ('{0}: {1} in one folder' -f $first.Title, $members.Count) ('{0}: {1}{2}. A compiler output folder looks like this too. All of them are in the report section.' -f $first.Folder, $sample, $more) $latest
        }
        $count++
    }
    return $count
}

# Programs known to have run in the scan window. The execution checks fill this, the content scan reads it.
$script:RanPrograms = @{}
function Add-RanProgram([string]$Path, $When, [string]$Source) {
    if ($Path -notmatch '^[A-Za-z]:\\') { return }
    $key = $Path.ToLower()
    if ($script:RanPrograms.ContainsKey($key) -and $script:RanPrograms[$key].When -ge $When) { return }
    $script:RanPrograms[$key] = [pscustomobject]@{ Path = $Path; When = $When; Source = $Source }
}

# Reads a file that another program may still have open for writing. Max = 0 reads all of it.
function Read-SharedBytes([string]$Path, [long]$Max = 0) {
    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
    try {
        [long]$len = $fs.Length
        if ($Max -gt 0 -and $len -gt $Max) { $len = $Max }
        $buf = New-Object byte[] $len
        $done = 0
        while ($done -lt $len) {
            $n = $fs.Read($buf, $done, [int]($len - $done))
            if ($n -le 0) { break }
            $done += $n
        }
        return , $buf
    }
    finally { $fs.Dispose() }
}

# The program a command line starts: the quoted part, or everything up to the first program extension.
function Get-CommandTarget([string]$Command) {
    $c = [Environment]::ExpandEnvironmentVariables(([string]$Command).Trim())
    $m = [regex]::Match($c, '^"([^"]+)"')
    if ($m.Success) { return $m.Groups[1].Value }
    $m = [regex]::Match($c, '(?i)^(.+?\.(exe|com|bat|cmd|vbs|vbe|js|jse|wsf|ps1|scr|lnk|hta))(\s|$)')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($c -split '\s+')[0]
}

# Build time and known protectors, read from the header of a program file.
function Get-PeInfo([byte[]]$Bytes) {
    $r = [pscustomobject]@{ Compiled = $null; Packer = '' }
    if ($Bytes.Length -lt 512 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) { return $r }
    $pe = [BitConverter]::ToInt32($Bytes, 0x3C)
    if ($pe -lt 0 -or $pe + 24 -gt $Bytes.Length) { return $r }
    if ($Bytes[$pe] -ne 0x50 -or $Bytes[$pe + 1] -ne 0x45) { return $r }
    $stamp = [BitConverter]::ToUInt32($Bytes, $pe + 8)
    $built = (New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)).AddSeconds($stamp).ToLocalTime()
    # Reproducible builds store a hash here, which decodes to a date far off; only plausible dates are kept.
    if ($built.Year -ge 2005 -and $built -le (Get-Date).AddDays(1)) { $r.Compiled = $built }
    $count = [BitConverter]::ToUInt16($Bytes, $pe + 6)
    $table = $pe + 24 + [BitConverter]::ToUInt16($Bytes, $pe + 20)
    $packers = @{ '.vmp' = 'VMProtect'; '.themida' = 'Themida'; '.winlice' = 'WinLicense'; '.enigma' = 'Enigma'; 'upx' = 'UPX'; '.mpress' = 'MPRESS'; '.aspack' = 'ASPack'; '.petite' = 'Petite' }
    for ($i = 0; $i -lt $count -and $i -lt 96; $i++) {
        $at = $table + ($i * 40)
        if ($at + 8 -gt $Bytes.Length) { break }
        $name = [Text.Encoding]::ASCII.GetString($Bytes, $at, 8).Trim([char]0).ToLower()
        foreach ($k in $packers.Keys) {
            if ($name.StartsWith($k) -and $r.Packer -notmatch $packers[$k]) { $r.Packer = ($r.Packer + ' ' + $packers[$k]).Trim() }
        }
    }
    return $r
}

# Folders where a program or archive of the player's own would normally sit.
$script:UserAreas = @([Environment]::GetFolderPath('Desktop'), (Join-Path $env:USERPROFILE 'Downloads'),
    [Environment]::GetFolderPath('MyDocuments')) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }

# True for paths under Desktop, Downloads or Documents, or directly in a drive root.
function Test-UserArea([string]$Path) {
    foreach ($area in $script:UserAreas) {
        if ($Path.StartsWith($area + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return ($Path -match '^[A-Za-z]:\\[^\\]+$')
}

# Programs started straight out of an archive (WinRAR, 7-Zip, Explorer zip folders).
$script:ReArchiveRun = New-Object regex '\\(Rar\$EX[^\\]*|7zO[^\\]*|Temp\d+_[^\\]+\.zip)\\', 'IgnoreCase'
# Characters that make a file name look empty or different from what it is.
$script:ReInvisible = New-Object regex '[\u0000-\u001F\u00A0\u115F\u1160\u2000-\u200F\u2028-\u202F\u205F-\u2064\u2800\u3000\u3164\uFEFF\uFFA0]'

# True when the drive a path points to is not connected any more (unplugged USB stick, unmounted volume).
$script:DriveExists = @{}
function Test-DriveGone([string]$Path) {
    if ($Path -like '\Device\HarddiskVolume*') { return ($script:DeviceMap.Count -gt 0) }
    if ($Path -notmatch '^[A-Za-z]:\\') { return $false }
    $root = $Path.Substring(0, 3).ToUpper()
    if (-not $script:DriveExists.ContainsKey($root)) { $script:DriveExists[$root] = [IO.Directory]::Exists($root) }
    return (-not $script:DriveExists[$root])
}

function Format-ProcessAccess([long]$Mask) {
    if (($Mask -band 0x1F0FFF) -eq 0x1F0FFF) { return 'ALL_ACCESS' }
    $names = @()
    foreach ($pair in @(@(0x10, 'VM_READ'), @(0x20, 'VM_WRITE'), @(0x8, 'VM_OPERATION'), @(0x2, 'CREATE_THREAD'),
            @(0x40, 'DUP_HANDLE'), @(0x1, 'TERMINATE'), @(0x400, 'QUERY_INFORMATION'), @(0x1000, 'QUERY_LIMITED'),
            @(0x100000, 'SYNCHRONIZE'))) {
        if (($Mask -band $pair[0]) -ne 0) { $names += $pair[1] }
    }
    if ($names.Count -eq 0) { return ('0x{0:X}' -f $Mask) }
    return ($names -join ' | ')
}

# ---------------------------------------------------------------------------
# Consent
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host "ss-rice $ToolVersion - CS:GO / CS2 screenshare scanner" -ForegroundColor Cyan
Write-Host 'Reads on this PC: running processes, the memory of the game process, execution'
Write-Host 'history, the file change journal, Steam account IDs, file and folder names,'
Write-Host 'drivers, system logs and the DNS cache.'
Write-Host 'It changes nothing and sends nothing anywhere. One HTML report is saved to:'
Write-Host "  $OutDir"
if (-not $IsAdmin) {
    Write-Host 'Not running as administrator: several checks will be skipped.' -ForegroundColor Yellow
}
if (-not $Yes) {
    # Asked in a window with Yes and No buttons, so the scan can be started with the mouse alone
    # (remote sessions often pass no keyboard). The typed prompt stays as the fallback.
    $agreed = $null
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $owner = New-Object System.Windows.Forms.Form
        $owner.TopMost = $true
        $question = "ss-rice reads on this PC: running processes, the memory of the game process, execution history, the file change journal, Steam account IDs, file and folder names, drivers, system logs and the DNS cache.`r`n`r`nIt changes nothing and sends nothing anywhere. One HTML report is saved to:`r`n$OutDir`r`n`r`n"
        if (-not $IsAdmin) { $question += "Not running as administrator: several checks will be skipped.`r`n`r`n" }
        $question += 'Start the scan?'
        $choice = [System.Windows.Forms.MessageBox]::Show($owner, $question, "ss-rice $ToolVersion", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
        $owner.Dispose()
        $agreed = ($choice -eq [System.Windows.Forms.DialogResult]::Yes)
    }
    catch { }
    if ($null -eq $agreed) {
        $answer = Read-Host 'Continue? (Y/N)'
        $agreed = ($answer -match '^[Yy]')
    }
    if (-not $agreed) { Write-Host 'Cancelled.'; exit 1 }
}
Write-Host ''
Write-Host ('{0} steps. Each line shows how long the step took and the running total.' -f $script:CheckNames.Count) -ForegroundColor DarkGray
Write-Host ''

# Debug log, next to the report and with the same name.
try {
    if (-not (Test-Path -LiteralPath $OutDir)) { [void](New-Item -ItemType Directory -Path $OutDir -Force) }
    $script:LogPath = Join-Path $OutDir ('ss-rice-{0}-{1}.log' -f $env:COMPUTERNAME, $Now.ToString('yyyyMMdd-HHmmss'))
    [IO.File]::WriteAllText($script:LogPath, '', [Text.Encoding]::UTF8)
}
catch { $script:LogPath = '' }
Write-Log ('ss-rice {0} debug log. Started {1}.' -f $ToolVersion, (Format-Time $Now))
Write-Log ('Script: {0}' -f $PSCommandPath)
$logArgs = @($PSBoundParameters.Keys | ForEach-Object { '-{0} {1}' -f $_, ($PSBoundParameters[$_] -join ',') })
Write-Log ('Arguments: {0}' -f $(if ($logArgs.Count) { $logArgs -join ' ' } else { '(none)' }))
Write-Log ('Window: last {0} h (since {1}). Report folder: {2}' -f $Hours, (Format-Time $Since), $OutDir)
Write-Log ('Computer: {0}, user: {1}, administrator: {2}' -f $env:COMPUTERNAME, $env:USERNAME, $IsAdmin)
Write-Log ('PowerShell {0} ({1}), 64-bit process: {2}, 64-bit Windows: {3}' -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition,
    [Environment]::Is64BitProcess, [Environment]::Is64BitOperatingSystem)
Write-Log ('Windows: {0}, language: {1}, time zone: {2}' -f [Environment]::OSVersion.VersionString, [Globalization.CultureInfo]::CurrentCulture.Name,
    [TimeZoneInfo]::Local.Id)
Write-Log ('Native helper code loaded: {0}. Steps found: {1}.' -f $script:NativeOk, $script:CheckNames.Count)
Write-Log ('Module folders of another PowerShell version taken out of the search path: {0}' -f $script:ForeignModuleDirs)
if ($global:Error.Count -gt 0) {
    $setupErrors = @($global:Error)
    [array]::Reverse($setupErrors)
    Write-Log ('{0} error(s) were caught during setup, before the first step:' -f $setupErrors.Count)
    Write-LogErrors $setupErrors
}

# Anything that gets past every check lands here: it is written to the log before the script stops.
trap {
    Write-Log ('UNHANDLED ERROR, the script stops here: [{0}] {1}' -f $_.Exception.GetType().FullName, $_.Exception.Message)
    if ($_.InvocationInfo) { Write-Log ('   at line {0}: {1}' -f $_.InvocationInfo.ScriptLineNumber, ([string]$_.InvocationInfo.Line).Trim()) }
    if ($_.ScriptStackTrace) { Write-Log ('   stack: ' + ($_.ScriptStackTrace -replace '\r?\n', ' <- ')) }
    $script:Ui.Close = $true
    break
}

$script:ScanTimer.Start()
$script:Ui.Start = [DateTime]::UtcNow
$script:Ui.StepStart = $script:Ui.Start
if (-not $NoWindow) { Start-ProgressWindow }

$os = Get-CimInstance Win32_OperatingSystem
$BootTime = $os.LastBootUpTime

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
Invoke-Check 'System' {
    $rows = @()
    $rows += [pscustomobject]@{ Item = 'Computer'; Value = $env:COMPUTERNAME }
    $rows += [pscustomobject]@{ Item = 'User'; Value = $env:USERNAME }
    $rows += [pscustomobject]@{ Item = 'Windows'; Value = ('{0} (build {1})' -f $os.Caption, $os.BuildNumber) }
    $rows += [pscustomobject]@{ Item = 'Windows installed'; Value = (Format-Time $os.InstallDate) }
    $rows += [pscustomobject]@{ Item = 'Last boot'; Value = (Format-Time $BootTime) }
    $rows += [pscustomobject]@{ Item = 'Scan time'; Value = (Format-Time $Now) }
    $rows += [pscustomobject]@{ Item = 'Time zone'; Value = [TimeZoneInfo]::Local.DisplayName }
    $rows += [pscustomobject]@{ Item = 'Administrator'; Value = [string]$IsAdmin }

    $explorer = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Sort-Object CreationDate | Select-Object -First 1)
    if ($explorer.Count -gt 0) {
        $rows += [pscustomobject]@{ Item = 'explorer.exe started'; Value = (Format-Time $explorer[0].CreationDate) }
    }

    $startOptions = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -ErrorAction SilentlyContinue).SystemStartOptions
    $rows += [pscustomobject]@{ Item = 'Boot options'; Value = $startOptions.Trim() }
    if ($startOptions -match 'TESTSIGNING') {
        Add-Finding Medium 'System' 'Windows is in test-signing mode' ('Test signing lets unsigned kernel drivers load. Boot options: ' + $startOptions.Trim())
    }
    if ($startOptions -match 'DEBUG') {
        Add-Finding Medium 'System' 'Kernel debugging is enabled in the boot options' $startOptions.Trim()
    }

    if ($IsAdmin) {
        try {
            $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop
            $rows += [pscustomobject]@{ Item = 'Secure Boot'; Value = [string]$secureBoot }
            if (-not $secureBoot) { Add-Finding Info 'System' 'Secure Boot is off' 'Not a cheat by itself, but some kernel cheats require it off.' }
        }
        catch { $rows += [pscustomobject]@{ Item = 'Secure Boot'; Value = 'Not available (legacy BIOS?)' } }
    }

    $hvci = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction SilentlyContinue).Enabled
    $rows += [pscustomobject]@{ Item = 'Memory integrity (HVCI)'; Value = $(if ($hvci -eq 1) { 'On' } else { 'Off' }) }

    $blocklist = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
    if ($blocklist -eq 0) {
        Add-Finding Info 'System' 'Vulnerable driver blocklist is turned off' 'Driver mappers need this off on current Windows 11.'
    }
    Add-Section 'System' $rows
}

Invoke-Check 'Game process' {
    $procs = @(Get-Process -Name $GameProcess -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
        Add-Finding Info 'Game process' 'CS is not running' 'Start the game and scan again to check loaded modules. Looked for: csgo.exe, cs2.exe.'
        return
    }
    $rows = @()
    foreach ($p in $procs) {
        $cim = Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f $p.Id) -ErrorAction SilentlyContinue
        $cmd = ''
        $exe = ''
        $started = $null
        if ($cim) { $cmd = [string]$cim.CommandLine; $exe = [string]$cim.ExecutablePath; $started = $cim.CreationDate }
        Add-Finding Info 'Game process' ('{0}.exe is running (PID {1})' -f $p.ProcessName, $p.Id) $exe $started
        $shell = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | Sort-Object CreationDate | Select-Object -First 1)
        if ($started -and $shell.Count -gt 0 -and $shell[0].CreationDate -gt $started) {
            Add-Finding Medium 'Game process' 'explorer.exe was restarted after the game started' 'Restarting Explorer wipes the program traces it holds in memory.' $shell[0].CreationDate
        }
        if ($cmd -match '(?i)(^|\s)-insecure(\s|$)') {
            Add-Finding Medium 'Game process' 'Game was started with -insecure' 'VAC is disabled for this game session.' $started
        }

        # Game folder = ...\steamapps\common\<install dir> ("csgo legacy" for app 4465480).
        $gameRoot = ''
        $steamRoot = ''
        $gm = [regex]::Match($exe, '(?i)^((.*)\\steamapps\\common\\[^\\]+)\\')
        if ($gm.Success) { $gameRoot = $gm.Groups[1].Value; $steamRoot = $gm.Groups[2].Value }
        elseif ($exe) { $gameRoot = Split-Path -Parent $exe }
        if ($exe -and -not $gm.Success) {
            Add-Finding Medium 'Game process' ('{0}.exe is not running from a Steam library folder' -f $p.ProcessName) $exe $started
        }

        foreach ($file in (Get-ModulePaths $p)) {
            if (-not $file) { continue }
            if ($file.StartsWith($env:WINDIR, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $inGame = ($gameRoot -and $file.StartsWith($gameRoot, [StringComparison]::OrdinalIgnoreCase)) -or
                ($steamRoot -and $file.StartsWith($steamRoot, [StringComparison]::OrdinalIgnoreCase))
            $sig = Get-SigInfo $file
            $hit = Test-Name $file
            if (-not $inGame -or $sig.Status -ne 'Valid') {
                $rows += [pscustomobject]@{ Process = $p.ProcessName; Module = $file; Signature = $sig.Status; Signer = $sig.Signer; InGameFolder = [string][bool]$inGame }
            }
            if ($hit -and $hit.Level -eq 'High') {
                Add-Finding High 'Game modules' ("Module name matches '{0}'" -f $hit.Word) $file
            }
            elseif ($sig.Status -ne 'Valid') {
                # The game's own files are all signed by Valve, so an unsigned one inside the game folder counts too.
                $where = $(if ($inGame) { ' It sits inside the game or Steam folder, where every original file is signed.' } else { '' })
                Add-Finding Medium 'Game modules' ('Unsigned module loaded in {0}.exe' -f $p.ProcessName) ('{0} (signature: {1}).{2}' -f $file, $sig.Status, $where)
            }
        }
    }
    Add-Section 'Game modules outside Windows (third-party or unsigned)' $rows
}

Invoke-Check 'Game memory (manual map)' {
    if (-not $script:ScanOk) { throw 'Scan helper is unavailable.' }
    $procs = @(Get-Process -Name $GameProcess -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { Add-Skip 'Game memory (manual map)' 'CS is not running.'; return }
    $stubText = 'this program cannot be run in dos mode'
    $strongWords = [string[]]@($Sig.Strong + $Sig.MemMarkers + @($stubText))
    $genericWords = [string[]]@($Sig.MemGeneric)
    $rows = @()
    $imageRows = @()
    foreach ($p in $procs) {
        $tag = '{0}.exe (PID {1})' -f $p.ProcessName, $p.Id
        $rep = [SsScan]::ScanMemory($p.Id, $strongWords, $genericWords, 60)
        if ($rep.Error) { Add-Skip 'Game memory (manual map)' ('{0}: {1}' -f $tag, $rep.Error); continue }
        if ($rep.TimedOut) { Add-Skip 'Game memory (manual map)' ('{0}: stopped after 60 seconds; the scan is incomplete.' -f $tag) }
        Add-Finding Info 'Game memory' ('{0}: {1} executable allocation(s) outside modules, {2:N1} MB in total' -f $tag, $rep.ExecAllocations, ($rep.ExecBytes / 1MB)) 'Some is normal: overlay hooks and the game UI script engine allocate executable memory too.'

        foreach ($a in $rep.Allocations) {
            $execBytes = [long]$a[3]
            $pe = [string]$a[5]
            $hits = @(([string]$a[6]) -split ', ' | Where-Object { $_ })
            $generic = @(([string]$a[7]) -split ', ' | Where-Object { $_ })
            $stub = $hits -contains $stubText
            $imgui = @($hits | Where-Object { $Sig.MemMarkers -contains $_ })
            $names = @($hits | Where-Object { $_ -ne $stubText -and $Sig.MemMarkers -notcontains $_ })
            if (-not $pe -and $stub) { $pe = 'PE header text (DOS stub) present' }
            $where = '{0} at {1}: {2:N0} KB executable, protection {3}' -f $tag, $a[0], ($execBytes / 1KB), $a[4]
            $flagged = $false
            if ($pe) {
                Add-Finding High 'Game memory' 'A program image sits in game memory outside the module list (manual map)' ('{0}. {1}' -f $where, $pe)
                $flagged = $true
            }
            if ($names.Count -gt 0) {
                Add-Finding High 'Game memory' 'Cheat name found in executable game memory outside any module' ('{0}. Text: {1}' -f $where, ($names -join ', '))
                $flagged = $true
            }
            if ($imgui.Count -gt 0) {
                Add-Finding High 'Game memory' 'Menu framework (ImGui) text found in executable game memory outside any module' ('{0}. Text: {1}' -f $where, ($imgui -join ', '))
                $flagged = $true
            }
            if ($generic.Count -ge 2) {
                Add-Finding High 'Game memory' 'Cheat feature words found in executable game memory outside any module' ('{0}. Text: {1}' -f $where, ($generic -join ', '))
                $flagged = $true
            }
            elseif ($generic.Count -eq 1) {
                Add-Finding Medium 'Game memory' 'A cheat feature word was found in executable game memory outside any module' ('{0}. Text: {1}' -f $where, $generic[0])
                $flagged = $true
            }
            if (-not $flagged -and $execBytes -ge ($ExecAllocMB * 1MB)) {
                Add-Finding Medium 'Game memory' 'Large block of executable memory outside any module' ('{0}. A packed, header-erased cheat looks like this, and so does a script engine. Compare with a scan of a clean PC running the same game.' -f $where)
                $flagged = $true
            }
            if ($flagged -or $execBytes -ge 64KB) {
                $rows += [pscustomobject]@{ Process = $tag; Address = [string]$a[0]; Type = [string]$a[1]; CommittedKB = [long]([long]$a[2] / 1KB); ExecutableKB = [long]($execBytes / 1KB); Protection = [string]$a[4]; Image = $pe; Text = (@($hits + $generic) -join ', ') }
            }
        }

        if (-not $rep.ModulesKnown) { Add-Skip 'Game memory (manual map)' ('{0}: the module list could not be read, so unlisted images were not checked.' -f $tag) }
        foreach ($u in $rep.UnlistedImages) {
            $path = Convert-DevicePath ([string]$u[2])
            if (-not $path) {
                Add-Finding Medium 'Game memory' 'An image without a file name is mapped into the game' ('{0} at {1}, {2:N0} KB' -f $tag, $u[0], ([long]$u[1] / 1KB))
                continue
            }
            if ($path.StartsWith($env:WINDIR, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $sig = Get-SigInfo $path
            $gone = Test-FileGone $path
            $hit = Test-Name $path
            $imageRows += [pscustomobject]@{ Process = $tag; Address = [string]$u[0]; File = $path; FileExists = [string](-not $gone); Signature = $sig.Status; Signer = $sig.Signer }
            if ($hit -and $hit.Level -eq 'High') {
                Add-Finding High 'Game memory' ("Image hidden from the module list matches '{0}'" -f $hit.Word) ('{0}: {1}' -f $tag, $path)
            }
            elseif ($gone -or $sig.Status -ne 'Valid') {
                Add-Finding Medium 'Game memory' 'An unsigned or deleted file is mapped into the game but missing from its module list' ('{0}: {1} (signature: {2}{3})' -f $tag, $path, $sig.Status, $(if ($gone) { ', file no longer exists' } else { '' }))
            }
        }
    }
    Add-Section 'Game memory: executable memory outside modules' $rows
    Add-Section 'Game memory: images missing from the module list (outside Windows)' $imageRows
}

Invoke-Check 'Processes with a handle to the game' {
    if (-not $script:ScanOk) { throw 'Scan helper is unavailable.' }
    $procs = @(Get-Process -Name $GameProcess -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { Add-Skip 'Processes with a handle to the game' 'CS is not running.'; return }
    $rows = @()
    foreach ($p in $procs) {
        $tag = '{0}.exe (PID {1})' -f $p.ProcessName, $p.Id
        $rep = [SsScan]::HandleHolders($p.Id)
        if ($rep.Error) { Add-Skip 'Processes with a handle to the game' ('{0}: {1}' -f $tag, $rep.Error); continue }
        if ($rep.OwnersNotInspected -gt 0) {
            Add-Skip 'Processes with a handle to the game' ('{0}: {1} process(es) could not be inspected{2}.' -f $tag, $rep.OwnersNotInspected, $(if ($IsAdmin) { ' (protected system processes)' } else { '; run as administrator to cover them' }))
        }
        foreach ($holder in $rep.Holders) {
            $ownerId = [int]$holder[0]
            $mask = [long]$holder[1]
            $cim = Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f $ownerId) -ErrorAction SilentlyContinue
            $name = ''
            $path = ''
            $started = $null
            if ($cim) { $name = [string]$cim.Name; $path = [string]$cim.ExecutablePath; $started = $cim.CreationDate }
            $sig = [pscustomobject]@{ Status = 'Unknown'; Signer = '' }
            if ($path) { $sig = Get-SigInfo $path }
            $accessText = Format-ProcessAccess $mask
            $memoryAccess = ($mask -band 0x3A) -ne 0
            $shown = $(if ($path) { $path } else { '{0} (PID {1})' -f $name, $ownerId })
            $rows += [pscustomobject]@{ Game = $tag; Holder = $shown; Access = $accessText; MemoryAccess = [string]$memoryAccess; Signature = $sig.Status; Signer = $sig.Signer; Started = (Format-Time $started) }
            $hit = Test-Name $shown
            if ($hit) {
                $res = Resolve-Hit $hit $path
                Add-Finding $res.Level 'Handles to the game' ("Process holding a handle to the game matches '{0}'" -f $hit.Word) ('{0}{1}, access: {2}' -f $shown, $res.Note, $accessText) $started
            }
            elseif ($memoryAccess -and $path -and $sig.Status -ne 'Valid') {
                Add-Finding Medium 'Handles to the game' 'Unsigned process holds a memory-access handle to the game' ('{0} (signature: {1}), access: {2}' -f $shown, $sig.Status, $accessText) $started
            }
            elseif ($memoryAccess -and -not $path) {
                Add-Finding Info 'Handles to the game' 'A process with memory access to the game could not be identified' ('{0}, access: {1}' -f $shown, $accessText) $started
            }
        }
    }
    Add-Section 'Processes holding a handle to the game' $rows
}

Invoke-Check 'Running processes' {
    $rows = @()
    $seen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($proc in @(Get-CimInstance Win32_Process)) {
        $path = [string]$proc.ExecutablePath
        if (-not $path -or -not $seen.Add($path)) { continue }
        if ($path.StartsWith($env:WINDIR, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $hit = Test-Name $path
        $sig = Get-SigInfo $path
        if ($hit) {
            $res = Resolve-Hit $hit $path
            Add-Finding $res.Level 'Running processes' ("Running program matches '{0}'" -f $hit.Word) ($path + $res.Note) $proc.CreationDate
            $rows += [pscustomobject]@{ Program = $path; Signature = $sig.Status; Signer = $sig.Signer; Started = (Format-Time $proc.CreationDate); Match = $hit.Word }
        }
        elseif ($sig.Status -ne 'Valid') {
            $rows += [pscustomobject]@{ Program = $path; Signature = $sig.Status; Signer = $sig.Signer; Started = (Format-Time $proc.CreationDate); Match = '' }
            if ((Test-UserArea $path) -or $path.StartsWith($env:TEMP.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                Add-Finding Medium 'Running processes' 'Unsigned program is running from a user or temp folder' ('{0} (signature: {1})' -f $path, $sig.Status) $proc.CreationDate
            }
        }
    }
    Add-Section 'Running programs: unsigned or name matches (outside Windows)' $rows
}

Invoke-Check 'Overlay windows' {
    if (-not $script:NativeOk) { throw 'Native helper is unavailable.' }
    $rows = @()
    foreach ($w in [SsNative]::Overlays()) {
        $procId = [int]$w[0]
        $cim = Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f $procId) -ErrorAction SilentlyContinue
        $name = ''
        $path = ''
        if ($cim) { $name = [string]$cim.Name; $path = [string]$cim.ExecutablePath }
        $sig = [pscustomobject]@{ Status = 'Unknown'; Signer = '' }
        if ($path) { $sig = Get-SigInfo $path }
        $rows += [pscustomobject]@{ Process = $name; Path = $path; Title = [string]$w[1]; Class = [string]$w[2]; Size = ('{0}x{1}' -f $w[3], $w[4]); Signature = $sig.Status; Signer = $sig.Signer }
        $hit = Test-Name $(if ($path) { $path } else { $name })
        if (-not $hit) { $hit = Test-Name ([string]$w[1]) }
        if ($hit) {
            Add-Finding $hit.Level 'Overlay windows' ("Overlay window matches '{0}'" -f $hit.Word) ('{0} - "{1}"' -f $(if ($path) { $path } else { $name }), $w[1])
        }
        elseif ($sig.Status -ne 'Valid') {
            Add-Finding Medium 'Overlay windows' 'Click-through always-on-top overlay from an unsigned or unreadable process' ('{0} - "{1}" ({2}x{3})' -f $(if ($path) { $path } else { $name + ' (PID ' + $procId + ')' }), $w[1], $w[3], $w[4])
        }
    }
    Add-Section 'Click-through topmost overlay windows' $rows
}

Invoke-Check 'Steam accounts' {
    $steam = [string](Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue).SteamPath
    if (-not $steam) { $steam = [string](Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam' -ErrorAction SilentlyContinue).InstallPath }
    if (-not $steam -or -not (Test-Path -LiteralPath $steam)) {
        Add-Finding Info 'Steam accounts' 'Steam installation not found' ''
        return
    }
    $steam = $steam -replace '/', '\'

    $rows = @()
    $loginFile = Join-Path $steam 'config\loginusers.vdf'
    if (Test-Path -LiteralPath $loginFile) {
        $text = [IO.File]::ReadAllText($loginFile)
        foreach ($m in [regex]::Matches($text, '"(7656\d{13})"\s*\{([^{}]*)\}')) {
            $body = $m.Groups[2].Value
            $persona = ''
            $stamp = $null
            $recent = ''
            $pm = [regex]::Match($body, '"PersonaName"\s+"([^"]*)"')
            if ($pm.Success) { $persona = $pm.Groups[1].Value }
            # Steam has written this name with and without a capital letter.
            $tm = [regex]::Match($body, '(?i)"Timestamp"\s+"(\d+)"')
            if ($tm.Success) { $stamp = [DateTimeOffset]::FromUnixTimeSeconds([long]$tm.Groups[1].Value).LocalDateTime }
            $rm = [regex]::Match($body, '(?i)"MostRecent"\s+"(\d)"')
            if ($rm.Success -and $rm.Groups[1].Value -eq '1') { $recent = 'yes' }
            $rows += [pscustomobject]@{ SteamID64 = $m.Groups[1].Value; PersonaName = $persona; LastLogin = (Format-Time $stamp); MostRecent = $recent; CsLastPlayed = ''; Profile = ('https://steamcommunity.com/profiles/' + $m.Groups[1].Value); Note = '' }
        }
    }

    # Newer Steam versions no longer mark the most recent account, so the latest login stands in for it.
    if ($rows.Count -gt 0 -and @($rows | Where-Object { $_.MostRecent }).Count -eq 0) {
        $latestLogin = @($rows | Sort-Object LastLogin -Descending)[0]
        if ($latestLogin.LastLogin) { $latestLogin.MostRecent = 'yes' }
    }

    $userdata = Join-Path $steam 'userdata'
    if (Test-Path -LiteralPath $userdata) {
        foreach ($dir in @(Get-ChildItem -LiteralPath $userdata -Directory -ErrorAction SilentlyContinue)) {
            # The folder name is the account number; adding a fixed offset gives the profile ID.
            if ($dir.Name -notmatch '^[1-9]\d{0,9}$') { continue }
            $id64 = [string](76561197960265728 + [long]$dir.Name)
            $cfg = Join-Path $dir.FullName 'config\localconfig.vdf'
            $hasCfg = Test-Path -LiteralPath $cfg
            $text = ''
            if ($hasCfg) { $text = [IO.File]::ReadAllText($cfg) }
            $account = @($rows | Where-Object { $_.SteamID64 -eq $id64 })[0]
            if (-not $account) {
                # Taking an account off the Steam login list leaves its data folder behind.
                $persona = ''
                $pm = [regex]::Match($text, '"PersonaName"\s+"([^"]*)"')
                if ($pm.Success) { $persona = $pm.Groups[1].Value }
                $note = 'not in the Steam login list; only its data folder is still here'
                if ($hasCfg) { $note += ', last saved ' + (Format-Time (Get-Item -LiteralPath $cfg).LastWriteTime) }
                $account = [pscustomobject]@{ SteamID64 = $id64; PersonaName = $persona; LastLogin = ''; MostRecent = ''; CsLastPlayed = ''; Profile = ('https://steamcommunity.com/profiles/' + $id64); Note = $note }
                $rows += $account
                Add-Finding Info 'Steam accounts' 'An account was used here but is not in the Steam login list' ('{0} {1}' -f $persona, $account.Profile).Trim()
            }
            foreach ($appId in $GameAppIds) {
                foreach ($block in (Get-VdfBlocks $text $appId)) {
                    $played = [regex]::Match($block, '"LastPlayed"\s+"([1-9]\d{8,10})"')
                    if ($played.Success) {
                        $playedText = Format-Time ([DateTimeOffset]::FromUnixTimeSeconds([long]$played.Groups[1].Value).LocalDateTime)
                        if ([string]::CompareOrdinal($playedText, $account.CsLastPlayed) -gt 0) { $account.CsLastPlayed = $playedText }
                    }
                    $lm = [regex]::Match($block, '"LaunchOptions"\s+"([^"]*)"')
                    if (-not $lm.Success -or -not $lm.Groups[1].Value.Trim()) { continue }
                    $opts = $lm.Groups[1].Value.Trim()
                    $where = 'App {0}, account {1} {2}: {3}' -f $appId, $account.PersonaName, $account.Profile, $opts
                    if ($opts -match '(?i)(^|\s)-insecure(\s|$)') {
                        Add-Finding Medium 'Steam launch options' 'CS launch options contain -insecure' $where
                    }
                    elseif ($opts -match '(?i)-untrusted|-allow_third_party_software') {
                        Add-Finding Info 'Steam launch options' 'CS launch options allow third-party software' $where
                    }
                    else {
                        Add-Finding Info 'Steam launch options' 'CS launch options' $where
                    }
                }
            }
        }
    }
    Add-Section 'Steam accounts that logged in on this PC' $rows
    if ($rows.Count -gt 0) {
        Add-Finding Info 'Steam accounts' ('{0} Steam account(s) have logged in on this PC' -f $rows.Count) 'Open the profile links in the report to check each one for bans.'
    }
}

Invoke-Check 'Prefetch (programs that ran)' -NeedsAdmin {
    $enabled = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -ErrorAction SilentlyContinue).EnablePrefetcher
    if ($enabled -eq 0) {
        Add-Finding Medium 'Prefetch' 'Prefetch is disabled in the registry' 'With prefetch off, Windows keeps no record of which programs ran.'
    }
    $files = @(Get-ChildItem -LiteralPath (Join-Path $env:WINDIR 'Prefetch') -Filter '*.pf' -File -ErrorAction Stop)
    if ($files.Count -lt 20 -and $enabled -ne 0) {
        Add-Finding Medium 'Prefetch' ('Prefetch folder holds only {0} entries' -f $files.Count) 'A nearly empty folder usually means it was cleared.'
    }

    # Read every entry: full program path, last run times, and the files the program opened while starting.
    $entries = @()
    $unreadable = 0
    foreach ($f in $files) {
        $exeName = $f.Name -replace '-[0-9A-Fa-f]{8}\.pf$', ''
        $path = ''
        $times = @()
        $runs = 0
        $opened = @()
        if ($script:ScanOk) {
            $rep = [SsScan]::ReadPrefetch($f.FullName)
            if ($rep.Error) { $unreadable++ }
            else {
                $opened = $rep.Files
                $runs = $rep.RunCount
                $times = @($rep.RunTimes | ForEach-Object { [DateTime]::FromFileTimeUtc($_).ToLocalTime() } | Sort-Object -Descending)
                # The name inside the file is cut at 29 characters, so long names are matched by their start.
                foreach ($p in $opened) {
                    $leaf = $p.Substring($p.LastIndexOf('\') + 1)
                    if ($leaf -ieq $rep.ExeName -or ($rep.ExeName.Length -ge 29 -and $leaf.StartsWith($rep.ExeName, [StringComparison]::OrdinalIgnoreCase))) {
                        $path = Convert-PrefetchPath $p
                        $exeName = $leaf
                        break
                    }
                }
            }
        }
        if ($times.Count -eq 0) { $times = @($f.LastWriteTime) }
        $entries += [pscustomobject]@{ Pf = $f.Name; Exe = $exeName; Path = $path; Times = $times; Last = $times[0]; Runs = $runs; Opened = $opened; FirstSeen = $f.CreationTime }
    }
    if (-not $script:ScanOk) { Add-Skip 'Prefetch' 'Scan helper is unavailable; only the program names were read, not their paths or the files they opened.' }
    elseif ($unreadable -gt 0) { Add-Skip 'Prefetch' ('{0} of {1} entries could not be parsed; only their names were used.' -f $unreadable, $files.Count) }

    # When the game was started, taken from its own entries (works after the game has been closed too).
    $gameNames = @($GameProcess | ForEach-Object { $_.ToUpper() + '.EXE' })
    $gameRuns = @()
    foreach ($e in $entries) { if ($gameNames -contains $e.Exe.ToUpper()) { $gameRuns += $e.Times } }
    $gameRuns = @($gameRuns | Sort-Object -Descending)
    $focusStart = $null
    $recentGameRuns = @($gameRuns | Where-Object { $_ -ge $Since })
    if ($recentGameRuns.Count -gt 0) {
        # Loaders are usually started shortly before the game, so the session window opens 30 minutes early.
        $focusStart = $recentGameRuns[-1].AddMinutes(-30)
        Add-Finding Info 'Prefetch' ('The game was started {0} time(s) in the scan window' -f $recentGameRuns.Count) ('At {0}. Programs that ran from {1} on are checked more strictly.' -f (($recentGameRuns | ForEach-Object { $_.ToString('HH:mm:ss') }) -join ', '), (Format-Time $focusStart)) $recentGameRuns[0]
    }
    elseif ($gameRuns.Count -gt 0) {
        Add-Finding Info 'Prefetch' 'The game was not started in the scan window' ('Last start on record: {0}.' -f (Format-Time $gameRuns[0])) $gameRuns[0]
    }

    $gameFolder = '(?i)\\steamapps\\common\\(csgo legacy|Counter-Strike Global Offensive)\\'
    $programExts = @('.dll', '.exe', '.sys', '.asi', '.ocx', '.scr', '.cpl')
    $wipeTools = @('FSUTIL.EXE', 'WEVTUTIL.EXE')
    $serviceTools = @('NET.EXE', 'NET1.EXE', 'SC.EXE', 'TASKKILL.EXE', 'WMIC.EXE')
    $serviceRuns = @()
    $pending = @()
    $rows = @()
    $gameFileRows = @()
    $gameLoadRows = @()

    foreach ($e in ($entries | Sort-Object Last -Descending)) {
        $inWindow = $e.Last -ge $Since
        $inFocus = $focusStart -and ($e.Last -ge $focusStart)
        $isGame = $gameNames -contains $e.Exe.ToUpper()
        $known = $e.Path -match '^[A-Za-z]:\\'
        $offline = $e.Path.StartsWith('(volume ')
        $gone = $known -and (Test-FileGone $e.Path)
        $system = $known -and (Test-SystemArea $e.Path)
        $shown = $(if ($e.Path) { $e.Path } else { $e.Exe })
        $sigText = ''
        $note = ''
        $touched = @()
        if (-not $isGame -and $e.Opened.Count -gt 0 -and $e.Path -notmatch $gameFolder) { $touched = @($e.Opened | Where-Object { $_ -match $gameFolder }) }
        # Session findings are grouped by install folder (at most seven path parts deep), so one toolchain is one line.
        $groupFolder = ''
        if ($known) { $groupFolder = ((Split-Path -Parent $e.Path).Split([char]92) | Select-Object -First 7) -join [string][char]92 }

        # 1. Name match, now against the full path and with the signature taken into account.
        $hit = Test-Name $shown
        if ($hit) {
            $res = Resolve-Hit $hit $e.Path
            Add-Finding $res.Level 'Prefetch' ("Program that ran matches '{0}'" -f $hit.Word) ('{0}{1} (ran {2} time(s), first seen {3}){4}' -f $shown, $res.Note, $e.Runs, (Format-Time $e.FirstSeen), $(if ($gone) { ' (file no longer exists)' } else { '' })) $e.Last
            $note = 'name match: ' + $hit.Word
        }

        # 2. Where it ran from and what is left of it. These do not depend on the name.
        if ($inWindow -and -not $isGame) {
            if ($offline) {
                Add-Finding Medium 'Prefetch' 'Program ran from a drive that is no longer connected' $shown $e.Last
                $note = 'drive not connected'
            }
            elseif ($script:ReArchiveRun.IsMatch($shown)) {
                Add-Finding Medium 'Prefetch' 'Program was run straight out of an archive' $shown $e.Last
                $note = 'run from an archive'
            }
            elseif ($known -and -not $system) {
                $sig = $null
                if (-not $gone) { $sig = Get-SigInfo $e.Path; $sigText = $sig.Status; Add-RanProgram $e.Path $e.Last 'Prefetch' }
                if ($gone) {
                    $note = 'file no longer exists'
                    if ($inFocus -and $touched.Count -eq 0) { $pending += [pscustomobject]@{ Title = 'Program ran around the game session and its file no longer exists'; Folder = $groupFolder; Name = $e.Exe; Detail = ('{0} (ran {1} time(s))' -f $e.Path, $e.Runs); When = $e.Last } }
                }
                elseif ($sig.Status -ne 'Valid') {
                    $note = 'unsigned'
                    if ($inFocus -and $touched.Count -eq 0) { $pending += [pscustomobject]@{ Title = 'Unsigned program ran around the game session'; Folder = $groupFolder; Name = $e.Exe; Detail = ('{0} (signature: {1}, ran {2} time(s))' -f $e.Path, $sig.Status, $e.Runs); When = $e.Last } }
                }
            }
            $tool = $e.Exe.ToUpper()
            if ($wipeTools -contains $tool) {
                Add-Finding Medium 'Prefetch' ('{0} ran in the scan window' -f $tool) 'This tool can delete the file change journal or clear event logs, and rarely runs by itself.' $e.Last
            }
            elseif ($serviceTools -contains $tool) { $serviceRuns += ('{0} at {1}' -f $tool, (Format-Time $e.Last)) }
        }

        # 3. Programs other than the game and Steam that opened files inside the game folder.
        if ($touched.Count -gt 0) {
            if ($true) {
                $trusted = $false
                $status = ''
                if ($known -and -not $gone) {
                    $sig = Get-SigInfo $e.Path
                    $status = $sig.Status
                    $trusted = $sig.Status -eq 'Valid'
                    if ($trusted) { $status = 'Valid (' + $sig.Signer + ')' }
                    else { Add-RanProgram $e.Path $e.Last 'Prefetch (opened game files)' }
                }
                elseif ($gone) { $status = 'file no longer exists' }
                else { $status = 'path not recorded' }
                $sample = (($touched | Select-Object -First 3 | ForEach-Object { $_.Substring($_.LastIndexOf('\') + 1) }) -join ', ')
                if (-not $trusted) {
                    Add-Finding Medium 'Prefetch' 'A program that is unsigned or gone opened files in the game folder' ('{0} ({1}) opened {2} game file(s), for example {3}. It ran {4} time(s){5}.' -f $shown, $status, $touched.Count, $sample, $e.Runs, $(if ($inFocus) { ', the last one around the game session' } else { '' })) $e.Last
                }
                $gameFileRows += [pscustomobject]@{ LastRun = (Format-Time $e.Last); Program = $shown; Signature = $status; GameFiles = $touched.Count; Examples = $sample }
            }
        }

        # 4. What the game itself loaded while starting: anything unsigned, or gone since, outside Windows.
        if ($isGame) {
            foreach ($p in $e.Opened) {
                $ext = [IO.Path]::GetExtension($p).ToLower()
                if ($programExts -notcontains $ext) { continue }
                $full = Convert-PrefetchPath $p
                if ($full -notmatch '^[A-Za-z]:\\') {
                    Add-Finding Medium 'Prefetch' 'The game loaded a program file from a drive that is no longer connected' $full $e.Last
                    $gameLoadRows += [pscustomobject]@{ Game = $e.Exe; File = $full; State = 'drive not connected' }
                    continue
                }
                if ($full.StartsWith($env:WINDIR + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
                if (Test-FileGone $full) {
                    Add-Finding Medium 'Prefetch' 'The game loaded a program file at startup that no longer exists' ('{0}. Loaded at one of the last starts of {1}.' -f $full, $e.Exe) $e.Last
                    $gameLoadRows += [pscustomobject]@{ Game = $e.Exe; File = $full; State = 'file no longer exists' }
                    continue
                }
                $sig = Get-SigInfo $full
                if ($sig.Status -ne 'Valid') {
                    Add-Finding Medium 'Prefetch' 'The game loaded an unsigned program file at startup' ('{0} (signature: {1}). Loaded at one of the last starts of {2}.' -f $full, $sig.Status, $e.Exe) $e.Last
                    $gameLoadRows += [pscustomobject]@{ Game = $e.Exe; File = $full; State = 'signature: ' + $sig.Status }
                }
                elseif ($full -notmatch '(?i)\\steam(apps)?\\' -and $full -notmatch $gameFolder) {
                    $gameLoadRows += [pscustomobject]@{ Game = $e.Exe; File = $full; State = 'signed: ' + $sig.Signer }
                }
            }
        }

        if ($inWindow) {
            $recent = @($e.Times | Where-Object { $_ -ge $Since })
            $rows += [pscustomobject]@{
                LastRun = (Format-Time $e.Last)
                RunsInWindow = $(if ($recent.Count -ge 8) { '8 or more' } else { [string]$recent.Count })
                TotalRuns = $e.Runs
                Program = $shown
                Signature = $sigText
                Note = $note
                FirstSeen = (Format-Time $e.FirstSeen)
            }
        }
    }

    $count = Add-GroupedFindings 'Prefetch' $pending 30
    if ($count -gt 30) { Add-Skip 'Prefetch' ('{0} session findings qualified; only the first 30 are listed. The rest are marked in the report section.' -f $count) }
    if ($serviceRuns.Count -gt 0) {
        Add-Finding Info 'Prefetch' 'Service and process control tools ran in the scan window' (($serviceRuns | Select-Object -First 12) -join '; ')
    }
    Add-Section ('Prefetch: programs run in the last {0} h' -f $Hours) $rows
    Add-Section 'Prefetch: programs that opened files in the game folder' $gameFileRows
    Add-Section 'Prefetch: program files the game loaded from outside its own folder, or unsigned' $gameLoadRows
}

Invoke-Check 'BAM (background activity)' -NeedsAdmin {
    $roots = @('HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings')
    $rows = @()
    $seen = $false
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($sidKey in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
            $seen = $true
            foreach ($name in $sidKey.GetValueNames()) {
                $val = $sidKey.GetValue($name)
                if (-not ($val -is [byte[]]) -or $val.Length -lt 8) { continue }
                $when = ConvertFrom-FileTimeSafe ([BitConverter]::ToInt64($val, 0))
                if (-not $when) { continue }
                $path = Convert-DevicePath $name
                $gone = Test-FileGone $path
                $hit = Test-Name $path
                if ($hit) {
                    $res = Resolve-Hit $hit $path
                    Add-Finding $res.Level 'BAM' ("Program that ran matches '{0}'" -f $hit.Word) ($path + $res.Note) $when
                }
                elseif ($when -ge $Since -and (Test-DriveGone $path)) {
                    Add-Finding Medium 'BAM' 'Program ran from a drive that is no longer connected' $path $when
                }
                elseif ($when -ge $Since -and $script:ReArchiveRun.IsMatch($path)) {
                    Add-Finding Medium 'BAM' 'Program was run straight out of an archive' $path $when
                }
                elseif ($gone -and $when -ge $Since) {
                    Add-Finding Medium 'BAM' 'Program ran recently and its file no longer exists' $path $when
                }
                if ($when -ge $Since) {
                    $rows += [pscustomobject]@{ LastRun = (Format-Time $when); Program = $path; FileExists = $(if ($path -match '^[A-Za-z]:\\') { [string](-not $gone) } else { '' }) }
                }
            }
        }
    }
    if (-not $seen) { Add-Skip 'BAM (background activity)' 'No BAM data found (key missing or not readable).' }
    Add-Section ('BAM: programs run in the last {0} h' -f $Hours) ($rows | Sort-Object LastRun -Descending)
}

Invoke-Check 'UserAssist (programs started from Explorer)' {
    $root = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'
    $rows = @()
    foreach ($guidKey in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
        $count = $guidKey.OpenSubKey('Count')
        if (-not $count) { continue }
        foreach ($name in $count.GetValueNames()) {
            $data = $count.GetValue($name)
            if (-not ($data -is [byte[]]) -or $data.Length -lt 68) { continue }
            $decoded = Convert-KnownFolder (ConvertFrom-Rot13 $name)
            $runs = [BitConverter]::ToInt32($data, 4)
            $when = ConvertFrom-FileTimeSafe ([BitConverter]::ToInt64($data, 60))
            $hit = Test-Name $decoded
            if ($hit) {
                Add-Finding $hit.Level 'UserAssist' ("Program started from Explorer matches '{0}'" -f $hit.Word) ($decoded + $(if ($runs -gt 0) { ' (started {0} time(s) by this record)' -f $runs } elseif (-not $when) { ' (this record holds no date or count)' } else { '' })) $when
            }
            if ($when -and $when -ge $Since) {
                $rows += [pscustomobject]@{ LastRun = (Format-Time $when); Runs = $runs; Program = $decoded }
            }
        }
    }
    Add-Section ('UserAssist: programs started in the last {0} h' -f $Hours) ($rows | Sort-Object LastRun -Descending)
}

Invoke-Check 'Program name caches' {
    $paths = New-Object System.Collections.Generic.HashSet[string]
    $mui = Get-Item -LiteralPath 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache' -ErrorAction SilentlyContinue
    if ($mui) {
        foreach ($n in $mui.GetValueNames()) {
            if ($n -match '^(.*)\.(FriendlyAppName|ApplicationCompany)$') { [void]$paths.Add($Matches[1]) }
        }
    }
    $store = Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store' -ErrorAction SilentlyContinue
    if ($store) { foreach ($n in $store.GetValueNames()) { [void]$paths.Add($n) } }
    $rows = @()
    foreach ($p in $paths) {
        $hit = Test-Name $p
        $gone = Test-FileGone $p
        if ($hit) {
            $res = Resolve-Hit $hit $p
            Add-Finding $res.Level 'Program name caches' ("Program seen by Windows matches '{0}'" -f $hit.Word) ('{0}{1}{2}' -f $p, $res.Note, $(if ($gone) { ' (file no longer exists)' } else { '' }))
            $rows += [pscustomobject]@{ Level = $res.Level; Program = $p; FileExists = [string](-not $gone); Match = $hit.Word; Signature = $res.Note.Trim() }
        }
    }
    Add-Section 'Program name caches: matches' $rows
}

$script:BinState = @()
$script:BinPurges = @()
$script:BinJournal = @{}

Invoke-Check 'Recycle Bin' {
    $rows = @()
    $mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($drive in @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) {
        $bin = Join-Path $drive.Name '$Recycle.Bin'
        if (-not (Test-Path -LiteralPath $bin)) { continue }
        foreach ($sidDir in @(Get-ChildItem -LiteralPath $bin -Force -Directory -ErrorAction SilentlyContinue)) {
            if ($sidDir.Name -eq $mySid) {
                # Kept for the "last emptied" check, which runs after the change journal has been read.
                $held = @(Get-ChildItem -LiteralPath $sidDir.FullName -Force -File -Filter '$I*' -ErrorAction SilentlyContinue).Count
                $script:BinState += [pscustomobject]@{ Drive = $drive.Name.TrimEnd('\'); Folder = $sidDir.FullName; ItemsNow = $held; Changed = $sidDir.LastWriteTime }
            }
            foreach ($item in @(Get-ChildItem -LiteralPath $sidDir.FullName -Force -File -Filter '$I*' -ErrorAction SilentlyContinue)) {
                try { $bytes = [IO.File]::ReadAllBytes($item.FullName) } catch { continue }
                if ($bytes.Length -lt 28) { continue }
                $version = [BitConverter]::ToInt64($bytes, 0)
                $size = [BitConverter]::ToInt64($bytes, 8)
                $deleted = ConvertFrom-FileTimeSafe ([BitConverter]::ToInt64($bytes, 16))
                $orig = ''
                if ($version -ge 2) {
                    $len = [BitConverter]::ToInt32($bytes, 24)
                    $byteLen = [Math]::Min(($len - 1) * 2, $bytes.Length - 28)
                    if ($byteLen -gt 0) { $orig = [Text.Encoding]::Unicode.GetString($bytes, 28, $byteLen) }
                }
                else {
                    $orig = [Text.Encoding]::Unicode.GetString($bytes, 24, $bytes.Length - 24)
                    $nul = $orig.IndexOf([char]0)
                    if ($nul -ge 0) { $orig = $orig.Substring(0, $nul) }
                }
                if (-not $orig) { continue }
                $ext = [IO.Path]::GetExtension($orig).ToLower()
                $hit = Test-Name $orig
                $recent = $deleted -and $deleted -ge $Since
                if ($hit) {
                    Add-Finding $hit.Level 'Recycle Bin' ("Deleted item matches '{0}'" -f $hit.Word) $orig $deleted
                }
                elseif ($recent -and $Sig.Extensions -contains $ext) {
                    Add-Finding Medium 'Recycle Bin' 'Program or archive deleted recently' $orig $deleted
                }
                if ($recent -or $hit) {
                    $rows += [pscustomobject]@{ Deleted = (Format-Time $deleted); OriginalPath = $orig; SizeBytes = $size }
                }
            }
        }
    }
    Add-Section ('Recycle Bin: items deleted in the last {0} h, plus name matches' -f $Hours) ($rows | Sort-Object Deleted -Descending)
}

Invoke-Check 'File and folder names' {
    $deadline = (Get-Date).AddSeconds(90)
    $timedOut = $false
    $visited = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    $queue = New-Object System.Collections.Generic.Queue[object]
    $skipNames = @('node_modules', '.git', 'WinSxS', '$Recycle.Bin', 'System Volume Information')
    $roots = @(
        @([Environment]::GetFolderPath('Desktop'), 4),
        @((Join-Path $env:USERPROFILE 'Downloads'), 4),
        @([Environment]::GetFolderPath('MyDocuments'), 4),
        @($env:TEMP, 2),
        @($env:APPDATA, 3),
        @($env:LOCALAPPDATA, 3),
        @($env:ProgramData, 2),
        @($env:USERPROFILE, 1)
    )
    foreach ($drive in @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) {
        $roots += , @($drive.Name, 1)
    }
    foreach ($r in $roots) {
        if ($r[0] -and (Test-Path -LiteralPath $r[0])) { $queue.Enqueue([pscustomobject]@{ Path = [string]$r[0]; Left = [int]$r[1] }) }
    }
    $rows = @()
    while ($queue.Count -gt 0) {
        if ((Get-Date) -gt $deadline) { $timedOut = $true; break }
        $node = $queue.Dequeue()
        if (-not $visited.Add($node.Path.TrimEnd('\'))) { continue }
        try { $infos = (New-Object IO.DirectoryInfo $node.Path).GetFileSystemInfos() } catch { continue }
        foreach ($fi in $infos) {
            $isDir = ($fi.Attributes -band [IO.FileAttributes]::Directory) -ne 0
            $isLink = ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
            if ($isDir) {
                if ($isLink -or $skipNames -contains $fi.Name) { continue }
                if ($node.Left -gt 0) { $queue.Enqueue([pscustomobject]@{ Path = $fi.FullName; Left = $node.Left - 1 }) }
            }
            elseif ($Sig.Extensions -notcontains $fi.Extension.ToLower()) { continue }
            $hit = Test-Name $fi.Name
            if (-not $hit -and $script:ReInvisible.IsMatch($fi.Name)) { $hit = [pscustomobject]@{ Level = 'Medium'; Word = 'invisible characters' } }
            if (-not $hit) { continue }
            $res = [pscustomobject]@{ Level = $hit.Level; Note = '' }
            if (-not $isDir) { $res = Resolve-Hit $hit $fi.FullName }
            $rows += [pscustomobject]@{ Level = $res.Level; Match = $hit.Word; Type = $(if ($isDir) { 'Folder' } else { 'File' }); Path = $fi.FullName; Signature = $res.Note.Trim(); Created = (Format-Time $fi.CreationTime); Modified = (Format-Time $fi.LastWriteTime) }
        }
    }
    if ($timedOut) { Add-Skip 'File and folder names' 'Stopped after 90 seconds; the scan is incomplete.' }
    $shown = 0
    $levelOrder = @{ High = 0; Medium = 1; Info = 2 }
    $rows = @($rows | Sort-Object @{ Expression = { $levelOrder[$_.Level] } }, Path)
    foreach ($row in $rows) {
        if ($shown -ge 80) { break }
        Add-Finding $row.Level 'File and folder names' ("{0} name matches '{1}'" -f $row.Type, $row.Match) (($row.Path + ' ' + $row.Signature).Trim())
        $shown++
    }
    if ($rows.Count -gt 80) { Add-Skip 'File and folder names' ('{0} name matches found; only the first 80 are listed as findings. The full list is in the report section.' -f $rows.Count) }
    Add-Section 'File and folder name matches' $rows

    # What is inside those folders: the names often tell which game a cheat is for.
    $inside = @()
    $insideLeft = 5000
    $insideDeadline = (Get-Date).AddSeconds(15)
    $insideCut = $false
    $insideSeen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in @($rows | Where-Object { $_.Level -eq 'High' -and $_.Type -eq 'Folder' })) {
        $queue.Clear()
        $queue.Enqueue([string]$row.Path)
        while ($queue.Count -gt 0) {
            if ($insideLeft -le 0 -or (Get-Date) -gt $insideDeadline) { $insideCut = $true; break }
            $folder = [string]$queue.Dequeue()
            if (-not $insideSeen.Add($folder)) { continue }
            try { $infos = (New-Object IO.DirectoryInfo $folder).GetFileSystemInfos() } catch { continue }
            foreach ($fi in $infos) {
                if (($fi.Attributes -band [IO.FileAttributes]::Directory) -ne 0) {
                    if (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $queue.Enqueue($fi.FullName) }
                    continue
                }
                $insideLeft--
                $inside += [pscustomobject]@{ File = $fi.FullName; SizeKB = [long][Math]::Ceiling($fi.Length / 1KB); Created = (Format-Time $fi.CreationTime); Modified = (Format-Time $fi.LastWriteTime) }
            }
        }
    }
    $insideCount = $inside.Count
    if ($insideCount -gt 400 -or $insideCut) { Add-Skip 'File and folder names' ('Folders named after a cheat hold {0}{1} files; the report lists the 400 changed last.' -f $(if ($insideCut) { 'more than ' } else { '' }), $insideCount) }
    Add-Section 'Files inside folders named after a cheat' @($inside | Sort-Object Modified -Descending | Select-Object -First 400)
}

# ExLoader stores its cheat list and launch times with a value added to every byte: a ramp that starts
# again every 32 bytes and has a different slope in each file. The file begins with a small number, so
# its second byte gives the slope away; the fraction is the one that leaves the most readable data.
try {
    Add-Type -ErrorAction Stop -TypeDefinition @"
using System;
public static class SsExl
{
    static int Key(int i, double slope) { return (int)Math.Floor((i % 32) * slope + 1e-9); }
    public static byte[] Decode(byte[] data)
    {
        if (data == null || data.Length < 64) return null;
        int n = Math.Min(20000, data.Length);
        double best = 0;
        int bestScore = -1;
        for (int k = 0; k < 1000; k++)
        {
            double slope = data[1] + k / 1000.0;
            int score = 0;
            for (int i = 0; i < n; i++)
            {
                byte c = (byte)(data[i] - Key(i, slope));
                if (c == 0) score += 2; else if (c >= 32 && c < 127) score++;
            }
            if (score > bestScore) { bestScore = score; best = slope; }
        }
        byte[] result = new byte[data.Length];
        for (int i = 0; i < data.Length; i++) result[i] = (byte)(data[i] - Key(i, best));
        return result;
    }
}
"@
}
catch { }

# Whole number stored in 8 bytes, highest byte first, inside a string of single-byte characters.
function Read-ExNumber([string]$Text, [int]$At) {
    $bytes = New-Object byte[] 8
    for ($i = 0; $i -lt 8; $i++) { $bytes[7 - $i] = [byte][int]$Text[$At + $i] }
    return [BitConverter]::ToInt64($bytes, 0)
}

# Last launch time of every cheat ExLoader started, with the cheat's name and game where they are known.
function Get-ExLaunches([string]$HiveDir) {
    $latin = [Text.Encoding]::GetEncoding(28591)
    $localFile = Join-Path $HiveDir 'ServerPacketId_ModificationsLocalData.hive'
    $listFile = Join-Path $HiveDir 'ServerPacketId_Modifications.hive'
    $launches = @()
    if (-not (Test-Path -LiteralPath $localFile)) { return $launches }
    $plain = [SsExl]::Decode([IO.File]::ReadAllBytes($localFile))
    if (-not $plain) { return $launches }
    $text = $latin.GetString($plain)
    # One record per cheat: a fixed number (1.5), then the cheat's own number.
    $starts = @([regex]::Matches($text, '(?s)\x3F\xF8\x00{6}\x00{4}(?=\x00\x00..)') | ForEach-Object { $_.Index })
    $limit = [DateTimeOffset]::Now.AddDays(1).ToUnixTimeMilliseconds()
    foreach ($m in [regex]::Matches($text, '(?s)\xFF{8}(?=\x00\x00\x01.{5}[\x00\x01]\xFF{8})')) {
        $ms = Read-ExNumber $text ($m.Index + 8)
        if ($ms -lt 1577836800000 -or $ms -gt $limit) { continue }
        $start = -1
        foreach ($s in $starts) { if ($s -lt $m.Index) { $start = $s } else { break } }
        if ($start -lt 0) { continue }
        $launches += [pscustomobject]@{ Id = [int](Read-ExNumber $text ($start + 8)); When = [DateTimeOffset]::FromUnixTimeMilliseconds($ms).LocalDateTime; Name = ''; Games = @(); Entries = @() }
    }
    if ($launches.Count -eq 0 -or -not (Test-Path -LiteralPath $listFile)) { return $launches }

    $plain = [SsExl]::Decode([IO.File]::ReadAllBytes($listFile))
    if (-not $plain) { return $launches }
    $text = $latin.GetString($plain)
    $wanted = @{}
    foreach ($l in $launches) { $wanted[$l.Id] = $l }
    $zeros4 = New-Object string ([char]0), 4
    $zeros6 = New-Object string ([char]0), 6
    # A kind word, how many games, the game numbers, then the name.
    $reName = '(?s)\x00\x00\x00.[a-z]{4,12}\x00\x00\x00[\x01-\x08]((?:[\x00\xFF]{4}.{4}){1,8}?)\x00\x00\x00([\x02-\x40])(?=[\x20-\x7E]{2})'
    # An entry starts with the cheat's number, a date, how many versions it has, a number and a date for
    # each version, and a rating. Only a place where all of that fits is taken as the start.
    foreach ($m in [regex]::Matches($text, $reName)) {
        $from = [Math]::Max(0, $m.Index - 1500)
        $head = $text.Substring($from, $m.Index - $from)
        $id = 0
        foreach ($h in [regex]::Matches($head, '(?s)(?=\x00{6}..\x00{4}[\x55-\x7F].{3}\x00{3}([\x00-\x40]))')) {
            $versions = [int]$h.Groups[1].Value[0]
            $ratingAt = $h.Index + 20 + (16 * $versions)
            if ($ratingAt -ge $head.Length -or ($head[$ratingAt] -ne [char]0x40 -and $head[$ratingAt] -ne [char]0x3F)) { continue }
            $fits = $true
            for ($v = 0; $v -lt $versions; $v++) {
                if (-not [string]::Equals($head.Substring($h.Index + 20 + (16 * $v), 6), $zeros6, [StringComparison]::Ordinal) -or -not [string]::Equals($head.Substring($h.Index + 28 + (16 * $v), 4), $zeros4, [StringComparison]::Ordinal)) { $fits = $false; break }
            }
            if ($fits) { $number = [int](Read-ExNumber $head $h.Index); if ($number -gt 0) { $id = $number } }
        }
        if ($id -and $wanted.ContainsKey($id)) { $wanted[$id].Entries += $m }
    }
    foreach ($l in $launches) {
        $entries = @($l.Entries)
        if ($entries.Count -ne 1) { continue }
        $m = $entries[0]
        $games = @()
        for ($g = 0; $g -lt $m.Groups[1].Length; $g += 8) { $games += [string](Read-ExNumber $text ($m.Groups[1].Index + $g)) }
        $length = [int]$m.Groups[2].Value[0]
        $l.Name = [Text.Encoding]::UTF8.GetString($plain, $m.Index + $m.Length, [Math]::Min($length, $plain.Length - $m.Index - $m.Length))
        $l.Games = $games
    }
    return $launches
}

# ExLoader (a cheat loader) keeps its own list of the games it was used with.
Invoke-Check 'ExLoader records' {
    $exRoot = Join-Path $env:APPDATA 'com.swiftsoft\ExLoader'
    if (-not (Test-Path -LiteralPath $exRoot)) { return }

    # Each downloaded cheat is a file called <name>_<number>.dat.
    $cheatRows = @()
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $exRoot 'modifications') -Filter '*.dat' -File -Force -ErrorAction SilentlyContinue)) {
        if ($f.Extension -ne '.dat') { continue }
        $cheatName = ((($f.BaseName -replace '_\d{9,11}(?=_|$)', ' ') -replace '_', ' ') -replace '\s+', ' ').Trim()
        $cheatRows += [pscustomobject]@{ Cheat = $cheatName; Downloaded = (Format-Time $f.LastWriteTime); File = $f.FullName }
    }
    Add-Section 'ExLoader: cheats downloaded' ($cheatRows | Sort-Object Downloaded -Descending)
    if ($cheatRows.Count -gt 0) {
        $cheatNames = @($cheatRows | Sort-Object Cheat | ForEach-Object { $_.Cheat } | Select-Object -Unique)
        Add-Finding Medium 'ExLoader records' ('ExLoader has {0} downloaded cheat file(s)' -f $cheatRows.Count) (($cheatNames -join ', ') + '. They can be for any game.')
    }

    # The settings file also holds the player's login token, so only this one list is taken from it.
    $played = @()
    foreach ($leaf in 'shared_preferences.json', 'shared_preferences_backup.json') {
        $prefs = Join-Path $exRoot $leaf
        if (-not (Test-Path -LiteralPath $prefs)) { continue }
        $list = [regex]::Match([IO.File]::ReadAllText($prefs), '"flutter\.kAlreadyPlayedGames"\s*:\s*\[([^\]]*)\]')
        if (-not $list.Success) { continue }
        foreach ($m in [regex]::Matches($list.Groups[1].Value, '"(-?\d{1,10});(\d{10,13})"')) {
            $stampValue = [long]$m.Groups[2].Value
            if ($m.Groups[2].Value.Length -gt 11) { $stampValue = [long][Math]::Floor($stampValue / 1000) }
            $played += [pscustomobject]@{ Id = $m.Groups[1].Value; When = [DateTimeOffset]::FromUnixTimeSeconds($stampValue).LocalDateTime; From = $prefs }
        }
        if ($played.Count -gt 0) { break }
    }
    if ($played.Count -eq 0) { Add-Skip 'ExLoader records' 'ExLoader is on this PC, but its list of played games is missing or empty.' }
    $launches = @()
    try { $launches = @(Get-ExLaunches (Join-Path $exRoot 'hive')) }
    catch { Add-Skip 'ExLoader records' ('The launch times of single cheats could not be read. ({0})' -f $_.Exception.Message) }
    $gameNames = @{ '4465480' = 'CS:GO legacy'; '730' = 'CS2'; '252490' = 'Rust'; '-252490' = 'Rust'; '3240220' = 'GTA V'; '271590' = 'GTA V'; '739630' = 'Phasmophobia'; '570' = 'Dota 2'; '440' = 'Team Fortress 2'; '578080' = 'PUBG' }
    $launchRows = @()
    foreach ($launch in @($launches | Sort-Object When -Descending)) {
        $cheatName = $(if ($launch.Name) { $launch.Name } else { 'Cheat number ' + $launch.Id })
        $gameIds = @($launch.Games)
        # Without a name entry, a game saved with the same time is the game it was started for.
        if ($gameIds.Count -eq 0) { $gameIds = @($played | Where-Object { [Math]::Abs(($_.When - $launch.When).TotalSeconds) -le 2 } | ForEach-Object { $_.Id }) }
        $gameText = (@($gameIds | ForEach-Object { $(if ($gameNames[$_]) { $gameNames[$_] } else { 'game number ' + $_ }) }) -join ', ')
        if (-not $gameText) { $gameText = 'unknown game' }
        $launchRows += [pscustomobject]@{ LastLaunch = (Format-Time $launch.When); Cheat = $cheatName; Game = $gameText; Number = $launch.Id }
        $isCs = @($gameIds | Where-Object { $GameAppIds -contains $_ }).Count -gt 0
        Add-Finding $(if ($isCs) { 'High' } else { 'Info' }) 'ExLoader records' ('ExLoader launched the cheat {0} ({1})' -f $cheatName, $gameText) ('Last launch: {0}. Only the last launch of each cheat is saved. From {1}' -f (Format-Time $launch.When), (Join-Path $exRoot 'hive\ServerPacketId_ModificationsLocalData.hive')) $launch.When
    }
    Add-Section 'ExLoader: cheats launched' $launchRows

    $playedRows = @()
    foreach ($entry in @($played | Sort-Object When -Descending)) {
        $sameTime = @($launches | Where-Object { [Math]::Abs(($_.When - $entry.When).TotalSeconds) -le 2 })[0]
        $withCheat = $(if ($sameTime -and $sameTime.Name) { $sameTime.Name } elseif ($sameTime) { 'Cheat number ' + $sameTime.Id } else { '' })
        $cheatNote = $(if ($withCheat) { 'The cheat launched at that same time: {0}.' -f $withCheat } else { 'No single cheat has the same time saved.' })
        $gameName = $gameNames[$entry.Id]
        if (-not $gameName) { $gameName = 'Game number ' + $entry.Id }
        $playedRows += [pscustomobject]@{ When = (Format-Time $entry.When); Game = $gameName; Cheat = $withCheat; AppId = $entry.Id; ReadFrom = $entry.From }
        if ($GameAppIds -contains $entry.Id) {
            Add-Finding High 'ExLoader records' ('ExLoader lists {0} as a game it was used with' -f $gameName) ('Time saved for it: {0}. {2} From kAlreadyPlayedGames in {1}' -f (Format-Time $entry.When), $entry.From, $cheatNote) $entry.When
        }
        else {
            Add-Finding Info 'ExLoader records' ('ExLoader lists {0} as a game it was used with' -f $gameName) ('Time saved for it: {0}.' -f (Format-Time $entry.When)) $entry.When
        }
    }
    Add-Section 'ExLoader: games it was used with' $playedRows
}

Invoke-Check 'USN journal (deleted and renamed files)' -NeedsAdmin {
    if (-not $script:ScanOk) { throw 'Scan helper is unavailable.' }
    $exts = [string[]]@($Sig.Extensions + @('.pf'))
    $programExts = [string[]]@('.exe', '.dll', '.sys', '.scr')
    $strongWords = [string[]]@($Sig.Strong)
    $sinceUtc = $Since.ToFileTimeUtc()
    $rows = @()
    $journalRows = @()
    $prefetchDeletes = @()
    $mediaExts = @('.mp4', '.mkv', '.avi', '.mov', '.webm', '.flv', '.mp3', '.wav', '.ogg', '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp')
    $pending = @()
    $flagged = 0
    $seen = New-Object System.Collections.Generic.HashSet[string]
    # PowerShell compiles this tool's own helpers through a temporary DLL; those exact names are left out.
    $ownDlls = @('SsScan', 'SsNative', 'SsExl' | ForEach-Object { $_ -as [type] } | Where-Object { $_ } | ForEach-Object { $_.Assembly.GetName().Name + '.dll' })
    foreach ($drive in @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady -and $_.DriveFormat -eq 'NTFS' })) {
        $letter = $drive.Name.TrimEnd('\')
        $rep = [SsScan]::ReadUsn($letter, $sinceUtc, $exts, $programExts, $strongWords, 90)
        if ($rep.Mode -eq 'unprivileged') {
            Add-Skip 'USN journal' ('Drive {0} could only be read without privileges, which hides file names.' -f $letter)
            continue
        }
        if ($rep.JournalId -eq 0) {
            if ($letter -eq $env:SystemDrive -and $rep.Error -match 'error 1179') {
                Add-Finding Medium 'USN journal' ('No change journal on {0}' -f $letter) 'The journal is missing or was deleted. It normally always exists on the system drive.'
            }
            elseif ($rep.Error -match 'error 1179') { Add-Skip 'USN journal' ('Windows keeps no change journal on drive {0}, so files deleted there cannot be listed. That is common on drives other than the Windows one.' -f $letter) }
            else { Add-Skip 'USN journal' ('Drive {0} {1}' -f $letter, $rep.Error) }
            continue
        }
        if ($rep.Error) { Add-Skip 'USN journal' ('Drive {0} read stopped early, results are partial. {1}' -f $letter, $rep.Error) }
        if ($rep.Truncated) { Add-Skip 'USN journal' ('Drive {0} has too many records or the read ran out of time; results are partial.' -f $letter) }
        if ($rep.SkippedBytes -gt 0) {
            Add-Skip 'USN journal' ('{1} KB of the journal on {0} is damaged on disk and was stepped over. Events stored there are missing; everything else was read.' -f $letter, [long][Math]::Ceiling($rep.SkippedBytes / 1KB))
        }
        # The journal is a fixed-size ring: once full, the oldest records are overwritten.
        $oldest = ConvertFrom-FileTimeSafe $rep.FirstStamp
        if ($oldest -and $oldest -ge $Since) {
            $level = $(if ($letter -eq $env:SystemDrive) { 'Medium' } else { 'Info' })
            Add-Finding $level 'USN journal' ('The change journal on {0} only goes back {1:N1} hours' -f $letter, ($Now - $oldest).TotalHours) 'Older records were overwritten, so deletions before this time cannot be seen. Heavy disk activity does this (builds, installs, updates); so does flooding the journal on purpose.' $oldest
        }
        # Items that left a Recycle Bin, for the "last emptied" check.
        $script:BinJournal[$letter] = $oldest
        foreach ($bp in $rep.BinPurges) {
            $script:BinPurges += [pscustomobject]@{ Drive = $letter; When = [DateTime]::FromFileTimeUtc([long]$bp[0]).ToLocalTime(); Folder = ([string]$bp[1]).TrimEnd('\') }
        }

        $created = ConvertFrom-FileTimeSafe $rep.JournalId
        $journalRows += [pscustomobject]@{ Drive = $letter; JournalCreated = (Format-Time $created); DeleteAndRenameRecords = $rep.Records }
        if ($letter -eq $env:SystemDrive -and $created -and $created -ge $Now.AddDays(-3) -and $created -gt $os.InstallDate.AddDays(1)) {
            Add-Finding Medium 'USN journal' 'The file change journal was recreated recently' 'Deleting the journal wipes the record of deleted files. It is a common step before a screenshare.' $created
        }

        foreach ($it in $rep.Items) {
            $kind = [string]$it[0]
            $when = [DateTime]::FromFileTimeUtc([long]$it[1]).ToLocalTime()
            $name = [string]$it[2]
            $old = [string]$it[3]
            $parent = ([string]$it[4]).TrimEnd('\')
            $isDir = [bool]$it[5]
            $known = [bool]$parent
            if ($when -ge $Now.AddMinutes(-1) -and $ownDlls -contains $name) { continue }
            # Windows rewrites its own memory files all the time.
            if ($kind -eq 'content replaced' -and $parent -match '^[A-Za-z]:$' -and $name -match '(?i)^(pagefile|hiberfil|swapfile)\.sys$') { continue }
            $full = $(if ($known) { $parent + '\' + $name } else { $letter + '\(folder no longer exists)\' + $name })
            if (-not $seen.Add(('{0}|{1}|{2}' -f $kind, $when.ToString('yyyyMMddHHmmss'), $full))) { continue }
            $inWindow = $when -ge $Since
            $ext = [IO.Path]::GetExtension($name).ToLower()
            $hit = Test-Name $full
            $detail = $full
            if ($kind -eq 'renamed') {
                $detail = '{0}  (was: {1})' -f $full, $old
                if (-not $hit) { $hit = Test-Name $old }
            }
            $listed = $false

            if ($kind -eq 'file deleted' -and $ext -eq '.pf' -and $parent -like '*\Windows\Prefetch') {
                if ($inWindow) { $prefetchDeletes += [pscustomobject]@{ When = $when; Name = $name } }
                if ($hit) { Add-Finding $hit.Level 'USN journal' ("Deleted Prefetch entry matches '{0}'" -f $hit.Word) $name $when }
                $listed = $inWindow
            }
            elseif ($hit -and ($hit.Level -eq 'High' -or $isDir -or $kind -eq 'renamed' -or $Sig.Extensions -contains $ext)) {
                # A video, sound or picture named after a cheat is a clip or a screenshot, not a program.
                $media = (-not $isDir) -and ($mediaExts -contains $ext)
                $level = $(if ($media) { 'Info' } else { $hit.Level })
                Add-Finding $level 'USN journal' ("{0}: name matches '{1}'" -f ($kind.Substring(0, 1).ToUpper() + $kind.Substring(1)), $hit.Word) ($detail + $(if ($media) { '  (media file)' } else { '' })) $when
                $listed = $true
            }
            elseif ($script:ReInvisible.IsMatch($name)) {
                Add-Finding Medium 'USN journal' ('{0}: the name contains invisible characters' -f ($kind.Substring(0, 1).ToUpper() + $kind.Substring(1))) $detail $when
                $listed = $true
            }
            elseif ($inWindow -and -not $isDir -and $known -and (Test-UserArea $full)) {
                # Held back and grouped by folder below, so one build or uninstall is one finding, not dozens.
                $title = 'Program or archive deleted'
                if ($kind -eq 'content replaced') { $title = 'Program file was overwritten in place' }
                elseif ($kind -eq 'renamed') { $title = 'Program renamed to a different file type' }
                $pending += [pscustomobject]@{ Title = $title; Folder = $parent; Name = $name; Detail = $detail; When = $when }
                $listed = $true
            }
            elseif ($inWindow -and -not $isDir) { $listed = $true }

            if ($listed -and $rows.Count -lt 1500) {
                $rows += [pscustomobject]@{ When = (Format-Time $when); Event = $kind; Path = $detail }
            }
        }
    }
    $groups = @{}
    $order = @()
    foreach ($item in $pending) {
        $key = ($item.Title + '|' + $item.Folder).ToLower()
        if (-not $groups.ContainsKey($key)) { $groups[$key] = New-Object System.Collections.ArrayList; $order += $key }
        [void]$groups[$key].Add($item)
    }
    foreach ($key in $order) {
        $members = $groups[$key]
        $first = $members[0]
        $hint = $(if ($first.Title -eq 'Program file was overwritten in place') { ' Swapping a cheat for a clean file of the same name looks like this.' } else { '' })
        if ($members.Count -le 3) {
            foreach ($item in $members) {
                if ($flagged -lt 40) { Add-Finding Medium 'USN journal' $item.Title ($item.Detail + $(if ($hint) { '.' + $hint } else { '' })) $item.When }
                $flagged++
            }
        }
        else {
            $names = @()
            foreach ($item in $members) { if ($names -notcontains $item.Name) { $names += $item.Name } }
            $latest = ($members | Sort-Object When | Select-Object -Last 1).When
            $sample = ($names | Select-Object -First 4) -join ', '
            $more = $(if ($names.Count -gt 4) { ' and {0} more' -f ($names.Count - 4) } else { '' })
            if ($flagged -lt 40) {
                Add-Finding Medium 'USN journal' ('{0}: {1} events in one folder' -f $first.Title, $members.Count) ('{0}: {1}{2}.{3} A compiler output folder or an uninstall looks like this too. All of them are in the report section.' -f $first.Folder, $sample, $more, $hint) $latest
            }
            $flagged++
        }
    }
    if ($flagged -gt 40) { Add-Skip 'USN journal' ('{0} deletion or rename findings in user folders; only the first 40 are listed as findings. The rest are in the report section.' -f $flagged) }

    if ($prefetchDeletes.Count -gt 40) {
        Add-Finding Medium 'USN journal' ('{0} Prefetch entries were deleted in the scan window' -f $prefetchDeletes.Count) 'Windows trims Prefetch by itself when it is full, but a wipe looks the same.' ($prefetchDeletes | Sort-Object When | Select-Object -Last 1).When
    }
    else {
        foreach ($pf in ($prefetchDeletes | Select-Object -First 15)) {
            Add-Finding Medium 'USN journal' 'A Prefetch entry was deleted' ($pf.Name -replace '-[0-9A-Fa-f]{8}\.pf$', '') $pf.When
        }
    }
    Add-Section 'USN journal' $journalRows
    Add-Section ('USN journal: files deleted or renamed in the last {0} h, plus name matches' -f $Hours) ($rows | Sort-Object When -Descending)
}

Invoke-Check 'Recycle Bin (last emptied)' {
    $rows = @()
    foreach ($state in $script:BinState) {
        $letter = $state.Drive
        $purges = @($script:BinPurges | Where-Object { $_.Drive -eq $letter -and $_.Folder -ieq $state.Folder.TrimEnd('\') } | Sort-Object When)
        $hasJournal = $script:BinJournal.ContainsKey($letter)
        $lastWhen = $null
        $lastCount = 0
        $bulkWhen = $null
        $bulkCount = 0
        # Walk back through the removals; ones no more than 5 s apart left the bin together.
        $i = $purges.Count - 1
        while ($i -ge 0) {
            $end = $purges[$i].When
            $n = 1
            while ($i -gt 0 -and ($purges[$i].When - $purges[$i - 1].When).TotalSeconds -le 5) { $n++; $i-- }
            $i--
            if (-not $lastWhen) { $lastWhen = $end; $lastCount = $n }
            if ($n -ge 2) { $bulkWhen = $end; $bulkCount = $n; break }
        }
        $holds = '{0} item(s) in the bin now' -f $state.ItemsNow
        $binShort = ''
        $binWarn = $false
        $binHint = $(if ($IsAdmin) { ' This drive has no readable change journal, so there is no exact record.' } else { ' Run as administrator for the exact record from the change journal.' })
        if ($lastWhen) {
            # Several items at once, or nothing left afterwards, is what emptying looks like.
            $emptied = ($lastCount -ge 2) -or ($state.ItemsNow -eq 0)
            if ($emptied) {
                $level = $(if ($lastWhen -ge $Since) { 'Medium' } else { 'Info' })
                $title = $(if ($lastWhen -ge $Since) { 'Recycle Bin on {0} was emptied in the scan window' } else { 'Recycle Bin on {0} was last emptied' }) -f $letter
                Add-Finding $level 'Recycle Bin' $title ('{0} item(s) left the bin at once; {1}. From the change journal.' -f $lastCount, $holds) $lastWhen
                $binShort = 'emptied {0} ({1} item(s) left at once)' -f (Format-Time $lastWhen), $lastCount
                $binWarn = ($lastWhen -ge $Since)
            }
            else {
                $extra = $(if ($bulkWhen) { ' The last time several items left at once ({0}) was {1}.' -f $bulkCount, (Format-Time $bulkWhen) } else { ' The journal holds no earlier emptying.' })
                Add-Finding Info 'Recycle Bin' ('One item last left the Recycle Bin on {0}' -f $letter) ('Restored or deleted for good; {0}.{1} From the change journal.' -f $holds, $extra) $lastWhen
                if ($bulkWhen) { $binShort = 'emptied {0} ({1} items); one item left {2}' -f (Format-Time $bulkWhen), $bulkCount, (Format-Time $lastWhen); $binWarn = ($bulkWhen -ge $Since) }
                else { $binShort = 'no emptying on record; one item left {0}' -f (Format-Time $lastWhen) }
            }
        }
        elseif ($hasJournal) {
            $from = $(if ($script:BinJournal[$letter]) { Format-Time $script:BinJournal[$letter] } else { 'its start' })
            Add-Finding Info 'Recycle Bin' ('No emptying on record for the Recycle Bin on {0}' -f $letter) ('Nothing has left this bin since the change journal begins ({0}); {1}. The bin folder itself last changed {2} (an item added, restored or removed).' -f $from, $holds, (Format-Time $state.Changed))
            $binShort = 'not emptied since {0}, where the record begins' -f $from
        }
        elseif ($state.ItemsNow -eq 0) {
            $level = $(if ($state.Changed -ge $Since) { 'Medium' } else { 'Info' })
            $title = $(if ($state.Changed -ge $Since) { 'Recycle Bin on {0} is empty and changed in the scan window' } else { 'Recycle Bin on {0} is empty; it last changed' }) -f $letter
            Add-Finding $level 'Recycle Bin' $title ('The bin folder last changed at this time: it was emptied then, or its last item was restored.' + $binHint) $state.Changed
            $binShort = 'empty; emptied or last item restored {0}' -f (Format-Time $state.Changed)
            $binWarn = ($state.Changed -ge $Since)
        }
        else {
            Add-Finding Info 'Recycle Bin' ('Recycle Bin on {0} last changed' -f $letter) ('{0}. An item was added, restored or removed at this time.{1}' -f $holds, $binHint) $state.Changed
            $binShort = 'time of last emptying unknown; bin last changed {0}' -f (Format-Time $state.Changed)
        }
        $script:BinSummary.Add([pscustomobject]@{ Item = ('Recycle Bin {0}' -f $letter); Value = ('{0}; {1} item(s) in it now' -f $binShort, $state.ItemsNow); Warn = $binWarn })
        $rows += [pscustomobject]@{
            Drive = $letter
            ItemsNow = $state.ItemsNow
            FolderLastChanged = (Format-Time $state.Changed)
            LastRemoval = $(if ($lastWhen) { Format-Time $lastWhen } else { '' })
            ItemsRemovedThen = $(if ($lastWhen) { [string]$lastCount } else { '' })
            LastBulkRemoval = $(if ($bulkWhen) { '{0} ({1} items)' -f (Format-Time $bulkWhen), $bulkCount } else { '' })
            JournalBegins = $(if ($hasJournal -and $script:BinJournal[$letter]) { Format-Time $script:BinJournal[$letter] } else { '' })
        }
    }
    Add-Section 'Recycle Bin: when it was last emptied' $rows
}

Invoke-Check 'Program paths in system process memory' {
    if (-not $script:ScanOk) { throw 'Scan helper is unavailable.' }
    $targets = @()
    foreach ($shell in @(Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
        $targets += [pscustomobject]@{ Label = 'explorer.exe'; Id = $shell.Id }
    }
    if ($IsAdmin) {
        foreach ($svcName in 'DPS', 'PcaSvc', 'DiagTrack') {
            $svc = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $svcName) -ErrorAction SilentlyContinue
            if ($svc -and $svc.ProcessId -gt 0) { $targets += [pscustomobject]@{ Label = 'the ' + $svcName + ' service'; Id = [int]$svc.ProcessId } }
        }
    }
    else { Add-Skip 'Program paths in system process memory' 'The DPS, PcaSvc and DiagTrack services need administrator rights; only explorer.exe was read.' }

    $rows = @()
    $seen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    $flagged = 0
    $goneCount = 0
    $builds = @{}
    foreach ($t in $targets) {
        $rep = [SsScan]::ExtractPaths($t.Id, 45)
        if ($rep.Error) { Add-Skip 'Program paths in system process memory' ('{0}: {1}' -f $t.Label, $rep.Error); continue }
        if ($rep.TimedOut) { Add-Skip 'Program paths in system process memory' ('{0}: stopped after 45 seconds; results are partial.' -f $t.Label) }
        foreach ($raw in $rep.Paths) {
            $path = Convert-DevicePath $raw
            if (-not $seen.Add($path)) { continue }
            $note = ''
            $hit = Test-Name $path
            if ($hit) {
                $res = Resolve-Hit $hit $path
                $gone = Test-FileGone $path
                Add-Finding $res.Level 'Process memory' ("Program path held by {0} matches '{1}'" -f $t.Label, $hit.Word) ('{0}{1}{2}' -f $path, $res.Note, $(if ($gone) { ' (file no longer exists)' } else { '' }))
                $note = 'name match: ' + $hit.Word
            }
            elseif (Test-DriveGone $path) {
                if ($flagged -lt 40) { Add-Finding Medium 'Process memory' ('Program on a drive that is no longer connected was seen by {0}' -f $t.Label) $path }
                $flagged++
                $note = 'drive not connected'
            }
            elseif ($script:ReArchiveRun.IsMatch($path)) {
                if ($flagged -lt 40) { Add-Finding Medium 'Process memory' ('Program run straight out of an archive was seen by {0}' -f $t.Label) $path }
                $flagged++
                $note = 'run from an archive'
            }
            elseif ($script:ReInvisible.IsMatch($path)) {
                if ($flagged -lt 40) { Add-Finding Medium 'Process memory' ('Program path with invisible characters was seen by {0}' -f $t.Label) $path }
                $flagged++
                $note = 'invisible characters'
            }
            elseif ((Test-UserArea $path) -and (Test-FileGone $path)) {
                # No time is attached to these, and old installers look the same, so they are only counted.
                $goneCount++
                $note = 'file no longer exists'
            }
            if ($note -and $rows.Count -lt 600) { $rows += [pscustomobject]@{ SeenBy = $t.Label; Path = $path; Note = $note } }
        }
        foreach ($entry in $rep.DpsEntries) {
            $parts = $entry -split '\|', 2
            if ($parts.Count -ne 2) { continue }
            $key = $parts[0].ToLower()
            if (-not $builds.ContainsKey($key)) { $builds[$key] = New-Object System.Collections.Generic.HashSet[string] }
            [void]$builds[$key].Add($parts[1])
        }
    }
    if ($flagged -gt 40) { Add-Skip 'Program paths in system process memory' ('{0} paths qualified; only the first 40 are listed as findings. The rest are in the report section.' -f $flagged) }
    if ($goneCount -gt 0) {
        Add-Finding Info 'Process memory' ('{0} program(s) seen since sign-in no longer exist' -f $goneCount) 'Listed in the report section "Process memory: program paths worth a look". Old installers look the same; compare the names with the deleted-file times from the USN journal.'
    }

    $buildRows = @()
    $doubles = @()
    foreach ($name in $builds.Keys) {
        $stamps = @($builds[$name] | Sort-Object)
        $hit = Test-Name $name
        if ($hit) { Add-Finding $hit.Level 'Process memory' ("Program recorded by the DPS service matches '{0}'" -f $hit.Word) $name }
        $note = ''
        if ($stamps.Count -ge 2) {
            # Windows ships cmd, powershell and others in a 64-bit and a 32-bit copy; those are two builds by design.
            $twin = $false
            foreach ($sub in '', 'WindowsPowerShell\v1.0\', 'wbem\') {
                if ((Test-Path -LiteralPath (Join-Path $env:WINDIR ('System32\' + $sub + $name))) -and (Test-Path -LiteralPath (Join-Path $env:WINDIR ('SysWOW64\' + $sub + $name)))) { $twin = $true }
            }
            if ($twin) { $note = 'Windows has a 64-bit and a 32-bit copy' }
            else { $doubles += [pscustomobject]@{ Name = $name; Stamps = ($stamps -join ', ') } }
        }
        if ($hit -or $stamps.Count -ge 2) { $buildRows += [pscustomobject]@{ Program = $name; BuildTimes = ($stamps -join ', '); Note = $note } }
    }
    if ($doubles.Count -gt 0 -and $doubles.Count -le 6) {
        foreach ($d in $doubles) {
            Add-Finding Medium 'Process memory' 'Two different builds of the same program name ran since boot' ('{0}: build times {1}. A cheat swapped for a clean file of the same name looks like this; so do an update, a rebuild, or two installed copies.' -f $d.Name, $d.Stamps)
        }
    }
    elseif ($doubles.Count -gt 6) {
        $sample = (($doubles | Sort-Object Name | Select-Object -First 6 | ForEach-Object { $_.Name }) -join ', ')
        Add-Finding Medium 'Process memory' ('{0} program names ran in two different builds since boot' -f $doubles.Count) ('{0} and {1} more, all in the report section. A cheat swapped for a clean file of the same name looks like this; so do updates, a compiler rebuilding its output, or two installed copies.' -f $sample, ($doubles.Count - 6))
    }
    Add-Section 'Process memory: program paths worth a look' $rows
    Add-Section 'Process memory: DPS program records (name matches and double builds)' $buildRows
}

Invoke-Check 'Registry traces' {
    $rows = @()
    foreach ($hive in 'HKCU:', 'HKLM:') {
        $key = Get-Item -LiteralPath ($hive + '\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun') -ErrorAction SilentlyContinue
        if (-not $key) { continue }
        foreach ($n in $key.GetValueNames()) {
            $blocked = [string]$key.GetValue($n)
            Add-Finding Medium 'Registry traces' 'A program is blocked from starting by policy (DisallowRun)' ('{0}, set in {1}. Screenshare tools get blocked this way.' -f $blocked, $hive.TrimEnd(':'))
            $rows += [pscustomobject]@{ Source = 'DisallowRun'; Name = $blocked }
        }
    }
    foreach ($cp in 'HKLM:\SOFTWARE\Microsoft\Command Processor', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Command Processor', 'HKCU:\Software\Microsoft\Command Processor') {
        $auto = [string](Get-ItemProperty -LiteralPath $cp -ErrorAction SilentlyContinue).AutoRun
        if ($auto) {
            Add-Finding Medium 'Registry traces' 'A command runs automatically every time cmd.exe starts (AutoRun)' ('{0}: {1}' -f $cp, $auto)
            $rows += [pscustomobject]@{ Source = 'cmd AutoRun'; Name = $auto }
        }
    }
    $noLog = (Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\Settings' -ErrorAction SilentlyContinue).NoLog
    if ($noLog -eq 1) {
        Add-Finding Medium 'Registry traces' 'UserAssist logging is switched off (NoLog)' 'Windows stops recording programs started from Explorer.'
    }
    $track = (Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -ErrorAction SilentlyContinue).Start_TrackProgs
    if ($track -eq 0) {
        Add-Finding Info 'Registry traces' 'App-launch tracking is switched off (Start_TrackProgs)' 'UserAssist records nothing while this is off. It is also an ordinary privacy setting.'
    }

    # Program names Windows remembers in a few less obvious places.
    $names = @()
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\DirectInput' -ErrorAction SilentlyContinue)) {
        $n = [string]$k.GetValue('Name')
        if (-not $n) { $n = $k.PSChildName }
        $names += [pscustomobject]@{ Source = 'DirectInput (programs that read input devices)'; Name = $n }
    }
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Tracing', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Tracing') {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            if ($k.PSChildName -notmatch '_RASAPI32$') { continue }
            $names += [pscustomobject]@{ Source = 'Tracing (programs that opened network connections)'; Name = ($k.PSChildName -replace '_RASAPI32$', '') }
        }
    }
    $openWith = Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.dll\OpenWithList' -ErrorAction SilentlyContinue
    if ($openWith) {
        foreach ($n in $openWith.GetValueNames()) {
            if ($n -eq 'MRUList') { continue }
            $names += [pscustomobject]@{ Source = 'Programs used to open .dll files'; Name = [string]$openWith.GetValue($n) }
        }
    }
    foreach ($ext in '.exe', '.dll', '.sys', '.zip', '.rar', '.7z') {
        $recent = Get-Item -LiteralPath ('HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\' + $ext) -ErrorAction SilentlyContinue
        if (-not $recent) { continue }
        foreach ($n in $recent.GetValueNames()) {
            if ($n -eq 'MRUListEx') { continue }
            $data = $recent.GetValue($n)
            if (-not ($data -is [byte[]])) { continue }
            $text = [Text.Encoding]::Unicode.GetString($data)
            $nul = $text.IndexOf([char]0)
            if ($nul -gt 0) { $text = $text.Substring(0, $nul) }
            if ($text) { $names += [pscustomobject]@{ Source = 'RecentDocs (recently opened files)'; Name = $text } }
        }
    }
    $seen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $names) {
        if (-not $entry.Name -or -not $seen.Add($entry.Source + '|' + $entry.Name)) { continue }
        $hit = Test-Name $entry.Name
        if ($hit) { Add-Finding $hit.Level 'Registry traces' ("Program name kept by Windows matches '{0}'" -f $hit.Word) ('{0} - {1}' -f $entry.Name, $entry.Source) }
        if ($rows.Count -lt 500) { $rows += $entry }
    }
    Add-Section 'Registry traces: program names' $rows
}

Invoke-Check 'Other execution traces' {
    $rows = @()
    # .NET programs leave one usage log per program name.
    foreach ($dir in 'CLR_v4.0', 'CLR_v4.0_32') {
        $logs = Join-Path $env:LOCALAPPDATA ('Microsoft\' + $dir + '\UsageLogs')
        foreach ($f in @(Get-ChildItem -LiteralPath $logs -Filter '*.log' -File -ErrorAction SilentlyContinue)) {
            $name = $f.BaseName
            $hit = Test-Name $name
            if ($hit) { Add-Finding $hit.Level 'Other execution traces' ("A .NET program that ran matches '{0}'" -f $hit.Word) $name $f.LastWriteTime }
            if ($hit -or $f.LastWriteTime -ge $Since) { $rows += [pscustomobject]@{ When = (Format-Time $f.LastWriteTime); Source = '.NET usage log'; Name = $name } }
        }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA 'CrashDumps') -Filter '*.dmp' -File -ErrorAction SilentlyContinue)) {
        $name = $f.Name -replace '\.\d+\.dmp$', ''
        $hit = Test-Name $name
        if ($hit) { Add-Finding $hit.Level 'Other execution traces' ("A program that crashed matches '{0}'" -f $hit.Word) $name $f.LastWriteTime }
        if ($hit -or $f.LastWriteTime -ge $Since) { $rows += [pscustomobject]@{ When = (Format-Time $f.LastWriteTime); Source = 'Crash dump'; Name = $name } }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $env:APPDATA 'Microsoft\Windows\Recent') -Filter '*.lnk' -File -ErrorAction SilentlyContinue)) {
        $name = $f.BaseName
        $ext = [IO.Path]::GetExtension($name).ToLower()
        $hit = Test-Name $name
        if ($hit -and ($hit.Level -eq 'High' -or -not $ext -or $Sig.Extensions -contains $ext)) {
            Add-Finding $hit.Level 'Other execution traces' ("A recently opened item matches '{0}'" -f $hit.Word) $name $f.LastWriteTime
        }
        if ($f.LastWriteTime -ge $Since -and $Sig.Extensions -contains $ext) { $rows += [pscustomobject]@{ When = (Format-Time $f.LastWriteTime); Source = 'Recent items'; Name = $name } }
    }
    # Trace-wiping commands typed into PowerShell (only matching lines are read out).
    $history = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (Test-Path -LiteralPath $history) {
        $wipe = 'usn\s+deletejournal|wevtutil(\.exe)?\s+(cl|clear-log)|clear-eventlog|(remove-item|del|erase|rd|rmdir)\b.*prefetch|(sc|net)(\.exe)?\s+stop\s+(sysmain|dps|pcasvc|eventlog|diagtrack|bam)|stop-service\b.*(sysmain|dps|pcasvc|eventlog|diagtrack)|vssadmin\s+delete|cipher\s+/w'
        $shown = 0
        foreach ($line in [IO.File]::ReadAllLines($history)) {
            if ($line -notmatch ('(?i)' + $wipe)) { continue }
            if ($shown -ge 15) { break }
            $shown++
            $text = $line.Trim()
            if ($text.Length -gt 200) { $text = $text.Substring(0, 200) + ' ...' }
            Add-Finding Medium 'Other execution traces' 'A trace-wiping command is in the PowerShell history' $text
        }
    }
    Add-Section ('Other execution traces in the last {0} h, plus name matches' -f $Hours) ($rows | Sort-Object When -Descending)
}

Invoke-Check 'USB storage' {
    $present = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | Where-Object { $_.PNPDeviceID -like 'USBSTOR*' } | ForEach-Object { $_.PNPDeviceID.ToUpper() })
    $rows = @()
    $seen = @{}
    foreach ($e in (Get-EventsSafe @{ LogName = 'Microsoft-Windows-Kernel-PnP/Configuration'; Id = 410; StartTime = $Since } 1000)) {
        if ($e.Properties.Count -lt 1) { continue }
        $device = [string]$e.Properties[0].Value
        if ($device -notlike 'USBSTOR\*') { continue }
        $key = $device.ToUpper()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $plugged = $present -contains $key
        $rows += [pscustomobject]@{ LastConnected = (Format-Time $e.TimeCreated); Device = $device; StillPluggedIn = [string]$plugged }
        if ($plugged) {
            Add-Finding Info 'USB storage' 'A USB storage device was connected in the scan window' $device $e.TimeCreated
        }
        else {
            Add-Finding Medium 'USB storage' 'A USB storage device was connected in the scan window and is no longer plugged in' ('{0}. Cheats are often run from a stick that is pulled out before the check.' -f $device) $e.TimeCreated
        }
    }
    Add-Section ('USB storage connected in the last {0} h' -f $Hours) $rows
}

Invoke-Check 'Downloads and disguised programs' {
    $deadline = (Get-Date).AddSeconds(60)
    $timedOut = $false
    # Extensions that normally hold program code; anything else that is a program inside is disguised.
    $codeExts = @('.exe', '.dll', '.sys', '.scr', '.ocx', '.cpl', '.drv', '.efi', '.mui', '.node', '.pyd', '.ax', '.tlb', '.winmd',
        '.acm', '.com', '.bin', '.dat', '.tmp', '.old', '.bak', '.vst3', '.aax', '.8bf', '.asi', '.flt', '.x64', '.x86', '.xll',
        '.rll', '.tsp', '.ime', '.msi', '.msp', '.part', '.crdownload', '.download', '.partial')
    # Extensions people rename a cheat to. Programs under any other odd extension are only listed.
    $coverExts = @('', '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.ico', '.webp', '.txt', '.log', '.cfg', '.ini', '.json', '.xml',
        '.pdf', '.doc', '.docx', '.mp3', '.mp4', '.wav', '.avi', '.mkv', '.html', '.csv', '.db', '.zip', '.rar', '.7z')
    $desktop = [Environment]::GetFolderPath('Desktop')
    $downloads = Join-Path $env:USERPROFILE 'Downloads'
    $queue = New-Object System.Collections.Generic.Queue[object]
    foreach ($r in @(@($desktop, 3), @($downloads, 3), @([Environment]::GetFolderPath('MyDocuments'), 3), @($env:TEMP, 1))) {
        if ($r[0] -and (Test-Path -LiteralPath $r[0])) { $queue.Enqueue([pscustomobject]@{ Path = [string]$r[0]; Left = [int]$r[1] }) }
    }
    $visited = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    $originRows = @()
    $disguisedRows = @()
    $coverCount = 0
    $otherCount = 0
    $buffer = New-Object byte[] 1024
    while ($queue.Count -gt 0) {
        if ((Get-Date) -gt $deadline) { $timedOut = $true; break }
        $node = $queue.Dequeue()
        if (-not $visited.Add($node.Path.TrimEnd('\'))) { continue }
        try { $infos = (New-Object IO.DirectoryInfo $node.Path).GetFileSystemInfos() } catch { continue }
        foreach ($fi in $infos) {
            if (($fi.Attributes -band [IO.FileAttributes]::Directory) -ne 0) {
                if (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $fi.Name -eq 'node_modules' -or $fi.Name -eq '.git') { continue }
                if ($node.Left -gt 0) { $queue.Enqueue([pscustomobject]@{ Path = $fi.FullName; Left = $node.Left - 1 }) }
                continue
            }
            $ext = $fi.Extension.ToLower()
            if ($Sig.Extensions -contains $ext) {
                # Where a downloaded program or archive came from (the browser records it on the file).
                $inDownloadArea = $fi.FullName.StartsWith($desktop + '\', [StringComparison]::OrdinalIgnoreCase) -or $fi.FullName.StartsWith($downloads + '\', [StringComparison]::OrdinalIgnoreCase)
                if (-not $inDownloadArea) { continue }
                $zone = @(Get-Content -LiteralPath $fi.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)
                $hosts = @()
                foreach ($line in $zone) {
                    if ($line -match '^(HostUrl|ReferrerUrl)=(.+)$') {
                        try { $h = ([uri]$Matches[2]).Host } catch { $h = '' }
                        if ($h -and $hosts -notcontains $h) { $hosts += $h }
                    }
                }
                if ($hosts.Count -eq 0) { continue }
                $from = $hosts -join ', '
                $m = $script:ReDomain.Match($from)
                if ($m.Success) {
                    Add-Finding High 'Download origin' ("File was downloaded from a site matching '{0}'" -f $m.Value.ToLower()) ('{0} (from {1})' -f $fi.FullName, $from) $fi.CreationTime
                }
                elseif ($script:ReDomainInfo.IsMatch($from)) {
                    Add-Finding Medium 'Download origin' 'File was downloaded from a cheat forum or shop' ('{0} (from {1})' -f $fi.FullName, $from) $fi.CreationTime
                }
                if ($m.Success -or $script:ReDomainInfo.IsMatch($from) -or $fi.CreationTime -ge $Since) {
                    $originRows += [pscustomobject]@{ Downloaded = (Format-Time $fi.CreationTime); File = $fi.FullName; From = $from }
                }
                continue
            }
            if ($codeExts -contains $ext -or $fi.Length -lt 4096) { continue }
            # A file that starts like a Windows program but carries another extension.
            try {
                $stream = New-Object IO.FileStream $fi.FullName, 'Open', 'Read', 'ReadWrite'
                try { $read = $stream.Read($buffer, 0, $buffer.Length) } finally { $stream.Dispose() }
            }
            catch { continue }
            if ($read -lt 256 -or $buffer[0] -ne 0x4D -or $buffer[1] -ne 0x5A) { continue }
            $lfanew = [BitConverter]::ToInt32($buffer, 0x3C)
            if ($lfanew -le 0 -or $lfanew + 4 -gt $read) { continue }
            if ($buffer[$lfanew] -ne 0x50 -or $buffer[$lfanew + 1] -ne 0x45 -or $buffer[$lfanew + 2] -ne 0 -or $buffer[$lfanew + 3] -ne 0) { continue }
            $cover = $coverExts -contains $ext
            if ($cover) {
                $coverCount++
                if ($coverCount -le 40) {
                    Add-Finding Medium 'Disguised programs' ("A program is stored with a '{0}' extension" -f $(if ($ext) { $ext } else { '(none)' })) $fi.FullName $fi.LastWriteTime
                }
            }
            else {
                $otherCount++
                if ($otherCount -gt 60) { continue }
            }
            $disguisedRows += [pscustomobject]@{ Flagged = $(if ($cover) { 'yes' } else { '' }); File = $fi.FullName; SizeKB = [long]($fi.Length / 1KB); Created = (Format-Time $fi.CreationTime); Modified = (Format-Time $fi.LastWriteTime) }
        }
    }
    if ($timedOut) { Add-Skip 'Downloads and disguised programs' 'Stopped after 60 seconds; the scan is incomplete.' }
    if ($coverCount -gt 40) { Add-Skip 'Downloads and disguised programs' ('{0} programs under a cover extension were found; only the first 40 are listed as findings.' -f $coverCount) }
    if ($otherCount -gt 60) { Add-Skip 'Downloads and disguised programs' ('{0} programs under other unusual extensions were found; only the first 60 are in the report section.' -f $otherCount) }
    Add-Section 'Download origins (name matches and recent downloads)' $originRows
    Add-Section 'Programs stored under a different file extension' $disguisedRows
}

Invoke-Check 'PCA launch records' {
    foreach ($root in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat', 'HKCU:\Software\Policies\Microsoft\Windows\AppCompat') {
        $off = (Get-ItemProperty -LiteralPath $root -ErrorAction SilentlyContinue).DisablePCA
        if ($off -eq 1) {
            Add-Finding Medium 'PCA launch records' 'The Program Compatibility Assistant is switched off by policy (DisablePCA)' ('Set in {0}. Windows then stops recording programs started from Explorer.' -f $root)
        }
    }
    $dir = Join-Path $env:WINDIR 'appcompat\pca'
    $dic = Join-Path $dir 'PcaAppLaunchDic.txt'
    if (-not (Test-Path -LiteralPath $dic)) {
        Add-Skip 'PCA launch records' 'This Windows version keeps no PCA launch file (Windows 11 22H2 and later do).'
        return
    }
    if ((Get-Item -LiteralPath $dic).IsReadOnly) {
        Add-Finding Medium 'PCA launch records' 'The PCA launch file is set to read-only' ('{0}. Windows cannot add new entries to it in this state.' -f $dic)
    }
    $bytes = Read-SharedBytes $dic
    $text = ''
    try { $text = (New-Object Text.UTF8Encoding $false, $true).GetString($bytes) } catch { $text = [Text.Encoding]::Default.GetString($bytes) }
    $rows = @()
    $pending = @()
    $total = 0
    $newest = $null
    foreach ($line in ($text -split "`r?`n")) {
        $cut = $line.LastIndexOf('|')
        if ($cut -lt 3) { continue }
        $path = $line.Substring(0, $cut)
        $when = $null
        try {
            $when = [DateTime]::ParseExact($line.Substring($cut + 1).Trim(), 'yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
        }
        catch { continue }
        $total++
        if (-not $newest -or $when -gt $newest) { $newest = $when }
        $inWindow = $when -ge $Since
        $gone = Test-FileGone $path
        $note = ''
        $sigText = ''
        $hit = Test-Name $path
        if ($hit) {
            $res = Resolve-Hit $hit $path
            Add-Finding $res.Level 'PCA launch records' ("Program started from Explorer matches '{0}'" -f $hit.Word) ('{0}{1}{2}' -f $path, $res.Note, $(if ($gone) { ' (file no longer exists)' } else { '' })) $when
            $note = 'name match: ' + $hit.Word
        }
        if ($inWindow) {
            if (Test-DriveGone $path) {
                Add-Finding Medium 'PCA launch records' 'Program was started from a drive that is no longer connected' $path $when
                $note = 'drive not connected'
            }
            elseif ($script:ReArchiveRun.IsMatch($path)) {
                Add-Finding Medium 'PCA launch records' 'Program was started straight out of an archive' $path $when
                $note = 'run from an archive'
            }
            elseif (-not (Test-SystemArea $path)) {
                if ($gone) {
                    $note = 'file no longer exists'
                    $pending += [pscustomobject]@{ Title = 'Program started in the scan window no longer exists'; Folder = (Split-Path -Parent $path); Name = (Split-Path -Leaf $path); Detail = $path; When = $when }
                }
                else {
                    $sig = Get-SigInfo $path
                    $sigText = $sig.Status
                    Add-RanProgram $path $when 'PCA launch file'
                    if ($sig.Status -ne 'Valid') { $note = 'unsigned' }
                }
            }
        }
        if ($inWindow -or $hit) {
            $rows += [pscustomobject]@{ Started = (Format-Time $when); Program = $path; Signature = $sigText; Note = $note }
        }
    }
    $count = Add-GroupedFindings 'PCA launch records' $pending 15
    if ($count -gt 15) { Add-Skip 'PCA launch records' ('{0} deleted programs qualified; only the first 15 are listed. The rest are in the report section.' -f $count) }
    if ($total -eq 0) {
        Add-Finding Medium 'PCA launch records' 'The PCA launch file is empty' ('{0} normally lists every program started from Explorer.' -f $dic)
    }
    else {
        Add-Finding Info 'PCA launch records' ('Windows has {0} program launches on record here' -f $total) ('Newest entry: {0}. This list survives the deletion of the program itself.' -f (Format-Time $newest)) $newest
    }
    Add-Section ('PCA: programs started from Explorer in the last {0} h, plus name matches' -f $Hours) ($rows | Sort-Object Started -Descending)

    # The second PCA file: programs Windows had something to note about (crashes, compatibility fixes).
    $dbRows = @()
    $dbHits = @{}
    foreach ($name in 'PcaGeneralDb0.txt', 'PcaGeneralDb1.txt') {
        $file = Join-Path $dir $name
        if (-not (Test-Path -LiteralPath $file)) { continue }
        $text = [Text.Encoding]::Unicode.GetString((Read-SharedBytes $file))
        foreach ($line in ($text -split "`r?`n")) {
            $parts = $line.Split('|')
            if ($parts.Count -lt 8) { continue }
            $when = $null
            try {
                $when = [DateTime]::ParseExact($parts[0].Trim([char]0xFEFF, ' '), 'yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
            }
            catch { continue }
            $program = [Environment]::ExpandEnvironmentVariables($parts[2])
            $product = ($parts[3] -replace '[^\x20-\x7E]', '').Trim()
            $company = ($parts[4] -replace '[^\x20-\x7E]', '').Trim()
            $hit = Test-Name $program
            if (-not $hit -and $product) { $hit = Test-Name $product }
            if ($hit) {
                # One finding per program, however many notes Windows made about it.
                $key = $program.ToLower()
                if (-not $dbHits.ContainsKey($key)) { $dbHits[$key] = [pscustomobject]@{ Hit = $hit; Program = $program; Product = $product; Company = $company; Count = 0; Last = $when; Event = $parts[7] } }
                $dbHits[$key].Count++
                if ($when -ge $dbHits[$key].Last) { $dbHits[$key].Last = $when; $dbHits[$key].Event = $parts[7] }
            }
            if ($hit -or $when -ge $Since) {
                $dbRows += [pscustomobject]@{ When = (Format-Time $when); Program = $program; Product = $product; Company = $company; Event = $parts[7] }
            }
        }
    }
    foreach ($entry in $dbHits.Values) {
        $res = Resolve-Hit $entry.Hit $entry.Program
        $about = $(if ($entry.Product -or $entry.Company) { ' (product: {0}, company: {1})' -f $entry.Product, $entry.Company } else { ' (no product or company name in the file)' })
        Add-Finding $res.Level 'PCA launch records' ("Program noted by the compatibility assistant matches '{0}'" -f $entry.Hit.Word) ('{0}{1}{2}{3}. {4} note(s), the last one: {5}' -f $entry.Program, $res.Note, $about, $(if (Test-FileGone $entry.Program) { ', file no longer exists' } else { '' }), $entry.Count, $entry.Event) $entry.Last
    }
    Add-Section ('PCA: programs Windows noted in the last {0} h, plus name matches' -f $Hours) ($dbRows | Sort-Object When -Descending)
}

Invoke-Check 'Shimcache (programs Windows has seen)' {
    $data = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache' -ErrorAction Stop).AppCompatCache
    if (-not ($data -is [byte[]]) -or $data.Length -lt 64) {
        Add-Skip 'Shimcache' 'The compatibility cache is empty or could not be read.'
        return
    }
    $pos = [BitConverter]::ToInt32($data, 0)
    if ($pos -lt 0 -or $pos + 14 -gt $data.Length -or [Text.Encoding]::ASCII.GetString($data, $pos, 4) -ne '10ts') {
        Add-Skip 'Shimcache' 'The compatibility cache is in a format this tool does not read (older than Windows 10).'
        return
    }
    $programExts = @('.exe', '.dll', '.sys', '.scr', '.com', '.bat', '.cmd', '.msi')
    $rows = @()
    $total = 0
    $goneCount = 0
    $goneUser = 0
    $offline = 0
    while ($pos + 14 -le $data.Length) {
        if ([Text.Encoding]::ASCII.GetString($data, $pos, 4) -ne '10ts') { break }
        $size = [BitConverter]::ToInt32($data, $pos + 8)
        $pathLen = [BitConverter]::ToUInt16($data, $pos + 12)
        if ($size -le 0 -or $pos + 12 + $size -gt $data.Length -or $pathLen + 2 -gt $size) { break }
        $path = [Text.Encoding]::Unicode.GetString($data, $pos + 14, $pathLen)
        $modified = $null
        if ($pathLen + 10 -le $size) { $modified = ConvertFrom-FileTimeSafe ([BitConverter]::ToInt64($data, $pos + 14 + $pathLen)) }
        $pos += 12 + $size
        if ($path -notmatch '^[A-Za-z]:\\') { continue }
        $total++
        $state = ''
        $hit = Test-Name $path
        if (Test-DriveGone $path) { $state = 'drive not connected'; $offline++ }
        elseif (Test-FileGone $path) {
            $state = 'file no longer exists'
            $goneCount++
            if ((Test-UserArea $path) -or $script:ReArchiveRun.IsMatch($path)) { $goneUser++ }
        }
        if ($hit) {
            $res = Resolve-Hit $hit $path
            Add-Finding $res.Level 'Shimcache' ("Program in the compatibility cache matches '{0}'" -f $hit.Word) ('{0}{1}{2}' -f $path, $res.Note, $(if ($state) { ' (' + $state + ')' } else { '' })) $modified
        }
        $ext = [IO.Path]::GetExtension($path).ToLower()
        $listed = $hit -or ($state -and $programExts -contains $ext -and -not (Test-SystemArea $path))
        if ($listed -and $rows.Count -lt 250) {
            $rows += [pscustomobject]@{ Position = $total; Program = $path; FileLastChanged = (Format-Time $modified); State = $state; Match = $(if ($hit) { $hit.Word } else { '' }) }
        }
    }
    if ($total -lt 20) {
        Add-Finding Medium 'Shimcache' ('The compatibility cache holds only {0} programs' -f $total) 'It normally holds several hundred. A nearly empty cache was cleared.'
    }
    else {
        Add-Finding Info 'Shimcache' ('{0} of {1} programs in the compatibility cache no longer exist' -f $goneCount, $total) ('{0} of them were in Desktop, Downloads, Documents, a drive root or an archive; {1} were on a drive that is not connected now. The cache is saved at shutdown, so it covers the time up to the last boot, and position 1 is the most recent entry.' -f $goneUser, $offline)
    }
    Add-Section 'Shimcache: programs that are gone or on a missing drive, plus name matches' $rows
}

Invoke-Check 'Defender detection history' {
    $events = @()
    try { $events = Get-EventsSafe @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117 } 400 }
    catch {
        Add-Skip 'Defender detection history' ('The Defender log could not be read. ({0})' -f $_.Exception.Message)
        return
    }
    $rows = @()
    $seen = @{}
    $older = 0
    foreach ($e in $events) {
        $fields = @{}
        try {
            $xml = [xml]$e.ToXml()
            foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $fields[[string]$d.Name] = [string]$d.'#text' } }
        }
        catch { continue }
        $threat = [string]$fields['Threat Name']
        $where = [string]$fields['Path']
        $key = ($threat + '|' + $where).ToLower()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $files = @()
        foreach ($m in [regex]::Matches($where + '; ' + [string]$fields['Process Name'], '(?i)[A-Za-z]:\\[^;,|]+')) {
            $p = $m.Value.Trim()
            # The process that touched the file is usually Explorer or a browser; only the flagged file matters here.
            if ($p.StartsWith($env:WINDIR + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($files -notcontains $p) { $files += $p }
        }
        $shown = $(if ($files.Count -gt 0) { $files -join ' ; ' } else { $where })
        if ($shown.Length -gt 300) { $shown = $shown.Substring(0, 300) + ' ...' }
        $hit = $null
        foreach ($p in $files) { if (-not $hit) { $hit = Test-Name $p } }
        $hackClass = $threat -match '(?i)hacktool|gamehack|game ?hack|cheat|inject'
        $inWindow = $e.TimeCreated -ge $Since
        if ($hit -and $hit.Level -eq 'High') {
            Add-Finding High 'Defender detection history' ("Defender caught a file matching '{0}'" -f $hit.Word) ('{0}: {1}' -f $threat, $shown) $e.TimeCreated
        }
        elseif ($hit -or $hackClass) {
            Add-Finding Medium 'Defender detection history' 'Defender caught a hack tool on this PC' ('{0}: {1}' -f $threat, $shown) $e.TimeCreated
        }
        elseif ($inWindow) {
            Add-Finding Medium 'Defender detection history' 'Defender caught something in the scan window' ('{0}: {1}' -f $threat, $shown) $e.TimeCreated
        }
        else { $older++ }
        if ($rows.Count -lt 200) {
            $rows += [pscustomobject]@{ When = (Format-Time $e.TimeCreated); Threat = $threat; Severity = [string]$fields['Severity Name']; Where = $shown; Action = [string]$fields['Action Name'] }
        }
    }
    if ($older -gt 0) {
        Add-Finding Info 'Defender detection history' ('Defender has {0} older detection(s) on record' -f $older) 'They are listed in the report section. The record stays after the file itself is deleted.'
    }
    Add-Section 'Defender detection history' $rows
}

Invoke-Check 'Startup programs and scheduled tasks' {
    $rows = New-Object System.Collections.ArrayList
    $unsignedCount = 0
    $scriptHost = '(?i)(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?$'
    $entries = @()
    foreach ($key in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce') {
        $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($n in $item.GetValueNames()) {
            $entries += [pscustomobject]@{ Source = ($key -replace '^(HK..):\\.*\\(Run(Once)?)$', '$1 $2'); Name = $n; Command = [string]$item.GetValue($n); Created = $null; Vendor = $false }
        }
    }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    foreach ($folder in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
        if (-not $folder) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.Name -ieq 'desktop.ini') { continue }
            $command = $f.FullName
            if ($shell -and $f.Extension -ieq '.lnk') {
                try {
                    $link = $shell.CreateShortcut($f.FullName)
                    if ($link.TargetPath) { $command = ('"{0}" {1}' -f $link.TargetPath, $link.Arguments).Trim() }
                }
                catch { }
            }
            $entries += [pscustomobject]@{ Source = 'Startup folder'; Name = $f.Name; Command = $command; Created = $f.CreationTime; Vendor = $false }
        }
    }
    try {
        $service = New-Object -ComObject 'Schedule.Service'
        $service.Connect()
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($service.GetFolder('\'))
        while ($queue.Count -gt 0) {
            $folder = $queue.Dequeue()
            foreach ($sub in $folder.GetFolders(0)) { $queue.Enqueue($sub) }
            foreach ($task in $folder.GetTasks(1)) {
                $def = $task.Definition
                $created = $null
                $stamp = [string]$def.RegistrationInfo.Date
                $parsed = [DateTime]::MinValue
                if ($stamp -and [DateTime]::TryParse($stamp, [ref]$parsed)) { $created = $parsed }
                foreach ($action in $def.Actions) {
                    if ($action.Type -ne 0) { continue }
                    $entries += [pscustomobject]@{ Source = 'Scheduled task'; Name = [string]$task.Path; Command = ('{0} {1}' -f $action.Path, $action.Arguments).Trim(); Created = $created; Vendor = ([string]$task.Path -like '\Microsoft\*') }
                }
            }
        }
    }
    catch { Add-Skip 'Startup programs and scheduled tasks' ('Scheduled tasks could not be listed. ({0})' -f $_.Exception.Message) }

    foreach ($entry in $entries) {
        $target = Get-CommandTarget $entry.Command
        $rooted = $target -match '^[A-Za-z]:\\'
        $system = $rooted -and (Test-SystemArea $target)
        $gone = $rooted -and (Test-FileGone $target)
        $isScript = ($target -match $scriptHost) -or ($target -match '(?i)\.(bat|cmd|vbs|vbe|js|jse|wsf|ps1|hta)$')
        $new = $entry.Created -and $entry.Created -ge $Since
        # Windows re-registers its own tasks all the time; those only count when they start something outside Windows.
        if ($entry.Vendor -and ($system -or -not $rooted)) { continue }
        $sigText = ''
        if ($rooted -and -not $gone -and $target -match '(?i)\.(exe|dll|scr|com)$') { $sigText = (Get-SigInfo $target).Status }
        $note = ''
        $hit = Test-Name $target
        if (-not $hit) { $hit = Test-Name (Split-Path -Leaf $entry.Name) }
        if ($hit) {
            $res = Resolve-Hit $hit $target
            Add-Finding $res.Level 'Startup programs and scheduled tasks' ("Autostart entry matches '{0}'" -f $hit.Word) ('{0} "{1}": {2}{3}' -f $entry.Source, $entry.Name, $entry.Command, $res.Note) $entry.Created
            $note = 'name match: ' + $hit.Word
        }
        elseif (Test-FakeVendor $entry.Name $target $sigText) {
            Add-Finding Medium 'Startup programs and scheduled tasks' 'Autostart entry uses a known company name but its program is not signed' ('{0} "{1}": {2}. That company signs its programs, so this may be malware such as a hidden miner. It is not a sign of a CS cheat by itself.' -f $entry.Source, $entry.Name, $entry.Command) $entry.Created
            $note = 'company name, but not signed'
        }
        elseif ($new -and $system -and $sigText -eq 'Valid') {
            # Installed, signed software re-registers its own tasks (some at every boot).
            $note = 'registered in the scan window (signed program in Windows or Program Files)'
        }
        elseif ($new) {
            Add-Finding Medium 'Startup programs and scheduled tasks' ('{0} was added in the scan window' -f $entry.Source) ('"{0}": {1}' -f $entry.Name, $entry.Command) $entry.Created
            $note = 'added in the scan window'
        }
        elseif ($isScript -and -not $system -and $entry.Command -match '(?i)-enc|-e\s+[A-Za-z0-9+/=]{20,}|hidden|https?://|\\appdata\\|\\temp\\|\\users\\public\\') {
            Add-Finding Medium 'Startup programs and scheduled tasks' 'Autostart entry runs a hidden or downloaded script' ('{0} "{1}": {2}' -f $entry.Source, $entry.Name, $entry.Command) $entry.Created
            $note = 'script'
        }
        elseif ($gone) { $note = 'target no longer exists' }
        elseif ($sigText -and $sigText -ne 'Valid' -and -not $system) { $note = 'unsigned, outside Windows and Program Files'; $unsignedCount++ }
        elseif ($isScript) { $note = 'script' }
        [void]$rows.Add([pscustomobject]@{ Source = $entry.Source; Name = $entry.Name; Command = $entry.Command; Signature = $sigText; Added = (Format-Time $entry.Created); Note = $note })
    }
    if ($unsignedCount -gt 0) {
        Add-Finding Info 'Startup programs and scheduled tasks' ('{0} autostart entr(ies) start an unsigned program outside Windows and Program Files' -f $unsignedCount) 'They are marked in the report section.'
    }
    try {
        foreach ($e in (Get-EventsSafe @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 141; StartTime = $Since } 100)) {
            $taskName = $(if ($e.Properties.Count -gt 0) { [string]$e.Properties[0].Value } else { '' })
            if ($taskName -like '\Microsoft\*') { continue }
            Add-Finding Medium 'Startup programs and scheduled tasks' 'A scheduled task was deleted in the scan window' $taskName $e.TimeCreated
        }
    }
    catch { }
    Add-Section 'Startup programs and scheduled tasks (Windows own tasks left out)' ($rows | Sort-Object Source, Name)
}

Invoke-Check 'Blocked tools, hidden drives and virtual machines' {
    $rows = @()
    $policies = @(
        @('Software\Policies\Microsoft\Windows\System', 'DisableCMD', 'The command prompt is blocked by policy'),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableRegistryTools', 'Registry Editor is blocked by policy'),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr', 'Task Manager is blocked by policy'),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoRun', 'The Run dialog is blocked by policy'),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDrives', 'Drives are hidden from Explorer by policy (NoDrives)'),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoViewOnDrive', 'Drives are blocked in Explorer by policy (NoViewOnDrive)'),
        @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoFolderOptions', 'Folder Options are blocked by policy, so hidden files cannot be switched on')
    )
    foreach ($hive in 'HKCU:', 'HKLM:') {
        foreach ($p in $policies) {
            $value = (Get-ItemProperty -LiteralPath ($hive + '\' + $p[0]) -ErrorAction SilentlyContinue).($p[1])
            if ($null -eq $value -or [long]$value -eq 0) { continue }
            $detail = '{0}\{1}, value {2} = {3}.' -f $hive.TrimEnd(':'), $p[0], $p[1], $value
            if ($p[1] -eq 'NoDrives' -or $p[1] -eq 'NoViewOnDrive') {
                $letters = @()
                for ($i = 0; $i -lt 26; $i++) { if (([long]$value -shr $i) -band 1) { $letters += ([string][char](65 + $i) + ':') } }
                $detail += ' Drives: ' + ($letters -join ' ')
            }
            Add-Finding Medium 'Blocked tools' $p[2] ($detail + ' A screenshare needs these tools; blocking them is a known way to stall one.')
            $rows += [pscustomobject]@{ Item = $p[2]; Detail = $detail }
        }
    }
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $debugger = [string]$k.GetValue('Debugger')
            if (-not $debugger) { continue }
            $detail = '{0} starts {1} instead.' -f $k.PSChildName, $debugger
            Add-Finding Medium 'Blocked tools' 'A program is redirected when it starts (Image File Execution Options)' ($detail + ' Programs get blocked or swapped out this way.')
            $rows += [pscustomobject]@{ Item = 'Program redirected at start'; Detail = $detail }
        }
    }

    try {
        $dataTypes = @('{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}')
        foreach ($part in @(Get-Partition -ErrorAction Stop)) {
            if ($part.DriveLetter -and [int][char]$part.DriveLetter -ne 0) { continue }
            if ($part.Size -lt 2GB) { continue }
            $isData = $false
            if ($part.GptType) { $isData = $dataTypes -contains ([string]$part.GptType).ToLower() }
            elseif ($part.MbrType) { $isData = @(6, 7, 11, 12) -contains [int]$part.MbrType }
            if (-not $isData) { continue }
            $mounted = @($part.AccessPaths | Where-Object { $_ -match '^[A-Za-z]:\\' })
            $detail = 'Disk {0}, partition {1}, {2:N1} GB{3}.' -f $part.DiskNumber, $part.PartitionNumber, ($part.Size / 1GB), $(if ($mounted.Count -gt 0) { ', mounted as ' + ($mounted -join ', ') } else { '' })
            if ($mounted.Count -eq 0) {
                Add-Finding Medium 'Hidden drives' 'A data partition has no drive letter' ($detail + ' Files on it do not show up in Explorer or in this scan. Removing the letter before a check is a known way to hide a cheat.')
            }
            $rows += [pscustomobject]@{ Item = 'Data partition without a drive letter'; Detail = $detail }
        }
        foreach ($disk in @(Get-Disk -ErrorAction Stop | Where-Object { $_.IsOffline })) {
            $detail = 'Disk {0} ({1}, {2:N0} GB).' -f $disk.Number, $disk.FriendlyName, ($disk.Size / 1GB)
            Add-Finding Medium 'Hidden drives' 'A disk is set offline' ($detail + ' Windows cannot read it until it is brought online again.')
            $rows += [pscustomobject]@{ Item = 'Disk set offline'; Detail = $detail }
        }
    }
    catch { Add-Skip 'Hidden drives' ('Partitions could not be listed. ({0})' -f $_.Exception.Message) }

    try {
        $images = @{}
        foreach ($e in (Get-EventsSafe @{ LogName = 'Microsoft-Windows-VHDMP-Operational'; StartTime = $Since } 1500)) {
            $text = ''
            foreach ($prop in $e.Properties) { $text += [string]$prop.Value + ' | ' }
            foreach ($m in [regex]::Matches($text, '(?i)[A-Za-z]:\\[^|''"]+?\.(vhdx?|avhdx?|iso|img)')) {
                $key = $m.Value.ToLower()
                if (-not $images.ContainsKey($key)) { $images[$key] = [pscustomobject]@{ Path = $m.Value; When = $e.TimeCreated } }
            }
        }
        foreach ($image in $images.Values) {
            $gone = Test-FileGone $image.Path
            # WSL and Docker mount their own disks, and WSL makes a throwaway swap disk in Temp at every start.
            $ordinary = $image.Path -match '(?i)\\(wsl|docker|packages)\\|\\swap\.vhdx$'
            if ($gone -and -not $ordinary) {
                Add-Finding Medium 'Hidden drives' 'A disk image was mounted in the scan window and its file no longer exists' $image.Path $image.When
            }
            elseif (-not $ordinary) {
                Add-Finding Info 'Hidden drives' 'A disk image was mounted in the scan window' ('{0}. Its contents are only visible while it is mounted.' -f $image.Path) $image.When
            }
            $rows += [pscustomobject]@{ Item = 'Disk image mounted in the scan window'; Detail = ('{0}{1}' -f $image.Path, $(if ($gone) { ' (file no longer exists)' } else { '' })) }
        }
    }
    catch { }

    $computer = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $identity = '{0} {1} {2} {3}' -f $computer.Manufacturer, $computer.Model, $bios.Manufacturer, $bios.SMBIOSBIOSVersion
    $rows += [pscustomobject]@{ Item = 'Computer model'; Detail = ('{0} {1}' -f $computer.Manufacturer, $computer.Model) }
    if ($identity -match '(?i)vmware|virtualbox|innotek|qemu|kvm|xen|parallels|bochs|virtual machine|bhyve') {
        Add-Finding Medium 'Virtual machine' 'Windows is running inside a virtual machine' ('{0}. The cheat can sit on the real PC outside it, where this scan cannot look.' -f $identity.Trim())
    }
    Add-Section 'Blocked tools, hidden drives and virtual machines' $rows
}

Invoke-Check 'Service tampering' {
    $watch = @('SysMain', 'DPS', 'PcaSvc', 'EventLog', 'DiagTrack', 'Dnscache', 'Schedule')
    $rows = @()
    $all = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
    foreach ($name in $watch) {
        $svc = $all | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if (-not $svc -or $svc.ProcessId -le 0) { continue }
        $shared = @($all | Where-Object { $_.ProcessId -eq $svc.ProcessId }).Count
        $proc = Get-Process -Id $svc.ProcessId -ErrorAction SilentlyContinue
        if (-not $proc) { continue }
        $threads = 0
        $suspended = 0
        foreach ($t in $proc.Threads) {
            $threads++
            try { if ($t.ThreadState -eq 'Wait' -and $t.WaitReason -eq 'Suspended') { $suspended++ } } catch { }
        }
        $rows += [pscustomobject]@{ Service = $name; ProcessId = $svc.ProcessId; ServicesInProcess = $shared; Threads = $threads; SuspendedThreads = $suspended }
        if ($suspended -gt 0) {
            # In a process that hosts only this service, a frozen thread cannot belong to anything else.
            $level = $(if ($shared -le 1) { 'High' } else { 'Medium' })
            Add-Finding $level 'Service tampering' ('Service {0} has {1} frozen thread(s)' -f $name, $suspended) ('Process {0}, {1} of {2} threads are suspended. The service still shows as running but records nothing; Windows never does this by itself.' -f $svc.ProcessId, $suspended, $threads)
        }
    }
    foreach ($e in (Get-EventsSafe @{ LogName = 'System'; Id = 7040; StartTime = $Now.AddDays(-7) } 500)) {
        if ($e.Properties.Count -lt 4) { continue }
        $changed = [string]$e.Properties[3].Value
        if ($watch -notcontains $changed -and $changed -ne 'bam') { continue }
        $level = $(if ($e.TimeCreated -ge $Since -and $changed -ne 'DiagTrack') { 'Medium' } else { 'Info' })
        Add-Finding $level 'Service tampering' ('The start type of service {0} was changed' -f $changed) ('From "{0}" to "{1}".' -f $e.Properties[1].Value, $e.Properties[2].Value) $e.TimeCreated
    }
    if ($IsAdmin) {
        $locked = @(Get-ChildItem -LiteralPath (Join-Path $env:WINDIR 'Prefetch') -Filter '*.pf' -File -ErrorAction SilentlyContinue | Where-Object { $_.IsReadOnly })
        if ($locked.Count -gt 0) {
            Add-Finding Medium 'Service tampering' ('{0} Prefetch file(s) are set to read-only' -f $locked.Count) ('Windows cannot update a read-only entry, so later runs of that program leave no trace: {0}' -f (($locked | Select-Object -First 6 | ForEach-Object { $_.Name }) -join ', '))
        }
    }
    Add-Section 'Tracking services: threads' $rows
}

Invoke-Check 'Input macros' {
    $rows = @()
    $latin = [Text.Encoding]::GetEncoding(28591)
    $hub = Join-Path $env:LOCALAPPDATA 'LGHUB\settings.db'
    if (Test-Path -LiteralPath $hub) {
        $text = $latin.GetString((Read-SharedBytes $hub 67108864))
        $moves = [regex]::Matches($text, 'MoveMouseRelative').Count
        $held = [regex]::Matches($text, 'IsMouseButtonPressed').Count
        $rows += [pscustomobject]@{ Source = 'Logitech G HUB'; Item = $hub; Changed = (Format-Time (Get-Item -LiteralPath $hub).LastWriteTime); Note = ('mouse-move commands: {0}, button-held checks: {1}' -f $moves, $held) }
        if ($moves -gt 0) {
            Add-Finding Medium 'Input macros' 'A Logitech G HUB script moves the mouse by itself' ('{0} mouse-move command(s){1} in {2}. No-recoil macros are written this way. Deleted scripts can leave such text behind too.' -f $moves, $(if ($held -gt 0) { ' together with a check for a held mouse button' } else { '' }), $hub) (Get-Item -LiteralPath $hub).LastWriteTime
        }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA 'Logitech\Logitech Gaming Software\profiles') -Filter '*.xml' -File -ErrorAction SilentlyContinue)) {
        $text = $latin.GetString((Read-SharedBytes $f.FullName 8388608))
        if ($text -match 'MoveMouseRelative') {
            Add-Finding Medium 'Input macros' 'A Logitech Gaming Software script moves the mouse by itself' $f.FullName $f.LastWriteTime
            $rows += [pscustomobject]@{ Source = 'Logitech Gaming Software'; Item = $f.FullName; Changed = (Format-Time $f.LastWriteTime); Note = 'contains mouse-move commands' }
        }
    }
    $razer = Join-Path $env:ProgramData 'Razer\Synapse3\Accounts'
    if (Test-Path -LiteralPath $razer) {
        $macros = @(Get-ChildItem -LiteralPath $razer -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '(?i)\\Macros\\' } | Select-Object -First 200)
        foreach ($f in $macros) {
            $recent = $f.LastWriteTime -ge $Since
            if ($recent) { Add-Finding Medium 'Input macros' 'A Razer Synapse macro was changed in the scan window' $f.FullName $f.LastWriteTime }
            $rows += [pscustomobject]@{ Source = 'Razer Synapse'; Item = $f.FullName; Changed = (Format-Time $f.LastWriteTime); Note = $(if ($recent) { 'changed in the scan window' } else { '' }) }
        }
        if ($macros.Count -gt 0) { Add-Finding Info 'Input macros' ('{0} Razer Synapse macro file(s) are stored on this PC' -f $macros.Count) 'They are listed in the report section.' }
    }
    $scripts = @()
    foreach ($area in $script:UserAreas) {
        $scripts += @(Get-ChildItem -LiteralPath $area -Filter '*.ahk' -File -Recurse -Depth 3 -ErrorAction SilentlyContinue | Select-Object -First 100)
    }
    foreach ($f in $scripts) {
        if ($f.Length -gt 1048576) { continue }
        $text = $latin.GetString((Read-SharedBytes $f.FullName))
        $moves = $text -match '(?i)mouse_event|MouseMove|MouseClick|\bClick\b'
        $held = $text -match '(?i)GetKeyState\(\s*"?[LR]Button|~?\*?[LR]Button\s*::'
        $words = [regex]::Match($text, '(?i)recoil|no.?recoil|bhop|bunny|trigger.?bot|aim.?(bot|assist|lock)|csgo|cs2|counter.?strike|auto.?(fire|shoot|strafe)|rapid.?fire|PixelSearch|PixelGetColor')
        $note = ''
        if ($words.Success) { $note = "mentions '{0}'" -f $words.Value.ToLower() }
        if ($moves -and $held) { $note = ($note + '; moves or clicks the mouse while a mouse button is held').Trim('; ') }
        if ($words.Success -or ($moves -and $held)) {
            Add-Finding Medium 'Input macros' 'An AutoHotkey script looks like a game macro' ('{0} ({1})' -f $f.FullName, $note) $f.LastWriteTime
        }
        $rows += [pscustomobject]@{ Source = 'AutoHotkey script'; Item = $f.FullName; Changed = (Format-Time $f.LastWriteTime); Note = $note }
    }
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^autohotkey' })) {
        Add-Finding Info 'Input macros' 'AutoHotkey is running' ([string]$p.CommandLine) $p.CreationDate
        $rows += [pscustomobject]@{ Source = 'AutoHotkey process'; Item = [string]$p.CommandLine; Changed = (Format-Time $p.CreationDate); Note = 'running now' }
    }
    Add-Section 'Input macros' $rows
}

Invoke-Check 'Program contents' {
    # Text that only makes sense in a program built for this game: memory offset names, engine interface
    # names, and feature names. A renamed cheat keeps these inside the file unless it is packed.
    $offsets = @('dwLocalPlayer', 'dwEntityList', 'dwGlowObjectManager', 'dwForceJump', 'dwForceAttack', 'dwClientState_ViewAngles',
        'dwViewMatrix', 'dwRadarBase', 'm_iCrosshairId', 'm_flFlashMaxAlpha', 'm_flFlashDuration', 'm_bSpottedByMask',
        'm_aimPunchAngle', 'm_iGlowIndex', 'm_dwBoneMatrix', 'm_iShotsFired', 'm_vecViewOffset')
    $interfaces = @('VClient018', 'VEngineClient014', 'VClientEntityList003', 'VGUI_Panel009', 'VEngineModel016', 'EngineTraceClient004',
        'VModelInfoClient004', 'VClientPrediction001', 'VDebugOverlay004', 'VMaterialSystem080', 'GameMovement001', 'VEngineCvar007', 'VGUI_Surface031')
    $features = @('aimbot', 'triggerbot', 'wallhack', 'ragebot', 'legitbot', 'antiaim', 'anti-aim', 'skinchanger', 'bunnyhop', 'autostrafe',
        'fakelag', 'silent aim', 'spinbot', 'glow esp', 'no recoil', 'norecoil', 'radar hack')
    $targets = @('csgo.exe', 'cs2.exe', 'client_panorama.dll', 'counter-strike: global offensive', 'valve001')
    $memoryApi = @('writeprocessmemory', 'readprocessmemory', 'createremotethread', 'virtualallocex', 'ntwritevirtualmemory', 'ntreadvirtualmemory')
    $latin = [Text.Encoding]::GetEncoding(28591)
    $maxSize = 25MB
    $rows = @()
    $scanned = 0
    $skippedBig = 0
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $candidates = @($script:RanPrograms.Values | Sort-Object When -Descending)
    foreach ($c in $candidates) {
        if ($watch.Elapsed.TotalSeconds -gt 40 -or $scanned -ge 60) {
            Add-Skip 'Program contents' ('Stopped after {0} of {1} programs to keep the scan short; the most recently run ones were read first.' -f $scanned, $candidates.Count)
            break
        }
        if (Test-SystemArea $c.Path) { continue }
        $file = Get-Item -LiteralPath $c.Path -Force -ErrorAction SilentlyContinue
        if (-not $file -or $file.PSIsContainer) { continue }
        if ((Get-SigInfo $c.Path).Status -eq 'Valid') { continue }
        if ($file.Length -gt $maxSize) { $skippedBig++; continue }
        $bytes = $null
        try { $bytes = Read-SharedBytes $c.Path } catch { continue }
        $scanned++
        $pe = Get-PeInfo $bytes
        # Text stored as two bytes per character is found by taking the zero bytes out.
        $plain = $latin.GetString($bytes).ToLowerInvariant()
        $bytes = $null
        $wide = $plain.Replace([string][char]0, '')
        $found = @{ Offsets = @(); Interfaces = @(); Features = @(); Targets = @(); Memory = @() }
        $lists = @{ Offsets = $offsets; Interfaces = $interfaces; Features = $features; Targets = $targets; Memory = $memoryApi }
        foreach ($kind in @($lists.Keys)) {
            foreach ($word in $lists[$kind]) {
                $needle = $word.ToLowerInvariant()
                if ($plain.IndexOf($needle, [StringComparison]::Ordinal) -ge 0 -or $wide.IndexOf($needle, [StringComparison]::Ordinal) -ge 0) { $found[$kind] += $word }
            }
        }
        $plain = $null
        $wide = $null
        $level = ''
        $why = ''
        if ($found.Offsets.Count -ge 2) {
            $level = 'High'
            $why = 'holds CS memory offset names ({0})' -f (($found.Offsets | Select-Object -First 5) -join ', ')
        }
        elseif ($found.Interfaces.Count -ge 3 -and $found.Features.Count -ge 1) {
            $level = 'High'
            $why = 'asks the game engine for its internal interfaces ({0}) and names cheat features ({1})' -f (($found.Interfaces | Select-Object -First 4) -join ', '), (($found.Features | Select-Object -First 5) -join ', ')
        }
        elseif ($found.Targets.Count -ge 1 -and $found.Features.Count -ge 3) {
            $level = 'High'
            $why = 'names the game ({0}) and cheat features ({1})' -f ($found.Targets -join ', '), (($found.Features | Select-Object -First 6) -join ', ')
        }
        elseif ($found.Features.Count -ge 3) {
            $level = 'Medium'
            $why = 'names cheat features ({0})' -f (($found.Features | Select-Object -First 6) -join ', ')
        }
        elseif ($found.Interfaces.Count -ge 2) {
            $level = 'Medium'
            $why = 'asks the game engine for its internal interfaces ({0})' -f (($found.Interfaces | Select-Object -First 4) -join ', ')
        }
        elseif ($found.Targets.Count -ge 1 -and $found.Memory.Count -ge 1) {
            $level = 'Medium'
            $why = 'names the game ({0}) and can read or write another program''s memory ({1})' -f ($found.Targets -join ', '), ($found.Memory -join ', ')
        }
        elseif ($found.Offsets.Count -eq 1 -or $found.Features.Count -ge 1) {
            $why = 'single word only: ' + ((@($found.Offsets) + @($found.Features)) -join ', ')
        }
        $built = $(if ($pe.Compiled) { ', built {0}' -f (Format-Time $pe.Compiled) } else { '' })
        if ($level) {
            Add-Finding $level 'Program contents' 'An unsigned program that ran holds cheat-related text' ('{0} {1}{2}. Seen in: {3}.' -f $c.Path, $why, $built, $c.Source) $c.When
        }
        if ($pe.Packer -and $pe.Packer -ne 'UPX') {
            Add-Finding Medium 'Program contents' ('An unsigned program that ran is protected with {0}' -f $pe.Packer) ('{0}{1}. The protector hides what the program contains; paid cheat loaders are shipped this way, ordinary unsigned tools rarely are.' -f $c.Path, $built) $c.When
        }
        $rows += [pscustomobject]@{ LastRun = (Format-Time $c.When); Program = $c.Path; SizeKB = [int]($file.Length / 1KB); Built = (Format-Time $pe.Compiled); Protector = $pe.Packer; Result = $(if ($level) { $level + ': ' + $why } else { $why }) }
    }
    if ($skippedBig -gt 0) { Add-Skip 'Program contents' ('{0} program(s) larger than 25 MB were not read.' -f $skippedBig) }
    if ($candidates.Count -eq 0) {
        Add-Skip 'Program contents' 'No program outside Windows and Program Files is on record as run in the scan window, so there was nothing to read.'
    }
    Add-Section 'Program contents: unsigned programs that ran in the scan window' $rows
}

Invoke-Check 'Game folder files' {
    $steam = [string](Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue).SteamPath
    if (-not $steam) { $steam = [string](Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam' -ErrorAction SilentlyContinue).InstallPath }
    if (-not $steam) { Add-Skip 'Game folder files' 'Steam installation not found.'; return }
    $libraries = @($steam -replace '/', '\')
    $vdf = Join-Path $libraries[0] 'steamapps\libraryfolders.vdf'
    if (Test-Path -LiteralPath $vdf) {
        foreach ($m in [regex]::Matches([IO.File]::ReadAllText($vdf), '"path"\s+"([^"]+)"')) { $libraries += ($m.Groups[1].Value -replace '\\\\', '\') }
    }
    $roots = @()
    foreach ($lib in $libraries) {
        foreach ($game in 'csgo legacy', 'Counter-Strike Global Offensive') {
            $root = (Join-Path $lib ('steamapps\common\' + $game)).TrimEnd('\')
            if ((Test-Path -LiteralPath $root) -and @($roots | Where-Object { $_ -ieq $root }).Count -eq 0) { $roots += $root }
        }
    }
    if ($roots.Count -eq 0) { Add-Skip 'Game folder files' 'No CS install folder was found in the Steam libraries.'; return }
    # Files Valve ships without a signature. They are still listed, with size and date, because a
    # replaced copy would carry the same name.
    $shipsUnsigned = '(?i)\\(telemetry(32|64)c?\.dll|serverbrowser\.dll|qtadvanceddocking-qt5\.dll)$|\\qt5_plugins\\'
    # Windows DLL names that load into the game by themselves when a copy sits next to the executable.
    $proxyNames = @('version.dll', 'winmm.dll', 'dinput8.dll', 'dinput.dll', 'd3d9.dll', 'd3d11.dll', 'dxgi.dll', 'dsound.dll', 'winhttp.dll',
        'wininet.dll', 'msimg32.dll', 'opengl32.dll', 'xinput1_3.dll', 'xinput9_1_0.dll', 'dwmapi.dll', 'uxtheme.dll', 'cryptbase.dll', 'profapi.dll')
    $rows = @()
    $pending = @()
    $checked = 0
    foreach ($root in $roots) {
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { '.dll', '.exe', '.asi', '.sys' -contains $_.Extension.ToLower() } | Select-Object -First 1500)
        $exeFolders = @($files | Where-Object { $_.Name -match '(?i)^(csgo|cs2)\.exe$' } | ForEach-Object { $_.DirectoryName.ToLower() })
        foreach ($f in $files) {
            $checked++
            $sig = Get-SigInfo $f.FullName
            $relative = $f.FullName.Substring($root.Length)
            $state = ''
            $hit = Test-Name $f.FullName
            if ($hit -and $hit.Level -eq 'High') {
                Add-Finding High 'Game folder files' ("Program file in the game folder matches '{0}'" -f $hit.Word) $f.FullName $f.LastWriteTime
                $state = 'name match: ' + $hit.Word
            }
            elseif ($proxyNames -contains $f.Name.ToLower() -and $exeFolders -contains $f.DirectoryName.ToLower()) {
                Add-Finding Medium 'Game folder files' 'A copy of a Windows DLL sits next to the game executable' ('{0} (signature: {1}). The game loads it instead of the Windows one at every start; injectors are installed this way, and the game does not ship this file.' -f $f.FullName, $sig.Status) $f.LastWriteTime
                $state = 'Windows DLL name next to the game executable'
            }
            elseif ($sig.Status -ne 'Valid') {
                if ($f.FullName -match $shipsUnsigned) { $state = 'unsigned (Valve ships this file unsigned)' }
                else {
                    $state = 'unsigned'
                    $pending += [pscustomobject]@{ Title = 'Unsigned program file in the game folder'; Folder = $f.DirectoryName; Name = $f.Name; Detail = ('{0} (signature: {1}, changed {2}). The game''s own program files are signed by Valve.' -f $f.FullName, $sig.Status, (Format-Time $f.LastWriteTime)); When = $f.LastWriteTime }
                }
            }
            if ($state -or $f.LastWriteTime -ge $Since -or $f.CreationTime -ge $Since) {
                if (-not $state) { $state = 'changed in the scan window' }
                $rows += [pscustomobject]@{ File = $f.FullName; Signature = $sig.Status; SizeKB = [int]($f.Length / 1KB); Created = (Format-Time $f.CreationTime); Changed = (Format-Time $f.LastWriteTime); State = $state }
            }
        }
    }
    [void](Add-GroupedFindings 'Game folder files' $pending 20)
    Add-Finding Info 'Game folder files' ('{0} program files in {1} game folder(s) were checked' -f $checked, $roots.Count) ($roots -join '; ')
    Add-Section 'Game folder: program files that are unsigned, new or out of place' $rows
}

Invoke-Check 'Event logs' {
    $week = $Now.AddDays(-7)
    foreach ($e in (Get-EventsSafe @{ LogName = 'System'; Id = 104; StartTime = $week })) {
        Add-Finding Medium 'Event logs' 'An event log was cleared' (($e.Message -split "`r?`n")[0]) $e.TimeCreated
    }
    foreach ($e in (Get-EventsSafe @{ LogName = 'Application'; Id = 3079; StartTime = $week })) {
        Add-Finding Medium 'Event logs' 'Event 3079 was logged (the file change journal was deleted)' ('{0}: {1}' -f $e.ProviderName, (($e.Message -split "`r?`n")[0])) $e.TimeCreated
    }
    if ($IsAdmin) {
        foreach ($e in (Get-EventsSafe @{ LogName = 'Security'; Id = 1102; StartTime = $week })) {
            Add-Finding Medium 'Event logs' 'The Security audit log was cleared' '' $e.TimeCreated
        }
    }
    else { Add-Skip 'Event logs (Security)' 'Needs administrator rights.' }

    $wakes = @()
    foreach ($e in (Get-EventsSafe @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1; StartTime = $week } 500)) {
        if ($e.Properties.Count -lt 2) { continue }
        $new = $e.Properties[0].Value
        $old = $e.Properties[1].Value
        if (-not ($new -is [DateTime]) -or -not ($old -is [DateTime])) { continue }
        $delta = [Math]::Abs(($new - $old).TotalSeconds)
        if ($delta -lt 300) { continue }
        # The order of the fields differs between Windows versions, so they are read by name.
        $fields = @{}
        foreach ($node in @(([xml]$e.ToXml()).Event.EventData.Data)) { $fields[[string]$node.Name] = [string]$node.'#text' }
        $by = Convert-DevicePath ([string]$fields['ProcessName'])
        $source = Get-ClockSource ($new - $old).TotalSeconds $by ([string]$fields['ProcessID'])
        if ($source -eq 'wake') { $wakes += [pscustomobject]@{ When = $e.TimeCreated; Minutes = $delta / 60 }; continue }
        if (-not $by) { $by = $(if ($fields['ProcessID'] -eq '4') { 'Windows itself (process 4)' } else { 'process ' + $fields['ProcessID'] }) }
        $sev = $(if ($source -eq 'service') { 'Info' } else { 'Medium' })
        Add-Finding $sev 'Event logs' ('System clock was changed by {0:N0} minutes' -f ($delta / 60)) ('From {0} to {1} (UTC) by {2}' -f (Format-Time $old), (Format-Time $new), $by) $e.TimeCreated
    }
    if ($wakes.Count -gt 0) {
        $latestWake = @($wakes | Sort-Object When -Descending)[0]
        Add-Finding Info 'Event logs' ('Windows moved the clock forward by itself {0} time(s) in 7 days' -f $wakes.Count) 'It does this after sleep, hibernation or a restart. It is not a person changing the clock.' $latestWake.When
    }

    $oldest = @(Get-WinEvent -LogName System -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue)
    if ($oldest.Count -gt 0 -and $oldest[0].TimeCreated -ge $Since) {
        Add-Finding Medium 'Event logs' 'The System event log has no entries older than the scan window' 'The log was probably cleared.' $oldest[0].TimeCreated
    }
}

Invoke-Check 'Tracking services' {
    $rows = @()
    $watch = [ordered]@{
        SysMain  = 'writes Prefetch'
        DPS      = 'Diagnostic Policy Service'
        PcaSvc   = 'Program Compatibility Assistant'
        EventLog = 'Windows Event Log'
        Dnscache = 'DNS Client'
        DiagTrack = 'Connected User Experiences and Telemetry'
    }
    foreach ($name in $watch.Keys) {
        $svc = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $name) -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        $started = $null
        if ($svc.ProcessId -gt 0) {
            $proc = Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f $svc.ProcessId) -ErrorAction SilentlyContinue
            if ($proc) { $started = $proc.CreationDate }
        }
        $rows += [pscustomobject]@{ Service = $name; Role = $watch[$name]; State = $svc.State; StartMode = $svc.StartMode; ProcessStarted = (Format-Time $started) }
        if ($svc.State -ne 'Running') {
            Add-Finding $(if ($name -eq 'DiagTrack') { 'Info' } else { 'Medium' }) 'Tracking services' ('Service {0} is not running' -f $name) ('{0}; state {1}, start mode {2}. Stopping it prevents Windows from recording program activity.' -f $watch[$name], $svc.State, $svc.StartMode)
        }
        elseif ($started -and $started -gt $BootTime.AddMinutes(15)) {
            Add-Finding Medium 'Tracking services' ('Service {0} was restarted after boot' -f $name) ('{0}; boot was at {1}. A restart drops what the service held in memory.' -f $watch[$name], (Format-Time $BootTime)) $started
        }
    }
    $bam = Get-CimInstance Win32_SystemDriver -Filter "Name='bam'" -ErrorAction SilentlyContinue
    if ($bam) {
        $rows += [pscustomobject]@{ Service = 'bam'; Role = 'Background Activity Moderator driver'; State = $bam.State; StartMode = $bam.StartMode; ProcessStarted = '' }
        if ($bam.State -ne 'Running') {
            Add-Finding Medium 'Tracking services' 'The BAM driver is not running' 'BAM records which programs ran. It is on by default.'
        }
    }
    Add-Section 'Tracking services' $rows
}

Invoke-Check 'Kernel drivers' {
    $rows = @()
    foreach ($drv in @(Get-CimInstance Win32_SystemDriver -Filter "State='Running'")) {
        $path = [string]$drv.PathName
        if (-not $path) { continue }
        $path = $path -replace '^\\\?\?\\', ''
        if ($path -match '^(?i)\\SystemRoot\\') { $path = Join-Path $env:WINDIR ($path -replace '^(?i)\\SystemRoot\\', '') }
        elseif ($path -match '^(?i)system32\\') { $path = Join-Path $env:WINDIR $path }
        $leaf = [IO.Path]::GetFileName($path).ToLower()
        $inWindows = $path.StartsWith($env:WINDIR, [StringComparison]::OrdinalIgnoreCase)
        $hit = Test-Name $path
        $vulnerable = $Sig.Drivers -contains $leaf
        if (-not ($hit -or $vulnerable -or -not $inWindows)) { continue }
        $sig = Get-SigInfo $path
        $rows += [pscustomobject]@{ Driver = $drv.Name; Path = $path; Signature = $sig.Status; Signer = $sig.Signer }
        if ($hit -and $hit.Level -eq 'High') {
            Add-Finding High 'Kernel drivers' ("Running driver matches '{0}'" -f $hit.Word) $path
        }
        elseif ($vulnerable) {
            Add-Finding Medium 'Kernel drivers' 'A driver commonly abused by driver mappers is loaded' $path
        }
        elseif ($sig.Status -ne 'Valid') {
            Add-Finding Medium 'Kernel drivers' 'Running driver outside the Windows folder without a valid signature' ('{0} (signature: {1})' -f $path, $sig.Status)
        }
    }
    Add-Section 'Running drivers outside the Windows folder, plus name matches' $rows
}

Invoke-Check 'Microsoft Defender' {
    $status = Get-MpComputerStatus -ErrorAction Stop
    if (-not $status.RealTimeProtectionEnabled) {
        Add-Finding Info 'Microsoft Defender' 'Defender real-time protection is off' 'Normal if another antivirus is installed; cheat loaders also ask for it to be turned off.'
    }
    if (-not $IsAdmin) { Add-Skip 'Microsoft Defender exclusions' 'Needs administrator rights.'; return }
    $found = @{ ExclusionPath = @(); ExclusionProcess = @(); ExclusionExtension = @() }
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        foreach ($kind in @($found.Keys)) { $found[$kind] = @($pref.$kind) }
    }
    catch {
        # The Defender service does not answer (switched off, or another antivirus took over): read the stored list instead.
        $failure = $_.Exception.Message
        $map = @{ ExclusionPath = 'Paths'; ExclusionProcess = 'Processes'; ExclusionExtension = 'Extensions' }
        $readAny = $false
        foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions') {
            foreach ($kind in @($map.Keys)) {
                try {
                    $key = Get-Item -LiteralPath ($root + '\' + $map[$kind]) -ErrorAction Stop
                    $found[$kind] += @($key.GetValueNames())
                    $readAny = $true
                }
                catch { }
            }
        }
        if ($readAny) {
            Add-Finding Info 'Microsoft Defender' 'The Defender service did not answer' ('Exclusions were read from the registry instead. ({0})' -f $failure)
        }
        else {
            Add-Skip 'Microsoft Defender exclusions' ('The Defender service did not answer and the stored list could not be read. ({0})' -f $failure)
            return
        }
    }
    $rows = @()
    foreach ($kind in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') {
        foreach ($entry in @($found[$kind])) {
            if (-not $entry) { continue }
            $rows += [pscustomobject]@{ Kind = $kind; Value = [string]$entry }
            $hit = Test-Name ([string]$entry)
            if ($hit -and $hit.Level -eq 'High') {
                Add-Finding High 'Microsoft Defender' ("Defender exclusion matches '{0}'" -f $hit.Word) ('{0}: {1}' -f $kind, $entry)
            }
            else {
                Add-Finding Medium 'Microsoft Defender' 'Defender exclusion is set' ('{0}: {1}' -f $kind, $entry)
            }
        }
    }
    Add-Section 'Microsoft Defender exclusions' $rows
}

Invoke-Check 'DNS cache' {
    $rows = @()
    $names = @(Get-DnsClientCache -ErrorAction Stop | Select-Object -ExpandProperty Entry -Unique)
    foreach ($n in $names) {
        $m = $script:ReDomain.Match($n)
        if ($m.Success) {
            Add-Finding Medium 'DNS cache' ("This PC recently looked up a domain matching '{0}'" -f $m.Value.ToLower()) $n
            $rows += [pscustomobject]@{ Domain = $n; Match = $m.Value.ToLower() }
            continue
        }
        $m = $script:ReDomainInfo.Match($n)
        if ($m.Success) {
            Add-Finding Info 'DNS cache' 'This PC recently looked up a cheat forum or shop' $n
            $rows += [pscustomobject]@{ Domain = $n; Match = $m.Value.ToLower() }
        }
    }
    Add-Section 'DNS cache matches' $rows
}

$script:ScanTimer.Stop()
$scanSeconds = $script:ScanTimer.Elapsed.TotalSeconds
Stop-ProgressWindow
try { $Host.UI.RawUI.WindowTitle = 'ss-rice - finished' } catch { }
if ($script:SigBroken) {
    Add-Skip 'Signatures' ('Signature checks did not work in this run, so signed programs may be listed as if they were unsigned. Start the scan with Run-ss-rice.bat from Explorer. (' +
        ($script:SigBroken -replace '\s+', ' ') + ')')
    Write-Log ('Signature checks were broken in this run: ' + ($script:SigBroken -replace '\s+', ' '))
}
Add-Section 'Scan timing: seconds per step' $script:Timings.ToArray()
$nFailed = @($script:Timings | Where-Object { $_.Result -like 'Failed*' }).Count

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
function ConvertTo-Html([string]$Text) { return [System.Net.WebUtility]::HtmlEncode($Text) }

# One table. Longer tables get a box that filters their rows.
function ConvertTo-HtmlTable($Rows) {
    $Rows = @($Rows)
    if ($Rows.Count -eq 0) { return '<p class="muted">Nothing to show.</p>' }
    $cols = @($Rows[0].PSObject.Properties.Name)
    $sb = New-Object System.Text.StringBuilder
    if ($Rows.Count -gt 12) { [void]$sb.Append('<input class="flt" type="text" placeholder="Filter these rows">') }
    [void]$sb.Append('<div class="scroll"><table><thead><tr>')
    foreach ($c in $cols) { [void]$sb.Append('<th>' + (ConvertTo-Html $c) + '</th>') }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) {
        [void]$sb.Append('<tr>')
        foreach ($c in $cols) {
            $v = [string]$r.$c
            if ($v -match '^https://steamcommunity\.com/profiles/\d+$') {
                [void]$sb.Append('<td><a href="' + $v + '">' + (ConvertTo-Html $v) + '</a></td>')
            }
            else { [void]$sb.Append('<td>' + (ConvertTo-Html $v) + '</td>') }
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div>')
    return $sb.ToString()
}

$order = @{ High = 0; Medium = 1; Info = 2 }
$sorted = @($script:Findings | Sort-Object @{ Expression = { $order[$_.Severity] } }, Check, Title)
$nHigh = @($sorted | Where-Object { $_.Severity -eq 'High' }).Count
$nMedium = @($sorted | Where-Object { $_.Severity -eq 'Medium' }).Count
$nInfo = @($sorted | Where-Object { $_.Severity -eq 'Info' }).Count
$inv = [Globalization.CultureInfo]::InvariantCulture

# --- Verdict -----------------------------------------------------------------
# The same program is seen by many checks, so the number of names says more than the number of findings.
$reHitName = New-Object regex "matches '([^']+)'"
$nameCounts = [ordered]@{}
foreach ($f in $sorted) {
    if ($f.Severity -ne 'High') { continue }
    $nm = $reHitName.Match($f.Title)
    if ($nm.Success) { $nameCounts[$nm.Groups[1].Value] = 1 + [int]$nameCounts[$nm.Groups[1].Value] }
}
if ($nHigh -gt 0) {
    $verdictClass = 'High'
    $verdictTitle = 'Strong indicators found'
    $verdictText = ('{0} finding(s) carry a name or a technical sign that is almost only seen with cheats or injectors. Go through each one in the log below.' -f $nHigh)
    if ($nameCounts.Count -gt 0) {
        $verdictText += ' Names found: ' + (@($nameCounts.Keys | ForEach-Object { '{0} ({1})' -f $_, $nameCounts[$_] }) -join ', ') + '. Many findings with one name are usually one program seen by several checks.'
    }
}
elseif ($nMedium -gt 0) {
    $verdictClass = 'Medium'
    $verdictTitle = 'Needs a human look'
    $verdictText = ('{0} finding(s) are ambiguous: a deleted program, a tampering sign, or a word that cheats also use. None of them is proof on its own.' -f $nMedium)
}
else {
    $verdictClass = 'Clean'
    $verdictTitle = 'Nothing found'
    $verdictText = 'No check raised a High or Medium finding. A clean report is not proof of a clean PC.'
}

# --- Scan information ----------------------------------------------------------
$infoRows = New-Object System.Collections.Generic.List[object]
if ($script:Sections.Contains('System')) {
    foreach ($r in @($script:Sections['System'])) { $infoRows.Add([pscustomobject]@{ Item = [string]$r.Item; Value = [string]$r.Value }) }
}
else {
    $infoRows.Add([pscustomobject]@{ Item = 'Computer'; Value = $env:COMPUTERNAME })
    $infoRows.Add([pscustomobject]@{ Item = 'User'; Value = $env:USERNAME })
    $infoRows.Add([pscustomobject]@{ Item = 'Administrator'; Value = [string]$IsAdmin })
}
foreach ($r in $script:BinSummary) { $infoRows.Add($r) }
if ($script:BinSummary.Count -eq 0) { $infoRows.Add([pscustomobject]@{ Item = 'Recycle Bin'; Value = 'no record of when it was emptied (the check did not run)' }) }
$infoRows.Add([pscustomobject]@{ Item = 'Scan window'; Value = ('last {0} h' -f $Hours) })
$infoRows.Add([pscustomobject]@{ Item = 'Scan took'; Value = (Format-Span $scanSeconds) })
$infoRows.Add([pscustomobject]@{ Item = 'Steps'; Value = ('{0} run, {1} failed, {2} skipped or partial' -f $script:Timings.Count, $nFailed, $script:Skipped.Count) })
$infoHtml = New-Object System.Text.StringBuilder
foreach ($r in $infoRows) {
    $cls = ''
    if ($r.Item -eq 'Administrator' -and $r.Value -ne 'True') { $cls = ' warn' }
    if ($r.PSObject.Properties['Warn'] -and $r.Warn) { $cls = ' warn' }
    [void]$infoHtml.Append('<div class="kv"><span>' + (ConvertTo-Html $r.Item) + '</span><b class="' + $cls.Trim() + '">' + (ConvertTo-Html $r.Value) + '</b></div>')
}

# --- Findings graph --------------------------------------------------------------
$sevColor = @{ High = '#ff6b6b'; Medium = '#ffc857'; Info = '#7fb4ff' }
$sevCount = @{ High = $nHigh; Medium = $nMedium; Info = $nInfo }
$nAll = $nHigh + $nMedium + $nInfo
$circ = 2 * [Math]::PI * 54
$donut = New-Object System.Text.StringBuilder
[void]$donut.Append('<svg viewBox="0 0 140 140" class="donut"><circle cx="70" cy="70" r="54" fill="none" stroke="#2c3038" stroke-width="18"/>')
$arcStart = 0.0
foreach ($sevName in 'High', 'Medium', 'Info') {
    if ($sevCount[$sevName] -le 0) { continue }
    $arcLen = $circ * $sevCount[$sevName] / [Math]::Max(1, $nAll)
    [void]$donut.Append('<circle cx="70" cy="70" r="54" fill="none" stroke="' + $sevColor[$sevName] + '" stroke-width="18" stroke-dasharray="' +
        $arcLen.ToString('0.##', $inv) + ' ' + ($circ - $arcLen).ToString('0.##', $inv) + '" stroke-dashoffset="' + (-$arcStart).ToString('0.##', $inv) +
        '" transform="rotate(-90 70 70)"/>')
    $arcStart += $arcLen
}
[void]$donut.Append('<text x="70" y="68" text-anchor="middle" class="dn">' + $nAll + '</text><text x="70" y="86" text-anchor="middle" class="dl">findings</text></svg>')
$legend = New-Object System.Text.StringBuilder
$sevMax = [Math]::Max(1, [Math]::Max($nHigh, [Math]::Max($nMedium, $nInfo)))
foreach ($sevName in 'High', 'Medium', 'Info') {
    $barPct = [int][Math]::Round(100.0 * $sevCount[$sevName] / $sevMax)
    [void]$legend.Append('<div class="lg"><i style="background:' + $sevColor[$sevName] + '"></i><span>' + $sevName + '</span><div class="lb"><div style="width:' + $barPct +
        '%;background:' + $sevColor[$sevName] + '"></div></div><b>' + $sevCount[$sevName] + '</b></div>')
}

# --- Findings log --------------------------------------------------------------
$sevIcon = @{ High = 'x'; Medium = '!'; Info = 'i' }
$logHtml = New-Object System.Text.StringBuilder
if ($sorted.Count -eq 0) { [void]$logHtml.Append('<p class="muted">No findings.</p>') }
# Findings with the same check and title are folded into one row that opens on a click,
# so eight folders matching the same word take one line instead of eight.
$logGroups = [ordered]@{}
foreach ($f in $sorted) {
    $groupKey = $f.Severity + '|' + $f.Check + '|' + $f.Title
    # A cheat name seen by several checks becomes one row for that name.
    if ($f.Severity -eq 'High') {
        $nm = $reHitName.Match($f.Title)
        if ($nm.Success) { $groupKey = 'name|' + $nm.Groups[1].Value }
    }
    if (-not $logGroups.Contains($groupKey)) { $logGroups[$groupKey] = New-Object System.Collections.Generic.List[object] }
    $logGroups[$groupKey].Add($f)
}
foreach ($groupKey in $logGroups.Keys) {
    $members = $logGroups[$groupKey]
    $f = $members[0]
    if ($members.Count -eq 1) {
        [void]$logHtml.Append('<div class="fi ind ' + $f.Severity + '" data-sev="' + $f.Severity + '"><span class="ic">' + $sevIcon[$f.Severity] + '</span><div class="ib"><div class="it"><span class="ck">' +
            (ConvertTo-Html $f.Check) + '</span> ' + (ConvertTo-Html $f.Title) + '</div>')
        if ($f.Detail) { [void]$logHtml.Append('<div class="idt">' + (ConvertTo-Html $f.Detail) + '</div>') }
        [void]$logHtml.Append('</div><div class="iw">' + (ConvertTo-Html $f.When) + '</div></div>')
        continue
    }
    $byName = $groupKey.StartsWith('name|')
    $groupCheck = $f.Check
    $groupTitle = $f.Title
    if ($byName) {
        $groupCheck = '{0} check(s)' -f @($members | ForEach-Object { $_.Check } | Select-Object -Unique).Count
        $groupTitle = "Everything named '{0}'" -f $groupKey.Substring(5)
    }
    $newest = [string](@($members | ForEach-Object { $_.When } | Where-Object { $_ } | Sort-Object -Descending)[0])
    [void]$logHtml.Append('<details class="fi grp ' + $f.Severity + '" data-sev="' + $f.Severity + '"><summary><span class="ic">' + $sevIcon[$f.Severity] + '</span><span class="it"><span class="ck">' +
        (ConvertTo-Html $groupCheck) + '</span> ' + (ConvertTo-Html $groupTitle) + '<span class="n">' + $members.Count + '</span></span><span class="iw">' + (ConvertTo-Html $newest) + '</span></summary><div class="gl">')
    if ($byName) { $members = @($members | Sort-Object When -Descending) }
    foreach ($m in $members) {
        $line = $m.Detail
        if ($byName) { $line = '{0} - {1}: {2}' -f $m.Check, ($m.Title -replace "\s*(name )?matches '[^']+'", ''), $m.Detail }
        [void]$logHtml.Append('<div class="gi"><span class="idt">' + (ConvertTo-Html $line) + '</span><span class="iw">' + (ConvertTo-Html $m.When) + '</span></div>')
    }
    [void]$logHtml.Append('</div></details>')
}

# --- Timeline: everything with a time stamp inside the scan window, newest first ---------------
# Each entry: section name pattern, time column, subject column, label, kind.
# An empty column name means "work it out from the column names".
$timelineSpecs = @(
    @('^Prefetch: programs run', 'LastRun', 'Program', 'Program ran', 'run'),
    @('^BAM', 'LastRun', 'Program', 'Program ran', 'run'),
    @('^UserAssist', 'LastRun', 'Program', 'Started from Explorer', 'run'),
    @('^PCA: programs started', 'Started', 'Program', 'Started from Explorer', 'run'),
    @('^PCA: programs Windows noted', 'When', 'Program', 'Windows noted', 'note'),
    @('^Running programs', 'Started', 'Program', 'Still running', 'run'),
    @('^Recycle Bin: items', 'Deleted', 'OriginalPath', 'Sent to Recycle Bin', 'del'),
    @('^USN journal: files', 'When', 'Path', '', 'del'),
    @('^Defender detection', 'When', 'Where', 'Defender detection', 'flag'),
    @('^Startup programs', 'Added', 'Command', 'Autostart added', 'note'),
    @('^Programs stored under', 'Created', 'File', 'File created', 'file'),
    @('^Game folder', 'Changed', 'File', 'Game file changed', 'file'),
    @('^ExLoader: games', 'When', 'Game', 'Cheat loader used with', 'run'),
    @('^ExLoader: cheats launched', 'LastLaunch', 'Cheat', 'Cheat launched', 'run'),
    @('^ExLoader: cheats downloaded', 'Downloaded', 'Cheat', 'Cheat downloaded', 'file'),
    @('^Steam accounts', 'LastLogin', 'PersonaName', 'Steam login', 'note'),
    @('^USB storage', '', '', 'Device connected', 'dev'),
    @('^Download origins', '', '', 'Downloaded', 'file'),
    @('^Other execution traces', '', '', 'Execution trace', 'run')
)
$reTimeCol = '(?i)^(when|time|lastrun|started|deleted|connected|lastconnected|firstconnected|lastseen|downloaded|created|modified|added)$'
$reWhatCol = '(?i)^(path|program|file|device|name|item|originalpath)$'
$reStamp = '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d'
$sinceText = Format-Time $Since
$flaggedText = (@($sorted | Where-Object { $_.Severity -ne 'Info' } | ForEach-Object { $_.Detail }) -join "`n").ToLower()
$tlEvents = New-Object System.Collections.Generic.List[object]
foreach ($secName in $script:Sections.Keys) {
    $spec = $null
    foreach ($s in $timelineSpecs) { if ($secName -match $s[0]) { $spec = $s; break } }
    if (-not $spec) { continue }
    $secRows = @($script:Sections[$secName])
    if ($secRows.Count -eq 0) { continue }
    $props = @($secRows[0].PSObject.Properties.Name)
    $timeCol = $spec[1]
    $whatCol = $spec[2]
    if (-not $timeCol) { $timeCol = @($props | Where-Object { $_ -match $reTimeCol })[0] }
    if (-not $whatCol) { $whatCol = @($props | Where-Object { $_ -match $reWhatCol })[0] }
    if (-not $whatCol) { $whatCol = @($props | Where-Object { $_ -ne $timeCol })[0] }
    if (-not $timeCol -or -not $whatCol -or $props -notcontains $timeCol -or $props -notcontains $whatCol) { continue }
    $source = ($secName -split ':')[0]
    foreach ($r in $secRows) {
        $stamp = [string]$r.$timeCol
        if ($stamp -notmatch $reStamp) { continue }
        if ([string]::CompareOrdinal($stamp, $sinceText) -lt 0) { continue }
        $what = [string]$r.$whatCol
        $label = $spec[3]
        $kind = $spec[4]
        if (-not $label) {
            # USN journal rows carry their own event name.
            $label = [string]$r.Event
            if ($label -match 'renam') { $kind = 'ren' }
            elseif ($label -match 'delet') { $kind = 'del' }
            else { $kind = 'file' }
            if ($label) { $label = $label.Substring(0, 1).ToUpper() + $label.Substring(1) }
        }
        $extra = New-Object System.Collections.Generic.List[string]
        foreach ($p in 'Signature', 'Note', 'Threat', 'Event', 'Match') {
            if ($props -contains $p -and $p -ne $whatCol) {
                $v = [string]$r.$p
                if ($v -and $v -ne $label) { $extra.Add($v) }
            }
        }
        $hit = $false
        if ($what.Length -ge 6 -and $flaggedText.Contains($what.ToLower())) { $hit = $true }
        $tlEvents.Add([pscustomobject]@{ When = $stamp; Label = $label; Kind = $kind; What = $what; Source = $source; Extra = ($extra -join '; '); Hit = $hit })
    }
}
foreach ($f in $sorted) {
    if ($f.Severity -eq 'Info' -or $f.When -notmatch $reStamp) { continue }
    if ([string]::CompareOrdinal($f.When, $sinceText) -lt 0) { continue }
    $tlEvents.Add([pscustomobject]@{ When = $f.When; Label = ('Finding: ' + $f.Severity); Kind = 'flag'; What = ($f.Title + $(if ($f.Detail) { ' - ' + $f.Detail } else { '' }))
            Source = $f.Check; Extra = ''; Hit = $true })
}
$eventsAll = $tlEvents.Count
$eventsShown = @($tlEvents | Sort-Object When -Descending | Select-Object -First 4000)
$kindNames = [ordered]@{ run = 'Programs run'; del = 'Deleted'; ren = 'Renamed'; file = 'File changes'; dev = 'Devices'; note = 'Notes'; flag = 'Flagged' }
$timelineHtml = New-Object System.Text.StringBuilder
[void]$timelineHtml.Append('<div class="bar"><div class="chips" data-target="#tl tbody tr" data-attr="data-k"><button class="chip on" data-f="">All <b>' + $eventsShown.Count + '</b></button>')
foreach ($k in $kindNames.Keys) {
    $kc = @($eventsShown | Where-Object { $_.Kind -eq $k }).Count
    if ($kc -gt 0) { [void]$timelineHtml.Append('<button class="chip" data-f="' + $k + '">' + $kindNames[$k] + ' <b>' + $kc + '</b></button>') }
}
$hitCount = @($eventsShown | Where-Object { $_.Hit }).Count
if ($hitCount -gt 0) { [void]$timelineHtml.Append('<button class="chip" data-f="hit">Tied to a finding <b>' + $hitCount + '</b></button>') }
[void]$timelineHtml.Append('</div><input class="q" type="text" placeholder="Search the timeline"></div>')
if ($eventsShown.Count -eq 0) { [void]$timelineHtml.Append('<p class="muted">Nothing with a time stamp inside the scan window.</p>') }
else {
    if ($eventsAll -gt $eventsShown.Count) {
        [void]$timelineHtml.Append('<p class="muted">Showing the newest ' + $eventsShown.Count + ' of ' + $eventsAll + ' events. The full lists are in the other tabs.</p>')
    }
    [void]$timelineHtml.Append('<div class="scroll"><table id="tl"><thead><tr><th>Time</th><th>What happened</th><th>Program, file or device</th><th>Source</th></tr></thead><tbody>')
    foreach ($e in $eventsShown) {
        $rowClass = ''
        if ($e.Hit) { $rowClass = ' class="hit"' }
        $src = $e.Source
        if ($e.Extra) { $src = $src + ' (' + $e.Extra + ')' }
        [void]$timelineHtml.Append('<tr data-k="' + $e.Kind + '"' + $rowClass + '><td class="tm">' + (ConvertTo-Html $e.When) + '</td><td><span class="tag ' + $e.Kind + '">' +
            (ConvertTo-Html $e.Label) + '</span></td><td class="mono">' + (ConvertTo-Html $e.What) + '</td><td class="muted">' + (ConvertTo-Html $src) + '</td></tr>')
    }
    [void]$timelineHtml.Append('</tbody></table></div>')
}

# --- Tabs: every report section goes into one of them ---------------------------------------------
$tabs = @(
    [pscustomobject]@{ Id = 'programs'; Title = 'Programs'; Re = '^(ExLoader|Running programs|Prefetch|BAM|UserAssist|Program name caches|Process memory|Registry traces|Other execution traces|PCA|Shimcache|Program contents|Startup programs)' },
    [pscustomobject]@{ Id = 'files'; Title = 'Files'; Re = '^(Recycle Bin|File and folder name|Files inside|USN journal|Download origins|Programs stored under|Game folder)' },
    [pscustomobject]@{ Id = 'accounts'; Title = 'Accounts'; Re = '^Steam' },
    [pscustomobject]@{ Id = 'utilities'; Title = 'Utilities'; Re = '^(Input macros|Click-through topmost overlay)' },
    [pscustomobject]@{ Id = 'system'; Title = 'System'; Re = '' },
    [pscustomobject]@{ Id = 'scan'; Title = 'Scan log'; Re = '^Scan timing' }
)
$tabHtml = @{}
$tabEmpty = @{}
$tabRows = @{}
foreach ($t in $tabs) { $tabHtml[$t.Id] = New-Object System.Text.StringBuilder; $tabEmpty[$t.Id] = New-Object System.Collections.Generic.List[string]; $tabRows[$t.Id] = 0 }
foreach ($secName in $script:Sections.Keys) {
    $tabId = 'system'
    foreach ($t in $tabs) { if ($t.Re -and $secName -match $t.Re) { $tabId = $t.Id; break } }
    $secRows = @($script:Sections[$secName])
    if ($secRows.Count -eq 0) { $tabEmpty[$tabId].Add($secName); continue }
    $tabRows[$tabId] = $tabRows[$tabId] + $secRows.Count
    $open = ''
    if ($secRows.Count -le 12) { $open = ' open' }
    [void]$tabHtml[$tabId].Append('<details' + $open + '><summary>' + (ConvertTo-Html $secName) + ' <span class="n">' + $secRows.Count + '</span></summary>' +
        (ConvertTo-HtmlTable $secRows) + '</details>')
}
foreach ($t in $tabs) {
    if ($tabEmpty[$t.Id].Count -gt 0) {
        [void]$tabHtml[$t.Id].Append('<p class="muted empty"><b>Nothing recorded for:</b> ' + (ConvertTo-Html ($tabEmpty[$t.Id] -join '; ')) + '</p>')
    }
}
$skipHtml = '<details open><summary>Skipped or partial checks <span class="n">' + $script:Skipped.Count + '</span></summary>' + (ConvertTo-HtmlTable $script:Skipped.ToArray()) + '</details>'
[void]$tabHtml['scan'].Insert(0, $skipHtml)

$css = @'
*{box-sizing:border-box}
body{font-family:Segoe UI,Arial,sans-serif;background:#14161a;color:#e4e6ea;margin:0;padding:24px;line-height:1.45}
.wrap{max-width:1500px;margin:0 auto}
.muted{color:#9aa0aa}
.head{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;background:#1d2026;border:1px solid #2c3038;border-radius:10px;padding:18px 22px}
.head h1{font-size:24px;margin:6px 0 4px}
.badge{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;padding:3px 9px;border-radius:99px;background:#2c3038;color:#c9cdd4;margin-right:6px}
.badge.High{background:#4a2327;color:#ff8f8f}.badge.Medium{background:#4a3c1c;color:#ffd47a}.badge.Clean{background:#1f3d2a;color:#7fe0a0}
.meta{color:#9aa0aa;font-size:13px}
.counts{display:flex;gap:10px}
.cnt{min-width:74px;text-align:center;background:#14161a;border:1px solid #2c3038;border-radius:8px;padding:8px 10px;font-size:12px;color:#9aa0aa}
.cnt b{display:block;font-size:22px;color:#e4e6ea}
.cnt.High b{color:#ff6b6b}.cnt.Medium b{color:#ffc857}.cnt.Info b{color:#7fb4ff}
.tabs{display:flex;flex-wrap:wrap;gap:4px;margin:14px 0;background:#1d2026;border:1px solid #2c3038;border-radius:10px;padding:6px}
.tab{background:none;border:0;color:#c9cdd4;font:inherit;font-size:14px;padding:8px 14px;border-radius:7px;cursor:pointer}
.tab:hover{background:#262a32}
.tab.on{background:#3a6ea8;color:#fff;font-weight:600}
.tab i{font-style:normal;font-size:11px;opacity:.75;margin-left:5px}
.pane{display:none}.pane.on{display:block}
.verdict{display:flex;align-items:center;gap:16px;border-radius:10px;padding:16px 20px;margin-bottom:14px;border:1px solid #2c3038}
.verdict .vi{width:42px;height:42px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:20px;color:#14161a;flex:none}
.verdict h2{margin:0;font-size:19px}.verdict p{margin:2px 0 0;color:#c9cdd4}
.verdict.High{background:#3a2023;border-color:#5c2c31}.verdict.High .vi{background:#ff6b6b}
.verdict.Medium{background:#3a311c;border-color:#5c4b22}.verdict.Medium .vi{background:#ffc857}
.verdict.Clean{background:#1c3325;border-color:#27573a}.verdict.Clean .vi{background:#5fd08a}
.grid{display:grid;grid-template-columns:330px 300px 1fr;gap:14px;align-items:start}
@media(max-width:1150px){.grid{grid-template-columns:1fr}}
.card{background:#1d2026;border:1px solid #2c3038;border-radius:10px;padding:16px 18px}
.card h3{margin:0;font-size:15px}.card .sub{color:#9aa0aa;font-size:12px;margin:2px 0 12px}
.kv{display:flex;justify-content:space-between;gap:12px;padding:7px 0;border-bottom:1px solid #262a32;font-size:13px}
.kv:last-child{border-bottom:0}.kv span{color:#9aa0aa;white-space:nowrap}.kv b{text-align:right;font-weight:600;word-break:break-word}
.kv b.warn{color:#ffc857}
.donut{display:block;width:210px;margin:4px auto 14px}
.dn{fill:#e4e6ea;font-size:26px;font-weight:700}.dl{fill:#9aa0aa;font-size:11px}
.lg{display:flex;align-items:center;gap:8px;font-size:13px;padding:4px 0}
.lg i{width:9px;height:9px;border-radius:50%;flex:none}.lg span{width:58px}.lg b{width:34px;text-align:right}
.lb{flex:1;height:5px;background:#262a32;border-radius:3px;overflow:hidden}.lb div{height:5px;border-radius:3px}
.bar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{background:#14161a;border:1px solid #2c3038;color:#c9cdd4;font:inherit;font-size:12px;padding:5px 11px;border-radius:99px;cursor:pointer}
.chip b{margin-left:4px;color:#9aa0aa}.chip.on{background:#3a6ea8;border-color:#3a6ea8;color:#fff}.chip.on b{color:#dce9f7}
input.q,input.flt{background:#14161a;border:1px solid #2c3038;border-radius:7px;color:#e4e6ea;font:inherit;font-size:13px;padding:6px 10px;width:260px;max-width:100%}
input.flt{margin:8px 0}
.ind{display:flex;gap:12px;align-items:flex-start;background:#14161a;border:1px solid #262a32;border-left:3px solid #7fb4ff;border-radius:7px;padding:9px 12px;margin-bottom:7px}
.ind.High{border-left-color:#ff6b6b}.ind.Medium{border-left-color:#ffc857}
.ic{width:20px;height:20px;border-radius:5px;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:12px;color:#14161a;background:#7fb4ff;flex:none;margin-top:1px}
.ind.High .ic{background:#ff6b6b}.ind.Medium .ic{background:#ffc857}
.ib{flex:1;min-width:0}.it{font-size:13.5px}.ck{color:#9aa0aa;margin-right:2px}.ck:after{content:":"}
.idt,.mono{font-family:Consolas,Menlo,monospace;font-size:12px;word-break:break-word}
.idt{color:#b7bcc5;margin-top:3px}
.iw,.tm{color:#9aa0aa;font-size:12px;white-space:nowrap}
#log{max-height:560px;overflow-y:auto;padding-right:6px}
details.grp{background:#14161a;border:1px solid #262a32;border-left:3px solid #7fb4ff;border-radius:7px;padding:0;margin:0 0 7px}
details.grp.High{border-left-color:#ff6b6b}details.grp.Medium{border-left-color:#ffc857}
details.grp.High .ic{background:#ff6b6b}details.grp.Medium .ic{background:#ffc857}
details.grp summary{display:flex;gap:12px;align-items:center;padding:9px 12px;font-weight:400;list-style:none}
details.grp summary::-webkit-details-marker{display:none}
details.grp summary .it{flex:1;min-width:0}
details.grp summary:after{content:"+";color:#9aa0aa;font-weight:700;width:10px;text-align:center}
details.grp[open] summary:after{content:"-"}
.gl{border-top:1px solid #262a32;padding:4px 12px 8px 44px}
.gi{display:flex;justify-content:space-between;gap:12px;padding:4px 0;border-bottom:1px solid #1d2026}
.gi:last-child{border-bottom:0}.gi .idt{margin-top:0}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #2c3038;padding:6px 10px;text-align:left;vertical-align:top;word-break:break-word}
th{color:#9aa0aa;font-weight:600;white-space:nowrap}
tr.hit td{background:#2a2420}
.tag{display:inline-block;font-size:11.5px;font-weight:600;padding:2px 9px;border-radius:5px;white-space:nowrap;background:#2c3038;color:#c9cdd4}
.tag.run{background:#223a57;color:#9cc8ff}.tag.del{background:#4a2327;color:#ff9a9a}.tag.ren{background:#3d2f52;color:#cdb0ff}
.tag.file{background:#1f3d2a;color:#8fe3ad}.tag.dev{background:#2a3f4a;color:#9bdcf0}.tag.flag{background:#4a3c1c;color:#ffd47a}
details{background:#1d2026;border:1px solid #2c3038;border-radius:10px;margin:8px 0;padding:10px 14px}
summary{cursor:pointer;font-weight:600}
.n{font-weight:600;font-size:11px;background:#2c3038;color:#c9cdd4;border-radius:99px;padding:1px 8px;margin-left:6px}
.empty{font-size:12.5px;margin:12px 4px}
a{color:#7fb4ff}
.note{background:#1d2026;border-left:3px solid #ffc857;padding:10px 14px;border-radius:4px;margin-top:20px;font-size:13px}
'@

$js = @'
(function () {
  function show(id) {
    var t = document.querySelectorAll('.tab'), p = document.querySelectorAll('.pane'), i;
    for (i = 0; i < t.length; i++) { t[i].className = 'tab' + (t[i].getAttribute('data-t') === id ? ' on' : ''); }
    for (i = 0; i < p.length; i++) { p[i].className = 'pane' + (p[i].id === 'pane-' + id ? ' on' : ''); }
  }
  var tabs = document.querySelectorAll('.tab'), i;
  for (i = 0; i < tabs.length; i++) {
    tabs[i].addEventListener('click', function () {
      var id = this.getAttribute('data-t');
      show(id);
      try { history.replaceState(null, '', '#' + id); } catch (e) { }
    });
  }
  var h = (location.hash || '').replace('#', '');
  if (h && document.getElementById('pane-' + h)) { show(h); }

  // Chips plus a search box filter one list together.
  function apply(bar) {
    var chips = bar.querySelector('.chips'), box = bar.querySelector('.q');
    var on = chips.querySelector('.chip.on');
    var key = on ? on.getAttribute('data-f') : '';
    var attr = chips.getAttribute('data-attr');
    var q = box ? box.value.toLowerCase() : '';
    var items = document.querySelectorAll(chips.getAttribute('data-target')), i, ok;
    for (i = 0; i < items.length; i++) {
      if (key === 'hit') { ok = items[i].className.indexOf('hit') >= 0; }
      else { ok = !key || items[i].getAttribute(attr) === key; }
      if (ok && q) { ok = items[i].textContent.toLowerCase().indexOf(q) >= 0; }
      items[i].style.display = ok ? '' : 'none';
    }
  }
  var bars = document.querySelectorAll('.bar');
  for (i = 0; i < bars.length; i++) {
    (function (bar) {
      var chips = bar.querySelectorAll('.chip'), j;
      for (j = 0; j < chips.length; j++) {
        chips[j].addEventListener('click', function () {
          var all = bar.querySelectorAll('.chip'), k;
          for (k = 0; k < all.length; k++) { all[k].className = 'chip'; }
          this.className = 'chip on';
          apply(bar);
        });
      }
      var box = bar.querySelector('.q');
      if (box) { box.addEventListener('input', function () { apply(bar); }); }
    })(bars[i]);
  }

  // Filter box above a long table.
  var boxes = document.querySelectorAll('input.flt');
  for (i = 0; i < boxes.length; i++) {
    boxes[i].addEventListener('input', function () {
      var q = this.value.toLowerCase();
      var rows = this.parentNode.querySelectorAll('tbody tr'), r;
      for (r = 0; r < rows.length; r++) { rows[r].style.display = (!q || rows[r].textContent.toLowerCase().indexOf(q) >= 0) ? '' : 'none'; }
    });
  }
})();
'@

$verdictIcon = @{ High = 'x'; Medium = '!'; Clean = 'ok' }
$html = New-Object System.Text.StringBuilder
[void]$html.Append('<!DOCTYPE html>' + "`r`n" + '<html lang="en"><head><meta charset="utf-8"><title>ss-rice report - ' + (ConvertTo-Html $env:COMPUTERNAME) + '</title><style>' + "`r`n")
[void]$html.Append($css)
[void]$html.Append("`r`n" + '</style></head><body><div class="wrap">')

# Header
[void]$html.Append('<div class="head"><div><span class="badge">CS:GO / CS2</span><span class="badge ' + $verdictClass + '">' + (ConvertTo-Html $verdictTitle) + '</span><h1>Scan result</h1><div class="meta">' +
    (ConvertTo-Html $env:COMPUTERNAME) + ' / ' + (ConvertTo-Html $env:USERNAME) + ' &middot; scanned ' + (Format-Time $Now) + ' &middot; window ' + $Hours + ' h &middot; administrator: ' + $IsAdmin +
    ' &middot; took ' + (Format-Span $scanSeconds) + ' &middot; ss-rice ' + $ToolVersion + '</div></div><div class="counts"><div class="cnt High"><b>' + $nHigh + '</b>High</div><div class="cnt Medium"><b>' +
    $nMedium + '</b>Medium</div><div class="cnt Info"><b>' + $nInfo + '</b>Info</div><div class="cnt"><b>' + $script:Skipped.Count + '</b>Skipped</div></div></div>')

# Tab bar
[void]$html.Append('<div class="tabs"><button class="tab on" data-t="overview">Overview</button><button class="tab" data-t="timeline">Timeline<i>' + $eventsShown.Count + '</i></button>')
foreach ($t in $tabs) {
    $tabNote = $tabRows[$t.Id]
    if ($t.Id -eq 'scan') { $tabNote = $script:Skipped.Count }
    [void]$html.Append('<button class="tab" data-t="' + $t.Id + '">' + $t.Title + '<i>' + $tabNote + '</i></button>')
}
[void]$html.Append('</div>')

# Overview
[void]$html.Append('<div class="pane on" id="pane-overview"><div class="verdict ' + $verdictClass + '"><div class="vi">' + $verdictIcon[$verdictClass] + '</div><div><h2>' + (ConvertTo-Html $verdictTitle) +
    '</h2><p>' + (ConvertTo-Html $verdictText) + '</p></div></div><div class="grid">')
[void]$html.Append('<div class="card"><h3>Scan information</h3><div class="sub">Key facts about this PC and this scan</div>' + $infoHtml.ToString() + '</div>')
[void]$html.Append('<div class="card"><h3>Findings graph</h3><div class="sub">How the findings split by severity</div>' + $donut.ToString() + $legend.ToString() + '</div>')
[void]$html.Append('<div class="card"><h3>Findings log</h3><div class="sub">Every finding of this scan, the most serious first. A row with a number holds several of the same kind: click it to open.</div><div class="bar"><div class="chips" data-target="#log .fi" data-attr="data-sev">' +
    '<button class="chip on" data-f="">All <b>' + $nAll + '</b></button><button class="chip" data-f="High">High <b>' + $nHigh + '</b></button><button class="chip" data-f="Medium">Medium <b>' + $nMedium +
    '</b></button><button class="chip" data-f="Info">Info <b>' + $nInfo + '</b></button></div><input class="q" type="text" placeholder="Search the findings"></div><div id="log">' + $logHtml.ToString() + '</div></div>')
[void]$html.Append('</div><p class="muted">High: a name that is almost only used by cheats or injectors, or a cheat-specific technical sign. Medium: needs a human look (ambiguous name, deleted program, tampering sign). Info: context.</p></div>')

# Timeline
[void]$html.Append('<div class="pane" id="pane-timeline"><div class="card"><h3>Timeline</h3><div class="sub">Programs run, files deleted, renamed or changed, devices and logins inside the scan window, newest first. A shaded row is tied to a High or Medium finding.</div>' +
    $timelineHtml.ToString() + '</div></div>')

# Section tabs
foreach ($t in $tabs) {
    [void]$html.Append('<div class="pane" id="pane-' + $t.Id + '">' + $tabHtml[$t.Id].ToString())
    if ($t.Id -eq 'scan') {
        [void]$html.Append('<div class="note"><b>Limits.</b> This tool matches names and looks for tampering signs. It does not detect a renamed cheat that left no execution trace, ' +
            'a packed cheat whose memory holds no readable text or headers and stays under the size limit, a kernel-mode cheat that reads the game without a handle, or hardware (DMA) cheats. ' +
            'A clean report is not proof of a clean PC, and a Medium finding is not proof of cheating.</div>')
    }
    [void]$html.Append('</div>')
}

[void]$html.Append('</div><script>' + "`r`n")
[void]$html.Append($js)
[void]$html.Append("`r`n" + '</script></body></html>')

if (-not (Test-Path -LiteralPath $OutDir)) { [void](New-Item -ItemType Directory -Path $OutDir -Force) }
$reportPath = Join-Path $OutDir ('ss-rice-{0}-{1}.html' -f $env:COMPUTERNAME, $Now.ToString('yyyyMMdd-HHmmss'))
[IO.File]::WriteAllText($reportPath, $html.ToString(), (New-Object System.Text.UTF8Encoding $true))

# ---------------------------------------------------------------------------
# Console summary
# ---------------------------------------------------------------------------
Write-Host ''
$colors = @{ High = 'Red'; Medium = 'Yellow'; Info = 'Gray' }
foreach ($f in ($sorted | Where-Object { $_.Severity -ne 'Info' })) {
    Write-Host ('[{0}] {1}: {2}' -f $f.Severity.ToUpper(), $f.Check, $f.Title) -ForegroundColor $colors[$f.Severity]
    if ($f.Detail) { Write-Host ('        {0}' -f $f.Detail) -ForegroundColor DarkGray }
    if ($f.When) { Write-Host ('        at {0}' -f $f.When) -ForegroundColor DarkGray }
}
Write-Host ''
if ($nFailed -eq 0) {
    Write-Host ('Scan finished in {0}. No step failed. The coloured lines above are findings, not errors.' -f (Format-Span $scanSeconds)) -ForegroundColor Green
}
else {
    Write-Host ('Scan finished in {0}. {1} step(s) failed; they are listed under "Skipped or partial checks" in the report.' -f (Format-Span $scanSeconds), $nFailed) -ForegroundColor Yellow
}
Write-Host ('High: {0}   Medium: {1}   Info: {2}   Skipped or partial: {3}' -f $nHigh, $nMedium, $nInfo, $script:Skipped.Count) -ForegroundColor Cyan
Write-Host ('Report: {0}' -f $reportPath)
if ($script:LogPath) { Write-Host ('Debug log: {0}' -f $script:LogPath) -ForegroundColor DarkGray }

Write-Log ('Scan finished in {0}. Steps failed: {1}. High: {2}, Medium: {3}, Info: {4}, skipped or partial: {5}.' -f (Format-Span $scanSeconds), $nFailed,
    $nHigh, $nMedium, $nInfo, $script:Skipped.Count)
Write-Log ('Report written: {0} ({1:N0} KB)' -f $reportPath, ((Get-Item -LiteralPath $reportPath).Length / 1KB))
Write-Log 'Skipped or partial:'
foreach ($s in $script:Skipped) { Write-Log ('   {0}: {1}' -f $s.Check, $s.Reason) }
Write-Log 'Findings:'
foreach ($f in $sorted) { Write-Log ('   [{0}] {1} | {2} | {3} | {4}' -f $f.Severity, $f.Check, $f.Title, $f.Detail, $f.When) }
Write-Log 'Report sections (rows):'
foreach ($name in $script:Sections.Keys) { Write-Log ('   {0}: {1}' -f $name, @($script:Sections[$name]).Count) }

if (-not $NoOpen) {
    try {
        Start-Process -FilePath $reportPath -ErrorAction Stop
        Write-Log 'Report opened in the default program.'
    }
    catch {
        Write-Host 'The report could not be opened automatically. Open the file above by hand.' -ForegroundColor Yellow
        Write-Log ('Report could not be opened: ' + $_.Exception.Message)
    }
}
Write-Log 'End.'
