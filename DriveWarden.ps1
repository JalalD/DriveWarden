#Requires -Version 5.1
<#
.SYNOPSIS
    DriveWarden - index a Windows drive once, then search it, see where the space
    went, find duplicates, and commit a cleanup plan you reviewed first.

.DESCRIPTION
    Read-only until you explicitly run `apply`. Looking and acting are separate
    verbs because they have very different consequences:

        scan     walk the drive once, index and categorise every file, and
                 (unless -NoDuplicates) find duplicate sets. Writes an index,
                 a summary and an HTML report. Changes nothing.
        search   query that index instantly - by name, extension, size, age,
                 category or regex. No re-walk. Changes nothing.
        plan     turn duplicate sets into an explicit list of actions and write
                 it to plan.json. Changes nothing.
        apply    execute a plan.json. THIS is the only verb that writes.
        restore  put back everything an apply quarantined.
        diff     compare the latest scan with the previous one (or any older
                 scan file) - which categories, folders and big files grew,
                 shrank, appeared or vanished. Changes nothing.
        check    the watchlist on its own, in seconds: known drive eaters
                 (GPU driver logs and caches, Copilot, old Edge versions, dev
                 caches...), GPU driver versions with known disk bugs, SSD
                 health, and the processes writing most to disk. Every scan
                 runs it too. Changes nothing.

    plan.json is the contract: every path that would be touched is named in it,
    and you are meant to read it before running apply.

.EXAMPLE
    .\DriveWarden.ps1 scan -Drive D:
.EXAMPLE
    .\DriveWarden.ps1 search -Name "*.psd" -MinMB 10
.EXAMPLE
    .\DriveWarden.ps1 search -Category "Games & launchers" -Top 30
.EXAMPLE
    .\DriveWarden.ps1 plan -Drive D: -Mode Quarantine
    .\DriveWarden.ps1 apply -Drive D: -Execute
.EXAMPLE
    .\DriveWarden.ps1 restore -Manifest "D:\_DriveWarden_Quarantine\20260920-130000\manifest.json" -Execute
.EXAMPLE
    .\DriveWarden.ps1 check
.EXAMPLE
    .\DriveWarden.ps1 diff -Drive C:
.EXAMPLE
    .\DriveWarden.ps1 diff -Drive C: -Against "$env:USERPROFILE\DriveWarden\history\scan-C-20260920-121445.json" -MinMB 200
#>
[CmdletBinding()]
param(
    [Parameter(Position=0)]
    [ValidateSet('scan','search','plan','apply','restore','report','diff','check','help')]
    [string]$Command = 'help',

    [ValidatePattern('^[A-Za-z]:$')]
    [string]$Drive = 'C:',
    [switch]$NoDuplicates,
    [int]$DupeMinMB = 1,
    [int]$MaxFullHashMB = 2048,

    [string]$Name,
    [string]$Regex,
    [string]$Category,
    [string]$Ext,
    [int]$MinMB = 0,
    [int]$MaxMB = 0,
    [int]$NewerThanDays = 0,
    [int]$OlderThanDays = 0,
    [ValidateSet('size','name','date','path')]
    [string]$SortBy = 'size',
    [int]$Top = 50,
    [string]$ExportCsv,

    [ValidateSet('Quarantine','Hardlink','Delete')]
    [string]$Mode = 'Quarantine',
    [string[]]$PreferKeep   = @(),
    [string[]]$PreferRemove = @(),
    [string[]]$PurgePaths   = @(),
    [string]$PlanFile,
    [string]$Manifest,
    [switch]$Execute,

    [string]$Against,
    [int]$KeepHistory = 12,

    [string]$DataDir = (Join-Path $env:USERPROFILE 'DriveWarden')
)

$ErrorActionPreference = 'Continue'
$script:TopGiven = $PSBoundParameters.ContainsKey('Top')
$script:Start   = Get-Date
$script:Version = '1.2.0'
# Folder roll-up stored in every scan so `diff` can say exactly which folder
# grew. Depth 5 reaches e.g. C:\Users\me\AppData\Local\<app>.
$script:FolderDepth = 5
$script:FolderFloor = 25MB
$script:FolderCap   = 4000

# ============================================================================
# Helpers
# ============================================================================

function Format-Size {
    param([double]$Bytes)
    if ($null -eq $Bytes -or $Bytes -le 0) { return '0 B' }
    $u = 'B','KB','MB','GB','TB'; $i = 0
    while ($Bytes -ge 1024 -and $i -lt 4) { $Bytes /= 1024; $i++ }
    '{0:N1} {1}' -f $Bytes, $u[$i]
}
function Say  { param([string]$m,[string]$c='Gray') Write-Host "  $m" -ForegroundColor $c }
function Step { param([string]$m) Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) -ForegroundColor Cyan }
function Enc  { param([string]$t) if ($null -eq $t) { return '' } $t.Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;').Replace('"','&quot;') }

function Get-Paths {
    param([string]$D)
    $d = $D.TrimEnd(':')
    [pscustomobject]@{
        Index  = Join-Path $DataDir "index-$d.csv"
        Scan   = Join-Path $DataDir "scan-$d.json"
        Plan   = Join-Path $DataDir "plan-$d.json"
        Report = Join-Path $DataDir "report-$d.html"
        Diff   = Join-Path $DataDir "diff-$d.json"
        Check  = Join-Path $DataDir "check-$d.json"
        History= Join-Path $DataDir 'history'
        Letter = $d
    }
}

function Write-Json {
    param($Object, [string]$Path, [int]$Depth = 8)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        Write-Warning 'Write-Json got an empty path - refusing to write.'
        return $false
    }
    try {
        $j = $Object | ConvertTo-Json -Depth $Depth -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($j)) { throw 'ConvertTo-Json produced nothing.' }
        Set-Content -LiteralPath $Path -Value $j -Encoding UTF8 -ErrorAction Stop
        $true
    } catch {
        Write-Warning "Could not write $Path : $($_.Exception.Message)"
        $false
    }
}

# A generic List[object] blows up ConvertTo-Json via @(); .ToArray() is safe.
function AsArray {
    param($v)
    if ($null -eq $v) { return @() }
    if ($v -is [System.Collections.Generic.List[object]]) { return $v.ToArray() }
    @($v)
}

# ============================================================================
# Category rules - FIRST MATCH WINS, so the order is the design.
# Edit these to match your own machine; they are just path and extension rules.
# ============================================================================

$script:Categories = @(
    @{ Name='Virtual disks & emulators'
       Rx='\\bluestacks|\\virtualbox|\\vmware|\\docker\\|\\wsl\\|\\hyper-v\\|\\virtualbox vms\\'
       Ext=@('.vhd','.vhdx','.vdi','.vmdk','.qcow2','.avhdx','.hds') }
    @{ Name='Games & launchers'
       Rx='\\games\\|\\steam\\|\\steamlibrary\\|\\steamapps\\|\\epic games\\|\\activision\\|\\battle\.net\\|\\blizzard|\\riot games\\|\\gog galaxy\\|\\ubisoft\\|\\electronic arts\\|\\ea games\\|\\origin games\\|\\rockstar games\\|\\minecraft|\\xboxgames\\|\\call of duty|\\my games\\|\\hoyoplay\\|\\hoyoverse\\|\\mihoyo|\\genshin|\\star rail|\\zenless|\\funplus\\|\\state of survival\\|\\red dead|\\gtav\\|\\grand theft auto|\\vortex mods\\'
       Ext=@() }
    @{ Name='AI models & datasets'
       Rx='\\huggingface\\|\\models--|\\ollama\\|\\torch\\hub\\|\\stable-diffusion'
       Ext=@('.gguf','.safetensors','.ckpt','.pth','.onnx') }
    @{ Name='Caches & temporary'
       Rx='\\temp\\|\\tmp\\|\\cache2?\\|\\codecache\\|\\code cache\\|\\inetcache\\|\\npm-cache\\|\\yarn\\cache\\|\\package cache\\|shadercache|\\crashdumps\\|\\wer\\|\\softwaredistribution\\|\\prefetch\\|\\cachedata\\|\\cachedextensionvsixs\\|\\thumbnails?\\|\\\.cache\\|\\logs?\\|\\ms-playwright\\|\\puppeteer\\'
       Ext=@('.tmp','.temp','.log','.dmp','.etl') }
    @{ Name='Windows & system'
       Rx='^[a-z]:\\windows\\|\\system volume information\\|\\\$recycle\.bin\\|^[a-z]:\\recovery\\|\\windows defender\\|^[a-z]:\\\$windows|^[a-z]:\\boot\\|\\windowsapps\\|\\pagefile\.sys$|\\hiberfil\.sys$|\\swapfile\.sys$|\\dumpstack\.log|\\config\.msi\\|\\msdownld\.tmp\\'
       Ext=@('.sys') }
    @{ Name='Developer tooling & SDKs'
       Rx='\\node_modules\\|\\\.git\\|\\\.nuget\\|\\\.m2\\|\\\.gradle\\|\\\.cargo\\|\\windows kits\\|\\microsoft visual studio\\|\\android\\|\\jdk|\\jre|\\python\d|\\anaconda|\\miniconda|\\dotnet\\|\\\.vscode|\\microsoft sdks\\|\\go\\pkg\\|\\\.rustup\\|\\composer\\|\\vcpkg\\|\\unity\\|\\\.nvm\\|\\oracledb\\|\\oradata\\|\\dbhome|\\sqldeveloper\\|\\devsuitehome|\\oracledeveloper|\\laragon\\|\\xampp\\|\\wamp\\|\\mysql\\|\\postgres|\\mongodb\\|\\nexus\\|\\eclipse\\|\\projects\\'
       Ext=@() }
    @{ Name='Installed applications'
       Rx='^[a-z]:\\program files|\\appdata\\local\\programs\\|\\appdata\\roaming\\|\\appdata\\local\\|\\programdata\\|\\davinci resolve\\|\\opera gx\\|\\opera\\|\\anydesk\\|\\cinebench\\|\\process hacker|\\smartstitch\\'
       Ext=@() }
    @{ Name='Cloud sync folders'
       Rx='\\onedrive|\\dropbox\\|\\google drive\\|\\googledrive\\|\\icloud'
       Ext=@() }
    @{ Name='Disc images & installers'
       Rx='\\downloads\\'
       Ext=@('.iso','.img','.msi','.exe','.bin','.cue','.nrg') }
    @{ Name='Video & audio'; Rx=$null
       Ext=@('.mp4','.mkv','.avi','.mov','.wmv','.flv','.webm','.m4v','.mpg','.mpeg','.ts','.mp3','.flac','.wav','.aac','.ogg','.m4a','.wma') }
    @{ Name='Images & design'; Rx=$null
       Ext=@('.jpg','.jpeg','.png','.gif','.bmp','.tif','.tiff','.webp','.heic','.svg','.psd','.ai','.xcf','.raw','.cr2','.nef','.dng','.fig','.sketch') }
    @{ Name='Documents & archives'; Rx=$null
       Ext=@('.pdf','.doc','.docx','.xls','.xlsx','.ppt','.pptx','.txt','.md','.csv','.rtf','.odt','.zip','.rar','.7z','.tar','.gz','.bz2','.xz') }
    @{ Name='Other user files'; Rx='^[a-z]:\\users\\'; Ext=@() }
)
foreach ($c in $script:Categories) {
    $c.Compiled = if ($c.Rx) { [regex]::new($c.Rx, 'Compiled, IgnoreCase') } else { $null }
}

function Get-Category {
    param([string]$LowerPath, [string]$Extension)
    foreach ($c in $script:Categories) {
        if ($c.Ext.Count -gt 0 -and ($c.Ext -contains $Extension)) { return $c.Name }
        if ($c.Compiled -and $c.Compiled.IsMatch($LowerPath))       { return $c.Name }
    }
    'Unclassified'
}

# ============================================================================
# Protected paths - never acted on, in any mode, by any verb.
# ============================================================================
# Byte-identical is not the same as redundant. Database engines pre-allocate
# fixed-size log files that are identical precisely BECAUSE they are empty;
# removing one corrupts the database. Git's object store is meant to hold
# repeated blobs. Windows owns its own files. This list is deliberately not
# overridable by a parameter.

$script:NeverTouch = @(
    '\\#innodb_redo\\','\\#ib_','\\ibdata\d','\.ibd$','\.dblwr$','\\undo_\d','\\binlog\.'
    '\\data\\mysql-','\\mysql\\data\\','\\pg_wal\\','\\pg_xact\\','\\postgresql\\\d+\\data\\'
    '\\mongodb\\.*\\journal\\','\\oradata\\','\.dbf$'
    '\\\.git\\','\\\.svn\\'
    '^[a-z]:\\windows\\','^[a-z]:\\program files'
    '\\system volume information\\','\\\$recycle\.bin\\'
    '\\pagefile\.sys$','\\hiberfil\.sys$','\\swapfile\.sys$','\\bootmgr$'
    '\\_drivewarden_quarantine\\'
)
function Get-AppRoot {
    # First two path segments: "D:\laragon", "D:\Program Files". Good enough
    # to tell "two copies inside one application" from "two separate trees".
    param([string]$Path)
    $parts = $Path -split '\\'
    if ($parts.Count -le 2) { return ($parts -join '\') }
    ($parts[0..1] -join '\').ToLowerInvariant()
}

function Test-Protected {
    param([string]$Path)
    $low = $Path.ToLowerInvariant()
    foreach ($p in $script:NeverTouch) { if ($low -match $p) { return $true } }
    $false
}

# ============================================================================
# Watchlist - known things that eat or wear a system drive.
# Checked by every scan and by the quick `check` verb. It is data, not code:
# add a row to extend it. Paths take %ENV% variables and a wildcard in the
# last segment. Only paths on the drive being checked are looked at.
#   WarnMB        warn when the total reaches this size
#   WarnIfPresent warn when it exists at all
#   MaxItems      warn when more than this many matches (each >= MinItemMB)
#   DirsOnly      match folders only
#   InfoOnly      never warn, just report the size
# ============================================================================

$script:Watch = @(
    @{ Id='nvidia-nvlog'; Group='GPU driver'; Name='NVIDIA Display Container log (nvlog.nvlgstg)'
       Paths=@('%ProgramData%\NVIDIA Corporation\nvtopps\nct\nvlog.nvlgstg'); WarnMB=100
       Why='GeForce 621.14 / 621.24 were reported (Nov 2026) to rewrite this file nonstop at idle - up to ~30 GB/h of SSD writes. Workaround: stop the "NVIDIA Display Container LS" service, delete the file, start the service; or change driver.' }
    @{ Id='nvidia-shadercache'; Group='GPU driver'; Name='NVIDIA shader cache'
       Paths=@('%LOCALAPPDATA%\NVIDIA\DXCache','%LOCALAPPDATA%\NVIDIA\GLCache','%LOCALAPPDATA%\NVIDIA\OptixCache','%ProgramData%\NVIDIA Corporation\NV_Cache'); WarnMB=2048
       Why='Rebuilds itself. Safe to clear with games closed; NVIDIA Control Panel > Shader Cache Size caps it.' }
    @{ Id='nvidia-installer'; Group='GPU driver'; Name='NVIDIA installer leftovers'
       Paths=@('%SystemDrive%\NVIDIA','%ProgramData%\NVIDIA Corporation\Downloader','%ProgramFiles%\NVIDIA Corporation\Installer2'); WarnMB=1024
       Why='Extracted driver packages kept after an install. C:\NVIDIA and Downloader are safe to delete.' }
    @{ Id='amd-eeu'; Group='GPU driver'; Name='AMD External Events dumps'
       Paths=@('%SystemRoot%\System32\AMD\EEUDumps'); WarnMB=100
       Why='Adrenalin 26.10.1 / 26.10.2 wrote constantly at idle through atieclxx.exe. Fixed in 26.11.1 (RX 7000+) and 26.11.2 (RX 5000/6000 on Windows 10).' }
    @{ Id='amd-cache'; Group='GPU driver'; Name='AMD shader cache and installer leftovers'
       Paths=@('%LOCALAPPDATA%\AMD\DxCache','%LOCALAPPDATA%\AMD\DxcCache','%LOCALAPPDATA%\AMD\VkCache','%SystemDrive%\AMD'); WarnMB=2048
       Why='Shader caches rebuild themselves; C:\AMD holds extracted installers and is safe to delete.' }
    @{ Id='intel-igsds'; Group='GPU driver'; Name='Intel IGSDS service log'
       Paths=@('%ProgramData%\Intel\IGSDS'); WarnMB=500
       Why='Reported to grow past 300 GB (igsds_log_Integrated.txt) on Core Ultra Series 2 systems.' }
    @{ Id='nvidia-driverstore'; Group='GPU driver'; Name='NVIDIA display driver packages in DriverStore'
       Paths=@('%SystemRoot%\System32\DriverStore\FileRepository\nv*.inf_amd64_*'); DirsOnly=$true; MinItemMB=300; MaxItems=1
       Why='Every driver update can leave the previous package behind (~1-3 GB each). List with "pnputil /enum-drivers"; remove an old one with "pnputil /delete-driver oemNN.inf" (admin).' }
    @{ Id='amd-driverstore'; Group='GPU driver'; Name='AMD display driver packages in DriverStore'
       Paths=@('%SystemRoot%\System32\DriverStore\FileRepository\u0*.inf_amd64_*'); DirsOnly=$true; MinItemMB=300; MaxItems=1
       Why='Every driver update can leave the previous package behind. List with "pnputil /enum-drivers"; remove an old one with "pnputil /delete-driver oemNN.inf" (admin).' }
    @{ Id='intel-driverstore'; Group='GPU driver'; Name='Intel graphics driver packages in DriverStore'
       Paths=@('%SystemRoot%\System32\DriverStore\FileRepository\iigd_dch.inf_amd64_*'); DirsOnly=$true; MinItemMB=300; MaxItems=1
       Why='Every driver update can leave the previous package behind. List with "pnputil /enum-drivers"; remove an old one with "pnputil /delete-driver oemNN.inf" (admin).' }
    @{ Id='win-pagefiles'; Group='Windows'; Name='Page file, hibernation file, swap file'
       Paths=@('%SystemDrive%\pagefile.sys','%SystemDrive%\hiberfil.sys','%SystemDrive%\swapfile.sys'); InfoOnly=$true
       Why='Sized by Windows. A page file appearing on this drive can take several GB in one go.' }
    @{ Id='win-update-cache'; Group='Windows'; Name='Windows Update download cache'
       Paths=@('%SystemRoot%\SoftwareDistribution\Download'); WarnMB=2048
       Why='Disk Cleanup > Clean up system files > Windows Update Cleanup.' }
    @{ Id='crash-dumps'; Group='Windows'; Name='Crash dumps and error reports'
       Paths=@('%SystemRoot%\MEMORY.DMP','%SystemRoot%\Minidump','%LOCALAPPDATA%\CrashDumps','%ProgramData%\Microsoft\Windows\WER'); WarnMB=1024
       Why='Safe to delete once you no longer need to investigate a crash.' }
    @{ Id='temp'; Group='Windows'; Name='Temp folders'
       Paths=@('%TEMP%','%SystemRoot%\Temp'); WarnMB=1024
       Why='Delete what is not in use (Disk Cleanup, or Settings > Storage > Temporary files).' }
    @{ Id='copilot-app'; Group='Apps'; Name='Microsoft Copilot app'
       Paths=@('%ProgramFiles(x86)%\Microsoft\Copilot'); WarnIfPresent=$true
       Why='Installed silently by Edge / Windows updates (~3 GB). Uninstall from Settings > Apps if you do not use it - and watch for it coming back.' }
    @{ Id='edge-old-versions'; Group='Apps'; Name='Microsoft Edge versions on disk'
       Paths=@('%ProgramFiles(x86)%\Microsoft\EdgeCore\1*','%ProgramFiles(x86)%\Microsoft\Edge\Application\1*'); DirsOnly=$true; MinItemMB=100; MaxItems=2
       Why='Edge keeps the previous version until it fully restarts. Close every Edge window (and the tray icon) once.' }
    @{ Id='vscode-orphans'; Group='Developer'; Name='VS Code half-removed extension folders'
       Paths=@('%USERPROFILE%\.vscode\extensions\.*'); DirsOnly=$true; WarnMB=100
       Why='Hidden ".<guid>" folders are leftovers of interrupted extension updates. Safe to delete with VS Code closed.' }
    @{ Id='vscode-vsix'; Group='Developer'; Name='VS Code downloaded extension installers'
       Paths=@('%APPDATA%\Code\CachedExtensionVSIXs'); WarnMB=500
       Why='Installer copies of extensions that are already installed. Safe to empty with VS Code closed.' }
    @{ Id='npm-cache'; Group='Developer'; Name='npm download cache'
       Paths=@('%LOCALAPPDATA%\npm-cache\_cacache'); WarnMB=1024
       Why='"npm cache clean --force", or empty _cacache only. Leave _npx alone while npx-launched tools are running.' }
    @{ Id='browser-automation'; Group='Developer'; Name='Playwright / Puppeteer browser downloads'
       Paths=@('%LOCALAPPDATA%\ms-playwright','%LOCALAPPDATA%\ms-playwright-mcp','%USERPROFILE%\.cache\puppeteer'); WarnMB=1536
       Why='Full browser builds per version. Old versions are safe to delete; tools re-download what they need.' }
)

# Driver releases with publicly reported disk bugs. Matched against the
# GeForce-style version (582.78) derived from the Windows driver version.
$script:BadDrivers = @(
    @{ Vendor='NVIDIA'; Version='621.14'; Why='Reported to rewrite nvlog.nvlgstg nonstop at idle (heavy SSD writes).' }
    @{ Vendor='NVIDIA'; Version='621.24'; Why='Reported to rewrite nvlog.nvlgstg nonstop at idle (up to ~30 GB/h of SSD writes).' }
)

# Processes always listed in the writers table, plus anything that wrote 1 GB+.
$script:WatchProcesses = @('nvdisplay.container.exe','nvcontainer.exe','atieclxx.exe','amdrsserv.exe')
$script:WriteWarnPerHour = 1GB

function Get-TreeBytes {
    param([string]$Path)
    $t = 0L
    $st = New-Object System.Collections.Stack
    $st.Push($Path)
    while ($st.Count -gt 0) {
        $d = $st.Pop()
        try { $di = New-Object System.IO.DirectoryInfo($d) } catch { continue }
        try { foreach ($s in $di.EnumerateDirectories()) { if (-not ($s.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $st.Push($s.FullName) } } } catch {}
        try { foreach ($f in $di.EnumerateFiles()) { $t += $f.Length } } catch {}
    }
    $t
}

function Resolve-WatchTarget {
    # Lists matches by enumerating the parent folder rather than Test-Path:
    # without admin rights Test-Path says pagefile.sys / hiberfil.sys do not
    # exist, but enumeration still sees them and their size.
    param([string]$Pattern, [switch]$DirsOnly)
    $p = [Environment]::ExpandEnvironmentVariables($Pattern).TrimEnd('\')
    $i = $p.LastIndexOf('\')
    if ($i -lt 2) { return }
    $parent = $p.Substring(0, $i); if ($parent.Length -eq 2) { $parent += '\' }
    $leaf   = $p.Substring($i + 1)
    try { $di = New-Object System.IO.DirectoryInfo($parent); if (-not $di.Exists) { return } } catch { return }
    try {
        foreach ($e in $di.EnumerateFileSystemInfos($leaf)) {
            if ($e -is [System.IO.DirectoryInfo]) {
                if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                [pscustomobject]@{ Path=$e.FullName; Bytes=[int64](Get-TreeBytes $e.FullName) }
            } elseif (-not $DirsOnly) {
                [pscustomobject]@{ Path=$e.FullName; Bytes=[int64]$e.Length }
            }
        }
    } catch {}
}

function Invoke-Watch {
    param([string]$D)
    $root  = ($D.TrimEnd(':') + ':\').ToLowerInvariant()
    $isSys = ($env:SystemDrive.TrimEnd('\') + '\').ToLowerInvariant() -eq $root
    $w = New-Object System.Collections.Specialized.OrderedDictionary
    $w['CheckedAt'] = (Get-Date).ToString('o')
    $w['Drive']     = $D
    $w['Elevated']  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    # --- GPU drivers (machine-wide; reported with the system drive) ----------
    $gpus = New-Object System.Collections.Generic.List[object]
    if ($isSys) {
        try {
            foreach ($v in @(Get-CimInstance Win32_VideoController -ErrorAction Stop)) {
                $raw = [string]$v.DriverVersion; $ver = $raw; $vendor = 'Other'
                if ($v.Name -match 'NVIDIA') {
                    $vendor = 'NVIDIA'
                    $dg = $raw -replace '\D', ''
                    if ($dg.Length -ge 5) { $x = $dg.Substring($dg.Length - 5); $ver = '{0}.{1}' -f $x.Substring(0,3), $x.Substring(3) }
                } elseif ($v.Name -match 'AMD|Radeon') { $vendor = 'AMD' } elseif ($v.Name -match 'Intel') { $vendor = 'Intel' }
                $bad = @($script:BadDrivers | Where-Object { $_.Vendor -eq $vendor -and $_.Version -eq $ver })
                $gpus.Add([pscustomobject]@{ Name=[string]$v.Name; Vendor=$vendor; Driver=$ver; WindowsVersion=$raw
                    Status=$(if ($bad.Count) { 'warn' } else { 'ok' }); Note=$(if ($bad.Count) { $bad[0].Why } else { '' }) })
            }
        } catch {}
    }
    $w['Gpus'] = $gpus.ToArray()

    # --- physical disks ------------------------------------------------------
    $disks = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($pd in @(Get-PhysicalDisk -ErrorAction Stop)) {
            $wear = $null; $poh = $null; $temp = $null
            try { $rc = $pd | Get-StorageReliabilityCounter -ErrorAction Stop; $wear = $rc.Wear; $poh = $rc.PowerOnHours; $temp = $rc.Temperature } catch {}
            $st = 'ok'
            if ([string]$pd.HealthStatus -ne 'Healthy') { $st = 'warn' }
            if ($null -ne $wear -and $wear -ge 80) { $st = 'warn' }
            $disks.Add([pscustomobject]@{ Name=[string]$pd.FriendlyName; Media=[string]$pd.MediaType; Bus=[string]$pd.BusType
                Health=[string]$pd.HealthStatus; WearPercent=$wear; PowerOnHours=$poh; TemperatureC=$temp; Status=$st })
        }
    } catch {}
    $w['Disks'] = $disks.ToArray()

    # --- known drive eaters --------------------------------------------------
    $checks = New-Object System.Collections.Generic.List[object]
    foreach ($e in $script:Watch) {
        $found = @(foreach ($pat in $e.Paths) {
            $exp = [Environment]::ExpandEnvironmentVariables($pat)
            if (-not $exp.ToLowerInvariant().StartsWith($root)) { continue }
            Resolve-WatchTarget -Pattern $pat -DirsOnly:([bool]$e.DirsOnly)
        })
        if (-not $found.Count) { continue }
        $bytes = [int64](($found | Measure-Object -Property Bytes -Sum).Sum)
        $min   = if ($e.MinItemMB) { [int64]$e.MinItemMB * 1MB } else { 0L }
        $count = @($found | Where-Object { $_.Bytes -ge $min }).Count
        $status = 'ok'
        if ($e.WarnIfPresent -and $bytes -gt 0) { $status = 'warn' }
        if ($e.WarnMB -and $bytes -ge ([int64]$e.WarnMB * 1MB)) { $status = 'warn' }
        if ($e.MaxItems -and $count -gt $e.MaxItems) { $status = 'warn' }
        if ($e.InfoOnly) { $status = 'info' }
        $checks.Add([pscustomobject]@{ Id=$e.Id; Group=$e.Group; Name=$e.Name; Bytes=$bytes; Items=$count; Status=$status; Why=$e.Why
            Paths=@($found | Sort-Object Bytes -Descending | Select-Object -First 6 | ForEach-Object { $_.Path }) })
    }
    $w['Checks'] = $checks.ToArray()

    # --- who is writing to disk ----------------------------------------------
    $writers = New-Object System.Collections.Generic.List[object]
    if ($isSys) {
        try {
            $now = Get-Date
            $rows = foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)) {
                if (-not $p.CreationDate -or $p.WriteTransferCount -le 0) { continue }
                $h = ($now - $p.CreationDate).TotalHours
                if ($h -le 0) { continue }
                [pscustomobject]@{ Process=[string]$p.Name; Pid=[int]$p.ProcessId; WrittenBytes=[int64]$p.WriteTransferCount
                    Hours=[math]::Round($h, 1); PerHourBytes=[int64]($p.WriteTransferCount / $h); Status='ok' }
            }
            foreach ($r in @($rows | Where-Object { $script:WatchProcesses -contains $_.Process.ToLowerInvariant() -or $_.WrittenBytes -ge 1GB } |
                             Sort-Object WrittenBytes -Descending | Select-Object -First 10)) {
                if ($r.Hours -ge 1 -and $r.PerHourBytes -ge $script:WriteWarnPerHour) { $r.Status = 'warn' }
                $writers.Add($r)
            }
        } catch {}
    }
    $w['Writers'] = $writers.ToArray()

    $w['Warnings'] = [int](@($gpus | Where-Object { $_.Status -eq 'warn' }).Count + @($disks | Where-Object { $_.Status -eq 'warn' }).Count +
                           @($checks | Where-Object { $_.Status -eq 'warn' }).Count + @($writers | Where-Object { $_.Status -eq 'warn' }).Count)
    $w
}

function Show-Watch {
    param($W)
    Write-Host ''
    Write-Host '  Watchlist - known drive eaters and drive wearers' -ForegroundColor White
    foreach ($g in @($W.Gpus)) {
        $c = if ($g.Status -eq 'warn') { 'Yellow' } else { 'Gray' }
        Say ("GPU   {0}  driver {1}" -f $g.Name, $g.Driver) $c
        if ($g.Note) { Say ("      ! {0}" -f $g.Note) 'Yellow' }
    }
    foreach ($d in @($W.Disks)) {
        $c = if ($d.Status -eq 'warn') { 'Yellow' } else { 'Gray' }
        $wear = if ($null -ne $d.WearPercent) { "wear $($d.WearPercent)%" } else { 'wear: run elevated to read' }
        Say ("Disk  {0}  {1} {2}  {3}  {4}" -f $d.Name, $d.Media, $d.Bus, $d.Health, $wear) $c
    }
    $chk = @($W.Checks)
    if ($chk.Count) {
        Write-Host ''
        foreach ($k in ($chk | Sort-Object @{ e={ if ($_.Status -eq 'warn') { 0 } else { 1 } } }, @{ e={ $_.Bytes }; Descending=$true })) {
            $tag = switch ($k.Status) { 'warn' { 'WARN' } 'info' { 'info' } default { ' ok ' } }
            $col = switch ($k.Status) { 'warn' { 'Yellow' } 'info' { 'DarkGray' } default { 'Green' } }
            $cnt = if ($k.Items -gt 1) { "  ($($k.Items) items)" } else { '' }
            Write-Host ("  [{0}] {1,10}  {2}{3}" -f $tag, (Format-Size $k.Bytes), $k.Name, $cnt) -ForegroundColor $col
            if ($k.Status -eq 'warn') {
                Say ("              {0}" -f $k.Why) 'DarkYellow'
                foreach ($pp in @($k.Paths | Select-Object -First 3)) { Say ("              {0}" -f $pp) 'DarkGray' }
            }
        }
    }
    $wr = @($W.Writers)
    if ($wr.Count) {
        Write-Host ''
        Say 'Biggest writers since they started (all write I/O, not only this disk):' 'White'
        foreach ($r in $wr) {
            $col = if ($r.Status -eq 'warn') { 'Yellow' } else { 'Gray' }
            Say ("{0,-28} {1,10} in {2,6:N1} h   ~{3}/h" -f $r.Process, (Format-Size $r.WrittenBytes), $r.Hours, (Format-Size $r.PerHourBytes)) $col
        }
    }
    Write-Host ''
    if ($W.Warnings) { Say ("{0} watchlist warning(s)." -f $W.Warnings) 'Yellow' } else { Say 'Watchlist: nothing flagged.' 'Green' }
}

function Invoke-Check {
    $Store = Get-Paths -D $Drive
    if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
    Write-Host ''
    Write-Host ("  DriveWarden check - {0}\  (read-only)" -f $Drive) -ForegroundColor White
    Write-Host   '  ==================================' -ForegroundColor White
    $w = Invoke-Watch -D $Drive
    Show-Watch -W $w
    [void](Write-Json -Object $w -Path $Store.Check -Depth 6)
    Say ("Check  : {0}" -f $Store.Check) 'DarkGray'
    Say 'Read-only. Nothing was changed.' 'Green'
    Write-Host ''
}

# ============================================================================
# scan
# ============================================================================

function Invoke-Scan {
    $Store = Get-Paths -D $Drive
    if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }

    Write-Host ''
    Write-Host ("  DriveWarden scan - {0}\  (read-only)" -f $Drive) -ForegroundColor White
    Write-Host   '  ==================================' -ForegroundColor White
    Write-Host ''

    $catBytes = @{}; $catFiles = @{}; $catFolder = @{}
    $bySize   = @{}
    $dirBytes = @{}
    $largest  = New-Object System.Collections.Generic.List[object]
    $files = 0; $bytes = 0L; $denied = 0
    $errSamples = New-Object System.Collections.Generic.List[string]
    $dupeMin = [int64]$DupeMinMB * 1MB
    $lastTick = Get-Date

    $sw = [System.IO.StreamWriter]::new($Store.Index, $false, [System.Text.Encoding]::UTF8)
    $sw.WriteLine('Path,Bytes,Modified,Ext,Category')

    Step "Walking $Drive\ ..."
    $stack = New-Object System.Collections.Stack
    $stack.Push("$Drive\")

    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $di = New-Object System.IO.DirectoryInfo($dir) } catch { $denied++; continue }

        try {
            foreach ($sd in $di.EnumerateDirectories()) {
                if ($sd.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                $stack.Push($sd.FullName)
            }
        } catch {
            $denied++
            if ($errSamples.Count -lt 5 -and $errSamples -notcontains $_.Exception.Message) { $errSamples.Add($_.Exception.Message) }
        }

        try {
            foreach ($f in $di.EnumerateFiles()) {
                if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }

                $len  = [int64]$f.Length
                $path = $f.FullName
                $low  = $path.ToLowerInvariant()
                $ext  = $f.Extension.ToLowerInvariant()
                $files++; $bytes += $len

                $cat = Get-Category -LowerPath $low -Extension $ext
                if ($catBytes.ContainsKey($cat)) { $catBytes[$cat] += $len; $catFiles[$cat]++ }
                else { $catBytes[$cat] = $len; $catFiles[$cat] = 1; $catFolder[$cat] = @{} }

                $parts = $f.DirectoryName.TrimEnd('\') -split '\\'
                $bucket = if ($parts.Count -le 3) { $parts -join '\' } else { $parts[0..2] -join '\' }
                $fb = $catFolder[$cat]
                if ($fb.ContainsKey($bucket)) { $fb[$bucket] += $len } else { $fb[$bucket] = $len }
                $dn = $f.DirectoryName
                if ($dirBytes.ContainsKey($dn)) { $dirBytes[$dn] += $len } else { $dirBytes[$dn] = $len }

                $line = '"{0}",{1},{2:yyyy-MM-dd},{3},"{4}"' -f $path.Replace('"','""'), $len, $f.LastWriteTime, $ext, $cat
                $sw.WriteLine($line)

                if ($len -ge 200MB) {
                    $largest.Add([pscustomobject]@{ Path=$path; Bytes=$len; Category=$cat; Modified=$f.LastWriteTime.ToString('yyyy-MM-dd') })
                }
                if (-not $NoDuplicates -and $len -ge $dupeMin) {
                    if ($bySize.ContainsKey($len)) { [void]$bySize[$len].Add($path) }
                    else { $l = New-Object System.Collections.Generic.List[string]; [void]$l.Add($path); $bySize[$len] = $l }
                }
                if (((Get-Date) - $lastTick).TotalSeconds -ge 5) {
                    Write-Progress -Activity "Scanning $Drive\" -Status ("{0:N0} files, {1}" -f $files, (Format-Size $bytes))
                    $lastTick = Get-Date
                }
            }
        } catch {
            $denied++
            if ($errSamples.Count -lt 5 -and $errSamples -notcontains $_.Exception.Message) { $errSamples.Add($_.Exception.Message) }
        }
    }
    $sw.Close()
    Write-Progress -Activity "Scanning $Drive\" -Completed
    Say ("{0:N0} files, {1}, {2:N0} unreadable folders" -f $files, (Format-Size $bytes), $denied)
    # A skip count close to the file count means something is wrong with the
    # walk itself, not with permissions. Say so rather than looking plausible.
    if ($denied -gt 0 -and $errSamples.Count -gt 0) {
        if ($files -gt 0 -and $denied -ge ($files * 0.5)) {
            Say 'WARNING: skipped almost as many folders as files found - this is a fault, not permissions:' 'Red'
        }
        foreach ($m in $errSamples) { Say ("  - {0}" -f $m) 'DarkYellow' }
    }
    Say ("index: {0}" -f $Store.Index) 'DarkGray'

    # --- duplicates ---------------------------------------------------------
    $dupes = New-Object System.Collections.Generic.List[object]
    $wasted = 0L
    if (-not $NoDuplicates) {
        $sizes = @($bySize.Keys | Where-Object { $bySize[$_].Count -gt 1 })
        $cand = 0; foreach ($s in $sizes) { $cand += $bySize[$s].Count }
        Step ("Duplicate check: {0:N0} files share a size" -f $cand)

        $maxFull = [int64]$MaxFullHashMB * 1MB
        $done = 0
        foreach ($size in $sizes) {
            $done++
            if ($done % 25 -eq 0) {
                Write-Progress -Activity 'Hashing candidates' -Status ("{0:N0}/{1:N0}" -f $done, $sizes.Count) -PercentComplete (($done/$sizes.Count)*100)
            }
            $byHead = @{}
            foreach ($p in $bySize[$size]) {
                $h = Get-HeadHash -Path $p
                if (-not $h) { continue }
                if ($byHead.ContainsKey($h)) { [void]$byHead[$h].Add($p) }
                else { $l = New-Object System.Collections.Generic.List[string]; [void]$l.Add($p); $byHead[$h] = $l }
            }
            foreach ($hk in $byHead.Keys) {
                $grp = $byHead[$hk]
                if ($grp.Count -lt 2) { continue }
                if ($size -gt $maxFull) {
                    $dupes.Add([pscustomobject]@{ Bytes=$size; Count=$grp.Count; Wasted=($size*($grp.Count-1))
                        Confidence='probable'; Hash=$hk; Paths=@($grp) })
                    $wasted += $size * ($grp.Count - 1)
                    continue
                }
                $byFull = @{}
                foreach ($p in $grp) {
                    try { $fh = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash } catch { continue }
                    if ($byFull.ContainsKey($fh)) { [void]$byFull[$fh].Add($p) }
                    else { $l = New-Object System.Collections.Generic.List[string]; [void]$l.Add($p); $byFull[$fh] = $l }
                }
                foreach ($fk in $byFull.Keys) {
                    $g2 = $byFull[$fk]
                    if ($g2.Count -lt 2) { continue }
                    $dupes.Add([pscustomobject]@{ Bytes=$size; Count=$g2.Count; Wasted=($size*($g2.Count-1))
                        Confidence='confirmed'; Hash=$fk; Paths=@($g2) })
                    $wasted += $size * ($g2.Count - 1)
                }
            }
        }
        Write-Progress -Activity 'Hashing candidates' -Completed
        Say ("{0:N0} duplicate sets, {1} recoverable" -f $dupes.Count, (Format-Size $wasted))
    }

    # --- watchlist ----------------------------------------------------------
    Step 'Watchlist ...'
    $watch = Invoke-Watch -D $Drive

    # --- summary ------------------------------------------------------------
    $cats = @(
        $catBytes.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object {
            $n = $_.Key
            $top = @($catFolder[$n].GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 6 |
                     ForEach-Object { [pscustomobject]@{ Path=$_.Key; Bytes=[int64]$_.Value } })
            [pscustomobject]@{
                Category=$n; Bytes=[int64]$_.Value; Files=[int]$catFiles[$n]
                Percent = if ($bytes -gt 0) { [math]::Round(($_.Value/$bytes)*100,1) } else { 0 }
                TopFolders=$top
            }
        }
    )
    $vol = $null
    try { $vol = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$Drive'" -ErrorAction Stop } catch {}
    $dupeSorted = @($dupes | Sort-Object Wasted -Descending)

    # --- folder roll-up (for diff) -------------------------------------------
    $roll = @{}
    foreach ($k in $dirBytes.Keys) {
        $parts = $k.TrimEnd('\') -split '\\'
        $v = $dirBytes[$k]
        $max = [math]::Min($parts.Count - 1, $script:FolderDepth)
        $key = $parts[0]
        for ($d = 1; $d -le $max; $d++) {
            $key = $key + '\' + $parts[$d]
            if ($roll.ContainsKey($key)) { $roll[$key] += $v } else { $roll[$key] = $v }
        }
    }
    $folderSizes = @(
        $roll.GetEnumerator() | Where-Object { $_.Value -ge $script:FolderFloor } |
            Sort-Object Value -Descending | Select-Object -First $script:FolderCap |
            ForEach-Object { [pscustomobject]@{ Path=$_.Key; Bytes=[int64]$_.Value } }
    )

    $scan = New-Object System.Collections.Specialized.OrderedDictionary
    $scan['Version']      = $script:Version
    $scan['GeneratedAt']  = (Get-Date).ToString('o')
    $scan['Drive']        = $Drive
    $scan['Machine']      = $env:COMPUTERNAME
    $scan['TotalBytes']   = if ($vol) { [int64]$vol.Size } else { 0L }
    $scan['FreeBytes']    = if ($vol) { [int64]$vol.FreeSpace } else { 0L }
    $scan['ScannedBytes'] = [int64]$bytes
    $scan['ScannedFiles'] = [int]$files
    $scan['UnreadableDirs'] = [int]$denied
    $scan['DurationSec']  = [double]([math]::Round(((Get-Date)-$script:Start).TotalSeconds,1))
    $scan['Categories']   = $cats
    $scan['LargestFiles'] = @($largest | Sort-Object Bytes -Descending | Select-Object -First 40)
    $scan['DuplicateSets'] = if ($dupeSorted.Count) { $dupeSorted[0..([math]::Min(200,$dupeSorted.Count)-1)] } else { @() }
    $scan['DuplicateSetCount']   = [int]$dupeSorted.Count
    $scan['DuplicateWastedBytes']= [int64]$wasted
    $scan['FolderSizesDepth']      = [int]$script:FolderDepth
    $scan['FolderSizesFloorBytes'] = [int64]$script:FolderFloor
    $scan['FolderSizes']           = $folderSizes
    $scan['Watchlist']             = $watch
    Save-ScanHistory -Store $Store
    [void](Write-Json -Object $scan -Path $Store.Scan)

    New-Report -Scan $scan -Path $Store.Report

    Write-Host ''
    Write-Host ("  {0}\ - by category" -f $Drive) -ForegroundColor White
    foreach ($c in $cats) {
        Write-Host ("  {0,-28} {1,10}  {2,5}%  {3,9:N0} files" -f $c.Category, (Format-Size $c.Bytes), $c.Percent, $c.Files)
    }
    Show-Watch -W $watch
    Write-Host ''
    Say ("Report : {0}" -f $Store.Report) 'Cyan'
    Say ("Index  : {0}" -f $Store.Index) 'DarkGray'
    Say ("Scan   : {0}" -f $Store.Scan) 'DarkGray'
    if (@(Get-ChildItem -LiteralPath $Store.History -Filter ("scan-{0}-*.json" -f $Store.Letter) -ErrorAction SilentlyContinue).Count) {
        Say ("Compare with the previous scan:  .\DriveWarden.ps1 diff -Drive {0}" -f $Drive) 'DarkGray'
    }
    Write-Host ''
    Say 'Read-only. Nothing was changed.' 'Green'
    Write-Host ''
    try { Invoke-Item -LiteralPath $Store.Report } catch {}
}

function Get-HeadHash {
    param([string]$Path, [int]$Bytes = 131072)
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        $buf = New-Object byte[] $Bytes
        $read = $fs.Read($buf, 0, $Bytes)
        if ($read -lt $Bytes) { $buf = $buf[0..([math]::Max($read-1,0))] }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { [BitConverter]::ToString($sha.ComputeHash($buf)).Replace('-','') } finally { $sha.Dispose() }
    } catch { $null } finally { if ($fs) { $fs.Dispose() } }
}

# ============================================================================
# search
# ============================================================================

function Invoke-Search {
    $Store = Get-Paths -D $Drive
    if (-not (Test-Path -LiteralPath $Store.Index)) { throw "No index for $Drive. Run:  .\DriveWarden.ps1 scan -Drive $Drive" }

    Step "Loading index..."
    $rows = Import-Csv -LiteralPath $Store.Index
    Say ("{0:N0} files indexed" -f $rows.Count) 'DarkGray'

    $r = $rows
    if ($Name)     { $r = $r | Where-Object { [System.IO.Path]::GetFileName($_.Path) -like $Name } }
    if ($Regex)    { $r = $r | Where-Object { $_.Path -match $Regex } }
    if ($Category) { $r = $r | Where-Object { $_.Category -like "*$Category*" } }
    if ($Ext)      { $e = if ($Ext.StartsWith('.')) { $Ext } else { ".$Ext" }
                     $r = $r | Where-Object { $_.Ext -eq $e.ToLowerInvariant() } }
    if ($MinMB -gt 0) { $m = [int64]$MinMB*1MB; $r = $r | Where-Object { [int64]$_.Bytes -ge $m } }
    if ($MaxMB -gt 0) { $m = [int64]$MaxMB*1MB; $r = $r | Where-Object { [int64]$_.Bytes -le $m } }
    if ($NewerThanDays -gt 0) { $d = (Get-Date).AddDays(-$NewerThanDays); $r = $r | Where-Object { [datetime]$_.Modified -ge $d } }
    if ($OlderThanDays -gt 0) { $d = (Get-Date).AddDays(-$OlderThanDays); $r = $r | Where-Object { [datetime]$_.Modified -le $d } }

    $r = switch ($SortBy) {
        'size' { $r | Sort-Object { [int64]$_.Bytes } -Descending }
        'name' { $r | Sort-Object { [System.IO.Path]::GetFileName($_.Path) } }
        'date' { $r | Sort-Object { [datetime]$_.Modified } -Descending }
        'path' { $r | Sort-Object Path }
    }
    $r = @($r)
    $total = ($r | Measure-Object { [int64]$_.Bytes } -Sum).Sum

    Write-Host ''
    Say ("{0:N0} matches, {1} total" -f $r.Count, (Format-Size $total)) 'Cyan'
    Write-Host ''
    $r | Select-Object -First $Top | ForEach-Object {
        Write-Host ("  {0,10}  {1,-28}  {2}" -f (Format-Size ([int64]$_.Bytes)), $_.Category, $_.Path)
    }
    if ($r.Count -gt $Top) { Write-Host ("  ... {0:N0} more (use -Top)" -f ($r.Count - $Top)) -ForegroundColor DarkGray }
    Write-Host ''

    if ($ExportCsv) {
        $r | Export-Csv -LiteralPath $ExportCsv -NoTypeInformation -Encoding UTF8
        Say "exported: $ExportCsv" 'Green'
        Write-Host ''
    }
}

# ============================================================================
# plan
# ============================================================================

function Invoke-Plan {
    $Store = Get-Paths -D $Drive
    if (-not (Test-Path -LiteralPath $Store.Scan)) { throw "No scan for $Drive. Run:  .\DriveWarden.ps1 scan -Drive $Drive" }
    $scan = Get-Content -LiteralPath $Store.Scan -Raw -Encoding UTF8 | ConvertFrom-Json

    $qRoot = Join-Path ($Drive + '\') ('_DriveWarden_Quarantine\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $actions = New-Object System.Collections.Generic.List[object]
    $skipped = New-Object System.Collections.Generic.List[object]
    $freed = 0L

    foreach ($pp in $PurgePaths) {
        if (-not (Test-Path -LiteralPath $pp)) { continue }
        if (Test-Protected -Path $pp) {
            $skipped.Add([pscustomobject]@{ Path=$pp; Reason='protected path' }); continue
        }
        $fs = @(Get-ChildItem -LiteralPath $pp -Recurse -File -Force -ErrorAction SilentlyContinue)
        foreach ($f in $fs) {
            if (Test-Protected -Path $f.FullName) { $skipped.Add([pscustomobject]@{ Path=$f.FullName; Reason='protected path' }); continue }
            $actions.Add([pscustomobject]@{ Action=$Mode; Path=$f.FullName; Bytes=[int64]$f.Length; Keeper=''; Why="purge: $pp" })
            $freed += $f.Length
        }
    }

    foreach ($set in @($scan.DuplicateSets)) {
        $paths = @($set.Paths | Where-Object { $_ })
        if ($paths.Count -lt 2) { continue }

        # If ANY member is protected, leave the whole set alone. A set only
        # means anything as a whole; a half-resolved data directory is worse
        # than an untouched one.
        $prot = @($paths | Where-Object { Test-Protected -Path $_ })
        if ($prot.Count -gt 0) {
            $skipped.Add([pscustomobject]@{ Path=$prot[0]; Reason='protected set (database / system / git)'; SetBytes=[int64]$set.Bytes; Copies=$paths.Count })
            continue
        }

        $live = @()
        foreach ($p in $paths) {
            try { $i = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                  if ($i.Length -eq $set.Bytes) { $live += $i } } catch {}
        }
        if ($live.Count -lt 2) { continue }

        # Identical bytes at two paths do not make either one redundant.
        # vim ships ex/view/rvim as the SAME executable and dispatches on
        # argv[0]; Apache and PHP each load their own icudt72.dll from their
        # own folder; a game opens an asset by fixed path. Remove either copy
        # and something breaks. So in a destructive mode the unit of decision
        # is the application tree, not the file: every tree keeps its copies
        # unless you named that tree with -PreferRemove.
        $marked = $live | ForEach-Object {
            $stale = $false
            foreach ($rm in $PreferRemove) { if ($_.FullName -match $rm) { $stale = $true; break } }
            [pscustomobject]@{ Item=$_; Root=(Get-AppRoot $_.FullName); Stale=$stale }
        }

        $losers = @()
        $keeper = $null

        if ($Mode -eq 'Hardlink') {
            # A hard link keeps every path and name, so it is safe anywhere.
            $scored = $marked | ForEach-Object {
                $sc = 0
                foreach ($k in $PreferKeep) { if ($_.Item.FullName -match $k) { $sc += 100 } }
                if ($_.Stale) { $sc -= 100 }
                [pscustomobject]@{ Item=$_.Item; Score=$sc; Mtime=$_.Item.LastWriteTime; Len=$_.Item.FullName.Length }
            }
            $keeper = ($scored | Sort-Object -Property @{E='Score';D=$true}, @{E='Mtime';D=$true}, @{E='Len';D=$false})[0].Item
            $losers = $live | Where-Object { $_.FullName -ne $keeper.FullName }
        }
        else {
            $staleOnes = @($marked | Where-Object { $_.Stale })
            $keepOnes  = @($marked | Where-Object { -not $_.Stale })

            if ($staleOnes.Count -gt 0 -and $keepOnes.Count -gt 0) {
                # Named as stale, and a live copy survives elsewhere.
                $keeper = ($keepOnes | Sort-Object { $_.Item.LastWriteTime } -Descending)[0].Item
                $losers = $staleOnes | ForEach-Object { $_.Item }
            }
            elseif ($keepOnes.Count -eq 0) {
                # The whole set is inside a tree you marked stale: keep one.
                $keeper = ($staleOnes | Sort-Object { $_.Item.LastWriteTime } -Descending)[0].Item
                $losers = $staleOnes | Where-Object { $_.Item.FullName -ne $keeper.FullName } | ForEach-Object { $_.Item }
            }
            else {
                # Nothing marked stale. Deduplicating a user folder is fine;
                # pruning an application's own install tree is not.
                $roots = @($marked.Root | Select-Object -Unique)
                $userData = ($roots.Count -eq 1 -and $roots[0] -match '\\(downloads|documents|desktop|pictures|videos|music)$')
                if ($userData) {
                    $keeper = ($marked | Sort-Object { $_.Item.LastWriteTime } -Descending)[0].Item
                    $losers = $marked | Where-Object { $_.Item.FullName -ne $keeper.FullName } | ForEach-Object { $_.Item }
                } else {
                    $skipped.Add([pscustomobject]@{
                        Path=$paths[0]
                        Reason="application tree, no copy marked stale - use -Mode Hardlink or name one with -PreferRemove"
                        SetBytes=[int64]$set.Bytes; Copies=$paths.Count })
                    continue
                }
            }
        }

        if (-not $keeper -or $losers.Count -eq 0) { continue }

        foreach ($l in $losers) {
            $actions.Add([pscustomobject]@{
                Action=$Mode; Path=$l.FullName; Bytes=[int64]$l.Length
                Keeper=$keeper.FullName; Why="duplicate of keeper ($($set.Confidence))"
            })
            $freed += $l.Length
        }
    }

    $plan = New-Object System.Collections.Specialized.OrderedDictionary
    $plan['Version']        = $script:Version
    $plan['CreatedAt']      = (Get-Date).ToString('o')
    $plan['Drive']          = $Drive
    $plan['Mode']           = $Mode
    $plan['QuarantineRoot'] = $qRoot
    $plan['EstimatedBytes'] = [int64]$freed
    $plan['ActionCount']    = $actions.Count
    $plan['Actions']        = AsArray $actions
    $plan['Skipped']        = AsArray $skipped
    [void](Write-Json -Object $plan -Path $Store.Plan)

    Write-Host ''
    Write-Host '  DriveWarden plan' -ForegroundColor White
    Write-Host '  =============' -ForegroundColor White
    Write-Host ''
    Say ("Mode           : {0}" -f $Mode)
    Say ("Actions        : {0:N0}" -f $actions.Count)
    Say ("Would reclaim  : {0}" -f (Format-Size $freed)) 'Cyan'
    Say ("Protected      : {0} left alone" -f $skipped.Count) 'Magenta'
    Write-Host ''
    Say ("Plan written to: {0}" -f $Store.Plan) 'Cyan'
    Say "Read it, then run:  .\DriveWarden.ps1 apply -Drive $Drive -Execute" 'DarkGray'
    Write-Host ''
}

# ============================================================================
# apply
# ============================================================================

function Invoke-Apply {
    $Store = Get-Paths -D $Drive
    $pf = if ($PlanFile) { $PlanFile } else { $Store.Plan }
    if (-not (Test-Path -LiteralPath $pf)) { throw "No plan found: $pf  - run:  .\DriveWarden.ps1 plan -Drive $Drive" }
    $plan = Get-Content -LiteralPath $pf -Raw -Encoding UTF8 | ConvertFrom-Json

    Write-Host ''
    Write-Host '  DriveWarden apply' -ForegroundColor White
    Write-Host '  ==============' -ForegroundColor White
    Write-Host ''
    Say ("Plan     : {0}" -f $pf)
    Say ("Mode     : {0}" -f $plan.Mode) $(if($plan.Mode -eq 'Delete'){'Red'}else{'Cyan'})
    Say ("Actions  : {0:N0}" -f $plan.ActionCount)
    Say ("Reclaims : {0}" -f (Format-Size $plan.EstimatedBytes))
    Say ("Running  : {0}" -f $(if($Execute){'EXECUTE'}else{'DRY RUN'})) $(if($Execute){'Yellow'}else{'Green'})
    Write-Host ''

    $manifest = New-Object System.Collections.Generic.List[object]
    $done=0; $failed=0; $protected=0; $freed=0L
    $qRoot = $plan.QuarantineRoot

    foreach ($a in @($plan.Actions)) {
        # Re-check at action time, not just at plan time. The plan may be old.
        if (Test-Protected -Path $a.Path) { $protected++; continue }
        if (-not (Test-Path -LiteralPath $a.Path)) { continue }
        try { $cur = Get-Item -LiteralPath $a.Path -Force -ErrorAction Stop } catch { continue }
        if ($cur.Length -ne $a.Bytes) {
            Write-Host ("  CHANGED since plan, skipping: {0}" -f $a.Path) -ForegroundColor Yellow
            continue
        }
        if (-not $Execute) { $done++; $freed += $a.Bytes; continue }

        try {
            switch ($a.Action) {
                'Quarantine' {
                    $rel  = ($a.Path -replace '^([A-Za-z]):', '$1') -replace '^\\',''
                    $dest = Join-Path $qRoot $rel
                    $par  = Split-Path $dest -Parent
                    if (-not (Test-Path -LiteralPath $par)) { New-Item -ItemType Directory -Path $par -Force | Out-Null }
                    Move-Item -LiteralPath $a.Path -Destination $dest -Force -ErrorAction Stop
                    $manifest.Add([pscustomobject]@{ Original=$a.Path; Quarantined=$dest; Bytes=[int64]$a.Bytes })
                }
                'Hardlink' {
                    if ((Split-Path -Qualifier $a.Path) -ne (Split-Path -Qualifier $a.Keeper)) { throw 'cross-volume' }
                    Remove-Item -LiteralPath $a.Path -Force -ErrorAction Stop
                    $null = New-Item -ItemType HardLink -Path $a.Path -Target $a.Keeper -ErrorAction Stop
                }
                'Delete' { Remove-Item -LiteralPath $a.Path -Force -ErrorAction Stop }
            }
            $done++; $freed += $a.Bytes
        } catch {
            $failed++
            Write-Verbose "failed $($a.Path): $($_.Exception.Message)"
        }
    }

    if ($Execute -and $manifest.Count -gt 0) {
        if (-not (Test-Path -LiteralPath $qRoot)) { New-Item -ItemType Directory -Path $qRoot -Force | Out-Null }
        $mp = Join-Path $qRoot 'manifest.json'
        $m = New-Object System.Collections.Specialized.OrderedDictionary
        $m['CreatedAt'] = (Get-Date).ToString('o')
        $m['Drive']     = $Drive
        $m['Count']     = $manifest.Count
        $m['Bytes']     = [int64]$freed
        $m['Entries']   = AsArray $manifest
        [void](Write-Json -Object $m -Path $mp -Depth 5)
        Write-Host ''
        Say ("Manifest: {0}" -f $mp) 'Cyan'
        Say ("Undo:     .\DriveWarden.ps1 restore -Manifest `"$mp`" -Execute") 'DarkGray'
    }

    Write-Host ''
    Say ("{0}: {1}" -f $(if($Execute){'Reclaimed'}else{'Would reclaim'}), (Format-Size $freed)) 'Cyan'
    Say ("Acted on : {0:N0}" -f $done)
    if ($protected) { Say ("Protected: {0}" -f $protected) 'Magenta' }
    if ($failed)    { Say ("Failed   : {0}" -f $failed) 'DarkYellow' }
    Write-Host ''
    if (-not $Execute) { Say 'Dry run. Nothing changed. Add -Execute.' 'Green'; Write-Host '' }
}

# ============================================================================
# restore
# ============================================================================

function Invoke-Restore {
    if (-not $Manifest) { throw 'Pass -Manifest <path to manifest.json>' }
    if (-not (Test-Path -LiteralPath $Manifest)) { throw "Not found: $Manifest" }
    $m = Get-Content -LiteralPath $Manifest -Raw -Encoding UTF8 | ConvertFrom-Json

    Write-Host ''
    Say ("Restoring {0:N0} item(s)" -f $m.Count) 'Cyan'
    Write-Host ''
    $ok=0; $fail=0; $skip=0
    foreach ($e in @($m.Entries)) {
        if (-not (Test-Path -LiteralPath $e.Quarantined)) { Say "missing in quarantine: $($e.Quarantined)" 'Red'; $fail++; continue }
        if (Test-Path -LiteralPath $e.Original) { $skip++; continue }
        if (-not $Execute) { $ok++; continue }
        try {
            $par = Split-Path $e.Original -Parent
            if (-not (Test-Path -LiteralPath $par)) { New-Item -ItemType Directory -Path $par -Force | Out-Null }
            Move-Item -LiteralPath $e.Quarantined -Destination $e.Original -Force -ErrorAction Stop
            $ok++
        } catch { Say "failed $($e.Original): $($_.Exception.Message)" 'Red'; $fail++ }
    }
    Write-Host ''
    Say ("restored {0}, skipped {1} (original present), failed {2}" -f $ok,$skip,$fail) $(if($fail){'Yellow'}else{'Green'})
    if (-not $Execute) { Say '(dry run - add -Execute)' 'Yellow' }
    Write-Host ''
}

# ============================================================================
# report
# ============================================================================

function New-Report {
    param($Scan, [string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        Write-Warning 'New-Report got an empty path - refusing to write.'
        return
    }

    $css = @'
<style>
:root{--bg:#0f1115;--panel:#161a21;--line:#242a35;--ink:#e6e8ec;--dim:#8b94a6;--accent:#4a7fd4;--good:#6ddc9a;--warn:#ffc866;--bad:#ff8a94}
*{box-sizing:border-box}
body{font-family:Segoe UI,system-ui,sans-serif;margin:0;padding:32px;background:var(--bg);color:var(--ink);line-height:1.5}
.wrap{max-width:1240px;margin:0 auto}
h1{font-size:26px;margin:0 0 4px}h2{font-size:17px;margin:36px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
.sub{color:var(--dim);font-size:13px;margin-bottom:24px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:150px;flex:1}
.card .k{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--dim)}
.card .v{font-size:22px;font-weight:600;margin-top:4px}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}
th{text-align:left;padding:8px 10px;background:#1a1e26;color:#9aa4b8;font-weight:600;border-bottom:1px solid var(--line);position:sticky;top:0}
td{padding:8px 10px;border-bottom:1px solid #1c212a;vertical-align:top}
tr:hover td{background:#161a21}
.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.path{font-family:Consolas,monospace;font-size:12px;color:#b8c2d4;word-break:break-all}
.bar{height:8px;background:#232936;border-radius:99px;overflow:hidden;margin-top:5px;max-width:320px}
.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--accent),var(--good))}
.sm{color:var(--dim);font-size:12px}
.note{background:var(--panel);border-left:3px solid var(--accent);padding:12px 16px;border-radius:0 8px 8px 0;margin:16px 0;font-size:13px}
.note.warn{border-left-color:var(--warn)}
.note.bad{border-left-color:var(--bad)}
.dupe{background:#12161d;border:1px solid var(--line);border-radius:8px;padding:10px 14px;margin:8px 0}
.tag{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;background:#142a33;color:#79c8e0;margin-left:6px}
.tag.p{background:#3a2c10;color:var(--warn)}
.keep{color:var(--good)}.drop{color:var(--bad)}
input[type=search]{width:100%;padding:10px 14px;background:#12161d;border:1px solid var(--line);border-radius:8px;color:var(--ink);font-size:14px;margin:6px 0 2px}
input[type=search]:focus{outline:none;border-color:var(--accent)}
code{background:#12161d;padding:2px 6px;border-radius:4px;font-size:12px;color:#b8c2d4}
</style>
'@

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>DriveWarden report</title>' + $css + '</head><body><div class="wrap">')
    [void]$sb.AppendLine("<h1>$(Enc $Scan['Drive'])\ on $(Enc $Scan['Machine'])</h1>")
    [void]$sb.AppendLine("<div class='sub'>DriveWarden $($Scan['Version']) &middot; $('{0:N0}' -f $Scan['ScannedFiles']) files &middot; $($Scan['DurationSec'])s &middot; read-only scan, nothing was changed</div>")

    [void]$sb.AppendLine("<div class='cards'>")
    [void]$sb.AppendLine("<div class='card'><div class='k'>Free</div><div class='v'>$(Format-Size $Scan['FreeBytes'])</div></div>")
    [void]$sb.AppendLine("<div class='card'><div class='k'>Used</div><div class='v'>$(Format-Size ($Scan['TotalBytes'] - $Scan['FreeBytes']))</div></div>")
    [void]$sb.AppendLine("<div class='card'><div class='k'>Scanned</div><div class='v'>$(Format-Size $Scan['ScannedBytes'])</div></div>")
    [void]$sb.AppendLine("<div class='card'><div class='k'>Duplicate waste</div><div class='v' style='color:var(--warn)'>$(Format-Size $Scan['DuplicateWastedBytes'])</div></div>")
    [void]$sb.AppendLine("<div class='card'><div class='k'>Duplicate sets</div><div class='v'>$($Scan['DuplicateSetCount'])</div></div>")
    [void]$sb.AppendLine('</div>')

    # categories
    [void]$sb.AppendLine('<h2>Where the space went</h2><table><tr><th>Category</th><th class="num">Size</th><th class="num">Share</th><th class="num">Files</th><th>Biggest contributors</th></tr>')
    foreach ($c in @($Scan['Categories'])) {
        $tops = (@($c.TopFolders) | ForEach-Object { "<div class='path'>$(Enc $_.Path) <span class='sm'>$(Format-Size $_.Bytes)</span></div>" }) -join ''
        [void]$sb.AppendLine("<tr><td><strong>$(Enc $c.Category)</strong><div class='bar'><i style='width:$($c.Percent)%'></i></div></td><td class='num'>$(Format-Size $c.Bytes)</td><td class='num'>$($c.Percent)%</td><td class='num'>$('{0:N0}' -f $c.Files)</td><td>$tops</td></tr>")
    }
    [void]$sb.AppendLine('</table>')

    # duplicates
    [void]$sb.AppendLine('<h2>Duplicates &mdash; and what to do about them</h2>')
    [void]$sb.AppendLine("<div class='note'><strong>Recommended course of action.</strong> Work top-down: the largest few sets are usually most of the waste. For each set, keep the copy in the location you actually use and act on the rest. <span class='tag'>confirmed</span> sets were verified with a full SHA256 of every file. <span class='tag p'>probable</span> sets were too large to fully hash and matched on size plus their first 128&nbsp;KB &mdash; open those two files and check before acting.</div>")
    [void]$sb.AppendLine("<div class='note warn'><strong>Prefer quarantine over delete, and hardlink over both.</strong> A hard link keeps every path working while storing the bytes once, so nothing can break; it only works within one volume. Quarantine moves the extra copy aside and writes a manifest you can restore from. Delete is the only one you cannot undo.</div>")
    [void]$sb.AppendLine("<div class='note bad'><strong>Identical does not mean redundant.</strong> Database engines pre-allocate fixed-size log files that are byte-identical precisely because they are empty; deleting one corrupts the database. Git object stores are meant to contain repeated blobs. DriveWarden excludes these by pattern and will skip an entire duplicate set if any member sits in one &mdash; do the same if you are working by hand.</div>")

    $ds = @($Scan['DuplicateSets'])
    if ($ds.Count -eq 0) {
        [void]$sb.AppendLine("<div class='sm'>No duplicates found.</div>")
    } else {
        [void]$sb.AppendLine("<input type='search' id='dq' placeholder='Filter duplicate paths...' oninput='filterDupes()'>")
        [void]$sb.AppendLine("<div id='dupes'>")
        foreach ($d in ($ds | Select-Object -First 80)) {
            $tag = if ($d.Confidence -eq 'confirmed') { "<span class='tag'>confirmed</span>" } else { "<span class='tag p'>probable</span>" }
            [void]$sb.AppendLine("<div class='dupe'><div><strong>$(Format-Size $d.Bytes)</strong> &times; $($d.Count) copies &mdash; recover $(Format-Size $d.Wasted)$tag</div>")
            $first = $true
            foreach ($pp in @($d.Paths)) {
                $lbl = if ($first) { "<span class='keep'>keep</span>" } else { "<span class='drop'>extra</span>" }
                $first = $false
                [void]$sb.AppendLine("<div class='path'>$lbl &nbsp;$(Enc $pp)</div>")
            }
            [void]$sb.AppendLine('</div>')
        }
        [void]$sb.AppendLine('</div>')
    }

    # watchlist
    $wl = $Scan['Watchlist']
    if ($wl) {
        [void]$sb.AppendLine('<h2>Watchlist &mdash; known drive eaters and drive wearers</h2>')
        foreach ($g in @($wl.Gpus)) {
            $cls = if ($g.Status -eq 'warn') { 'note bad' } else { 'note' }
            [void]$sb.AppendLine("<div class='$cls'><strong>GPU</strong> $(Enc $g.Name) &middot; driver $(Enc $g.Driver)$(if ($g.Note) { ' &mdash; ' + (Enc $g.Note) })</div>")
        }
        foreach ($d in @($wl.Disks)) {
            $wear = if ($null -ne $d.WearPercent) { "wear $($d.WearPercent)%" } else { 'wear: run elevated to read' }
            [void]$sb.AppendLine("<div class='sm'>Disk: $(Enc $d.Name) &middot; $(Enc $d.Media) $(Enc $d.Bus) &middot; $(Enc $d.Health) &middot; $wear</div>")
        }
        [void]$sb.AppendLine('<table><tr><th>Status</th><th>Item</th><th class="num">Size</th><th>Why it is watched / what to do</th></tr>')
        foreach ($k in @($wl.Checks | Sort-Object @{ e={ if ($_.Status -eq 'warn') { 0 } else { 1 } } }, @{ e={ $_.Bytes }; Descending=$true })) {
            $tag = switch ($k.Status) { 'warn' { "<span class='tag p'>warn</span>" } 'info' { "<span class='tag'>info</span>" } default { "<span class='tag'>ok</span>" } }
            $paths = (@($k.Paths) | Select-Object -First 3 | ForEach-Object { "<div class='path'>$(Enc $_)</div>" }) -join ''
            [void]$sb.AppendLine("<tr><td>$tag</td><td><strong>$(Enc $k.Name)</strong>$paths</td><td class='num'>$(Format-Size $k.Bytes)</td><td class='sm'>$(Enc $k.Why)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
        if (@($wl.Writers).Count) {
            [void]$sb.AppendLine('<table><tr><th>Biggest writers since they started</th><th class="num">Written</th><th class="num">Hours</th><th class="num">Per hour</th></tr>')
            foreach ($r in @($wl.Writers)) {
                $sty = if ($r.Status -eq 'warn') { " style='color:var(--warn)'" } else { '' }
                [void]$sb.AppendLine("<tr$sty><td>$(Enc $r.Process)</td><td class='num'>$(Format-Size $r.WrittenBytes)</td><td class='num'>$($r.Hours)</td><td class='num'>$(Format-Size $r.PerHourBytes)</td></tr>")
            }
            [void]$sb.AppendLine("</table><div class='sm'>All write I/O a process has done since it started, so it includes more than this disk. A steady rate in the GB per hour while idle is the pattern behind the 2026 GPU driver bugs.</div>")
        }
    }

    # largest
    [void]$sb.AppendLine('<h2>Largest files</h2><table><tr><th>Path</th><th>Category</th><th class="num">Size</th><th>Modified</th></tr>')
    foreach ($f in @($Scan['LargestFiles'])) {
        [void]$sb.AppendLine("<tr><td class='path'>$(Enc $f.Path)</td><td class='sm'>$(Enc $f.Category)</td><td class='num'>$(Format-Size $f.Bytes)</td><td class='sm'>$(Enc $f.Modified)</td></tr>")
    }
    [void]$sb.AppendLine('</table>')

    [void]$sb.AppendLine("<h2>Next</h2><div class='note'>Search the index without re-walking the drive:<br><code>.\DriveWarden.ps1 search -Name &quot;*.psd&quot; -MinMB 10</code><br><br>Build a reviewable action plan, read it, then commit it:<br><code>.\DriveWarden.ps1 plan -Drive $($Scan['Drive']) -Mode Quarantine</code><br><code>.\DriveWarden.ps1 apply -Drive $($Scan['Drive']) -Execute</code></div>")

    [void]$sb.AppendLine(@'
<script>
function filterDupes(){
  var q=document.getElementById('dq').value.toLowerCase();
  var sets=document.querySelectorAll('#dupes .dupe');
  for(var i=0;i<sets.length;i++){
    sets[i].style.display = sets[i].textContent.toLowerCase().indexOf(q)>-1 ? '' : 'none';
  }
}
</script>
'@)
    [void]$sb.AppendLine('</div></body></html>')
    $sb.ToString() | Set-Content -LiteralPath $Path -Encoding UTF8
}


# ============================================================================
# history + diff
# ============================================================================

function Save-ScanHistory {
    # Keep the scan we are about to overwrite, so `diff` has something to
    # compare against. Only the small JSON summary is kept, never the index.
    param($Store)
    if (-not (Test-Path -LiteralPath $Store.Scan)) { return }
    try {
        if (-not (Test-Path -LiteralPath $Store.History)) { New-Item -ItemType Directory -Path $Store.History -Force | Out-Null }
        $stamp = (Get-Item -LiteralPath $Store.Scan).LastWriteTime.ToString('yyyyMMdd-HHmmss')
        $dest  = Join-Path $Store.History ("scan-{0}-{1}.json" -f $Store.Letter, $stamp)
        Copy-Item -LiteralPath $Store.Scan -Destination $dest -Force -ErrorAction Stop
        $keep = [math]::Max(1, $KeepHistory)
        Get-ChildItem -LiteralPath $Store.History -Filter ("scan-{0}-*.json" -f $Store.Letter) |
            Sort-Object Name -Descending | Select-Object -Skip $keep | Remove-Item -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Warning "Could not archive the previous scan: $($_.Exception.Message)"
    }
}

function Get-Prop { param($o, [string]$n) if ($null -ne $o -and $o.PSObject.Properties[$n]) { $o.$n } else { $null } }

function Read-ScanFile {
    param([string]$Path)
    $o = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    $when = $null
    $g = Get-Prop $o 'GeneratedAt'
    if ($g) { try { $when = [datetime]$g } catch {} }
    if (-not $when) { $when = (Get-Item -LiteralPath $Path).LastWriteTime }
    [pscustomobject]@{ Path=$Path; When=$when; Data=$o }
}

function Get-FolderMap {
    # Fine mode: the per-folder roll-up every scan since 1.1.0 stores.
    # Coarse mode: older scans only have each category's top folders, so sum
    # those. Both sides of a diff always use the same mode.
    param($Data, [switch]$Coarse)
    $m = @{}
    if (-not $Coarse) {
        foreach ($f in @(Get-Prop $Data 'FolderSizes')) { if ($f) { $m[[string]$f.Path] = [int64]$f.Bytes } }
        return $m
    }
    foreach ($c in @(Get-Prop $Data 'Categories')) {
        foreach ($t in @(Get-Prop $c 'TopFolders')) {
            if (-not $t) { continue }
            $k = [string]$t.Path
            if ($m.ContainsKey($k)) { $m[$k] += [int64]$t.Bytes } else { $m[$k] = [int64]$t.Bytes }
        }
    }
    $m
}

function Format-Delta {
    param([double]$D)
    if ($D -eq 0) { return '0 B' }
    $(if ($D -gt 0) { '+' } else { '-' }) + (Format-Size ([math]::Abs($D)))
}

function Invoke-Diff {
    $Store = Get-Paths -D $Drive
    if (-not (Test-Path -LiteralPath $Store.Scan)) { throw "No scan for $Drive yet. Run: .\DriveWarden.ps1 scan -Drive $Drive" }
    $new = Read-ScanFile -Path $Store.Scan

    if ($Against) {
        if (-not (Test-Path -LiteralPath $Against)) { throw "Not found: $Against" }
        $oldPath = (Resolve-Path -LiteralPath $Against).Path
    } else {
        $prev = Get-ChildItem -LiteralPath $Store.History -Filter ("scan-{0}-*.json" -f $Store.Letter) -ErrorAction SilentlyContinue |
                    Sort-Object Name -Descending | Select-Object -First 1
        if (-not $prev) {
            Say "Only one scan of $Drive so far - nothing to compare yet." 'Yellow'
            Say "Run 'scan' again later (the current one is kept automatically), or pass -Against <older scan json>." 'DarkGray'
            return
        }
        $oldPath = $prev.FullName
    }
    $old = Read-ScanFile -Path $oldPath

    $thr  = if ($MinMB -gt 0) { [int64]$MinMB * 1MB } else { 50MB }
    $rows = if ($script:TopGiven) { $Top } else { 15 }
    $fine = [bool](Get-Prop $old.Data 'FolderSizes') -and [bool](Get-Prop $new.Data 'FolderSizes')
    $oldFloor = [int64](Get-Prop $old.Data 'FolderSizesFloorBytes')

    Write-Host ''
    Write-Host ("  DriveWarden diff - {0}\  (read-only)" -f $Drive) -ForegroundColor White
    Write-Host   '  ==================================' -ForegroundColor White
    Say ("from {0:yyyy-MM-dd HH:mm}  ->  {1:yyyy-MM-dd HH:mm}   ({2:N0} days)" -f $old.When, $new.When, ($new.When - $old.When).TotalDays)
    Say ("base : {0}" -f $old.Path) 'DarkGray'

    $oF = [int64](Get-Prop $old.Data 'FreeBytes'); $nF = [int64](Get-Prop $new.Data 'FreeBytes')
    $oS = [int64](Get-Prop $old.Data 'ScannedBytes'); $nS = [int64](Get-Prop $new.Data 'ScannedBytes')
    $oN = [int64](Get-Prop $old.Data 'ScannedFiles'); $nN = [int64](Get-Prop $new.Data 'ScannedFiles')
    Write-Host ''
    if ($oF -gt 0 -and $nF -gt 0) {
        $c = if ($nF -lt $oF) { 'Red' } else { 'Green' }
        Say ("Free space   {0,10} -> {1,10}   {2}" -f (Format-Size $oF), (Format-Size $nF), (Format-Delta ($nF - $oF))) $c
    }
    if ($oS -gt 0) { Say ("Scanned size {0,10} -> {1,10}   {2}" -f (Format-Size $oS), (Format-Size $nS), (Format-Delta ($nS - $oS))) }
    if ($oN -gt 0) { Say ("File count   {0,10:N0} -> {1,10:N0}   {2:+#,0;-#,0;0}" -f $oN, $nN, ($nN - $oN)) 'DarkGray' }

    # --- categories ---------------------------------------------------------
    $oc = @{}; foreach ($c in @(Get-Prop $old.Data 'Categories')) { if ($c) { $oc[[string]$c.Category] = [int64]$c.Bytes } }
    $nc = @{}; foreach ($c in @(Get-Prop $new.Data 'Categories')) { if ($c) { $nc[[string]$c.Category] = [int64]$c.Bytes } }
    $allC = @{}; foreach ($k in $oc.Keys) { $allC[$k] = 1 }; foreach ($k in $nc.Keys) { $allC[$k] = 1 }
    $catRows = @(foreach ($k in $allC.Keys) {
        $o = [int64]$oc[$k]; $n = [int64]$nc[$k]
        [pscustomobject]@{ Category=$k; Old=$o; New=$n; Delta=($n - $o) }
    }) | Sort-Object { [math]::Abs($_.Delta) } -Descending
    Write-Host ''
    Write-Host '  By category' -ForegroundColor White
    if (-not @($catRows | Where-Object { [math]::Abs($_.Delta) -ge 1MB }).Count) { Say 'No category moved by 1 MB or more.' 'DarkGray' }
    foreach ($r in $catRows) {
        if ([math]::Abs($r.Delta) -lt 1MB) { continue }
        $col = if ($r.Delta -gt 0) { 'Yellow' } else { 'Green' }
        Write-Host ("  {0,-28} {1,10} -> {2,10}   " -f $r.Category, (Format-Size $r.Old), (Format-Size $r.New)) -NoNewline
        Write-Host (Format-Delta $r.Delta) -ForegroundColor $col
    }

    # --- folders ------------------------------------------------------------
    $om = Get-FolderMap -Data $old.Data -Coarse:(-not $fine)
    $nm = Get-FolderMap -Data $new.Data -Coarse:(-not $fine)
    $allF = @{}; foreach ($k in $om.Keys) { $allF[$k] = 1 }; foreach ($k in $nm.Keys) { $allF[$k] = 1 }
    $moved = @(foreach ($k in $allF.Keys) {
        $o = [int64]$om[$k]; $n = [int64]$nm[$k]; $d = $n - $o
        if ([math]::Abs($d) -ge $thr) {
            $state = if ($o -eq 0) { 'new' } elseif ($n -eq 0) { 'gone' } elseif ($d -gt 0) { 'grew' } else { 'shrank' }
            [pscustomobject]@{ Path=$k; Old=$o; New=$n; Delta=$d; State=$state }
        }
    })
    # Cut the noise of nested folders:
    #  - a NEW (or GONE) folder is listed once, at its top; its sub-folders
    #    are new (or gone) by definition.
    #  - a parent that grew only because one child grew is hidden - keep the
    #    deepest folder that carries at least 80% of the change.
    $folderRows = @(foreach ($r in $moved) {
        $skip = $false
        foreach ($c in $moved) {
            if ($c.Path.Length -eq $r.Path.Length) { continue }
            if ($r.State -in 'new','gone') {
                if ($c.State -eq $r.State -and
                    $r.Path.StartsWith($c.Path.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $skip = $true; break }
            } elseif ($c.Path.StartsWith($r.Path.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -and
                      [math]::Sign($c.Delta) -eq [math]::Sign($r.Delta) -and
                      [math]::Abs($c.Delta) -ge 0.8 * [math]::Abs($r.Delta)) { $skip = $true; break }
        }
        if (-not $skip) { $r }
    })
    $grew   = @($folderRows | Where-Object { $_.Delta -gt 0 } | Sort-Object Delta -Descending | Select-Object -First $rows)
    $shrank = @($folderRows | Where-Object { $_.Delta -lt 0 } | Sort-Object Delta | Select-Object -First $rows)

    Write-Host ''
    Write-Host ("  Folders that changed by {0} or more{1}" -f (Format-Size $thr), $(if ($fine) { '' } else { '  (coarse: an older scan has no folder roll-up)' })) -ForegroundColor White
    foreach ($set in @(@{ T='grew / appeared'; R=$grew; C='Yellow' }, @{ T='shrank / removed'; R=$shrank; C='Green' })) {
        if (-not $set.R.Count) { continue }
        Write-Host ("  {0}" -f $set.T) -ForegroundColor DarkGray
        foreach ($r in $set.R) {
            $tag = switch ($r.State) { 'new' { ' NEW ' } 'gone' { ' GONE' } default { '     ' } }
            Write-Host ("  {0,10}  " -f (Format-Delta $r.Delta)) -ForegroundColor $set.C -NoNewline
            Write-Host $tag -ForegroundColor Magenta -NoNewline
            Write-Host ("  {0}  " -f $r.Path) -NoNewline
            Write-Host ("({0} -> {1})" -f (Format-Size $r.Old), (Format-Size $r.New)) -ForegroundColor DarkGray
        }
    }
    if (-not $grew.Count -and -not $shrank.Count) { Say 'No folder moved past the threshold.' 'DarkGray' }
    if ($fine -and $oldFloor -gt 0) { Say ("NEW = absent or under {0} in the older scan." -f (Format-Size $oldFloor)) 'DarkGray' }

    # --- big files ----------------------------------------------------------
    $ol = @{}; foreach ($f in @(Get-Prop $old.Data 'LargestFiles')) { if ($f) { $ol[[string]$f.Path] = [int64]$f.Bytes } }
    $nl = @{}; foreach ($f in @(Get-Prop $new.Data 'LargestFiles')) { if ($f) { $nl[[string]$f.Path] = [int64]$f.Bytes } }
    # The list is capped, so "missing" only means something above the smaller
    # list's cut-off.
    $oCut = if ($ol.Count -ge 40) { ($ol.Values | Measure-Object -Minimum).Minimum } else { 0 }
    $nCut = if ($nl.Count -ge 40) { ($nl.Values | Measure-Object -Minimum).Minimum } else { 0 }
    $fileRows = New-Object System.Collections.Generic.List[object]
    foreach ($k in $nl.Keys) {
        if (-not $ol.ContainsKey($k)) { if ($nl[$k] -ge $oCut) { $fileRows.Add([pscustomobject]@{ Path=$k; Old=0L; New=$nl[$k]; Delta=$nl[$k]; State='new' }) } }
        elseif ([math]::Abs($nl[$k] - $ol[$k]) -ge $thr) { $fileRows.Add([pscustomobject]@{ Path=$k; Old=$ol[$k]; New=$nl[$k]; Delta=($nl[$k]-$ol[$k]); State='changed' }) }
    }
    foreach ($k in $ol.Keys) {
        if (-not $nl.ContainsKey($k) -and $ol[$k] -ge $nCut) { $fileRows.Add([pscustomobject]@{ Path=$k; Old=$ol[$k]; New=0L; Delta=(-$ol[$k]); State='gone' }) }
    }
    $fileRows = @($fileRows | Sort-Object { [math]::Abs($_.Delta) } -Descending | Select-Object -First $rows)
    if ($fileRows.Count) {
        Write-Host ''
        Write-Host '  Large files (200 MB+)' -ForegroundColor White
        foreach ($r in $fileRows) {
            $col = if ($r.Delta -gt 0) { 'Yellow' } else { 'Green' }
            $tag = switch ($r.State) { 'new' { ' NEW ' } 'gone' { ' GONE' } default { '     ' } }
            Write-Host ("  {0,10}  " -f (Format-Delta $r.Delta)) -ForegroundColor $col -NoNewline
            Write-Host $tag -ForegroundColor Magenta -NoNewline
            Write-Host ("  {0}" -f $r.Path)
        }
    }

    # --- watchlist ----------------------------------------------------------
    $wRows = @()
    $ow = Get-Prop $old.Data 'Watchlist'; $nw = Get-Prop $new.Data 'Watchlist'
    if ($nw -and -not $ow) {
        Write-Host ''
        Say 'Watchlist: the older scan predates it - the next diff will compare it.' 'DarkGray'
    }
    if ($ow -and $nw) {
        $oc2 = @{}; foreach ($k in @(Get-Prop $ow 'Checks')) { if ($k) { $oc2[[string]$k.Id] = $k } }
        $nc2 = @{}; foreach ($k in @(Get-Prop $nw 'Checks')) { if ($k) { $nc2[[string]$k.Id] = $k } }
        $ids = @{}; foreach ($k in $oc2.Keys) { $ids[$k] = 1 }; foreach ($k in $nc2.Keys) { $ids[$k] = 1 }
        $wRows = @(foreach ($id in $ids.Keys) {
            $o = $oc2[$id]; $n = $nc2[$id]
            $ob = if ($o) { [int64]$o.Bytes } else { 0L }; $nb = if ($n) { [int64]$n.Bytes } else { 0L }
            $os = if ($o) { [string]$o.Status } else { '-' }; $ns = if ($n) { [string]$n.Status } else { '-' }
            if ([math]::Abs($nb - $ob) -ge 1MB -or $os -ne $ns) {
                [pscustomobject]@{ Id=$id; Name=$(if ($n) { $n.Name } else { $o.Name }); Old=$ob; New=$nb; Delta=($nb - $ob); OldStatus=$os; NewStatus=$ns }
            }
        }) | Sort-Object { [math]::Abs($_.Delta) } -Descending
        if ($wRows.Count) {
            Write-Host ''
            Write-Host '  Watchlist' -ForegroundColor White
            foreach ($r in $wRows) {
                $col = if ($r.NewStatus -eq 'warn') { 'Yellow' } elseif ($r.Delta -lt 0) { 'Green' } else { 'Gray' }
                $st  = if ($r.OldStatus -ne $r.NewStatus) { "  [$($r.OldStatus) -> $($r.NewStatus)]" } else { '' }
                Write-Host ("  {0,10}  " -f (Format-Delta $r.Delta)) -ForegroundColor $col -NoNewline
                Write-Host ("{0}  ({1} -> {2}){3}" -f $r.Name, (Format-Size $r.Old), (Format-Size $r.New), $st)
            }
        }
    }

    $out = New-Object System.Collections.Specialized.OrderedDictionary
    $out['Version']     = $script:Version
    $out['Drive']       = $Drive
    $out['Base']        = $old.Path
    $out['BaseAt']      = $old.When.ToString('o')
    $out['CurrentAt']   = $new.When.ToString('o')
    $out['Mode']        = if ($fine) { 'fine' } else { 'coarse' }
    $out['ThresholdBytes'] = [int64]$thr
    $out['FreeBytesDelta'] = [int64]($nF - $oF)
    $out['Categories']  = @($catRows)
    $out['Folders']     = @($grew) + @($shrank)
    $out['LargeFiles']  = @($fileRows)
    $out['Watchlist']   = @($wRows)
    [void](Write-Json -Object $out -Path $Store.Diff -Depth 5)
    Write-Host ''
    Say ("Diff   : {0}" -f $Store.Diff) 'DarkGray'
    Say 'Read-only. Nothing was changed.' 'Green'
    Write-Host ''
}

function Show-Help {
    Write-Host ''
    Write-Host '  DriveWarden ' -NoNewline -ForegroundColor White; Write-Host $script:Version -ForegroundColor DarkGray
    Write-Host '  Index a drive once, then search it, see where the space went,' -ForegroundColor Gray
    Write-Host '  find duplicates, and commit a cleanup plan you reviewed first.' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  scan     ' -NoNewline -ForegroundColor Cyan; Write-Host 'walk + categorise + find duplicates. Read-only.'
    Write-Host '  search   ' -NoNewline -ForegroundColor Cyan; Write-Host 'query the index instantly. Read-only.'
    Write-Host '  plan     ' -NoNewline -ForegroundColor Cyan; Write-Host 'write an explicit action list to plan.json. Read-only.'
    Write-Host '  apply    ' -NoNewline -ForegroundColor Yellow; Write-Host 'execute plan.json. The only verb that writes.'
    Write-Host '  restore  ' -NoNewline -ForegroundColor Cyan; Write-Host 'undo a quarantine from its manifest.'
    Write-Host '  diff     ' -NoNewline -ForegroundColor Cyan; Write-Host 'what grew, shrank or appeared since the last scan. Read-only.'
    Write-Host '  check    ' -NoNewline -ForegroundColor Cyan; Write-Host 'watchlist only, in seconds: GPU driver bugs, known space hogs, SSD health, top writers.'
    Write-Host ''
    Write-Host '  .\DriveWarden.ps1 scan -Drive D:' -ForegroundColor DarkGray
    Write-Host '  .\DriveWarden.ps1 search -Name "*.iso" -MinMB 500' -ForegroundColor DarkGray
    Write-Host '  .\DriveWarden.ps1 plan -Drive D: -Mode Quarantine' -ForegroundColor DarkGray
    Write-Host '  .\DriveWarden.ps1 apply -Drive D: -Execute' -ForegroundColor DarkGray
    Write-Host '  .\DriveWarden.ps1 diff -Drive C:' -ForegroundColor DarkGray
    Write-Host '  .\DriveWarden.ps1 check' -ForegroundColor DarkGray
    Write-Host ''
}

switch ($Command) {
    'scan'    { Invoke-Scan }
    'search'  { Invoke-Search }
    'plan'    { Invoke-Plan }
    'apply'   { Invoke-Apply }
    'restore' { Invoke-Restore }
    'diff'    { Invoke-Diff }
    'check'   { Invoke-Check }
    'report'  {
        $Store = Get-Paths -D $Drive
        if (-not (Test-Path -LiteralPath $Store.Scan)) { throw "No scan for $Drive." }
        $s = Get-Content -LiteralPath $Store.Scan -Raw -Encoding UTF8 | ConvertFrom-Json
        $o = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($p in $s.PSObject.Properties) { $o[$p.Name] = $p.Value }
        New-Report -Scan $o -Path $Store.Report
        Say "Report: $($Store.Report)" 'Cyan'
        try { Invoke-Item -LiteralPath $Store.Report } catch {}
    }
    default   { Show-Help }
}
