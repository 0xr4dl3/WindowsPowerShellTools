<#
.SYNOPSIS
    r4dl3 | Persistence Hunter (hardened, read-only Windows persistence audit).

.DESCRIPTION
    Single-file, read-only blue-team audit tool. It collects persistence locations, resolves
    the file that really runs behind each command line, checks Authenticode signature and
    location, scores the finding (High / Medium / Low) and writes HTML / JSON / CSV reports
    plus a log file. All findings (including Low) are listed and the HTML report is opened
    automatically.

    Results are written to a NEW folder on the Desktop (or <OutputDirectory>\<name>):
      * report (HTML / JSON / CSV) and log
      * SHA256 of every file behind a Medium/High finding (console, report, *_hashes.csv)
      * *_UPLOAD_TO_VIRUSTOTAL.zip : COPIES of the suspicious files (never the originals),
        ready to be uploaded to virustotal.com in one step. Nothing is uploaded automatically.

    Every collector protects each single entry with its own try/catch: one bad entry is
    skipped and reported, the rest of the list is still scanned.

    Coverage : Run / RunOnce / RunServices(Once) / Policies\Explorer\Run (HKLM + HKCU + loaded
               HKU hives + Wow6432Node), Winlogon (Userinit, Shell, Taskman, AppSetup, VmApplet),
               IFEO Debugger + SilentProcessExit, AppInit_DLLs, legacy Load/Run, COM hijacking
               (per-user CLSID), Scheduled Tasks (incl. COM-handler actions), Services
               (svchost ServiceDll, svchost masquerading, unquoted paths, non-standard folders),
               Startup folders (all profiles), WMI event subscriptions, BITS jobs, accessibility
               binaries (sethc/utilman/osk/...), PowerShell profiles (5.1 + 7, all profiles).

    Scoring  : unsigned +3 | signature hash mismatch +5 | suspicious location +3 |
               file missing +3 | LOLBin launcher +2 | suspicious arguments +4 |
               collector base score (WMI consumer +5, IFEO debugger +5, ...) |
               valid Microsoft signature -2
    Levels   : High >= 6, Medium 3-5, Low < 3

    SAFETY / HARDENING
      * READ-ONLY: never deletes or modifies any persistence or system setting. The only
        writes are the report/log/zip files, created with FileMode.CreateNew (existing files
        and planted symlinks are never overwritten).
      * Scanned data is treated as hostile: control characters are stripped (log / terminal
        injection), lengths are capped, HTML is encoded and carries a restrictive CSP, CSV
        cells are protected against formula injection, nothing scanned is ever executed.
      * No external dependencies: standard Windows modules only.

    EXECUTION POLICY / SIGNING
      '#Requires -RunAsAdministrator' is deliberately NOT used so that the script can still run
      (with reduced coverage, reported explicitly) without elevation. The script is unsigned:
      run it with   powershell -ExecutionPolicy Bypass -File .\r4dl3_PersistenceHunter.ps1
      (process scope only) or sign it with Set-AuthenticodeSignature for AllSigned systems.

    ASSUMPTIONS (no values supplied): Windows 10/11 and Server 2016+, output Html by default
    (Json / Csv selectable), Administrator recommended but not required.
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [ValidateSet('Html', 'Json', 'Csv')]
    [string[]]$Format = @('Html'),
    [string]$LogPath,
    [switch]$PassThru
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    Write-Warning 'This tool works on Windows only.'
    return
}
$script:IsAdmin = $false
$script:LogFile = $null
$script:Findings = [System.Collections.Generic.List[object]]::new()
$script:Skipped = [System.Collections.Generic.List[string]]::new()
$script:Errors = [System.Collections.Generic.List[string]]::new()
$script:SigCache = @{}
$script:ExtRx = '\.(exe|dll|bat|cmd|com|scr|ps1|vbs|vbe|js|jse|wsf|hta|sct|ocx|msi|cpl|sys|lnk)$'
$script:SuspPathRx = '(?i)\\(AppData|Temp|Users\\Public|ProgramData|Downloads|\$Recycle\.Bin)\\'
$script:Lolbins = @(
    'rundll32', 'regsvr32', 'mshta', 'wscript', 'cscript', 'powershell', 'powershell_ise',
    'pwsh', 'cmd', 'msiexec', 'certutil', 'bitsadmin', 'wmic', 'installutil', 'regasm',
    'regsvcs', 'msbuild', 'cmstp', 'forfiles', 'odbcconf'
)
$script:SuspiciousPatterns = @(
    @{ Rx = '(?i)\s-e(nc\w*|c)?\s+[A-Za-z0-9+/=]{16,}'; Why = 'encoded PowerShell command' },
    @{ Rx = '(?i)-w(indowstyle)?\s+hidden'; Why = 'hidden window' },
    @{ Rx = '(?i)-(ep|executionpolicy)\s+bypass'; Why = 'execution policy bypass' },
    @{
        Rx  = '(?i)downloadstring|downloadfile|invoke-webrequest|net\.webclient|\biex\b|invoke-expression|frombase64string'
        Why = 'download/exec pattern'
    },
    @{ Rx = '(?i)https?://'; Why = 'URL in command' },
    @{ Rx = '(?i)(javascript|vbscript):'; Why = 'script protocol' }
)
function Remove-ControlChar {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()]$Text,
        [int]$Max = 1024
    )
    $s = [string]$Text
    if ($s.Length -gt $Max) {
        $s = $s.Substring(0, $Max)
    }
    return ($s -replace '[\x00-\x1F\x7F]+', ' ')
}
function Write-Utf8File {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Text
    )
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream(
            $Path,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None)
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
        $fs.Write($bytes, 0, $bytes.Length)
    }
    finally {
        if ($fs) {
            $fs.Dispose()
        }
    }
}
function Write-Log {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, (Remove-ControlChar $Message 2000)
    Write-Verbose $line
    if ($script:LogFile) {
        try {
            Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
        }
        catch {
        }
    }
}
function Test-IsAdministrator {
    [CmdletBinding()]
    param()
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}
function Register-ScanError {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Message
    )
    $m = Remove-ControlChar $Message 600
    $script:Errors.Add($m)
    Write-Log -Message $m -Level ERROR
}
function Get-SafeProperty {
    [CmdletBinding()]
    param(
        $InputObject,
        [Parameter(Mandatory)]
        [string]$Name
    )
    if ($null -eq $InputObject) {
        return $null
    }
    $p = $InputObject.PSObject.Properties[$Name]
    if ($p) {
        return $p.Value
    }
    return $null
}
function Get-RegistryValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Name
    )
    try {
        $k = Get-Item -LiteralPath $Path -ErrorAction Stop
        return $k.GetValue($Name, $null)
    }
    catch {
        return $null
    }
}
function Get-UserRegistryRoot {
    [CmdletBinding()]
    param()
    $list = [System.Collections.Generic.List[object]]::new()
    $list.Add([pscustomobject]@{
            Label   = 'HKCU'
            Hive    = 'HKCU:'
            Classes = 'HKCU:\SOFTWARE\Classes'
        })
    try {
        $cur = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        foreach ($k in [Microsoft.Win32.Registry]::Users.GetSubKeyNames()) {
            if ($k -notmatch '^(S-1-5-21-[\d-]+|\.DEFAULT)$') { continue }
            if ($k -eq $cur) { continue }
            $list.Add([pscustomobject]@{
                    Label   = "HKU\$k"
                    Hive    = "Registry::HKEY_USERS\$k"
                    Classes = "Registry::HKEY_USERS\${k}_Classes"
                })
        }
    }
    catch {
        Write-Log -Message "Cannot enumerate HKU: $($_.Exception.Message)" -Level WARN
    }
    return $list.ToArray()
}
function Get-UserProfilePath {
    [CmdletBinding()]
    param()
    $seen = @{}
    $out = [System.Collections.Generic.List[string]]::new()
    $add = {
        param($p)
        if ($p -is [string] -and $p) {
            $e = [Environment]::ExpandEnvironmentVariables($p)
            if (-not $seen.ContainsKey($e.ToLowerInvariant())) {
                $seen[$e.ToLowerInvariant()] = $true
                $out.Add($e)
            }
        }
    }
    & $add $env:USERPROFILE
    try {
        $profileList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        foreach ($k in @(Get-ChildItem -LiteralPath $profileList -ErrorAction Stop)) {
            & $add $k.GetValue('ProfileImagePath')
        }
    }
    catch {
        Write-Log -Message "ProfileList unreadable: $($_.Exception.Message)" -Level WARN
    }
    return $out.ToArray()
}
function New-Finding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Category,
        [string]$Name = '',
        [string]$Location = '',
        [string]$Command = '',
        [int]$BaseScore = 0,
        [string]$Note = '',
        [bool]$Parse = $true,
        [string]$Content = ''
    )
    $cont = $Content
    if ($cont.Length -gt 65536) {
        $cont = $cont.Substring(0, 65536)
    }
    [pscustomobject]@{
        Category  = $Category
        Name      = (Remove-ControlChar $Name 512)
        Location  = (Remove-ControlChar $Location 1024)
        Command   = (Remove-ControlChar $Command 4096)
        BaseScore = $BaseScore
        Note      = (Remove-ControlChar $Note 256)
        Parse     = $Parse
        Content   = $cont
        ImagePath = ''
        Target    = ''
        Signature = ''
        Publisher = ''
        Sha256    = ''
        Score     = 0
        Level     = 'Low'
        Reasons   = ''
    }
}
function Get-RunKeyPersistence {
    [CmdletBinding()]
    param()
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $wcv = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion'
    $hives = @('HKLM:') + @(Get-UserRegistryRoot | ForEach-Object { $_.Hive })
    $keys = @(
        foreach ($h in $hives) {
            "$h\$cv\Run"
            "$h\$cv\RunOnce"
            "$h\$cv\RunServices"
            "$h\$cv\RunServicesOnce"
            "$h\$cv\Policies\Explorer\Run"
            "$h\$wcv\Run"
            "$h\$wcv\RunOnce"
        }
    )
    foreach ($path in $keys) {
        try {
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $key = Get-Item -LiteralPath $path -ErrorAction Stop
            foreach ($valueName in $key.GetValueNames()) {
                try {
                    if (-not $valueName) { continue }
                    $value = $key.GetValue($valueName)
                    if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) { continue }
                    New-Finding -Category 'Run key' -Name $valueName -Location $path `
                        -Command ($value -replace '^[!*]+', '')
                }
                catch {
                    Register-ScanError ('Run value {0} [{1}]: {2}' -f $valueName, $path, $_.Exception.Message)
                }
            }
        }
        catch {
            Register-ScanError ('Run key {0}: {1}' -f $path, $_.Exception.Message)
        }
    }
}
function Get-WinlogonPersistence {
    [CmdletBinding()]
    param()
    $sub = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $path = "HKLM:\$sub"
    $defaults = @{
        Userinit = 'userinit.exe'
        Shell    = 'explorer.exe'
        VmApplet = 'SystemPropertiesPerformance.exe'
    }
    foreach ($name in 'Userinit', 'Shell', 'Taskman', 'AppSetup', 'VmApplet') {
        $v = Get-RegistryValue $path $name
        if ($v -isnot [string] -or [string]::IsNullOrWhiteSpace($v)) { continue }
        foreach ($rawPart in ($v -split ',')) {
            try {
                $part = $rawPart.Trim()
                if (-not $part) { continue }
                $expanded = [Environment]::ExpandEnvironmentVariables($part)
                $first = ($expanded -split '\s+')[0]
                $leaf = ($first -split '[\\/]')[-1]
                $inWindows = ($first -notmatch '[\\/]') -or
                $first.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)
                $isDefault = $defaults.ContainsKey($name) -and ($leaf -ieq $defaults[$name]) -and $inWindows
                $score = if ($isDefault) { 0 } else { 5 }
                $note = if ($isDefault) { '' } else { "non-default Winlogon $name" }
                New-Finding -Category 'Winlogon' -Name $name -Location $path -Command $part `
                    -BaseScore $score -Note $note
            }
            catch {
                Register-ScanError ('Winlogon {0}: {1}' -f $name, $_.Exception.Message)
            }
        }
    }
    foreach ($ur in @(Get-UserRegistryRoot)) {
        try {
            $p = '{0}\{1}' -f $ur.Hive, $sub
            $user = Get-RegistryValue $p 'Shell'
            if ($user -is [string] -and -not [string]::IsNullOrWhiteSpace($user)) {
                New-Finding -Category 'Winlogon' -Name ('Shell (' + $ur.Label + ')') -Location $p `
                    -Command $user -BaseScore 5 -Note 'per-user Winlogon Shell override'
            }
        }
        catch {
            Register-ScanError ('Winlogon {0}: {1}' -f $ur.Label, $_.Exception.Message)
        }
    }
}
function Get-IfeoPersistence {
    [CmdletBinding()]
    param()
    $nt = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $targets = @(
        @{
            Root  = "HKLM:\$nt\Image File Execution Options"
            Value = 'Debugger'
            Why   = 'IFEO Debugger'
        },
        @{
            Root  = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
            Value = 'Debugger'
            Why   = 'IFEO Debugger (Wow6432Node)'
        },
        @{
            Root  = "HKLM:\$nt\SilentProcessExit"
            Value = 'MonitorProcess'
            Why   = 'SilentProcessExit MonitorProcess'
        }
    )
    foreach ($t in $targets) {
        try {
            if (-not (Test-Path -LiteralPath $t.Root)) { continue }
            foreach ($sub in @(Get-ChildItem -LiteralPath $t.Root -ErrorAction Stop)) {
                try {
                    $v = $sub.GetValue($t.Value)
                    if ($v -isnot [string] -or [string]::IsNullOrWhiteSpace($v)) { continue }
                    New-Finding -Category 'IFEO' -Name $sub.PSChildName -Location $t.Root `
                        -Command $v -BaseScore 5 -Note $t.Why
                }
                catch {
                    Register-ScanError ('IFEO entry under {0}: {1}' -f $t.Root, $_.Exception.Message)
                }
            }
        }
        catch {
            Register-ScanError ('IFEO {0}: {1}' -f $t.Root, $_.Exception.Message)
        }
    }
}
function Get-AppInitPersistence {
    [CmdletBinding()]
    param()
    $views = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )
    foreach ($p in $views) {
        try {
            $dlls = Get-RegistryValue $p 'AppInit_DLLs'
            if ($dlls -is [string] -and -not [string]::IsNullOrWhiteSpace($dlls)) {
                $enabled = Get-RegistryValue $p 'LoadAppInit_DLLs'
                foreach ($dll in @($dlls -split '[,\s]+' | Where-Object { $_ })) {
                    New-Finding -Category 'AppInit' -Name 'AppInit_DLLs' `
                        -Location ('{0} | LoadAppInit_DLLs={1}' -f $p, $enabled) -Command $dll `
                        -BaseScore 4 -Note 'AppInit_DLLs entry (loaded into every GUI process)'
                }
            }
        }
        catch {
            Register-ScanError ('AppInit {0}: {1}' -f $p, $_.Exception.Message)
        }
    }
    $userViews = @(Get-UserRegistryRoot | ForEach-Object {
            $_.Hive + '\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        })
    $loadRun = @($views[0]) + $userViews
    foreach ($p in $loadRun) {
        foreach ($name in 'Load', 'Run') {
            try {
                $v = Get-RegistryValue $p $name
                if ($v -is [string] -and -not [string]::IsNullOrWhiteSpace($v)) {
                    New-Finding -Category 'AppInit' -Name $name -Location $p -Command $v `
                        -BaseScore 3 -Note "legacy Windows '$name' autostart value"
                }
            }
            catch {
                Register-ScanError ('Windows {0} [{1}]: {2}' -f $name, $p, $_.Exception.Message)
            }
        }
    }
}
function Get-ComHijackPersistence {
    [CmdletBinding()]
    param()
    foreach ($ur in @(Get-UserRegistryRoot)) {
        $root = $ur.Classes + '\CLSID'
        try {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($clsid in @(Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
                try {
                    foreach ($srv in 'InprocServer32', 'LocalServer32') {
                        $sub = '{0}\{1}' -f $clsid.PSPath, $srv
                        if (-not (Test-Path -LiteralPath $sub)) { continue }
                        $val = (Get-Item -LiteralPath $sub -ErrorAction Stop).GetValue('')
                        if ($val -isnot [string] -or [string]::IsNullOrWhiteSpace($val)) { continue }
                        $hklmPath = 'HKLM:\SOFTWARE\Classes\CLSID\{0}' -f $clsid.PSChildName
                        $inHklm = Test-Path -LiteralPath $hklmPath
                        $score = if ($inHklm) { 4 } else { 2 }
                        $note = if ($inHklm) {
                            'user CLSID overrides an HKLM registration (COM hijack pattern)'
                        }
                        else {
                            'per-user COM server registration'
                        }
                        New-Finding -Category 'COM' -Name $clsid.PSChildName `
                            -Location ('{0} {1}' -f $ur.Label, $srv) `
                            -Command $val -BaseScore $score -Note $note
                    }
                }
                catch {
                    Register-ScanError ('COM CLSID under {0}: {1}' -f $root, $_.Exception.Message)
                }
            }
        }
        catch {
            Register-ScanError ('COM {0}: {1}' -f $root, $_.Exception.Message)
        }
    }
}
function Get-TaskPersistence {
    [CmdletBinding()]
    param()
    foreach ($task in @(Get-ScheduledTask -ErrorAction Stop)) {
        try {
            foreach ($action in @($task.Actions)) {
                $loc = '{0} [{1}]' -f $task.TaskPath, $task.State
                $cls = Get-SafeProperty $action 'ClassId'
                if ($cls) {
                    $cid = [string]$cls
                    $srv = Get-RegistryValue ('HKLM:\SOFTWARE\Classes\CLSID\{0}\InprocServer32' -f $cid) ''
                    if (-not $srv) {
                        $srv = Get-RegistryValue ('HKLM:\SOFTWARE\Classes\CLSID\{0}\LocalServer32' -f $cid) ''
                    }
                    if ($srv -is [string] -and $srv) {
                        New-Finding -Category 'Task' -Name $task.TaskName -Location $loc `
                            -Command $srv -Note 'task COM handler'
                    }
                    continue
                }
                $exeVal = Get-SafeProperty $action 'Execute'
                if (-not $exeVal) { continue }
                $exe = [string]$exeVal
                if ($exe -match '\s' -and $exe -notmatch '^"') {
                    $exe = '"' + $exe + '"'
                }
                $argText = [string](Get-SafeProperty $action 'Arguments')
                New-Finding -Category 'Task' -Name $task.TaskName -Location $loc `
                    -Command (('{0} {1}' -f $exe, $argText).Trim())
            }
        }
        catch {
            Register-ScanError ('Task {0}: {1}' -f (Get-SafeProperty $task 'TaskName'), $_.Exception.Message)
        }
    }
}
function Get-ServicePersistence {
    [CmdletBinding()]
    param()
    $roots = @(
        $env:SystemRoot,
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        (Join-Path $env:ProgramData 'Microsoft')
    ) | Where-Object { $_ }
    $realSvchost = [regex]::Escape((Join-Path $env:SystemRoot 'System32\svchost.exe'))
    foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
        try {
            $raw = [string]$svc.PathName
            if (-not $raw -or $svc.StartMode -eq 'Disabled') { continue }
            $loc = '{0} | {1} | {2}' -f $svc.DisplayName, $svc.StartMode, $svc.StartName
            $norm = $raw -replace '^\\\?\?\\', ''
            if ($norm -match '^\\SystemRoot\\') {
                $norm = $env:SystemRoot + $norm.Substring(11)
            }
            $norm = [Environment]::ExpandEnvironmentVariables($norm).Trim()
            $bare = $norm.TrimStart('"')
            $score = 0
            $notes = [System.Collections.Generic.List[string]]::new()
            $isSvchost = $bare -match '(?i)svchost\.exe'
            if ($isSvchost -and ($bare -imatch ('^' + $realSvchost))) {
                $dllKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\{0}\Parameters' -f $svc.Name
                $dll = Get-RegistryValue $dllKey 'ServiceDll'
                if ($dll -is [string] -and $dll) {
                    New-Finding -Category 'Service' -Name $svc.Name -Location $loc `
                        -Command $dll -Note 'svchost-hosted ServiceDll'
                    continue
                }
            }
            elseif ($isSvchost) {
                $score += 4
                $notes.Add('svchost.exe outside System32 (masquerading)')
            }
            if ($norm -notmatch '^"' -and $norm -match '^(?<p>[A-Za-z]:\\[^"]*?\.exe)(\s|$)') {
                $exePart = $Matches['p']
                if ($exePart -match '\s') {
                    $score += 2
                    $notes.Add('unquoted service path with spaces')
                }
            }
            if (-not $isSvchost) {
                $under = $false
                foreach ($r in $roots) {
                    if ($bare.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) {
                        $under = $true
                        break
                    }
                }
                if (-not $under) {
                    $score += 2
                    $notes.Add('service image outside standard system/program folders')
                }
            }
            New-Finding -Category 'Service' -Name $svc.Name -Location $loc -Command $raw `
                -BaseScore $score -Note ($notes -join '; ')
        }
        catch {
            Register-ScanError ('Service {0}: {1}' -f (Get-SafeProperty $svc 'Name'), $_.Exception.Message)
        }
    }
}
function Get-StartupFolderPersistence {
    [CmdletBinding()]
    param()
    $dirs = @{}
    foreach ($d in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
        if ($d) {
            $dirs[$d.ToLowerInvariant()] = $d
        }
    }
    foreach ($pf in @(Get-UserProfilePath)) {
        $d = Join-Path $pf 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        $dirs[$d.ToLowerInvariant()] = $d
    }
    $shell = $null
    try {
        try {
            $shell = New-Object -ComObject WScript.Shell
        }
        catch {
            Write-Log -Message "WScript.Shell unavailable, shortcuts will not be resolved: $($_.Exception.Message)" -Level WARN
        }
        foreach ($dir in $dirs.Values) {
            try {
                if (-not (Test-Path -LiteralPath $dir)) { continue }
                foreach ($file in @(Get-ChildItem -LiteralPath $dir -Force -File -ErrorAction Stop)) {
                    try {
                        if ($file.Name -ieq 'desktop.ini') { continue }
                        $cmd = '"{0}"' -f $file.FullName
                        if ($shell -and $file.Extension -ieq '.lnk') {
                            try {
                                $lnk = $shell.CreateShortcut($file.FullName)
                                if ($lnk.TargetPath) {
                                    $cmd = ('"{0}" {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim()
                                }
                            }
                            catch {
                                Write-Log -Message "Cannot resolve shortcut $($file.FullName)" -Level WARN
                            }
                        }
                        New-Finding -Category 'Startup folder' -Name $file.Name -Location $dir -Command $cmd
                    }
                    catch {
                        Register-ScanError ('Startup file in {0}: {1}' -f $dir, $_.Exception.Message)
                    }
                }
            }
            catch {
                Register-ScanError ('Startup folder {0}: {1}' -f $dir, $_.Exception.Message)
            }
        }
    }
    finally {
        if ($shell) {
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        }
    }
}
function Get-RefName {
    [CmdletBinding()]
    param($Ref)
    if ($null -eq $Ref) {
        return ''
    }
    $n = Get-SafeProperty $Ref 'Name'
    if ($n) {
        return [string]$n
    }
    if (([string]$Ref) -match 'Name\s*=\s*"([^"]+)"') {
        return $Matches[1]
    }
    return ''
}
function Get-WmiPersistence {
    [CmdletBinding()]
    param()
    $ns = 'root\subscription'
    $filters = @{}
    $bindings = @{}
    $rawBind = [System.Collections.Generic.List[object]]::new()
    $known = @{}
    foreach ($f in @(Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction Stop)) {
        try {
            $filters[[string]$f.Name] = [string]$f.Query
        }
        catch {
            Register-ScanError ('WMI filter: {0}' -f $_.Exception.Message)
        }
    }
    foreach ($b in @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction Stop)) {
        try {
            $consumerName = Get-RefName $b.Consumer
            $rawBind.Add([pscustomobject]@{
                    Name   = $consumerName
                    Text   = [string]$b.Consumer
                    Filter = (Get-RefName $b.Filter)
                })
            if (-not $consumerName) { continue }
            if (-not $bindings.ContainsKey($consumerName)) {
                $bindings[$consumerName] = [System.Collections.Generic.List[string]]::new()
            }
            $bindings[$consumerName].Add((Get-RefName $b.Filter))
        }
        catch {
            Register-ScanError ('WMI binding: {0}' -f $_.Exception.Message)
        }
    }
    $describe = {
        param($consumerName)
        if (-not $bindings.ContainsKey($consumerName)) {
            return 'filter: none (unbound)'
        }
        $parts = foreach ($fn in $bindings[$consumerName]) {
            if ($filters.ContainsKey($fn)) {
                '{0} => {1}' -f $fn, $filters[$fn]
            }
            else {
                $fn
            }
        }
        'filter: ' + ($parts -join ' ; ')
    }
    foreach ($c in @(Get-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -ErrorAction Stop)) {
        try {
            $known[[string]$c.Name] = $true
            $cmd = if ($c.CommandLineTemplate) { [string]$c.CommandLineTemplate } else { [string]$c.ExecutablePath }
            New-Finding -Category 'WMI' -Name $c.Name `
                -Location ('CommandLineEventConsumer | ' + (& $describe $c.Name)) `
                -Command $cmd -BaseScore 5 -Note 'WMI CommandLine consumer'
        }
        catch {
            Register-ScanError ('WMI CommandLine consumer: {0}' -f $_.Exception.Message)
        }
    }
    foreach ($c in @(Get-CimInstance -Namespace $ns -ClassName ActiveScriptEventConsumer -ErrorAction Stop)) {
        try {
            $known[[string]$c.Name] = $true
            $inline = $false
            if ($c.ScriptFileName) {
                $cmd = [string]$c.ScriptFileName
            }
            else {
                $text = (([string]$c.ScriptText) -replace '\s+', ' ').Trim()
                $cmd = '[{0} inline] {1}' -f $c.ScriptingEngine, $text
                $inline = $true
            }
            if ($cmd.Length -gt 400) {
                $cmd = $cmd.Substring(0, 400)
            }
            New-Finding -Category 'WMI' -Name $c.Name `
                -Location ('ActiveScriptEventConsumer | ' + (& $describe $c.Name)) `
                -Command $cmd -BaseScore 5 -Note 'WMI ActiveScript consumer' -Parse (-not $inline)
        }
        catch {
            Register-ScanError ('WMI ActiveScript consumer: {0}' -f $_.Exception.Message)
        }
    }
    foreach ($rb in $rawBind) {
        try {
            if ($rb.Name -and $known.ContainsKey($rb.Name)) { continue }
            New-Finding -Category 'WMI' -Name $(if ($rb.Name) { $rb.Name } else { 'binding' }) `
                -Location ('FilterToConsumerBinding | consumer: {0} | filter: {1}' -f $rb.Text, $rb.Filter) `
                -Command '' -BaseScore 3 -Note 'WMI binding to another consumer type' -Parse $false
        }
        catch {
            Register-ScanError ('WMI other binding: {0}' -f $_.Exception.Message)
        }
    }
}
function Get-BitsPersistence {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name Get-BitsTransfer -ErrorAction SilentlyContinue)) {
        $script:Skipped.Add('BITS jobs (BitsTransfer module unavailable in this session)')
        return
    }
    if ($script:IsAdmin) {
        $jobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop)
    }
    else {
        $jobs = @(Get-BitsTransfer -ErrorAction Stop)
        $script:Skipped.Add('BITS jobs of other users (admin required)')
    }
    foreach ($job in $jobs) {
        try {
            $notify = @(Get-SafeProperty $job 'NotifyCmdLine' | Where-Object { $_ })
            $urls = (@(
                    Get-SafeProperty $job 'FileList' |
                        ForEach-Object { Get-SafeProperty $_ 'RemoteName' } |
                        Where-Object { $_ }
                )) -join ' '
            $loc = '{0} | {1} | {2}' -f (Get-SafeProperty $job 'JobState'), (Get-SafeProperty $job 'OwnerAccount'), $urls
            $dn = [string](Get-SafeProperty $job 'DisplayName')
            if ($notify.Count -gt 0) {
                New-Finding -Category 'BITS' -Name $dn -Location $loc `
                    -Command (($notify | ForEach-Object { [string]$_ }) -join ' ') `
                    -BaseScore 5 -Note 'BITS job with NotifyCmdLine (executes a program)'
            }
            else {
                New-Finding -Category 'BITS' -Name $dn -Location $loc -Command $urls `
                    -Parse $false -Note 'BITS transfer job'
            }
        }
        catch {
            Register-ScanError ('BITS job: {0}' -f $_.Exception.Message)
        }
    }
}
function Get-AccessibilityPersistence {
    [CmdletBinding()]
    param()
    $sys = Join-Path $env:SystemRoot 'System32'
    $refFiles = @{
        'cmd.exe'        = (Join-Path $sys 'cmd.exe')
        'powershell.exe' = (Join-Path $sys 'WindowsPowerShell\v1.0\powershell.exe')
    }
    $refs = @{}
    foreach ($r in $refFiles.GetEnumerator()) {
        try {
            if (Test-Path -LiteralPath $r.Value) {
                $refs[$r.Key] = (Get-FileHash -LiteralPath $r.Value -Algorithm SHA256).Hash
            }
        }
        catch {
            Write-Log -Message "Cannot hash $($r.Value): $($_.Exception.Message)" -Level WARN
        }
    }
    $names = 'sethc.exe', 'utilman.exe', 'osk.exe', 'narrator.exe', 'magnify.exe', 'displayswitch.exe', 'atbroker.exe'
    foreach ($name in $names) {
        $path = Join-Path $sys $name
        try {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            $match = $refs.GetEnumerator() | Where-Object { $_.Value -eq $hash } | Select-Object -First 1
            $score = 0
            $note = ''
            if ($match) {
                $score = 8
                $note = "binary is identical to $($match.Key) (accessibility backdoor)"
            }
            New-Finding -Category 'Accessibility' -Name $name `
                -Location ('LastWrite {0:yyyy-MM-dd HH:mm}' -f (Get-Item -LiteralPath $path).LastWriteTime) `
                -Command ('"{0}"' -f $path) -BaseScore $score -Note $note
        }
        catch {
            Register-ScanError ('Accessibility {0}: {1}' -f $name, $_.Exception.Message)
        }
    }
}
function Get-ProfilePersistence {
    [CmdletBinding()]
    param()
    $docs = @{}
    foreach ($d in @([Environment]::GetFolderPath('MyDocuments'))) {
        if ($d) {
            $docs[$d.ToLowerInvariant()] = $d
        }
    }
    foreach ($pf in @(Get-UserProfilePath)) {
        $d = Join-Path $pf 'Documents'
        $docs[$d.ToLowerInvariant()] = $d
    }
    $paths = @{}
    $addPath = {
        param($p)
        $paths[$p.ToLowerInvariant()] = $p
    }
    foreach ($f in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1', 'Microsoft.PowerShellISE_profile.ps1') {
        & $addPath (Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\$f")
    }
    foreach ($f in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1') {
        & $addPath (Join-Path $env:ProgramFiles "PowerShell\7\$f")
    }
    foreach ($d in $docs.Values) {
        foreach ($f in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1', 'Microsoft.PowerShellISE_profile.ps1') {
            & $addPath (Join-Path $d "WindowsPowerShell\$f")
        }
        foreach ($f in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1') {
            & $addPath (Join-Path $d "PowerShell\$f")
        }
    }
    foreach ($p in $paths.Values) {
        try {
            if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
            $text = [string](Get-Content -LiteralPath $p -Raw -ErrorAction Stop)
            if ($text.Length -gt 65536) {
                $text = $text.Substring(0, 65536)
            }
            New-Finding -Category 'PS profile' -Name ([IO.Path]::GetFileName($p)) -Location $p `
                -Command ('"{0}"' -f $p) -BaseScore 2 -Note 'PowerShell profile present' -Content $text
        }
        catch {
            Register-ScanError ('Profile {0}: {1}' -f $p, $_.Exception.Message)
        }
    }
}
function Resolve-FileCandidate {
    [CmdletBinding()]
    param(
        [string]$Path
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $null
    }
    try {
        $p = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim([char]34))
        if ($p -match '^(?:[A-Za-z]:\\|\\\\)') {
            return [pscustomobject]@{
                Path   = $p
                Exists = [bool](Test-Path -LiteralPath $p -PathType Leaf)
            }
        }
        foreach ($dir in @((Join-Path $env:SystemRoot 'System32'), $env:SystemRoot)) {
            $c = Join-Path $dir $p
            if (Test-Path -LiteralPath $c -PathType Leaf) {
                return [pscustomobject]@{ Path = $c; Exists = $true }
            }
        }
        $app = Get-Command $p -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($app -and $app.Source) {
            return [pscustomobject]@{ Path = $app.Source; Exists = $true }
        }
    }
    catch {
        Write-Log -Message "Resolve-FileCandidate failed for '$Path'" -Level WARN
    }
    return $null
}
function Get-State {
    [CmdletBinding()]
    param($Resolved)
    if (-not $Resolved) {
        return 'Unknown'
    }
    if ($Resolved.Exists) {
        return 'Found'
    }
    return 'Missing'
}
function Find-ArgTarget {
    [CmdletBinding()]
    param(
        [string]$Arguments
    )
    foreach ($m in [regex]::Matches($Arguments, '"[^"]*"|''[^'']*''|\S+')) {
        $t = $m.Value.Trim([char]34, [char]39)
        if ($t -match '^[/-]') { continue }
        $t = ($t -split ',')[0]
        if ($t -match $script:ExtRx) {
            return $t
        }
    }
    return ''
}
function Resolve-CommandLine {
    [CmdletBinding()]
    param(
        [string]$Command,
        [switch]$NoParse
    )
    $out = [pscustomobject]@{
        Exe         = ''
        ExeState    = 'Unknown'
        Target      = ''
        TargetState = 'Unknown'
        IsLolbin    = $false
        LolbinName  = ''
    }
    if ($NoParse -or [string]::IsNullOrWhiteSpace($Command)) {
        return $out
    }
    $cmd = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $cmd = $cmd -replace '^\\\?\?\\', ''
    if ($cmd -match '^\\SystemRoot\\') {
        $cmd = $env:SystemRoot + $cmd.Substring(11)
    }
    $exeText = ''
    $argText = ''
    if ($cmd.StartsWith('"')) {
        $end = $cmd.IndexOf('"', 1)
        if ($end -gt 0) {
            $exeText = $cmd.Substring(1, $end - 1)
            $argText = $cmd.Substring($end + 1).Trim()
        }
        else {
            $exeText = $cmd.Trim('"')
        }
    }
    else {
        $tokens = @($cmd -split '\s+' | Where-Object { $_ })
        if ($tokens.Count -eq 0) {
            return $out
        }
        $limit = [Math]::Min($tokens.Count, 8)
        $found = -1
        $extHit = -1
        for ($i = 1; $i -le $limit; $i++) {
            $cand = $tokens[0..($i - 1)] -join ' '
            if ($extHit -lt 0 -and $cand -match $script:ExtRx) {
                $extHit = $i
            }
            $r = Resolve-FileCandidate $cand
            if ($r -and $r.Exists) {
                $found = $i
                break
            }
        }
        if ($found -lt 0) {
            $found = if ($extHit -gt 0) { $extHit } else { 1 }
        }
        $exeText = $tokens[0..($found - 1)] -join ' '
        $argText = if ($found -lt $tokens.Count) { $tokens[$found..($tokens.Count - 1)] -join ' ' } else { '' }
    }
    if (-not $exeText) {
        return $out
    }
    $r = Resolve-FileCandidate $exeText
    $out.Exe = if ($r) { $r.Path } else { $exeText }
    $out.ExeState = Get-State $r
    $leaf = ''
    try {
        $leaf = [IO.Path]::GetFileNameWithoutExtension($exeText)
    }
    catch {
    }
    if ($leaf -and ($script:Lolbins -contains $leaf)) {
        $out.IsLolbin = $true
        $out.LolbinName = $leaf
        $t = Find-ArgTarget $argText
        if ($t) {
            $tr = Resolve-FileCandidate $t
            if ($tr) {
                $out.Target = $tr.Path
                $out.TargetState = Get-State $tr
            }
        }
    }
    return $out
}
function Get-SigInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )
    $key = $Path.ToLowerInvariant()
    if ($script:SigCache.ContainsKey($key)) {
        return $script:SigCache[$key]
    }
    $info = [pscustomobject]@{
        Status      = 'Unknown'
        Publisher   = ''
        IsMicrosoft = $false
    }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $info.Status = [string]$sig.Status
        if ($sig.SignerCertificate) {
            $subject = $sig.SignerCertificate.Subject
            if ($subject -match 'CN="([^"]+)"') {
                $info.Publisher = Remove-ControlChar $Matches[1] 200
            }
            elseif ($subject -match 'CN=([^,]+)') {
                $info.Publisher = Remove-ControlChar $Matches[1].Trim() 200
            }
            $info.IsMicrosoft = ($sig.Status -eq 'Valid') -and ($subject -match 'O=Microsoft Corporation')
        }
    }
    catch {
        $info.Status = 'Error'
        Write-Log -Message "Signature check failed for ${Path}: $($_.Exception.Message)" -Level WARN
    }
    $script:SigCache[$key] = $info
    return $info
}
function Add-Analysis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $F
    )
    $score = [int]$F.BaseScore
    $reasons = [System.Collections.Generic.List[string]]::new()
    if ($F.Note) {
        $reasons.Add($F.Note)
    }
    $p = Resolve-CommandLine -Command $F.Command -NoParse:(-not $F.Parse)
    $F.ImagePath = $p.Exe
    $F.Target = $p.Target
    if ($p.IsLolbin) {
        $score += 2
        $reasons.Add('LOLBin launcher (' + $p.LolbinName + ')')
    }
    $scanText = $F.Command + ' ' + $F.Content
    $hits = @()
    foreach ($pat in $script:SuspiciousPatterns) {
        if ($scanText -match $pat.Rx) {
            $hits += $pat.Why
        }
    }
    if ($hits.Count -gt 0) {
        $score += 4
        $reasons.Add('suspicious arguments: ' + ($hits -join ', '))
    }
    foreach ($x in @($p.Exe, $p.Target)) {
        if ($x -and $x -match $script:SuspPathRx) {
            $score += 3
            $reasons.Add('runs from a user-writable / suspicious location')
            break
        }
    }
    $checkPath = ''
    $checkState = 'Unknown'
    $label = 'file'
    if ($p.Target) {
        $checkPath = $p.Target
        $checkState = $p.TargetState
        $label = 'target'
    }
    elseif ($p.Exe -and -not $p.IsLolbin) {
        $checkPath = $p.Exe
        $checkState = $p.ExeState
    }
    $protectedRx = '(?i)\\(WindowsApps|Windows Defender)\\'
    if ($checkState -eq 'Missing') {
        if (-not $script:IsAdmin -and $checkPath -match $protectedRx) {
            $reasons.Add($label + ' not readable without elevation (ACL-protected path)')
        }
        else {
            $score += 3
            $reasons.Add($label + ' not found on disk')
        }
    }
    elseif ($checkState -eq 'Found') {
        $sig = Get-SigInfo $checkPath
        $F.Signature = $sig.Status
        $F.Publisher = $sig.Publisher
        $isStore = $checkPath -match '(?i)\\WindowsApps\\'
        switch ($sig.Status) {
            'Valid' {
                if ($sig.IsMicrosoft) {
                    $score -= 2
                }
            }
            'NotSigned' {
                if ($isStore) {
                    $reasons.Add('Store package file (signed at package level)')
                }
                else {
                    $score += 3
                    $reasons.Add('unsigned')
                }
            }
            'HashMismatch' {
                $score += 5
                $reasons.Add('signature hash mismatch (file modified after signing)')
            }
            { $_ -in 'NotTrusted', 'UnknownError', 'Incompatible' } {
                $score += 3
                $reasons.Add('signature status: ' + $sig.Status)
            }
        }
    }
    $F.Score = [Math]::Max(0, $score)
    $F.Level = if ($F.Score -ge 6) { 'High' } elseif ($F.Score -ge 3) { 'Medium' } else { 'Low' }
    $F.Reasons = $reasons -join '; '
}
function Get-FileSha256 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )
    try {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    }
    catch {
        Write-Log -Message "Cannot hash ${Path}: $($_.Exception.Message)" -Level WARN
        return ''
    }
}
function Get-FindingFilePath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $F
    )
    $p = if ($F.Target) { [string]$F.Target } else { [string]$F.ImagePath }
    if ($p -notmatch '^[A-Za-z]:\\') {
        return ''
    }
    try {
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            return $p
        }
    }
    catch {
    }
    return ''
}
function Add-FileHash {
    [CmdletBinding()]
    param(
        [object[]]$All
    )
    $cache = @{}
    foreach ($f in $All) {
        try {
            if ($f.Level -eq 'Low') { continue }
            $p = Get-FindingFilePath $f
            if (-not $p) { continue }
            $k = $p.ToLowerInvariant()
            if (-not $cache.ContainsKey($k)) {
                $cache[$k] = Get-FileSha256 $p
            }
            $f.Sha256 = $cache[$k]
        }
        catch {
            Register-ScanError ('Hash of "{0}": {1}' -f $f.Name, $_.Exception.Message)
        }
    }
}
function Export-VirusTotalPackage {
    [CmdletBinding()]
    param(
        [object[]]$All,
        [Parameter(Mandatory)]
        [string]$Folder,
        [Parameter(Mandatory)]
        [string]$BaseName
    )
    $maxFile = 32MB
    $maxCount = 100
    $result = [pscustomobject]@{
        ZipPath  = ''
        Count    = 0
        HashFile = ''
    }
    $cands = [ordered]@{}
    foreach ($f in @($All | Where-Object { $_.Level -ne 'Low' } | Sort-Object Score -Descending)) {
        $p = Get-FindingFilePath $f
        if (-not $p) { continue }
        if ($p -match '(?i)\\WindowsApps\\') { continue }
        if ($f.Signature -eq 'Valid' -and $f.Publisher -match 'Microsoft') { continue }
        $k = $p.ToLowerInvariant()
        if ($cands.Contains($k)) { continue }
        $cands[$k] = [pscustomobject]@{
            Level    = $f.Level
            Score    = $f.Score
            Category = $f.Category
            Name     = $f.Name
            Sha256   = $f.Sha256
            InZip    = 'no'
            ZipEntry = ''
            Note     = ''
            Path     = $p
        }
    }
    $items = @($cands.Values | Select-Object -First $maxCount)
    if ($items.Count -eq 0) {
        return $result
    }
    $eligible = [System.Collections.Generic.List[object]]::new()
    foreach ($it in $items) {
        try {
            $len = (Get-Item -LiteralPath $it.Path -ErrorAction Stop).Length
            if ($len -gt $maxFile) {
                $it.Note = 'too large for zip - search the SHA256 on virustotal.com'
                continue
            }
            $eligible.Add($it)
        }
        catch {
            $it.Note = 'unreadable'
            Register-ScanError ('VT candidate {0}: {1}' -f $it.Name, $_.Exception.Message)
        }
    }
    $added = 0
    if ($eligible.Count -gt 0) {
        Add-Type -AssemblyName System.IO.Compression
        $zipPath = Join-Path $Folder ($BaseName + '_UPLOAD_TO_VIRUSTOTAL.zip')
        $fs = $null
        $zip = $null
        try {
            $fs = New-Object System.IO.FileStream(
                $zipPath,
                [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None)
            $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
            $n = 0
            foreach ($it in $eligible) {
                $src = $null
                $es = $null
                try {
                    $n++
                    $leaf = ($it.Path -split '[\\/]')[-1] -replace '[^\w\.\-]', '_'
                    $entryName = '{0:D2}_{1}' -f $n, $leaf
                    $entry = $zip.CreateEntry($entryName, [System.IO.Compression.CompressionLevel]::Optimal)
                    $es = $entry.Open()
                    $src = New-Object System.IO.FileStream(
                        $it.Path,
                        [System.IO.FileMode]::Open,
                        [System.IO.FileAccess]::Read,
                        ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
                    $src.CopyTo($es)
                    $it.InZip = 'yes'
                    $it.ZipEntry = $entryName
                    $added++
                }
                catch {
                    $it.Note = 'copy failed'
                    Register-ScanError ('VT copy {0}: {1}' -f $it.Name, $_.Exception.Message)
                }
                finally {
                    if ($src) { $src.Dispose() }
                    if ($es) { $es.Dispose() }
                }
            }
        }
        finally {
            if ($zip) { $zip.Dispose() }
            if ($fs) { $fs.Dispose() }
        }
        if ($added -gt 0) {
            $result.ZipPath = $zipPath
        }
    }
    $result.Count = $added
    try {
        $hashFile = Join-Path $Folder ($BaseName + '_hashes.csv')
        $rows = $items | ForEach-Object {
            [pscustomobject]@{
                Level    = $_.Level
                Score    = $_.Score
                Category = $_.Category
                Name     = (Protect-CsvCell $_.Name)
                Sha256   = $_.Sha256
                InZip    = $_.InZip
                ZipEntry = $_.ZipEntry
                Note     = $_.Note
                Path     = (Protect-CsvCell $_.Path)
            }
        }
        Write-Utf8File -Path $hashFile -Text (($rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n")
        $result.HashFile = $hashFile
    }
    catch {
        Register-ScanError ('Hash list failed: {0}' -f $_.Exception.Message)
    }
    if ($result.ZipPath) {
        try {
            $zipName = [IO.Path]::GetFileName($result.ZipPath)
            $readme = @(
                'r4dl3 Persistence Hunter - VirusTotal-a yuklemek ucun qisa teliemat',
                '',
                ('1) virustotal.com saytinda "Choose file" duymesine basin ve YALNIZ bu faylı secin: ' + $zipName),
                '2) Neticede "Detections" (zererli tapma sayi) bolmesine baxin: 0 = temiz gorunur,',
                '   1-2 = yalanci siqnal ola biler, 5 ve daha cox = ciddi suphe.',
                '3) Zip-in icindeki fayllarin her biri ucun ayri netice: neticelerde "Relations" bolmesine baxin.',
                '4) Zip-i acib icindeki fayllari ISLETMEYIN.',
                '',
                'DIQQET: HTML hesabati, log faylini ve hashes.csv faylini VirusTotal-a YUKLEMEYIN',
                '(icinde komputer adi, istifadeci adi ve fayl yollari var).',
                'Sirketin mexfi/daxili proqramlarini VirusTotal-a yuklemeyin: yuklenen fayllar paylasila biler.',
                'Antivirus zip-i silerse: hashes.csv-deki Sha256 deyerini virustotal.com Search xanasina yapisdirin.'
            ) -join "`r`n"
            Write-Utf8File -Path (Join-Path $Folder ($BaseName + '_README_VirusTotal.txt')) -Text $readme
        }
        catch {
            Register-ScanError ('README failed: {0}' -f $_.Exception.Message)
        }
    }
    return $result
}
function Format-Cell {
    [CmdletBinding()]
    param(
        $Text,
        [int]$Max = 0
    )
    $s = [string]$Text
    if ($Max -gt 0 -and $s.Length -gt $Max) {
        $s = $s.Substring(0, $Max) + '...'
    }
    [System.Net.WebUtility]::HtmlEncode($s)
}
function Export-HtmlReport {
    [CmdletBinding()]
    param(
        [object[]]$All,
        [Parameter(Mandatory)]
        [string]$Path
    )
    $nHigh = @($All | Where-Object { $_.Level -eq 'High' }).Count
    $nMed = @($All | Where-Object { $_.Level -eq 'Medium' }).Count
    $nLow = @($All | Where-Object { $_.Level -eq 'Low' }).Count
    $cats = (@($All | Group-Object Category | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Count })) -join ' | '
    $rows = @($All | Sort-Object @{ Expression = 'Score'; Descending = $true }, Category, Name)
    $L = [System.Collections.Generic.List[string]]::new()
    $L.Add('<!DOCTYPE html><html><head><meta charset="utf-8">')
    $L.Add('<meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">')
    $L.Add('<title>r4dl3 | Persistence Hunter</title><style>')
    $L.Add('body{font:13px "Segoe UI",Arial,sans-serif;margin:16px;color:#222}table{border-collapse:collapse;width:100%}')
    $L.Add('th,td{border:1px solid #ccc;padding:3px 6px;text-align:left;vertical-align:top;word-break:break-word}')
    $L.Add('th{background:#eee}small{color:#666}tr.high td:first-child{color:#c00;font-weight:bold}tr.medium td:first-child{color:#b60;font-weight:bold}')
    $L.Add('</style></head><body><h2>r4dl3 | Persistence Hunter</h2>')
    $L.Add(('<p>Host: <b>{0}</b> | User: <b>{1}</b> | Admin: <b>{2}</b> | Date: {3}</p>' -f
            (Format-Cell $env:COMPUTERNAME),
            (Format-Cell ($env:USERDOMAIN + '\' + $env:USERNAME)),
            $script:IsAdmin,
            (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
    $L.Add(('<p>Total: {0} | High: <b>{1}</b> | Medium: <b>{2}</b> | Low: {3}</p>' -f $All.Count, $nHigh, $nMed, $nLow))
    $L.Add(('<p>By category: {0}</p>' -f (Format-Cell $cats)))
    if ($script:Skipped.Count -gt 0 -or $script:Errors.Count -gt 0) {
        $L.Add('<p><b>Skipped / errors (results are incomplete for these):</b></p><ul>')
        foreach ($s in $script:Skipped) {
            $L.Add('<li>Skipped: ' + (Format-Cell $s) + '</li>')
        }
        foreach ($e in $script:Errors) {
            $L.Add('<li>Error: ' + (Format-Cell $e) + '</li>')
        }
        $L.Add('</ul>')
    }
    $L.Add('<table><tr><th>Level</th><th>Score</th><th>Category</th><th>Name / Location</th><th>Command</th><th>File / SHA256</th><th>Signature</th><th>Reasons</th></tr>')
    foreach ($r in $rows) {
        $file = if ($r.Target) { $r.Target } else { $r.ImagePath }
        $sig = [string]$r.Signature
        if ($r.Publisher) {
            $sig = ($sig + ' / ' + $r.Publisher).Trim(' /')
        }
        $fileCell = Format-Cell $file 200
        if ($r.Sha256) {
            $fileCell += '<br><small>SHA256: ' + (Format-Cell $r.Sha256) + '</small>'
        }
        $L.Add(('<tr class="{0}"><td>{1}</td><td>{2}</td><td>{3}</td><td><b>{4}</b><br><small>{5}</small></td><td>{6}</td><td>{7}</td><td>{8}</td><td>{9}</td></tr>' -f
                $r.Level.ToLower(),
                $r.Level,
                $r.Score,
                (Format-Cell $r.Category),
                (Format-Cell $r.Name 120),
                (Format-Cell $r.Location 200),
                (Format-Cell $r.Command 250),
                $fileCell,
                (Format-Cell $sig 100),
                (Format-Cell $r.Reasons)))
    }
    $L.Add('</table></body></html>')
    Write-Utf8File -Path $Path -Text ($L -join "`r`n")
}
function Export-JsonReport {
    [CmdletBinding()]
    param(
        [object[]]$All,
        [Parameter(Mandatory)]
        [string]$Path
    )
    $sel = @($All | Sort-Object Score -Descending |
            Select-Object Level, Score, Category, Name, Location, Command, ImagePath, Target,
            Signature, Publisher, Sha256, Reasons)
    $doc = [ordered]@{
        Host     = $env:COMPUTERNAME
        User     = ($env:USERDOMAIN + '\' + $env:USERNAME)
        Admin    = $script:IsAdmin
        Date     = (Get-Date).ToString('o')
        Total    = $All.Count
        Skipped  = @($script:Skipped)
        Errors   = @($script:Errors)
        Findings = $sel
    }
    Write-Utf8File -Path $Path -Text ($doc | ConvertTo-Json -Depth 5)
}
function Protect-CsvCell {
    [CmdletBinding()]
    param($Text)
    $s = [string]$Text
    if ($s -match '^[=+\-@\t\r]') {
        return "'" + $s
    }
    return $s
}
function Export-CsvReport {
    [CmdletBinding()]
    param(
        [object[]]$All,
        [Parameter(Mandatory)]
        [string]$Path
    )
    $lines = @($All | Sort-Object Score -Descending |
            ForEach-Object {
                [pscustomobject]@{
                    Level     = $_.Level
                    Score     = $_.Score
                    Category  = $_.Category
                    Name      = (Protect-CsvCell $_.Name)
                    Location  = (Protect-CsvCell $_.Location)
                    Command   = (Protect-CsvCell $_.Command)
                    ImagePath = (Protect-CsvCell $_.ImagePath)
                    Target    = (Protect-CsvCell $_.Target)
                    Signature = $_.Signature
                    Publisher = (Protect-CsvCell $_.Publisher)
                    Sha256    = $_.Sha256
                    Reasons   = (Protect-CsvCell $_.Reasons)
                }
            } | ConvertTo-Csv -NoTypeInformation)
    Write-Utf8File -Path $Path -Text ($lines -join "`r`n")
}
function Invoke-Collector {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Label,
        [Parameter(Mandatory)]
        [scriptblock]$Block,
        [switch]$NeedsAdmin
    )
    if ($NeedsAdmin -and -not $script:IsAdmin) {
        $script:Skipped.Add($Label + ' (admin required)')
        Write-Log -Message "$Label skipped (admin required)" -Level WARN
        Write-Host ('[-] {0}: skipped (admin required)' -f $Label) -ForegroundColor Yellow
        return
    }
    try {
        $items = @(& $Block)
        if ($items.Count -gt 0) {
            $script:Findings.AddRange([object[]]$items)
        }
        Write-Log -Message "$Label : $($items.Count) entries"
        Write-Host ('[+] {0}: {1} entries' -f $Label, $items.Count)
    }
    catch {
        Register-ScanError ('{0}: {1}' -f $Label, $_.Exception.Message)
        Write-Warning ('{0} failed: {1}' -f $Label, (Remove-ControlChar $_.Exception.Message 300))
    }
}
Write-Host ''
Write-Host '  ======================================' -ForegroundColor DarkGray
Write-Host '   r4dl3  |  Persistence Hunter' -ForegroundColor Cyan
Write-Host '  ======================================' -ForegroundColor DarkGray
Write-Host ''
$script:IsAdmin = Test-IsAdministrator
$outRoot = $OutputDirectory
if (-not $outRoot) {
    try {
        $outRoot = [Environment]::GetFolderPath('Desktop')
    }
    catch {
        $outRoot = ''
    }
    if (-not $outRoot) {
        $outRoot = (Get-Location).Path
    }
}
$outRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($outRoot)
$baseName = 'r4dl3_PersistenceHunter_{0}_{1}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss')
$outDir = Join-Path $outRoot $baseName
try {
    [void](New-Item -ItemType Directory -Path $outDir -Force)
}
catch {
    Write-Warning "Cannot create '$outDir' ($($_.Exception.Message)); falling back to $env:TEMP"
    $outDir = Join-Path $env:TEMP $baseName
    try {
        [void](New-Item -ItemType Directory -Path $outDir -Force)
    }
    catch {
        Write-Warning "Cannot create any output folder: $($_.Exception.Message)"
        return
    }
}
$logTarget = if ($LogPath) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogPath)
}
else {
    Join-Path $outDir ($baseName + '.log')
}
try {
    if (-not (Test-Path -LiteralPath $logTarget)) {
        Write-Utf8File -Path $logTarget -Text ('# r4dl3 Persistence Hunter log' + "`r`n")
    }
    $script:LogFile = $logTarget
}
catch {
    Write-Warning "Log file disabled: $($_.Exception.Message)"
    $script:LogFile = $null
}
Write-Log -Message ('Scan started | PS {0} | Admin={1} | User={2}\{3}' -f
    $PSVersionTable.PSVersion, $script:IsAdmin, $env:USERDOMAIN, $env:USERNAME)
if ($script:IsAdmin) {
    Write-Host '[+] Running elevated, full scan.' -ForegroundColor Green
}
else {
    Write-Warning 'Not elevated. Admin-only sources are skipped; other results may be incomplete.'
}
try {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Write-Warning ('Language mode is {0}: coverage will be reduced.' -f $ExecutionContext.SessionState.LanguageMode)
        $script:Skipped.Add('Constrained/restricted language mode detected: some collectors may fail')
    }
    $collectors = @(
        @{ Label = 'Run / RunOnce / RunServices keys'; Block = { Get-RunKeyPersistence }; Admin = $false },
        @{ Label = 'Winlogon (Userinit/Shell)'; Block = { Get-WinlogonPersistence }; Admin = $false },
        @{ Label = 'IFEO / SilentProcessExit'; Block = { Get-IfeoPersistence }; Admin = $false },
        @{ Label = 'AppInit_DLLs / legacy Load-Run'; Block = { Get-AppInitPersistence }; Admin = $false },
        @{ Label = 'COM hijacking (user CLSID)'; Block = { Get-ComHijackPersistence }; Admin = $false },
        @{ Label = 'Scheduled Tasks'; Block = { Get-TaskPersistence }; Admin = $false },
        @{ Label = 'Services'; Block = { Get-ServicePersistence }; Admin = $false },
        @{ Label = 'Startup folders'; Block = { Get-StartupFolderPersistence }; Admin = $false },
        @{ Label = 'WMI Event Subscriptions'; Block = { Get-WmiPersistence }; Admin = $true },
        @{ Label = 'BITS jobs'; Block = { Get-BitsPersistence }; Admin = $false },
        @{ Label = 'Accessibility binaries'; Block = { Get-AccessibilityPersistence }; Admin = $false },
        @{ Label = 'PowerShell profiles'; Block = { Get-ProfilePersistence }; Admin = $false }
    )
    foreach ($c in $collectors) {
        Invoke-Collector -Label $c.Label -Block $c.Block -NeedsAdmin:$c.Admin
    }
    if (-not $script:IsAdmin) {
        $script:Skipped.Add("Other users' hives/profiles and protected task/file locations may be incomplete without elevation")
    }
    $script:Skipped.Add('Unloaded user profile hives (logged-off users) are not scanned')
    $total = $script:Findings.Count
    for ($i = 0; $i -lt $total; $i++) {
        if ($i % 20 -eq 0) {
            Write-Progress -Activity 'r4dl3 | Analyzing entries' `
                -Status ('{0} / {1}' -f $i, $total) -PercentComplete (($i / $total) * 100)
        }
        try {
            Add-Analysis $script:Findings[$i]
        }
        catch {
            Register-ScanError ('Analysis of "{0}": {1}' -f $script:Findings[$i].Name, $_.Exception.Message)
        }
    }
    Write-Progress -Activity 'r4dl3 | Analyzing entries' -Completed
    $all = $script:Findings.ToArray()
    try {
        Add-FileHash -All $all
    }
    catch {
        Register-ScanError ('Hashing failed: {0}' -f $_.Exception.Message)
    }
    $htmlPath = $null
    foreach ($fmt in $Format) {
        $file = Join-Path $outDir ('{0}.{1}' -f $baseName, $fmt.ToLower())
        try {
            switch ($fmt) {
                'Html' {
                    Export-HtmlReport -All $all -Path $file
                    $htmlPath = $file
                }
                'Json' { Export-JsonReport -All $all -Path $file }
                'Csv' { Export-CsvReport -All $all -Path $file }
            }
            Write-Log -Message "$fmt report written: $file"
            Write-Host ('[+] {0} report: {1}' -f $fmt, $file) -ForegroundColor Green
        }
        catch {
            Register-ScanError ('{0} report failed: {1}' -f $fmt, $_.Exception.Message)
        }
    }
    $vt = $null
    try {
        $vt = Export-VirusTotalPackage -All $all -Folder $outDir -BaseName $baseName
    }
    catch {
        Register-ScanError ('VirusTotal package failed: {0}' -f $_.Exception.Message)
    }
    $high = @($all | Where-Object { $_.Level -eq 'High' } | Sort-Object Score -Descending)
    $med = @($all | Where-Object { $_.Level -eq 'Medium' })
    Write-Host ''
    Write-Host ('[=] Total {0} | High {1} | Medium {2} | Low {3} | Errors {4} | Skipped {5}' -f
        $total, $high.Count, $med.Count, ($total - $high.Count - $med.Count),
        $script:Errors.Count, $script:Skipped.Count)
    foreach ($h in $high) {
        Write-Host ('    [HIGH {0}] {1} | {2} | {3}' -f $h.Score, $h.Category, $h.Name, $h.Reasons) -ForegroundColor Red
    }
    $hashed = @($all |
            Where-Object { $_.Level -ne 'Low' -and $_.Sha256 } |
            Sort-Object Score -Descending |
            Select-Object -First 30)
    if ($hashed.Count -gt 0) {
        Write-Host ''
        Write-Host '[#] SHA256 of suspicious files (paste into virustotal.com Search):' -ForegroundColor Cyan
        foreach ($m in $hashed) {
            Write-Host ('    {0}  {1} | {2}' -f $m.Sha256, $m.Level, $m.Name)
        }
    }
    Write-Log -Message ('Summary: Total {0} High {1} Medium {2}' -f $total, $high.Count, $med.Count)
    Write-Host ''
    Write-Host ('[i] Result folder: {0}' -f $outDir)
    if ($script:LogFile) {
        Write-Host ('[i] Log: {0}' -f $script:LogFile)
    }
    Write-Host ''
    Write-Host '==================== NE ETMEK LAZIMDIR ====================' -ForegroundColor Yellow
    if ($vt -and $vt.ZipPath) {
        Write-Host (' Supheli fayllar bu ZIP-e yigildi ({0} fayl):' -f $vt.Count)
        Write-Host ('   {0}' -f $vt.ZipPath) -ForegroundColor Cyan
        Write-Host ' 1) Acilan qovluqda bu ZIP fayli secilmis olacaq.'
        Write-Host ' 2) Acilan virustotal.com sehifesinde "Choose file" basin ve YALNIZ bu ZIP-i secin.'
        Write-Host ' 3) Neticede "Detections" saya baxin: 0 = temiz gorunur.'
        Write-Host ' NE YUKLEMEYIN: HTML hesabat, log ve hashes fayli (komputer/istifadeci adi var).'
        Write-Host ' Antivirus ZIP-i silerse: yuxaridaki SHA256 deyerini virustotal.com Search xanasina yapisdirin.'
    }
    else {
        Write-Host ' Virustotal-a gonderilecek supheli fayl tapilmadi (ve ya fayllar cox boyukdur).'
        if ($hashed.Count -gt 0) {
            Write-Host ' Yuxaridaki SHA256 deyerlerini virustotal.com Search xanasinda yoxlaya bilersiniz.'
        }
    }
    Write-Host '===========================================================' -ForegroundColor Yellow
    if ($htmlPath -and (Test-Path -LiteralPath $htmlPath)) {
        try {
            Start-Process $htmlPath
        }
        catch {
            Register-ScanError ('Cannot open report: {0}' -f $_.Exception.Message)
        }
    }
    try {
        if ($vt -and $vt.ZipPath) {
            Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,"{0}"' -f $vt.ZipPath)
            Start-Process 'https://www.virustotal.com/gui/home/upload'
        }
        else {
            Start-Process -FilePath 'explorer.exe' -ArgumentList ('"{0}"' -f $outDir)
        }
    }
    catch {
        Register-ScanError ('Cannot open folder/browser: {0}' -f $_.Exception.Message)
    }
    if ($PassThru) {
        $all
    }
}
catch {
    Write-Log -Message ('FATAL: {0}' -f $_.Exception.Message) -Level ERROR
    Write-Error $_
}
finally {
    Write-Progress -Activity 'r4dl3 | Analyzing entries' -Completed
    Write-Log -Message 'Scan finished'
}
