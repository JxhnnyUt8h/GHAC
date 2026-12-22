<#
.SYNOPSIS
    Collects Windows diagnostic evidence into a ZIP archive.

.DESCRIPTION
    Give Her Another Chance collects selected Windows events, current system
    state, summaries, and optional diagnostic modules. It does not collect
    secrets by design. Extended runs CHKDSK in read-only mode and repairs nothing.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\GHAC-Windows-Diagnostic-Collector-v2.10.5.ps1"

    Runs the collector once without changing the system-wide execution policy.

.EXAMPLE
    Unblock-File ".\GHAC-Windows-Diagnostic-Collector-v2.10.5.ps1"
    & ".\GHAC-Windows-Diagnostic-Collector-v2.10.5.ps1"

    Removes the downloaded-file mark and starts the collector normally.
#>

[CmdletBinding()]
param(
    [ValidateSet(1, 3, 7, 14, 30, 60, 90)]
    [int]$Days = 30,

    [ValidateSet('Standard', 'Extended')]
    [string]$Profile = 'Standard',

    [string[]]$Modules = @(),

    [string]$OutputDirectory = '',

    [switch]$KeepWorkingDirectory,

    [switch]$NonInteractive,

    [switch]$AllowUnsupported,

    [switch]$Quiet,

    [switch]$NoColor
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$textEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'utf8' }

# Keep CSV, JSON and text output consistent across Desktop and Core.
$csvOptions = @{ NoTypeInformation = $true; Encoding = $textEncoding }
$textOptions = @{ Encoding = $textEncoding }

$collectorVersion = '2.10.5'
$collectorScriptName = if ($PSCommandPath) { [IO.Path]::GetFileName($PSCommandPath) } else { "GHAC-Windows-Diagnostic-Collector-v$collectorVersion.ps1" }
$supportedDays = @(1, 3, 7, 14, 30, 60, 90)
$knownModules = @('SQLServer', 'RDPWinRM', 'BitLockerRestore', 'CryptoPro', 'EnterpriseSecurity', 'Domain', 'DisplayWindows')

# powershell.exe -File passes comma-separated values as a single string.
$Modules = @(foreach ($argument in $Modules) {
    foreach ($token in ($argument -split ',')) {
        $name = $token.Trim()
        if ($name -eq 'ProcessInventory') { continue }
        if ($name -notin $knownModules) { throw "Unknown GHAC module '$name'." }
        $name
    }
})

# --- Console and compatibility ---

function Write-Ui {
    param(
        [string]$Text = '',
        [ConsoleColor]$Color = [ConsoleColor]::Gray,
        [switch]$NoNewline
    )
    if ($NoColor) { Write-Host $Text -NoNewline:$NoNewline }
    else { Write-Host $Text -ForegroundColor $Color -NoNewline:$NoNewline }
}

# A mouse click in a classic console with QuickEdit starts a selection and blocks the
# next write, so the collection stops until Esc. Return whether QuickEdit was on.
function Set-GhacQuickEdit {
    param([Parameter(Mandatory)][bool]$Enabled)
    try {
        if (-not ('GHACConsoleNative' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class GHACConsoleNative
{
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetStdHandle(int id);

    [DllImport("kernel32.dll")]
    public static extern bool GetConsoleMode(IntPtr handle, out int mode);

    [DllImport("kernel32.dll")]
    public static extern bool SetConsoleMode(IntPtr handle, int mode);
}
'@
        }
        $console = [GHACConsoleNative]::GetStdHandle(-10)
        $mode = 0
        if (-not [GHACConsoleNative]::GetConsoleMode($console, [ref]$mode)) { return $false }
        $wasEnabled = ($mode -band 0x40) -ne 0
        if ($wasEnabled -ne $Enabled) {
            $newMode = if ($Enabled) { $mode -bor 0xC0 } else { ($mode -band -bnot 0x40) -bor 0x80 }
            $null = [GHACConsoleNative]::SetConsoleMode($console, $newMode)
        }
        return $wasEnabled
    } catch { return $false }
}

function Write-Banner {
    if ($Quiet) { return }
    Write-Ui
    Write-Ui '+----------------------------------------------------+' DarkGray
    Write-Ui '|' DarkGray -NoNewline
    Write-Ui '              GIVE HER ANOTHER CHANCE               ' Cyan -NoNewline
    Write-Ui '|' DarkGray
    Write-Ui '|' DarkGray -NoNewline
    Write-Ui '     Windows Diagnostic Collection Script v2.10.5   ' White -NoNewline
    Write-Ui '|' DarkGray
    Write-Ui '|                                                    |' DarkGray
    Write-Ui '|                    Deus & Umbra                    |' DarkGray
    Write-Ui '+----------------------------------------------------+' DarkGray
    Write-Ui
}

function Write-UiField {
    param(
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][string]$Value,
        [ConsoleColor]$ValueColor = [ConsoleColor]::White,
        [int]$LabelWidth = 19
    )
    Write-Ui ($Label.PadRight($LabelWidth) + ' : ') DarkGray -NoNewline
    Write-Ui $Value $ValueColor
}

function Write-MenuOption {
    param(
        [Parameter(Mandatory)][string]$Number,
        [Parameter(Mandatory)][string]$Text,
        [int]$Width = 0,
        [switch]$NoNewline
    )
    $prefix = "  [$Number] "
    Write-Ui $prefix DarkGray -NoNewline
    Write-Ui $Text White -NoNewline
    $used = $prefix.Length + $Text.Length
    if ($Width -gt $used) { Write-Ui (' ' * ($Width - $used)) DarkGray -NoNewline }
    if (-not $NoNewline) { Write-Ui }
}

function Read-UiInput {
    param([Parameter(Mandatory)][string]$Prompt)
    Write-Ui ($Prompt + ': ') White -NoNewline
    return Read-Host
}

function Get-PropertyValue {
    param(
        [Parameter(Mandatory)][AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}

function Format-Duration {
    param([Parameter(Mandatory)][timespan]$Duration)
    $wholeSeconds = [math]::Floor($Duration.TotalSeconds)
    $rounded = [timespan]::FromSeconds($wholeSeconds)
    if ($rounded.TotalDays -ge 1) { return $rounded.ToString('d\.hh\:mm\:ss') }
    return $rounded.ToString('hh\:mm\:ss')
}

function Read-MenuChoice {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [Parameter(Mandatory)][string[]]$Allowed,
        [Parameter(Mandatory)][string]$Default
    )
    while ($true) {
        Write-Ui ($Prompt + ' ') White -NoNewline
        Write-Ui "[$Default]" White -NoNewline
        Write-Ui ': ' White -NoNewline
        $answer = Read-Host
        if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
        if ($answer -in $Allowed) { return $answer }
        Write-Ui "Invalid selection. Allowed values: $($Allowed -join ', ')" Yellow
    }
}

function Get-GhacLifecycle {
    param([int]$Build, [bool]$Client, [string]$Edition, [datetime]$Today = (Get-Date), [hashtable]$Details)
    if ($null -ne $Details) { $Details.End = $null }
    if ($Today.Date -gt [datetime]'2027-06-30') { return 'RECHECK REQUIRED (MATRIX EXPIRED 2027-06-30)' }
    $unknown = 'RECHECK REQUIRED (BUILD OR EDITION)'
    if (-not $Client) {
        if ($Edition -notmatch '^Server(Standard|Datacenter|Solution)') { return $unknown }
        $end = @{14393 = '2027-01-12'; 17763 = '2029-01-09'; 20348 = '2031-10-14'; 26100 = '2034-11-14' }[$Build]
    } elseif ($Build -eq 19045) { return 'OUT OF STANDARD SUPPORT (ESU MAY APPLY)' }
    elseif ($Build -eq 19044 -and $Edition -match '^(IoT)?EnterpriseS(N)?$') {
        $end = if ($Edition -like 'IoT*') { '2032-01-13' } else { '2027-01-12' }
    } elseif ($Build -eq 26100 -and $Edition -match '^(IoT)?EnterpriseS(N)?$') {
        $end = if ($Edition -like 'IoT*') { '2034-10-10' } else { '2029-10-09' }
    } elseif ($Edition -match '^(Enterprise|Education|IoTEnterprise)(N)?$') {
        $end = @{26100 = '2027-10-12'; 26200 = '2028-10-10'; 26300 = '2029-10-09'; 28000 = '2029-03-13' }[$Build]
    } elseif ($Edition -match '^(Core|CoreCountrySpecific|CoreSingleLanguage|Professional|ProfessionalEducation|ProfessionalWorkstation)(N)?$') {
        $end = @{26100 = '2026-10-13'; 26200 = '2027-10-12'; 26300 = '2028-10-10'; 28000 = '2028-03-14' }[$Build]
    } else { return $unknown }
    if ($Client -and $Build -in 22000, 22621, 22631) { return 'OUT OF SUPPORT' }
    if (-not $end) { return $unknown }
    if ($null -ne $Details) { $Details.End = $end }
    if ($Today.Date -le [datetime]$end) { return 'SUPPORTED' }
    return 'OUT OF SUPPORT'
}

function Get-GhacWindowsDisplay {
    param([int]$Build)
    $display = [pscustomobject]@{ Version = $null; Build = [string]$Build }
    try {
        $key = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        $version = Get-PropertyValue $key 'DisplayVersion'
        $revision = Get-PropertyValue $key 'UBR'
        if ($version -match '^[0-9]{2}(H[12]|[0-9]{2})$') { $display.Version = [string]$version }
        if ("$revision" -match '^[0-9]+$') { $display.Build = "$Build.$revision" }
    } catch {
        # Optional display data must never block collection.
    }
    return $display
}

function Get-CompatibilityInfo {
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop }
    catch {
        $versionKey = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        $os = [pscustomobject]@{
            BuildNumber = $versionKey.CurrentBuildNumber
            ProductType = if ($versionKey.InstallationType -eq 'Client') { 1 } else { 3 }
            Caption = $versionKey.ProductName
        }
        Write-Warning 'CIM unavailable. Using registry values for compatibility.'
    }
    $build = [int]$os.BuildNumber
    $isClient = [int]$os.ProductType -eq 1
    $osSupported = if ($isClient) { $build -ge 19045 } else { $build -ge 14393 }
    $psSupported = $PSVersionTable.PSVersion -ge [version]'5.1'
    $archSupported = [Environment]::Is64BitProcess
    $overall = if ($osSupported -and $psSupported -and $archSupported) { 'SUPPORTED' } else { 'NOT SUPPORTED' }
    $editionId = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID -ErrorAction SilentlyContinue
    $details = @{}
    $microsoftLifecycle = Get-GhacLifecycle $build $isClient $editionId -Details $details

    [pscustomobject]@{
        OS = $os
        Build = $build
        OSSupported = $osSupported
        PowerShellSupported = $psSupported
        ArchitectureSupported = $archSupported
        Overall = $overall
        MicrosoftLifecycle = $microsoftLifecycle
        SupportEnd = $details.End
    }
}

# --- Logging, step outcomes and exports ---

# Mask values, not whole records, so error text and codes around them survive.
# An unquoted value has no reliable end, so mask up to the next line or ' | '.
$secretMask = '[Sensitive value omitted]'
# Cyrillic labels are escaped to keep this file ASCII: parol, token, sekret.
$secretLabel = '(?:password|passwd|passphrase|passcode|pwd|(?<!PublicKey)token|secret|(?:api|access|account|private|secret)[_-]?key|authorization|cookie|sharedaccesssignature|(?<![a-z])sig|\u043F\u0430\u0440\u043E\u043B\u044C|\u0442\u043E\u043A\u0435\u043D|\u0441\u0435\u043A\u0440\u0435\u0442)(?:[_-]?(?:value|text|string|hash|\d+))?'
$secretQuoted = '(?<open>["''])(?:\\.|(?!\k<open>)[^\\\r\n]|\k<open>\k<open>)*(?<close>\k<open>)'
$secretRest = '(?!\[Sensitive value)(?! \| )[^\s|](?:(?! \| )[^\r\n])*'
$secretRules = @(
    # PEM block, or everything after its header when the end is missing.
    ,@('-----BEGIN [^\r\n]*?PRIVATE KEY-----[\s\S]*?(?:-----END [^\r\n]*?PRIVATE KEY-----|\z)', $secretMask)
    ,@('(://[^/\s:@]*):[^/\s]+@', "`$1:$secretMask@")
    # name=value, name: value, "name":"value". The value may follow a line break.
    ,@("($secretLabel[`"']?\s*(?:=>|[:=])\s*(?:\|\s*)?)(?:$secretQuoted|$secretRest)", "`$1`${open}$secretMask`${close}")
    # --client-secret value, -Password value, /password value
    ,@("((?<!\S)(?:--?|/)[\w-]*$secretLabel\s+)(?:$secretQuoted|(?![-/])$secretRest)", "`$1`${open}$secretMask`${close}")
    # -p value, -pw value, /p:value. A following switch is not a value.
    ,@("((?<!\S)(?:--?|/)(?:p|pw|pass)(?:[:=]\s*|\s+))(?:$secretQuoted|(?![-/\[|])\S+)", "`$1`${open}$secretMask`${close}")
    # Prose: password 'value', password is value1. Error codes stay readable.
    ,@("(\b(?:password|passwd|pwd|passphrase)\s+(?:(?:is|was)\s+)?)(?:$secretQuoted|(?!0x)(?=\S*[a-z])(?=\S*\d)\S{4,})", "`$1`${open}$secretMask`${close}")
    ,@('(\bbearer\s+)(?!token\b|auth|scheme|realm|error)[^\s\[|]\S*', "`$1$secretMask")
    ,@('(\bbasic\s+)(?-i:(?=\S*(?:[a-z][A-Z]|\d|=))[A-Za-z0-9+/]{8,}={0,2})', "`$1$secretMask")
    # Tokens recognizable without a label: GitHub, AWS, Slack, JWT.
    ,@('(?-i:\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bxox[abprs]-[\w-]{10,}|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)', $secretMask)
)

function Protect-GhacText {
    param([string]$Text)
    foreach ($rule in $secretRules) { $Text = [regex]::Replace($Text, $rule[0], $rule[1], 'IgnoreCase, CultureInvariant') }
    return $Text
}

function Get-GhacImagePath {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return '' }
    if ($Command -match '^\s*"([^"]+)"') { return Protect-GhacText $Matches[1] }
    # An unquoted rooted path may contain spaces. Stop at the first executable
    # extension and never cross a switch, a quote or a second path.
    if ($Command -match '^\s*((?:\\\?\?\\|\\\\\?\\)?(?:[a-z]:\\|\\\\|%[^%\s]+%\\|\\SystemRoot\\)(?:(?!\s[-/]\S|\s\\)[^":<>|?*=\r\n])*?\.(?:exe|com|bat|cmd|sys|dll|scr|vbs|js|ps1|lnk))(?=[\s,]|$)') {
        return Protect-GhacText $Matches[1]
    }
    if ($Command -match '^\s*(\S+)') { return Protect-GhacText $Matches[1] }
}

function Write-CollectorLog {
    param([string]$Message)
    $Message = Protect-GhacText ($Message -replace '[\r\n]+', ' ')
    $line = '[{0}] {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    Add-Content -LiteralPath $collectorLog -Value $line @textOptions
    if ($Message -match '^(FAILED|ERROR)') { $collectorFailures.Add($Message) }
    elseif ($Message -match '^WARNING') { $collectorWarnings.Add($Message) }
    elseif ($Message -match '^SKIP') { $collectorSkips.Add($Message) }
    if (-not $Quiet) {
        $lineColor = if ($Message -match '^(FAILED|ERROR)') { 'Red' }
            elseif ($Message -match '^(SKIP|WARNING)') { 'Yellow' }
            elseif ($Message -match '^OK') { 'Green' }
            else { 'Gray' }
        Write-Ui $line $lineColor
    }
}

function Invoke-GhacEvidence {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Script
    )
    $stepStarted = Get-Date
    $warningBefore = $collectorWarnings.Count
    $failBefore = $collectorFailures.Count
    $skipBefore = $collectorSkips.Count
    Write-CollectorLog "START: $Name"
    try {
        & $Script
        $elapsed = Format-Duration ((Get-Date) - $stepStarted)
        if ($collectorFailures.Count -gt $failBefore) {
            Write-CollectorLog "END: $Name (partial failure, duration $elapsed)"
        } elseif ($collectorWarnings.Count -gt $warningBefore) {
            Write-CollectorLog "END: $Name (warning, duration $elapsed)"
        } elseif ($collectorSkips.Count -gt $skipBefore) {
            Write-CollectorLog "END: $Name (one or more sources skipped, duration $elapsed)"
        } else {
            Write-CollectorLog "OK: $Name (duration $elapsed)"
        }
    } catch {
        Write-CollectorLog "FAILED: $Name (after $(Format-Duration ((Get-Date) - $stepStarted))) :: $($_.Exception.Message)"
    }
}

# Excel runs a cell that starts with = + - or @. Prefix such text with an apostrophe.
# Excel with a semicolon list separator also starts a new cell after ; or a line
# break inside a quoted field, so check those positions too. Numbers stay as they are.
$csvFormula = '(?<=^|[;\t\r\n])(?=[ ]*[=+\-@])(?![ ]*[+-]?\d+(?:[.,]\d+)*[ \t]*(?:$|[;\r\n]))(?![ ]*-(?:$|[;\r\n]))'

function Protect-GhacCsv {
    param([Parameter(ValueFromPipeline)]$InputObject)
    process {
        $safe = $null
        if ($null -ne $InputObject) {
            foreach ($property in $InputObject.PSObject.Properties) {
                $value = $property.Value
                if ($value -isnot [string] -or $value -notmatch $csvFormula) { continue }
                # Copy only when needed. Callers may reuse the original row.
                if ($null -eq $safe) {
                    $safe = [ordered]@{}
                    foreach ($item in $InputObject.PSObject.Properties) { $safe[$item.Name] = $item.Value }
                }
                $safe[$property.Name] = $value -replace $csvFormula, "'"
            }
        }
        if ($null -ne $safe) { [pscustomobject]$safe } else { $InputObject }
    }
}

function Convert-EventRecord {
    param([Parameter(ValueFromPipeline)]$Event)
    process {
        # Some providers have no registered texts. Keep the level and the raw values.
        $level = $Event.LevelDisplayName
        if ([string]::IsNullOrWhiteSpace($level)) { $level = @{1 = 'Critical'; 2 = 'Error'; 3 = 'Warning'; 4 = 'Information' }[[int]$Event.Level] }
        $message = $Event.Message
        if ([string]::IsNullOrWhiteSpace($message)) {
            $values = @(foreach ($item in (Get-PropertyValue $Event 'Properties')) { if ($item.Value -isnot [array]) { "$($item.Value)" } }) -join ' | '
            $message = '[Message text unavailable] ' + $values.Substring(0, [Math]::Min(1000, $values.Length))
        }
        [pscustomobject]@{
            TimeCreated = if ($Event.TimeCreated) { $Event.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss.fff K') } else { $null }
            Level       = $level
            LevelValue  = $Event.Level
            LogName     = $Event.LogName
            Provider    = $Event.ProviderName
            EventId     = $Event.Id
            RecordId    = $Event.RecordId
            ProcessId   = $Event.ProcessId
            ThreadId    = $Event.ThreadId
            UserId      = if ($Event.UserId) { $Event.UserId.Value } else { $null }
            MachineName = $Event.MachineName
            Message     = Protect-GhacText (($message -replace "`0", '') -replace "\r?\n", ' | ')
        }
    }
}

function Export-EventChannel {
    param(
        [Parameter(Mandatory)][string]$LogName,
        [Parameter(Mandatory)][string]$FileName
    )

    $path = Join-Path $eventsDir $FileName
    try {
        $log = Get-WinEvent -ListLog $LogName -ErrorAction Stop
        if (-not $log.IsEnabled) {
            Write-CollectorLog "SKIP disabled channel: $LogName"
            return @()
        }

        $events = @(Get-WinEvent -FilterHashtable @{
            LogName   = $LogName
            StartTime = $startTime
            Level     = 1, 2, 3
        } -ErrorAction Stop)

        if ($events.Count -gt 0) {
            $events | Convert-EventRecord | Protect-GhacCsv | Export-Csv -LiteralPath $path @csvOptions
        }
        else {
            'No Critical/Error/Warning events in selected period.' | Set-Content -LiteralPath ($path -replace '\.csv$', '.txt') @textOptions
        }
        Write-CollectorLog "EVENTS: $LogName = $($events.Count)"
        return $events
    }
    catch {
        if ($_.FullyQualifiedErrorId -match '^NoMatchingEventsFound(,|$)' -or $_.Exception.Message -match 'No events were found') {
            Write-CollectorLog "EVENTS: $LogName = 0"
        }
        elseif ($_.FullyQualifiedErrorId -match '^NoMatchingLogsFound(,|$)' -or
                $_.Exception -is [System.Diagnostics.Eventing.Reader.EventLogNotFoundException] -or
                $_.Exception.Message -match 'There is not an event log|does not exist') {
            Write-CollectorLog "SKIP unavailable channel: $LogName"
        }
        # Get-WinEvent reports denied access as LogInfoUnavailable with the cause inside.
        elseif ($_.Exception.GetBaseException() -is [UnauthorizedAccessException] -or
                $_.CategoryInfo.Category -eq 'PermissionDenied' -or
                $_.Exception.Message -match 'unauthorized|elevated user rights|access is denied|attempted to perform an unauthorized operation') {
            Write-CollectorLog "SKIP requires elevation: $LogName"
        }
        else {
            Write-CollectorLog "FAILED channel: $LogName :: $($_.Exception.Message)"
        }
        return @()
    }
}

function Export-JsonFile {
    param(
        [Parameter(Mandatory)]$InputObject,
        [Parameter(Mandatory)][string]$Path,
        [int]$Depth = 5
    )
    $InputObject | ConvertTo-Json -Depth $Depth | Set-Content -LiteralPath $Path @textOptions
}

# Desktop treats redirected native stderr as PowerShell errors under Stop.
# Keep the relaxed preference local to a single native invocation.
function Invoke-GhacNativeOutput {
    param([scriptblock]$Command)
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    & $Command 2>&1
}

# Show elapsed time while a long native command runs, plus the percentage when it
# prints one. The command output, saved report and exit code pass through unchanged.
function Show-GhacProgress {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Command,
        [bool]$Visible = (-not $Quiet -and -not [Console]::IsOutputRedirected)
    )
    if (-not $Visible) { & $Command; return }
    $state = [hashtable]::Synchronized(@{ Name = $Name; Percent = ''; Done = $false })
    # The pipeline blocks between output lines, so a second runspace keeps the time moving.
    $ticker = [powershell]::Create()
    $null = $ticker.AddScript({
        param($State)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $width = 0
        try {
            while (-not $State.Done) {
                $line = '{0}: running {1:hh\:mm\:ss}{2}' -f $State.Name, $clock.Elapsed, $State.Percent
                $width = [Math]::Max($width, $line.Length)
                [Console]::Write("`r" + $line.PadRight($width))
                Start-Sleep -Milliseconds 500
            }
            [Console]::Write("`r" + (' ' * $width) + "`r")
        } catch { return }
    }).AddArgument($state)
    $pending = $ticker.BeginInvoke()
    try {
        & $Command $state | ForEach-Object {
            # DISM prints [==== 20.0% ====]. CHKDSK prints the stage and then the total: "Stage: 58%; Total: 61%;".
            if ("$_" -match '^\s*\[[=\s]*(\d{1,3}(?:[.,]\d+)?)\s*%|\d\s*%\s*;[^;%]*?(\d{1,3})\s*%\s*;') { $state.Percent = ", $(@($Matches[1], $Matches[2]) -ne $null)%" }
            $_
        }
    } finally {
        $state.Done = $true
        $null = $ticker.EndInvoke($pending)
        $ticker.Dispose()
    }
}

# Leave the percentage lines out of saved scan reports. The results have no percentages.
function Remove-GhacProgressLines {
    param([string]$Text)
    $kept = @($Text -split '\r*\n|\r' | Where-Object { $_ -notmatch '\d\s*%' }) -join "`r`n"
    return [regex]::Replace($kept, '(?:[ \t]*\r\n){3,}', "`r`n`r`n")
}

function Invoke-TextCommand {
    param(
        [Parameter(Mandatory)][string]$FileName,
        [Parameter(Mandatory)][scriptblock]$Command,
        [string]$Directory = $stateDir,
        [switch]$RequiresElevation,
        [switch]$ScanResult,
        [string]$HealthCheck
    )
    if ($RequiresElevation -and -not $isElevated) {
        Write-CollectorLog "SKIP requires elevation: $FileName"
        return
    }
    if ($HealthCheck) { $healthResults[$HealthCheck] = 'UNKNOWN' }
    $path = Join-Path $Directory $FileName
    try {
        # Each caller runs one native executable. Apply our own exit policy.
        $result = Invoke-GhacNativeOutput $Command | Out-String -Width 4096
        $nativeExit = $LASTEXITCODE
    } catch {
        $reason = $_.Exception.Message
        Write-CollectorLog "FAILED: $FileName :: $reason"
        "FAILED: $reason" | Set-Content -LiteralPath $path @textOptions
        return
    }
    if ($HealthCheck) { $result = Remove-GhacProgressLines $result }
    $result | Set-Content -LiteralPath $path @textOptions
    if ([string]::IsNullOrWhiteSpace($result)) {
        Write-CollectorLog "FAILED: $FileName empty output (exit $nativeExit)"
    } elseif ($nativeExit -eq 0) {
        Write-CollectorLog "EXIT: $FileName = 0"
    } elseif ($FileName -eq 'VSS_Shadow_Copies.txt' -and $nativeExit -eq 1 -and
        $result.Trim() -match '\A(?:vssadmin [^\r\n]+\s+\(C\) Copyright [^\r\n]+\s+)?No items found that satisfy the query\.\z') {
        Write-CollectorLog "EXIT: $FileName = 1 (no shadow copies)"
    } elseif ($ScanResult -and $nativeExit -in 1, 2, 3) {
        Write-CollectorLog "WARNING: $FileName exit $nativeExit. Review scan output for findings or an incomplete check."
    } else {
        Write-CollectorLog "FAILED: $FileName exit $nativeExit"
    }
    if ($HealthCheck) { Set-GhacHealthResult $HealthCheck (Get-GhacHealthResult $HealthCheck $result $nativeExit) }
}

# --- Health check results ---

$healthFiles = [ordered]@{
    'DISM CheckHealth' = 'state\DISM_CheckHealth.txt'
    'DISM ScanHealth' = 'state\DISM_ScanHealth.txt'
    'SFC' = 'state\SFC_VerifyOnly.txt'
    'CHKDSK' = 'state\CHKDSK_Scan.txt'
}

# DISM and SFC exit with 0 even when they find damage, so read their verdict.
# Only a recognized "no damage" text counts as healthy. Anything else is UNKNOWN.
function Get-GhacHealthResult {
    param([string]$Name, [string]$Text, [int]$ExitCode)
    if ($Name -eq 'CHKDSK') {
        # Exit codes do not depend on the Windows language.
        if ([string]::IsNullOrWhiteSpace($Text)) { return 'UNKNOWN' }
        if ($ExitCode -eq 0) { return 'No damage found' }
        if ($ExitCode -in 1, 2, 3) { return 'ERRORS REPORTED OR CHECK INCOMPLETE' }
        return 'UNKNOWN'
    }
    # SFC wraps its lines at the console width.
    $flat = $Text -replace '\s+', ' '
    if ($flat -match 'component store is repairable|component store (?:cannot be repaired|is not repairable)|found integrity violations|found corrupt files') { return 'DAMAGE FOUND' }
    if ($ExitCode -eq 0 -and $flat -match 'No component store corruption detected|did not find any integrity violations') { return 'No damage found' }
    return 'UNKNOWN'
}

function Set-GhacHealthResult {
    param([string]$Name, [string]$Result)
    $healthResults[$Name] = $Result
    if ($Result -eq 'DAMAGE FOUND') { Write-CollectorLog "WARNING: $Name found damage. Review $($healthFiles[$Name])." }
    else { Write-CollectorLog "RESULT: $Name = $Result" }
}

function Get-GhacHealthText {
    param([string]$Name)
    if (-not $healthResults.Contains($Name)) {
        if (-not $isElevated) { return 'Not run (requires administrator)' }
        if ($Profile -ne 'Extended' -and $Name -ne 'DISM CheckHealth') { return 'Not run (Extended only)' }
        return 'Not run'
    }
    $result = $healthResults[$Name]
    # CheckHealth does not scan. It repeats what an earlier check recorded.
    if ($result -eq 'No damage found' -and $Name -eq 'DISM CheckHealth') { return 'No damage recorded earlier' }
    if ($result -eq 'No damage found') { return $result }
    return "$result - see $($healthFiles[$Name])"
}

# --- Evidence helpers ---

# Read only named values. Preserve REG_MULTI_SZ boundaries and absent vs empty.
function Read-GhacValue {
    param([string]$Path, [string]$Name)
    $row = [ordered]@{Path = $Path; Name = $Name; Status = 'MissingKey'; Kind = $null; Raw = $null }
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Path, $false)
        if ($null -ne $key) {
            $row.Status = 'MissingValue'
            if ($key.GetValueNames() -contains $Name) {
                $row.Kind = $key.GetValueKind($Name).ToString()
                $row.Raw = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $row.Status = 'Present'
            }
        }
    } catch { $row.Status = 'Unreadable'; Write-CollectorLog "SKIP registry read: $Path\$Name" }
    finally { if ($null -ne $key) { $key.Close() } }
    [pscustomobject]$row
}

function Test-GhacSuiteList {
    param($Entry, [string]$Source, [string[]]$Effective)
    if ($Entry.Status -ne 'Present') { return }
    if ($Entry.Kind -notin 'String', 'MultiString') { 'UnexpectedType'; return }
    if ($Source -eq 'Local' -and $Entry.Kind -ne 'MultiString') { 'UnexpectedLocalType' }
    if ([string]::IsNullOrWhiteSpace((@($Entry.Raw) -join ''))) { 'EmptyValue'; return }
    $seen = @{}
    foreach ($part in $Entry.Raw) {
        if ($part -match ';' -or ($Entry.Kind -eq 'MultiString' -and $part -match ',')) { 'JoinedEntriesOrSeparator' }
        $items = @($part -split '[,;]')
        for ($i = 0; $i -lt $items.Count; $i++) {
            $name = $items[$i].Trim()
            if (-not $name) {
                if ($i -eq $items.Count - 1 -and $Entry.Kind -eq 'String' -and $part.EndsWith(',')) { continue }
                'EmptyEntry'; continue
            }
            if ($seen.ContainsKey($name)) { "Duplicate=$name" }
            $seen[$name] = $true
            if ($name -match '^.{4,}(?:TLS|SSL)_') { "JoinedNames=$name" }
            if ($name -match '_(?:S|SH|SHA1[0-9]|SHA2[0-9]?|SHA3[0-9]?|SHA5[0-9]?|GC|CB|CC|WI|WIT|WITH|AES|AES_1|AES_12|AES_2|AES_25|GCM|CBC)$') {
                "PossibleTruncation=$name"
            }
            if ($name -notmatch '^(TLS|SSL)_[A-Z0-9]+(_[A-Z0-9]+)+$' -or $name -match '_(WITH|SHA2|SHA25|SHA38|SHA51)$') { "CheckName=$name" }
            elseif ($Effective.Count -gt 0 -and $Effective -notcontains $name) {
                "NotInEffectiveList=$name"
                if ($name.Length -ge 8 -and @($Effective | Where-Object { $_.StartsWith($name, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) { "PossibleTruncation=$name" }
            }
            if ($name -match '_NULL_') { "NullSuiteListed=$name" }
        }
    }
}

function Convert-GhacJoinStatus {
    param([string[]]$Lines)
    $fields = [ordered]@{}
    foreach ($line in $Lines) {
        if ($line -match '^\s*(AzureAdJoined|EnterpriseJoined|DomainJoined|WorkplaceJoined|DeviceAuthStatus|AzureAdPrt|AzureAdPrtUpdateTime|AzureAdPrtExpiryTime|WamDefaultSet|WamDefaultAuthority|EnterprisePrt|NgcSet)\s*:\s*(.+?)\s*$') {
            $fields[$Matches[1]] = $Matches[2]
        }
    }
    $fields
}

function Convert-GhacSfcOutput {
    param([byte[]]$Bytes)
    if (-not $Bytes.Length) { return '' }
    $encoding = [Console]::OutputEncoding
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 255 -and $Bytes[1] -eq 254) {
        $encoding = [Text.Encoding]::Unicode
    }
    elseif ($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191) {
        $encoding = [Text.Encoding]::UTF8
    }
    elseif ([Array]::IndexOf($Bytes, [byte]0) -ge 0) {
        $encoding = [Text.Encoding]::Unicode
    }
    $text = $encoding.GetString($Bytes).TrimStart([char]0xFEFF)
    return $text.Replace([string][char]0, '')
}

# Some single-file extractions retain the cabinet name. Inspect only the extracted copy.
function Test-GhacCbsText {
    param([string]$Path)

    $buffer = New-Object byte[] 8192
    $stream = [IO.File]::OpenRead($Path)
    try {
        $count = $stream.Read($buffer, 0, $buffer.Length)
    } finally {
        $stream.Dispose()
    }
    if ($count -lt 4 -or [Text.Encoding]::ASCII.GetString($buffer, 0, 4) -eq 'MSCF') {
        return $false
    }
    $encoding = [Text.Encoding]::UTF8
    if ($buffer[0] -eq 255 -and $buffer[1] -eq 254) {
        $encoding = [Text.Encoding]::Unicode
    } elseif ($buffer[0] -eq 254 -and $buffer[1] -eq 255) {
        $encoding = [Text.Encoding]::BigEndianUnicode
    }
    $sample = $encoding.GetString($buffer, 0, $count).TrimStart([char]0xFEFF)
    if ($sample -match '[\x00-\x08\x0B\x0C\x0E-\x1F]') { return $false }
    return $sample -match '(?m)^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},[ \t]+(?:Info|Warning|Error|Verbose|Fatal)[ \t]+(?:CBS|CSI)[ \t]+'
}

function Get-GhacCbsLogs {
    param([string]$Directory)
    Get-ChildItem -LiteralPath $Directory -Recurse -File -Force -ErrorAction Stop |
        Where-Object {
            -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            ($_.Extension -eq '.log' -or $_.Name -match '^CBS(?:Persist[_-][0-9_-]+)?(?:\.txt)?$' -or
                ($_.Extension -eq '.cab' -and (Test-GhacCbsText -Path $_.FullName)))
        } | Sort-Object FullName
}

# Export only recognized diagnostic fields, never free-form log text.
function Export-GhacServicingLog {
    param([string]$InputPath, [string]$OutputPath)

    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $stream = [IO.File]::Open($InputPath, 'Open', 'Read', $share)
    $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
    try {
        $writer = [IO.StreamWriter]::new($OutputPath, $false, [Text.UTF8Encoding]::new($true))
        try {
            $count = 0
            $lineNumber = 0
            while ($null -ne ($line = $reader.ReadLine())) {
                $lineNumber++
                if ($line -notmatch '\[SR\]|CBS_E_|0x[89a-f][0-9a-f]{7}|corrupt|cannot repair|repair complete|repairing|failed|error|(?:target|source) (?:OS )?build|OS version|build lab|Package_for_') { continue }
                if ($line -match '\[SR\] (?:Verifying \d|Beginning Verify|Verify complete)') { continue }
                if ($line -match 'Signaling IdleScavenge and/or repair complete') { continue }
                if ($line -match 'pass(word|wd)?\s*[:=]|\bpwd\b|api[ _-]?key|product.?key|token|secret|credential|command.?line|unattend|authorization|cookie|://|[?&]sig=|private.?key') { continue }

                $stamp = [regex]::Match($line, '^\s*\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}').Value.Trim()
                $category = 'Servicing'
                if ($line -match 'Total Detected Corruption\s*:\s*(\d+)') { $category = 'TotalDetectedCorruption=' + $Matches[1] }
                elseif ($line -match 'cannot repair|repair failed') { $category = 'RepairFailed' }
                elseif ($line -match 'repairing') { $category = 'Repairing' }
                elseif ($line -match 'repair complete') { $category = 'RepairComplete' }
                elseif ($line -match 'corrupt') { $category = 'CorruptionReference' }
                elseif ($line -match 'failed|error') { $category = 'ErrorReference' }
                elseif ($line -match '\[SR\]') { $category = 'SFC' }
                elseif ($line -match '(?:target|source) (?:OS )?build|OS version|build lab') { $category = 'BuildReference' }

                $code = [regex]::Match($line, '(?i)\b0x[89a-f][0-9a-f]{7}\b').Value
                $kb = [regex]::Match($line, '(?i)(?<![a-z0-9])KB\d{6,8}(?!\d)').Value
                $version = [regex]::Match($line, '\b(?:10\.0\.)?\d{5}\.\d{1,6}\b').Value
                $writer.WriteLine(('{0} | {1} | {2} | {3} | {4} | {5}' -f $lineNumber, $stamp, $category, $code, $kb, $version))
                $count++
                if ($writer.BaseStream.Position -ge 8MB) {
                    $writer.WriteLine('[Output capped at 8 MiB]')
                    break
                }
            }
            if (-not $count) { $writer.WriteLine('[No matching lines]') }
        } finally { $writer.Dispose() }
    } finally { $reader.Dispose() }
}

# CBS.log is in English on every Windows. Take only the names of damaged system
# files and components that the DISM and SFC runs of this collection reported.
function Get-GhacDamagedFiles {
    param([string]$Path, [datetime]$Since)
    $from = $Since.ToString('yyyy-MM-dd HH:mm:ss')
    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $reader = [IO.StreamReader]::new([IO.File]::Open($Path, 'Open', 'Read', $share), [Text.Encoding]::UTF8, $true)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            if ($line -notmatch '\[SR\]|(?:CBS|CSI) .*Corrupt\s+\(') { continue }
            if ($line.Length -lt 19 -or [string]::CompareOrdinal($line.Substring(0, 19), $from) -lt 0) { continue }
            $text = $line -replace '\[(?:l|ml):[^\]]*\]' -replace '["'']'
            $row = [ordered]@{Check = 'SFC'; File = $null; Component = $null; Finding = $null }
            if ($text -match '\(\w+\)\s+((?:CBS|CSI) [A-Za-z ]*Corrupt)\s+\((\w+)\)\s+([^\s\\:]+)(?:\\([^:*?<>|]+))?\s*$') {
                $row.Check = 'DISM ScanHealth'
                $row.Component = $Matches[3]
                if ($Matches.ContainsKey(4)) { $row.File = $Matches[4].Trim() }
                $row.Finding = $Matches[1]
            } elseif ($text -match '\[SR\] Cannot (?:repair|verify) member file ([^:*?<>|]+?) of ([^,\s]+),') {
                $row.File = $Matches[1]
                $row.Component = $Matches[2]
                $row.Finding = 'Damaged, and so is its copy in the component store'
            } elseif ($text -match '\[SR\] Could not reproject corrupted file ([^*<>|;]+)') {
                $row.File = $Matches[1]
                $row.Finding = 'Damaged, and so is its copy in the component store'
            } elseif ($text -match '\[SR\] Repairing (?:corrupted )?file ([^*<>|;]+?) from store') {
                $row.File = $Matches[1]
                $row.Finding = 'Damaged, a good copy is in the component store'
            } else { continue }
            if ($row.File) { $row.File = ($row.File -replace '^\\\?\?\\' -replace '(?<=.)\\{2,}', '\').Trim() }
            [pscustomobject]$row
        }
    } finally { $reader.Dispose() }
}

function Export-GhacDamagedFiles {
    param([IO.FileInfo[]]$Logs)
    $seen = @{}
    foreach ($log in $Logs) {
        if ($log.Extension -ne '.log' -or $log.LastWriteTime -lt $started) { continue }
        foreach ($row in (Get-GhacDamagedFiles $log.FullName $started)) {
            $key = "$($row.Check)|$($row.Component)|$($row.File)"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $damagedFiles.Add($row)
        }
    }
    if (-not $damagedFiles.Count) { return }
    $damagedFiles | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Damaged_System_Files.csv') @csvOptions
    # This also settles a result that was not recognized in another language.
    foreach ($check in 'DISM ScanHealth', 'SFC') {
        if ($healthResults[$check] -eq 'UNKNOWN' -and @($damagedFiles | Where-Object { $_.Check -eq $check }).Count) { Set-GhacHealthResult $check 'DAMAGE FOUND' }
    }
}

# Share one successful query between the two adjacent service reports.
# Leave the cache empty on failure so the second step can retry.
function Get-GhacServiceSnapshot {
    if (-not $serviceCache.ContainsKey('Rows')) {
        $serviceCache.Rows = @(Get-CimInstance Win32_Service -ErrorAction Stop)
    }
    $serviceCache.Rows
}

# --- Event channels and views ---

function Export-GhacChannels {
    # Core event logs. Only Critical, Error and Warning are exported.
    $coreLogs = @(
        @{ Log = 'System';      File = 'System_Critical_Error_Warning.csv' },
        @{ Log = 'Application'; File = 'Application_Critical_Error_Warning.csv' },
        @{ Log = 'Setup';       File = 'Setup_Critical_Error_Warning.csv' }
    )

    # Useful operational channels. Missing or disabled channels are logged and skipped.
    $operationalLogs = @(
        @{ Log = 'Microsoft-Windows-CodeIntegrity/Operational';                 File = 'CodeIntegrity.csv' },
        @{ Log = 'Microsoft-Windows-CAPI2/Operational';                         File = 'CAPI2.csv' },
        @{ Log = 'Microsoft-Windows-Kernel-Boot/Operational';                   File = 'Kernel-Boot.csv' },
        @{ Log = 'Microsoft-Windows-Kernel-PnP/Configuration';                  File = 'Kernel-PnP_Configuration.csv' },
        @{ Log = 'Microsoft-Windows-DriverFrameworks-UserMode/Operational';      File = 'DriverFrameworks-UserMode.csv' },
        @{ Log = 'Microsoft-Windows-Diagnostics-Performance/Operational';        File = 'Diagnostics-Performance.csv' },
        @{ Log = 'Microsoft-Windows-WER-SystemErrorReporting/Operational';       File = 'WER-SystemErrorReporting.csv' },
        @{ Log = 'Microsoft-Windows-WindowsUpdateClient/Operational';            File = 'WindowsUpdateClient.csv' },
        @{ Log = 'Microsoft-Windows-TaskScheduler/Operational';                  File = 'TaskScheduler.csv' },
        @{ Log = 'Microsoft-Windows-WMI-Activity/Operational';                   File = 'WMI-Activity.csv' },
        @{ Log = 'Microsoft-Windows-DeviceSetupManager/Admin';                   File = 'DeviceSetupManager.csv' },
        @{ Log = 'Microsoft-Windows-UserPnp/DeviceInstall';                      File = 'UserPnp-DeviceInstall.csv' },
        @{ Log = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; File = 'RDP-LocalSessionManager.csv' },
        @{ Log = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; File = 'RDP-RemoteConnectionManager.csv' },
        @{ Log = 'Microsoft-Windows-Windows Defender/Operational';               File = 'Windows-Defender.csv' }
    )

    foreach ($item in ($coreLogs + $operationalLogs)) {
        $items = Export-EventChannel -LogName $item.Log -FileName $item.File
        foreach ($event in $items) { $allEvents.Add($event) }
    }
}

function Export-GhacEventViews {
    # Thematic views from System/Application without collecting the same logs again.
    $themes = @{
        'Startup_Shutdown_Power.csv' = 'Kernel-Boot|Kernel-General|Kernel-Power|Power-Troubleshooter|EventLog|User32'
        'Services_Start_Failures.csv' = 'Service Control Manager'
        'Devices_Drivers_PnP.csv' = 'Kernel-PnP|UserPnp|DriverFrameworks|DeviceSetupManager|Disk|Ntfs|stornvme|storahci|volmgr|partmgr|WHEA'
        'Crashes_Hangs_WER.csv' = 'Windows Error Reporting|Application Error|Application Hang|WER-SystemErrorReporting'
        'Crypto_LSA_CodeIntegrity.csv' = 'CAPI2|CodeIntegrity|LsaSrv|Security-SPP|Schannel|Crypt32|Crypto'
        'Network_DNS_Domain.csv' = 'DNS-Client|Dhcp|Tcpip|NlaSvc|NETLOGON|GroupPolicy|WLAN|e1dexpress|Netwtw'
        'Disk_Storage_FileSystem.csv' = 'Disk|Ntfs|ReFS|stornvme|storahci|StorPort|volmgr|partmgr|WHEA'
    }

    foreach ($entry in $themes.GetEnumerator()) {
        $selected = @($allEvents | Where-Object { $_.ProviderName -match $entry.Value })
        if ($selected.Count -gt 0) {
            $selected | Sort-Object TimeCreated | Convert-EventRecord |
                Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $eventsDir $entry.Key) @csvOptions
        }
    }

    $officeEvents = @($allEvents | Where-Object {
        $_.ProviderName -match 'Outlook|Microsoft Office|OfficeClickToRun|Office Software Protection' -or
            $_.Message -match 'OUTLOOK\.EXE|Microsoft Outlook|Microsoft Office|OfficeClickToRun'
    })
    if ($officeEvents.Count -gt 0) {
        $officeEvents | Sort-Object TimeCreated | Convert-EventRecord |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $eventsDir 'Office_Outlook.csv') @csvOptions
    }
}

# --- Extended event context ---

function Export-GhacInformationalEvents {
    $informationEvents = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $informationQueries = @(
        @{ LogName = 'System'; ProviderName = @('Microsoft-Windows-Kernel-General','Microsoft-Windows-Eventlog','User32','Microsoft-Windows-Power-Troubleshooter','Service Control Manager','Microsoft-Windows-Kernel-PnP') },
        @{ LogName = 'Application'; ProviderName = @('MsiInstaller','Windows Error Reporting') },
        @{ LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational' },
        @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational' }
    )
    foreach ($query in $informationQueries) {
        try {
            $filter = @{ LogName = $query.LogName; StartTime = $startTime; Level = 4 }
            if ($query.ContainsKey('ProviderName')) { $filter.ProviderName = $query.ProviderName }
            $queryEvents = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 5000 -ErrorAction Stop)
            if ($queryEvents.Count -eq 5000) {
                Write-CollectorLog "WARNING: informational query reached the 5000 event limit for $($query.LogName)"
            }
            foreach ($event in $queryEvents) {
                $informationEvents.Add($event)
                $allEvents.Add($event)
            }
            Write-CollectorLog "EVENTS informational: $($query.LogName) = $($queryEvents.Count)"
        }
        catch {
            if ($_.FullyQualifiedErrorId -match '^NoMatchingEventsFound(,|$)' -or $_.Exception.Message -match 'No events were found') {
                Write-CollectorLog "EVENTS informational: $($query.LogName) = 0"
            }
            else {
                Write-CollectorLog "SKIP informational query: $($query.LogName) :: $($_.Exception.Message)"
            }
        }
    }
    if ($informationEvents.Count -gt 0) {
        $informationEvents | Sort-Object TimeCreated | Convert-EventRecord |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $eventsDir 'Extended_Selected_Information.csv') @csvOptions
    }
}

# --- System and application state ---

# Windows PowerShell writes dates in JSON as /Date(...)/, so pass text instead.
function Format-GhacDate {
    param($Value)
    if ($null -ne $Value) { ([datetime]$Value).ToString('o') }
}

function Export-GhacComputer {
    $data = [pscustomobject]@{
        CollectedAt = (Get-Date).ToString('o')
        PeriodStart = $startTime.ToString('o')
        ComputerSystem = Get-CimInstance Win32_ComputerSystem | Select-Object Name, Manufacturer, Model, Domain, PartOfDomain, TotalPhysicalMemory, NumberOfLogicalProcessors, SystemType, HypervisorPresent
        OperatingSystem = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, @{n='InstallDate';e={Format-GhacDate $_.InstallDate}}, @{n='LastBootUpTime';e={Format-GhacDate $_.LastBootUpTime}}, @{n='LocalDateTime';e={Format-GhacDate $_.LocalDateTime}}, WindowsDirectory, SystemDrive, Locale, FreePhysicalMemory, TotalVisibleMemorySize
        BIOS = Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion, @{n='ReleaseDate';e={Format-GhacDate $_.ReleaseDate}}, SerialNumber
        BaseBoard = Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer, Product, Version, SerialNumber
        Processor = @(Get-CimInstance Win32_Processor | Select-Object Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, ProcessorId)
        VideoControllers = @(Get-CimInstance Win32_VideoController | Select-Object Name, AdapterCompatibility, DriverVersion, @{n='DriverDate';e={Format-GhacDate $_.DriverDate}}, CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate, VideoModeDescription, Status)
        Monitors = @(Get-CimInstance Win32_DesktopMonitor | Select-Object Name, MonitorType, ScreenWidth, ScreenHeight, Status, PNPDeviceID)
    }
    Export-JsonFile $data (Join-Path $stateDir 'Computer_OS_Hardware.json') 5
}

function Export-GhacOffice {
    $officeUninstallRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    Get-ItemProperty $officeUninstallRoots -ErrorAction SilentlyContinue |
        Where-Object {
            $displayName = Get-PropertyValue $_ 'DisplayName'
            $displayName -match 'Microsoft 365|Microsoft Office|Microsoft Outlook'
        } |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Office_Installed_Products.csv') @csvOptions

    $clickToRunPath = 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration'
    if (Test-Path -LiteralPath $clickToRunPath) {
        $clickToRun = Get-ItemProperty -LiteralPath $clickToRunPath -ErrorAction Stop
        [pscustomobject]@{
            VersionToReport = Get-PropertyValue $clickToRun 'VersionToReport'
            Platform = Get-PropertyValue $clickToRun 'Platform'
            ProductReleaseIds = Get-PropertyValue $clickToRun 'ProductReleaseIds'
            UpdateChannel = Get-PropertyValue $clickToRun 'UpdateChannel'
            CDNBaseUrl = Get-PropertyValue $clickToRun 'CDNBaseUrl'
            ClientCulture = Get-PropertyValue $clickToRun 'ClientCulture'
            UpdatesEnabled = Get-PropertyValue $clickToRun 'UpdatesEnabled'
        } | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Office_ClickToRun_Configuration.csv') @csvOptions
    }

    $addinRoots = @(
        @{ Scope = 'CurrentUser'; Path = 'HKCU:\SOFTWARE\Microsoft\Office\Outlook\Addins' },
        @{ Scope = 'LocalMachine64'; Path = 'HKLM:\SOFTWARE\Microsoft\Office\Outlook\Addins' },
        @{ Scope = 'LocalMachine32'; Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\Outlook\Addins' }
    )
    $addinRows = foreach ($root in $addinRoots) {
        if (Test-Path -LiteralPath $root.Path) {
            foreach ($key in Get-ChildItem -LiteralPath $root.Path -ErrorAction SilentlyContinue) {
                $addin = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
                if ($null -ne $addin) {
                    [pscustomobject]@{
                        Scope = $root.Scope
                        Addin = $key.PSChildName
                        FriendlyName = Get-PropertyValue $addin 'FriendlyName'
                        Description = Get-PropertyValue $addin 'Description'
                        LoadBehavior = Get-PropertyValue $addin 'LoadBehavior'
                        Manifest = Get-PropertyValue $addin 'Manifest'
                        RegistryPath = $key.Name
                    }
                }
            }
        }
    }
    $addinRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Outlook_Addins.csv') @csvOptions

    $outlookPaths = @(
        (Join-Path $env:ProgramFiles 'Microsoft Office\root\Office16\OUTLOOK.EXE'),
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Office\root\Office16\OUTLOOK.EXE'),
        (Join-Path $env:ProgramFiles 'Microsoft Office\Office16\OUTLOOK.EXE'),
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Office\Office16\OUTLOOK.EXE')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    $outlookExecutableRows = foreach ($outlookPath in $outlookPaths) {
        $file = Get-Item -LiteralPath $outlookPath
        $signature = Get-AuthenticodeSignature -LiteralPath $outlookPath
        [pscustomobject]@{
            Path = $file.FullName
            FileVersion = $file.VersionInfo.FileVersion
            ProductVersion = $file.VersionInfo.ProductVersion
            LastWriteTime = $file.LastWriteTime
            SignatureStatus = $signature.Status
            Signer = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { $null }
        }
    }
    $outlookExecutableRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Outlook_Executable.csv') @csvOptions

    $outlookProcesses = @(Get-Process OUTLOOK -ErrorAction SilentlyContinue)
    $outlookProcesses | Select-Object Id, ProcessName, StartTime, Responding, MainWindowHandle |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Outlook_Running_Process.csv') @csvOptions
    $moduleRows = foreach ($process in $outlookProcesses) {
        try {
            foreach ($module in $process.Modules) {
                [pscustomobject]@{
                    ProcessId = $process.Id
                    ModuleName = $module.ModuleName
                    FileName = $module.FileName
                    FileVersion = $module.FileVersionInfo.FileVersion
                    CompanyName = $module.FileVersionInfo.CompanyName
                }
            }
        }
        catch {
            Write-CollectorLog "SKIP Outlook module inventory for process $($process.Id): $($_.Exception.Message)"
        }
    }
    $moduleRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Outlook_Running_Process_Modules.csv') @csvOptions
}

function Export-GhacVolumes {
    $data = [ordered]@{}
    if (Get-Command Get-Disk -ErrorAction SilentlyContinue) {
        $data.Disks = @(Get-Disk | Select-Object Number, FriendlyName, SerialNumber, BusType, PartitionStyle, OperationalStatus, HealthStatus, Size, IsBoot, IsSystem, IsOffline, IsReadOnly, LargestFreeExtent)
    }
    if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
        $data.PhysicalDisks = @(Get-PhysicalDisk | Select-Object FriendlyName, SerialNumber, MediaType, BusType, HealthStatus, OperationalStatus, Size, FirmwareVersion, SpindleSpeed, Usage)
    }
    if (Get-Command Get-Volume -ErrorAction SilentlyContinue) {
        $data.Volumes = @(Get-Volume | Select-Object DriveLetter, FileSystemLabel, FileSystem, DriveType, HealthStatus, OperationalStatus, Size, SizeRemaining, Path)
    }
    $data.LogicalDisks = @(Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID, VolumeName, FileSystem, DriveType, Size, FreeSpace, ProviderName)
    Export-JsonFile $data (Join-Path $stateDir 'Disks_Volumes.json') 4
}

function Export-GhacSoftware {
    $softwareRoots = @(
        @{ Scope = 'LocalMachine'; RegistryView = '64-bit'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' },
        @{ Scope = 'LocalMachine'; RegistryView = '32-bit'; Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' },
        @{ Scope = 'CurrentUser'; RegistryView = '64-bit'; Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' },
        @{ Scope = 'CurrentUser'; RegistryView = '32-bit'; Path = 'HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' }
    )
    $softwareRows = foreach ($root in $softwareRoots) {
        if (-not (Test-Path -LiteralPath $root.Path)) { continue }
        foreach ($key in Get-ChildItem -LiteralPath $root.Path -ErrorAction SilentlyContinue) {
            $product = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $product) { continue }
            $displayName = Get-PropertyValue $product 'DisplayName'
            if ([string]::IsNullOrWhiteSpace([string]$displayName)) { continue }
            $reportedDate = [string](Get-PropertyValue $product 'InstallDate')
            $normalizedDate = $null
            if ($reportedDate -match '^\d{8}$') {
                try {
                    $normalizedDate = [datetime]::ParseExact(
                        $reportedDate,
                        'yyyyMMdd',
                        [Globalization.CultureInfo]::InvariantCulture
                    ).ToString('yyyy-MM-dd')
                }
                catch { $normalizedDate = $null }
            }
            [pscustomobject]@{
                DisplayName = $displayName
                DisplayVersion = Get-PropertyValue $product 'DisplayVersion'
                Publisher = Get-PropertyValue $product 'Publisher'
                ReportedInstallDate = $reportedDate
                NormalizedInstallDate = $normalizedDate
                Scope = $root.Scope
                RegistryView = $root.RegistryView
                WindowsInstaller = Get-PropertyValue $product 'WindowsInstaller'
                SystemComponent = Get-PropertyValue $product 'SystemComponent'
                EstimatedSizeKB = Get-PropertyValue $product 'EstimatedSize'
                RegistryKey = $key.PSChildName
            }
        }
    }
    $softwareRows | Sort-Object DisplayName, DisplayVersion, Scope, RegistryView |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Installed_Software.csv') @csvOptions
}

function Export-GhacStorage {
    if ((Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) -and
        (Get-Command Get-StorageReliabilityCounter -ErrorAction SilentlyContinue)) {
        $reliabilityRows = foreach ($disk in Get-PhysicalDisk) {
            try {
                $counter = Get-StorageReliabilityCounter -PhysicalDisk $disk -ErrorAction Stop
                $temperatureRaw = Get-PropertyValue $counter 'Temperature'
                $temperatureAvailable = ($null -ne $temperatureRaw -and [double]$temperatureRaw -gt 0 -and [double]$temperatureRaw -le 125)
                $temperatureC = if ($temperatureAvailable) { $temperatureRaw } else { $null }
                $temperatureMaxRaw = Get-PropertyValue $counter 'TemperatureMax'
                $temperatureMaxAvailable = ($null -ne $temperatureMaxRaw -and [double]$temperatureMaxRaw -gt 0 -and [double]$temperatureMaxRaw -le 125)
                $temperatureMaxC = if ($temperatureMaxAvailable) { $temperatureMaxRaw } else { $null }
                [pscustomobject]@{
                    FriendlyName = $disk.FriendlyName
                    SerialNumber = $disk.SerialNumber
                    MediaType = $disk.MediaType
                    BusType = $disk.BusType
                    HealthStatus = $disk.HealthStatus
                    ReliabilityAvailable = $true
                    TemperatureRaw = $temperatureRaw
                    TemperatureC = $temperatureC
                    TemperatureAvailable = $temperatureAvailable
                    TemperatureMaxRaw = $temperatureMaxRaw
                    TemperatureMaxC = $temperatureMaxC
                    TemperatureMaxAvailable = $temperatureMaxAvailable
                    Wear = Get-PropertyValue $counter 'Wear'
                    PowerOnHours = Get-PropertyValue $counter 'PowerOnHours'
                    ReadErrorsTotal = Get-PropertyValue $counter 'ReadErrorsTotal'
                    ReadErrorsUncorrected = Get-PropertyValue $counter 'ReadErrorsUncorrected'
                    WriteErrorsTotal = Get-PropertyValue $counter 'WriteErrorsTotal'
                    WriteErrorsUncorrected = Get-PropertyValue $counter 'WriteErrorsUncorrected'
                    ReadLatencyMax = Get-PropertyValue $counter 'ReadLatencyMax'
                    WriteLatencyMax = Get-PropertyValue $counter 'WriteLatencyMax'
                    FlushLatencyMax = Get-PropertyValue $counter 'FlushLatencyMax'
                    UnavailableReason = $null
                }
            }
            catch {
                Write-CollectorLog "SKIP storage reliability counters unavailable for $($disk.FriendlyName): $($_.Exception.Message)"
                [pscustomobject]@{
                    FriendlyName = $disk.FriendlyName
                    SerialNumber = $disk.SerialNumber
                    MediaType = $disk.MediaType
                    BusType = $disk.BusType
                    HealthStatus = $disk.HealthStatus
                    ReliabilityAvailable = $false
                    TemperatureRaw = $null
                    TemperatureC = $null
                    TemperatureAvailable = $false
                    TemperatureMaxRaw = $null
                    TemperatureMaxC = $null
                    TemperatureMaxAvailable = $false
                    Wear = $null
                    PowerOnHours = $null
                    ReadErrorsTotal = $null
                    ReadErrorsUncorrected = $null
                    WriteErrorsTotal = $null
                    WriteErrorsUncorrected = $null
                    ReadLatencyMax = $null
                    WriteLatencyMax = $null
                    FlushLatencyMax = $null
                    UnavailableReason = $_.Exception.Message
                }
            }
        }
        $reliabilityRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Storage_Reliability_Counters.csv') @csvOptions
    }
    else {
        Write-CollectorLog 'SKIP storage reliability counters cmdlets unavailable'
    }

    try {
        $smartRows = @(Get-CimInstance -Namespace 'root\wmi' -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop |
            Select-Object InstanceName, PredictFailure, Reason, Active)
        if ($smartRows.Count -gt 0) {
            $smartRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'SMART_Failure_Prediction.csv') @csvOptions
        }
        else {
            Write-CollectorLog 'SKIP SMART failure prediction returned no supported devices'
        }
    }
    catch {
        Write-CollectorLog "SKIP SMART failure prediction unavailable: $($_.Exception.Message)"
    }
}

function Export-GhacPagefile {
    Get-CimInstance Win32_ComputerSystem |
        Select-Object Name, AutomaticManagedPagefile |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Pagefile_Automatic_Management.csv') @csvOptions

    $pagefileSettings = @(Get-CimInstance Win32_PageFileSetting -ErrorAction SilentlyContinue)
    $pagefileSettingRows = if ($pagefileSettings.Count -gt 0) {
        $pagefileSettings | Select-Object @{ Name = 'DataAvailable'; Expression = { $true } }, Name, InitialSize, MaximumSize
    }
    else {
        [pscustomobject]@{ DataAvailable = $false; Name = $null; InitialSize = $null; MaximumSize = $null }
    }
    $pagefileSettingRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Pagefile_Configuration.csv') @csvOptions

    $pagefileUsage = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue)
    $pagefileUsageRows = if ($pagefileUsage.Count -gt 0) {
        $pagefileUsage | Select-Object @{ Name = 'DataAvailable'; Expression = { $true } }, Name, AllocatedBaseSize, CurrentUsage, PeakUsage, TempPageFile
    }
    else {
        [pscustomobject]@{ DataAvailable = $false; Name = $null; AllocatedBaseSize = $null; CurrentUsage = $null; PeakUsage = $null; TempPageFile = $null }
    }
    $pagefileUsageRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Pagefile_Usage.csv') @csvOptions
}

function Export-GhacNetwork {
    $networkRows = foreach ($adapter in Get-CimInstance Win32_NetworkAdapterConfiguration) {
        if ($adapter.IPEnabled -or $adapter.DHCPEnabled) {
            [pscustomobject]@{
                Description = $adapter.Description
                MACAddress = $adapter.MACAddress
                DHCPEnabled = $adapter.DHCPEnabled
                DHCPServer = $adapter.DHCPServer
                IPAddress = @($adapter.IPAddress) -join '; '
                IPSubnet = @($adapter.IPSubnet) -join '; '
                DefaultGateway = @($adapter.DefaultIPGateway) -join '; '
                DNSServers = @($adapter.DNSServerSearchOrder) -join '; '
                DNSDomain = $adapter.DNSDomain
                DNSDomainSuffixSearchOrder = @($adapter.DNSDomainSuffixSearchOrder) -join '; '
            }
        }
    }
    $networkRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Network_Configuration.csv') @csvOptions
    Invoke-TextCommand 'ipconfig_all.txt' { & "$systemDir\ipconfig.exe" /all }
    Invoke-TextCommand 'route_print.txt' { & "$systemDir\route.exe" print }
    Invoke-TextCommand 'WinHTTP_Proxy.txt' { & "$systemDir\netsh.exe" winhttp show proxy }
    if (Get-Command Get-NetConnectionProfile -ErrorAction SilentlyContinue) {
        Get-NetConnectionProfile | Select-Object Name, InterfaceAlias, InterfaceIndex, NetworkCategory, IPv4Connectivity, IPv6Connectivity |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Network_Profiles.csv') @csvOptions
    }
}

function Export-GhacDevices {
    $devices = @(Get-CimInstance Win32_PnPEntity |
        Where-Object { $_.ConfigManagerErrorCode -ne 0 } |
        Select-Object Name, PNPDeviceID, Manufacturer, Service, Status, ConfigManagerErrorCode, Present)
    $devices | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Problem_PnP_Devices.csv') @csvOptions
}

function Export-GhacStoppedServices {
    Get-GhacServiceSnapshot |
        Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' } |
        Select-Object Name, DisplayName, State, Status, StartMode, StartName, ExitCode, ServiceSpecificExitCode, @{n='PathName';e={Get-GhacImagePath (Get-PropertyValue $_ 'PathName')}} |
        Sort-Object DisplayName |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Automatic_Services_Not_Running.csv') @csvOptions
}

function Export-GhacAllServices {
    Get-GhacServiceSnapshot |
        Select-Object Name, DisplayName, State, Status, StartMode, StartName, ExitCode, ServiceSpecificExitCode, ProcessId, @{n='PathName';e={Get-GhacImagePath (Get-PropertyValue $_ 'PathName')}} |
        Sort-Object DisplayName |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'All_Services.csv') @csvOptions
}

function Export-GhacDrivers {
    Get-CimInstance Win32_PnPSignedDriver |
        Select-Object DeviceName, DeviceClass, Manufacturer, DriverProviderName, DriverVersion, DriverDate, InfName, IsSigned, Signer, DeviceID |
        Sort-Object DeviceClass, DeviceName |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Signed_Drivers.csv') @csvOptions
}

function Export-GhacReliability {
    Get-CimInstance Win32_ReliabilityRecords |
        Where-Object { $_.TimeGenerated -ge $startTime } |
        Select-Object TimeGenerated, SourceName, ProductName, EventIdentifier, @{n='Message';e={Protect-GhacText $_.Message}}, @{n='InsertionStrings';e={Protect-GhacText ($_.InsertionStrings -join ' | ')}} |
        Sort-Object TimeGenerated |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Reliability_Monitor.csv') @csvOptions
}

function Export-GhacDefender {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        'Microsoft Defender PowerShell cmdlets are unavailable on this system.' |
            Set-Content -LiteralPath (Join-Path $stateDir 'Defender_Status_Unavailable.txt') @textOptions
        return
    }

    try {
        Get-MpComputerStatus |
            Select-Object AMProductVersion, AMServiceEnabled, AntispywareEnabled, AntivirusEnabled,
                BehaviorMonitorEnabled, IoavProtectionEnabled, NISEnabled, OnAccessProtectionEnabled,
                RealTimeProtectionEnabled, TamperProtectionSource, AntivirusSignatureVersion,
                AntivirusSignatureLastUpdated, QuickScanAge, QuickScanEndTime, FullScanAge,
                FullScanEndTime, ComputerState |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Defender_Status.csv') @csvOptions
    } catch { Write-CollectorLog "SKIP Defender status: $($_.Exception.Message)" }
    if (-not $isElevated) {
        'Microsoft Defender threat history requires administrative privileges. Run the collector as Administrator for FULL coverage.' |
            Set-Content -LiteralPath (Join-Path $stateDir 'Defender_Threat_History_Requires_Elevation.txt') @textOptions
        Write-CollectorLog 'SKIP requires elevation: Microsoft Defender threat history'
        return
    }

    $threats = @(Get-MpThreat -ErrorAction Stop | Select-Object CategoryID, DidThreatExecute,
        IsActive, Resources, RollupStatus, SeverityID, ThreatID, ThreatName)
    if ($threats.Count -gt 0) {
        $threats | ForEach-Object {
            [pscustomobject]@{
                ThreatName = $_.ThreatName
                ThreatID = $_.ThreatID
                SeverityID = $_.SeverityID
                CategoryID = $_.CategoryID
                IsActive = $_.IsActive
                DidThreatExecute = $_.DidThreatExecute
                RollupStatus = $_.RollupStatus
                Resources = @($_.Resources) -join '; '
            }
        } | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Defender_Threats.csv') @csvOptions
    }
    else {
        'Microsoft Defender reported no current threat records.' |
            Set-Content -LiteralPath (Join-Path $stateDir 'Defender_Threats_None.txt') @textOptions
    }

    $detections = @(Get-MpThreatDetection -ErrorAction Stop |
        Where-Object { -not $_.InitialDetectionTime -or $_.InitialDetectionTime -ge $startTime })
    if ($detections.Count -gt 0) {
        $detections | ForEach-Object {
            [pscustomobject]@{
                InitialDetectionTime = $_.InitialDetectionTime
                LastThreatStatusChangeTime = $_.LastThreatStatusChangeTime
                RemediationTime = $_.RemediationTime
                DetectionID = $_.DetectionID
                ThreatID = $_.ThreatID
                ActionSuccess = $_.ActionSuccess
                CleaningActionID = $_.CleaningActionID
                ThreatStatusID = $_.ThreatStatusID
                ThreatStatusErrorCode = $_.ThreatStatusErrorCode
                CurrentThreatExecutionStatusID = $_.CurrentThreatExecutionStatusID
                DetectionSourceTypeID = $_.DetectionSourceTypeID
                DomainUser = $_.DomainUser
                ProcessName = $_.ProcessName
                Resources = @($_.Resources) -join '; '
            }
        } | Sort-Object InitialDetectionTime |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Defender_Threat_Detections.csv') @csvOptions
    }
    else {
        'Microsoft Defender reported no threat detections in the selected period.' |
            Set-Content -LiteralPath (Join-Path $stateDir 'Defender_Threat_Detections_None.txt') @textOptions
    }
}

# --- TLS, identity, servicing history and tasks ---

function Export-GhacTlsConfiguration {
    $base = 'SYSTEM\CurrentControlSet\Control\Cryptography'
    $sources = [ordered]@{
        MDM   = Read-GhacValue "$base\MDMPolicies\SSL" 'CipherSuites'
        GPO   = Read-GhacValue 'SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' 'Functions'
        Local = Read-GhacValue "$base\Configuration\Local\SSL\00010002" 'Functions'
    }
    foreach ($source in $sources.Keys) {
        $entry = $sources[$source]
        $notes = @(Test-GhacSuiteList $entry $source $ghacTlsNames | Select-Object -Unique)
        $entry | Add-Member -NotePropertyName Observations -NotePropertyValue $notes
    }
    $schannel = @($allEvents | Where-Object { $_.ProviderName -match '^(Microsoft-Windows-)?Schannel$' } | Sort-Object TimeCreated)
    $firstSchannelEvent = $null
    $lastSchannelEvent = $null
    if ($schannel.Count -gt 0) {
        $firstSchannelEvent = $schannel[0].TimeCreated.ToString('o')
        $lastSchannelEvent = $schannel[-1].TimeCreated.ToString('o')
        $schannel | Convert-EventRecord | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $eventsDir 'Schannel.csv') @csvOptions
    }
    Export-JsonFile -InputObject ([pscustomobject]@{
            EffectiveStatus = $ghacTlsStatus
            EffectiveCount = $ghacTlsNames.Count
            EffectiveSuites = $ghacTlsNames
            Configuration = $sources
            SchannelEventCount = $schannel.Count
            FirstEvent = $firstSchannelEvent
            LastEvent = $lastSchannelEvent
        }) -Path (Join-Path $stateDir 'TLS_Configuration.json') -Depth 7
}

function Export-GhacEccCurves {
    try {
        $curves = @(Get-TlsEccCurve -ErrorAction Stop | ForEach-Object {
            foreach ($value in $_) {
                foreach ($name in ([string]$value -split '\s+')) {
                    if ($name) { $name }
                }
            }
        })
    }
    catch { Write-CollectorLog 'SKIP TLS ECC curves unavailable'; return }
    Export-JsonFile -InputObject ([pscustomobject]@{Curves = $curves }) -Path (Join-Path $stateDir 'TLS_ECC_Curves.json')
}

function Export-GhacSchannelProtocols {
    $root = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $protocols = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3', 'DTLS 1.0', 'DTLS 1.2')
    $settings = foreach ($protocol in $protocols) {
        foreach ($role in 'Client', 'Server') {
            foreach ($value in 'Enabled', 'DisabledByDefault') { Read-GhacValue "$root\$protocol\$role" $value }
        }
    }
    Export-JsonFile -InputObject ([pscustomobject]@{Overrides = $settings }) -Path (Join-Path $stateDir 'Schannel_Protocols.json')
}

function Export-GhacJoinStatus {
    $exe = Join-Path $systemDir 'dsregcmd.exe'
    if (-not (Test-Path -LiteralPath $exe)) { Write-CollectorLog 'SKIP dsregcmd unavailable'; return }
    $statusLines = @(Invoke-GhacNativeOutput { & $exe /status } | Where-Object { $_ -is [string] })
    $fields = Convert-GhacJoinStatus $statusLines
    if ($fields.Count -eq 0) { Write-CollectorLog 'SKIP dsregcmd status unavailable'; return }
    $dsregExitCode = $LASTEXITCODE
    if ($dsregExitCode -ne 0) { Write-CollectorLog "WARNING: dsregcmd returned $dsregExitCode with partial status" }
    Export-JsonFile -InputObject ([pscustomobject]@{ExitCode = $dsregExitCode; Elevated = $isElevated; Scope = 'Running account'; Status = $fields }) -Path (Join-Path $stateDir 'Entra_Status.json')
}

function Export-GhacBroker {
    try { $broker = @(Get-AppxPackage -Name 'Microsoft.AAD.BrokerPlugin' -ErrorAction Stop | Select-Object Name, Version, @{n = 'PackageStatus'; e = { [string]$_.Status } }) }
    catch { Write-CollectorLog 'SKIP AppX registration unavailable'; return }
    Export-JsonFile -InputObject ([pscustomobject]@{Registered = ($broker.Count -gt 0); Packages = $broker }) -Path (Join-Path $stateDir 'AAD_Broker.json')
}

function Export-GhacUpdateHistory {
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $total = $searcher.GetTotalHistoryCount()
    } catch { Write-CollectorLog 'SKIP Windows Update history unavailable'; return }
    $results = @('NotStarted', 'InProgress', 'Succeeded', 'SucceededWithErrors', 'Failed', 'Aborted')
    $path = Join-Path $stateDir 'Windows_Update_History.csv'
    $offset = 0
    while ($offset -lt $total) {
        $batch = $searcher.QueryHistory($offset, [Math]::Min(100, [int]($total - $offset)))
        if ($batch.Count -eq 0) { throw 'Windows Update history changed during collection.' }
        $rows = foreach ($item in $batch) {
            $code = [int]$item.ResultCode
            $operationName = 'Other'
            if ([int]$item.Operation -eq 1) { $operationName = 'Install' }
            if ([int]$item.Operation -eq 2) { $operationName = 'Uninstall' }
            $resultName = 'Unknown'
            if ($code -ge 0 -and $code -lt $results.Count) { $resultName = $results[$code] }
            [pscustomobject]@{
                Date = [datetime]::SpecifyKind($item.Date, [DateTimeKind]::Utc).ToString('o')
                Title = $item.Title
                OperationCode = [int]$item.Operation
                Operation = $operationName
                ResultCode = $code
                Result = $resultName
                HResult = ('0x{0:X8}' -f [int]$item.HResult)
                UpdateId = $item.UpdateIdentity.UpdateID
                Revision = $item.UpdateIdentity.RevisionNumber
            }
        }
        $rows | Protect-GhacCsv | Export-Csv -LiteralPath $path -Append @csvOptions
        $offset += $batch.Count
    }
    Write-CollectorLog "Windows Update local history: $offset entries"
    if (-not $total) { 'No local update history.' | Set-Content -LiteralPath (Join-Path $stateDir 'Windows_Update_History_None.txt') @textOptions }
}

function Export-GhacBuildHistory {
    $keys = @(Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion')
    try {
        $keys += @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\Setup' -ErrorAction Stop | Where-Object { $_.PSChildName -like 'Source OS*' })
    } catch { Write-CollectorLog 'SKIP Source OS keys unavailable' }
    $history = foreach ($key in $keys) {
        [pscustomobject]@{
            Source = $key.PSChildName
            Build = $key.GetValue('CurrentBuildNumber', $key.GetValue('CurrentBuild'))
            UBR = $key.GetValue('UBR')
            DisplayVersion = $key.GetValue('DisplayVersion')
            Edition = $key.GetValue('EditionID')
            BuildLabEx = $key.GetValue('BuildLabEx')
            InstallDateUnix = $key.GetValue('InstallDate')
        }
    }
    $history | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Windows_Build_History.csv') @csvOptions
}

function Export-GhacBootHistory {
    try {
        $changes = @(Get-WinEvent -FilterHashtable @{LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12; StartTime = $started.AddDays(-90) } -ErrorAction Stop)
    } catch { Write-CollectorLog 'SKIP 90-day boot build evidence unavailable or empty'; return }
    $boots = foreach ($event in $changes) {
        $data = @{}
        foreach ($field in ([xml]$event.ToXml()).Event.EventData.Data) { $data[$field.GetAttribute('Name')] = $field.InnerText }
        [pscustomobject]@{BootTime = $event.TimeCreated.ToString('o'); Build = $data['BuildVersion']; Revision = $data['QfeVersion']; RecordId = $event.RecordId }
    }
    $boots | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Windows_Boot_Builds_90d.csv') @csvOptions
}

function Export-GhacInstalledUpdates {
    Get-CimInstance Win32_QuickFixEngineering |
        Select-Object HotFixID, Description, InstalledBy, InstalledOn, Caption |
        Sort-Object InstalledOn |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Installed_Updates.csv') @csvOptions
}

function Export-GhacTasks {
    $taskRows = foreach ($task in Get-ScheduledTask) {
        try {
            $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath
            # 267009 is running now and 267011 has never run. Neither is a failure.
            if ($info.LastTaskResult -notin 0, 267009, 267011 -or $task.State -eq 'Disabled') {
                [pscustomobject]@{
                    TaskPath = $task.TaskPath
                    TaskName = $task.TaskName
                    State = $task.State
                    LastRunTime = $info.LastRunTime
                    LastTaskResult = $info.LastTaskResult
                    LastTaskResultHex = '0x{0:X8}' -f [long]$info.LastTaskResult
                    NextRunTime = $info.NextRunTime
                    MissedRuns = $info.NumberOfMissedRuns
                    Author = $task.Author
                    Description = $task.Description
                }
            }
        } catch { Write-CollectorLog "SKIP task information: $($task.TaskName) :: $($_.Exception.Message)" }
    }
    $taskRows | Sort-Object LastRunTime -Descending |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Scheduled_Tasks_Nonzero_or_Disabled.csv') @csvOptions
}

function Export-GhacDumps {
    $dumpPaths = @(
        "$env:SystemRoot\Minidump\*.dmp",
        "$env:SystemRoot\MEMORY.DMP",
        "$env:SystemRoot\LiveKernelReports\*.dmp",
        "$env:SystemRoot\LiveKernelReports\*\*.dmp",
        "$env:LOCALAPPDATA\CrashDumps\*.dmp"
    )
    Get-ChildItem -Path $dumpPaths -File -ErrorAction SilentlyContinue -ErrorVariable dumpErrors |
        Select-Object FullName, Length, CreationTime, LastWriteTime, @{n='InSelectedPeriod';e={$_.LastWriteTime -ge $startTime}} |
        Sort-Object LastWriteTime -Descending |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Dump_Files_Inventory_ONLY.csv') @csvOptions
    foreach ($issue in $dumpErrors) {
        if ($issue.CategoryInfo.Category -ne 'ObjectNotFound') { Write-CollectorLog "SKIP dump inventory: $issue" }
    }
}

# --- Optional modules and process inventory ---

function Export-GhacCryptoPro {
    $uninstallRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    Get-ItemProperty $uninstallRoots -ErrorAction SilentlyContinue |
        Where-Object {
            $displayNameProperty = $_.PSObject.Properties['DisplayName']
            $null -ne $displayNameProperty -and
                $displayNameProperty.Value -match 'Crypto.?Pro|CSP'
        } |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $cryptoDir 'CryptoPro_Installed_Products.csv') @csvOptions

    $cryptoRoots = @()
    if ($env:ProgramFiles) { $cryptoRoots += Join-Path $env:ProgramFiles 'Common Files\Crypto Pro' }
    if (${env:ProgramFiles(x86)}) { $cryptoRoots += Join-Path ${env:ProgramFiles(x86)} 'Common Files\Crypto Pro' }
    $cryptoRoots = @($cryptoRoots | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
    $cryptoFiles = if ($cryptoRoots.Count -gt 0) {
        @(Get-ChildItem -LiteralPath $cryptoRoots -Filter '*.dll' -Recurse -File -ErrorAction SilentlyContinue)
    }
    else { @() }
    $cryptoRows = foreach ($file in $cryptoFiles) {
        $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
        [pscustomobject]@{
            Path = $file.FullName
            Version = $file.VersionInfo.FileVersion
            ProductVersion = $file.VersionInfo.ProductVersion
            LastWriteTime = $file.LastWriteTime
            SignatureStatus = $sig.Status
            Signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
            SignerThumbprint = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { $null }
        }
    }
    $cryptoRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $cryptoDir 'CryptoPro_DLL_Versions_Signatures.csv') @csvOptions
}

function Export-GhacSqlServer {
    Get-CimInstance Win32_Service |
        Where-Object { $_.Name -match '^(MSSQL|SQLAgent|SQLBrowser|SQLWriter|MSSQLFDLauncher)' -or $_.PathName -match 'Microsoft SQL Server' } |
        Select-Object Name, DisplayName, State, StartMode, StartName, ExitCode, ProcessId, @{n='PathName';e={Get-GhacImagePath (Get-PropertyValue $_ 'PathName')}} |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $sqlDir 'SQL_Services.csv') @csvOptions

    $instanceRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL'
    )
    $instanceRows = foreach ($root in $instanceRoots) {
        if (Test-Path $root) {
            $item = Get-ItemProperty $root
            foreach ($property in $item.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
                [pscustomobject]@{ InstanceName = $property.Name; InstanceId = $property.Value; RegistryPath = $root }
            }
        }
    }
    $instanceRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $sqlDir 'SQL_Instances.csv') @csvOptions

    $sqlProgramRoot = if ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'Microsoft SQL Server' } else { $null }
    $errorLogs = if ($sqlProgramRoot -and (Test-Path -LiteralPath $sqlProgramRoot)) {
        @(Get-ChildItem -LiteralPath $sqlProgramRoot -Filter 'ERRORLOG' -Recurse -File -ErrorAction SilentlyContinue)
    }
    else { @() }
    $errorLogs | Select-Object FullName, Length, CreationTime, LastWriteTime |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $sqlDir 'SQL_ERRORLOG_Inventory.csv') @csvOptions
    $usedNames = @{}
    foreach ($log in $errorLogs) {
        $safeName = ($log.Directory.Parent.Name + '-' + $log.Directory.Name) -replace '[^A-Za-z0-9_.-]', '_'
        $instance = $log.Directory.Parent.Parent
        if ($instance) { $safeName = ($instance.Name -replace '[^A-Za-z0-9_.-]', '_') + '-' + $safeName }
        $stem = $safeName
        $suffix = 1
        while ($usedNames.ContainsKey($safeName)) {
            $suffix++
            $safeName = "$stem-$suffix"
        }
        $usedNames[$safeName] = $true
        try {
            Get-Content -LiteralPath $log.FullName -Tail 10000 -ErrorAction Stop |
                ForEach-Object { Protect-GhacText $_ } |
                Set-Content -LiteralPath (Join-Path $sqlDir ("SQL_ERRORLOG_${safeName}.txt")) @textOptions
        } catch { Write-CollectorLog "FAILED: SQL ERRORLOG $safeName :: $($_.Exception.Message)" }
    }
}

function Test-GhacServiceStopped {
    param([Parameter(Mandatory)][string]$Name)
    try {
        $service = Get-Service -Name $Name -ErrorAction Stop
        return ($service.Status -eq 'Stopped')
    } catch {
        # Preserve direct probes if service status cannot be determined.
        return $false
    }
}

function Export-GhacRemoteAccess {
    $rdp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
    $rdpTcp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
    [pscustomobject]@{
        fDenyTSConnections = Get-PropertyValue $rdp 'fDenyTSConnections'
        UserAuthentication = Get-PropertyValue $rdpTcp 'UserAuthentication'
        SecurityLayer = Get-PropertyValue $rdpTcp 'SecurityLayer'
        MinEncryptionLevel = Get-PropertyValue $rdpTcp 'MinEncryptionLevel'
        PortNumber = Get-PropertyValue $rdpTcp 'PortNumber'
    } | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $rdpDir 'RDP_Settings.csv') @csvOptions
    Invoke-TextCommand 'RDP_Listening_Ports.txt' { & "$systemDir\netstat.exe" -ano } -Directory $rdpDir
    if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
        Get-NetFirewallRule -Name 'RemoteDesktop-*' -ErrorAction SilentlyContinue |
            Select-Object DisplayName, Enabled, Direction, Action, Profile |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $rdpDir 'RDP_Firewall_Rules.csv') @csvOptions
    }
    if (Test-GhacServiceStopped WinRM) {
        Write-CollectorLog 'SKIP WinRM configuration and listeners: service stopped'
        return
    }
    $savedErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $winrmConfiguration = & "$systemDir\winrm.cmd" get winrm/config 2>&1 | Out-String -Width 4096
        $winrmConfigurationExitCode = $LASTEXITCODE
        if ($winrmConfigurationExitCode -ne 0) {
            Write-CollectorLog "WARNING: WinRM configuration unavailable or not configured (exit code $winrmConfigurationExitCode)"
            $winrmConfiguration = "WinRM unavailable or not configured.`r`n`r`n$winrmConfiguration"
        }
        $winrmConfiguration | Set-Content -LiteralPath (Join-Path $rdpDir 'WinRM_Configuration.txt') @textOptions

        $winrmListeners = & "$systemDir\winrm.cmd" enumerate winrm/config/listener 2>&1 | Out-String -Width 4096
        $winrmListenersExitCode = $LASTEXITCODE
        if ($winrmListenersExitCode -ne 0) {
            Write-CollectorLog "WARNING: WinRM listeners unavailable or not configured (exit code $winrmListenersExitCode)"
            $winrmListeners = "WinRM listeners unavailable or not configured.`r`n`r`n$winrmListeners"
        }
        $winrmListeners | Set-Content -LiteralPath (Join-Path $rdpDir 'WinRM_Listeners.txt') @textOptions
    }
    finally {
        $ErrorActionPreference = $savedErrorActionPreference
    }
}

function Export-GhacBitLocker {
    try {
        if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
            $bitlockerRows = foreach ($volume in Get-BitLockerVolume) {
                [pscustomobject]@{
                    MountPoint = $volume.MountPoint
                    VolumeStatus = $volume.VolumeStatus
                    ProtectionStatus = $volume.ProtectionStatus
                    EncryptionMethod = $volume.EncryptionMethod
                    EncryptionPercentage = $volume.EncryptionPercentage
                    AutoUnlockEnabled = $volume.AutoUnlockEnabled
                    KeyProtectorTypes = @($volume.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join '; '
                }
            }
            $bitlockerRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $recoveryDir 'BitLocker_Status_NO_KEYS.csv') @csvOptions
        }
    } catch { Write-CollectorLog "SKIP BitLocker status: $($_.Exception.Message)" }
    try {
        Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop |
            Select-Object SequenceNumber, Description, CreationTime, RestorePointType, EventType |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $recoveryDir 'System_Restore_Points.csv') @csvOptions
    } catch { Write-CollectorLog "SKIP System restore: $($_.Exception.Message)" }
    Invoke-TextCommand 'VSS_Writers.txt' { & "$systemDir\vssadmin.exe" list writers } -Directory $recoveryDir -RequiresElevation
    Invoke-TextCommand 'VSS_Shadow_Copies.txt' { & "$systemDir\vssadmin.exe" list shadows } -Directory $recoveryDir -RequiresElevation
}

function Export-GhacEnterpriseSecurity {
    try {
        Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
            Select-Object displayName, instanceGuid, pathToSignedProductExe, pathToSignedReportingExe, productState, timestamp |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $securityDir 'Registered_Antivirus_Products.csv') @csvOptions
    } catch { Write-CollectorLog "SKIP Security Center: $($_.Exception.Message)" }
    Get-CimInstance Win32_Service |
        Where-Object { ($_.Name + ' ' + $_.DisplayName + ' ' + $_.PathName) -match 'Defender|FireEye|Trellix|McAfee|Zscaler|CrowdStrike|Sentinel|Sophos|Symantec|CarbonBlack|xagt|masvc' } |
        Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, @{n='PathName';e={Get-GhacImagePath (Get-PropertyValue $_ 'PathName')}} |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $securityDir 'Enterprise_Security_Services.csv') @csvOptions
    Invoke-TextCommand 'File_System_Filter_Drivers.txt' { & "$systemDir\fltmc.exe" filters } -Directory $securityDir -RequiresElevation
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, AntispywareEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureVersion, AntivirusSignatureLastUpdated |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $securityDir 'Microsoft_Defender_Status.csv') @csvOptions
    }
}

function Export-GhacDomain {
    $machine = $null
    try { $machine = Get-CimInstance Win32_ComputerSystem -Property PartOfDomain,Domain -ErrorAction Stop }
    catch { Write-CollectorLog 'WARNING: Domain membership unknown, attempting domain queries' }
    $joined = Get-PropertyValue $machine 'PartOfDomain'
    $workgroup = $joined -is [bool] -and -not $joined
    if ($workgroup) {
        Write-CollectorLog 'SKIP Domain controller discovery and secure channel: computer is outside a domain'
    } else {
        $targetDomain = Get-PropertyValue $machine 'Domain'
        if (-not $targetDomain) { $targetDomain = $env:USERDNSDOMAIN }
        Invoke-TextCommand 'Domain_Controller_Discovery.txt' { & "$systemDir\nltest.exe" /dsgetdc:$targetDomain } -Directory $domainDir
        Invoke-TextCommand 'Secure_Channel_Query.txt' { & "$systemDir\nltest.exe" /sc_query:$targetDomain } -Directory $domainDir
    }
    # Windows stops the time service outside a domain. On a domain member that is a finding.
    if ($workgroup -and (Test-GhacServiceStopped W32Time)) {
        Write-CollectorLog 'SKIP Windows time status: service stopped, normal outside a domain'
    } else {
        Invoke-TextCommand 'Windows_Time_Status.txt' { & "$systemDir\w32tm.exe" /query /status } -Directory $domainDir
    }
    Invoke-TextCommand 'Computer_Group_Policy_Result.txt' { & "$systemDir\gpresult.exe" /Scope Computer /R } -Directory $domainDir -RequiresElevation
}

function Export-GhacProcesses {
        if (-not ('GHACProcessNative' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class GHACProcessNative
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process(IntPtr process, out bool wow64Process);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    public static string GetArchitecture(int processId)
    {
        if (!Environment.Is64BitOperatingSystem) return "x86";
        IntPtr handle = OpenProcess(0x1000, false, processId);
        if (handle == IntPtr.Zero) return "Unknown";
        try
        {
            bool wow64;
            if (!IsWow64Process(handle, out wow64)) return "Unknown";
            return wow64 ? "x86" : "x64";
        }
        finally
        {
            CloseHandle(handle);
        }
    }
}
'@
        }

        $serviceProcessIds = @{}
        foreach ($service in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) {
            if ($service.ProcessId -gt 0) { $serviceProcessIds[[int]$service.ProcessId] = $true }
        }

        $processRows = foreach ($process in Get-CimInstance Win32_Process) {
            $responding = $null
            try { $responding = (Get-Process -Id $process.ProcessId -ErrorAction Stop).Responding } catch { }
            [pscustomobject]@{
                Name = $process.Name
                ProcessId = $process.ProcessId
                ParentProcessId = $process.ParentProcessId
                SessionId = $process.SessionId
                Architecture = [GHACProcessNative]::GetArchitecture([int]$process.ProcessId)
                ExecutablePath = $process.ExecutablePath
                CreationDate = $process.CreationDate
                ThreadCount = $process.ThreadCount
                HandleCount = $process.HandleCount
                WorkingSetMB = if ($null -ne $process.WorkingSetSize) { [math]::Round([double]$process.WorkingSetSize / 1MB, 2) } else { $null }
                VirtualSizeMB = if ($null -ne $process.VirtualSize) { [math]::Round([double]$process.VirtualSize / 1MB, 2) } else { $null }
                KernelTimeSeconds = if ($null -ne $process.KernelModeTime) { [math]::Round([double]$process.KernelModeTime / 10000000, 2) } else { $null }
                UserTimeSeconds = if ($null -ne $process.UserModeTime) { [math]::Round([double]$process.UserModeTime / 10000000, 2) } else { $null }
                Responding = $responding
                HostsService = $serviceProcessIds.ContainsKey([int]$process.ProcessId)
            }
        }
        $processRows | Sort-Object ProcessId |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $processDir 'Running_Processes.csv') @csvOptions

        @"
PROCESS INVENTORY SUMMARY
=========================

Processes collected : $(@($processRows).Count)
x64 processes       : $(@($processRows | Where-Object { $_.Architecture -eq 'x64' }).Count)
x86 processes       : $(@($processRows | Where-Object { $_.Architecture -eq 'x86' }).Count)
Unknown architecture: $(@($processRows | Where-Object { $_.Architecture -eq 'Unknown' }).Count)

Command lines, process owners, environment variables, loaded DLLs, and memory
contents were not collected.
"@ | Set-Content -LiteralPath (Join-Path $processDir 'Process_Inventory_Summary.txt') @textOptions
}

function Export-GhacDisplays {
        Add-Type -AssemblyName System.Windows.Forms
        if (-not ('GHACWindowNative' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class GHACWindowNative
{
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsZoomed(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextLength(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder className, int count);

    [DllImport("dwmapi.dll")]
    private static extern int DwmGetWindowAttribute(IntPtr hWnd, int attribute, out int value, int size);

    public static IntPtr[] GetTopLevelWindows()
    {
        List<IntPtr> windows = new List<IntPtr>();
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
        {
            if (IsWindowVisible(hWnd)) windows.Add(hWnd);
            return true;
        }, IntPtr.Zero);
        return windows.ToArray();
    }

    public static string GetTitle(IntPtr hWnd)
    {
        int length = GetWindowTextLength(hWnd);
        if (length <= 0) return String.Empty;
        StringBuilder text = new StringBuilder(length + 1);
        GetWindowText(hWnd, text, text.Capacity);
        return text.ToString();
    }

    public static string GetWindowClass(IntPtr hWnd)
    {
        StringBuilder className = new StringBuilder(512);
        GetClassName(hWnd, className, className.Capacity);
        return className.ToString();
    }

    public static bool IsCloaked(IntPtr hWnd)
    {
        int value;
        return DwmGetWindowAttribute(hWnd, 14, out value, sizeof(int)) == 0 && value != 0;
    }
}
'@
        }

        $screens = @([System.Windows.Forms.Screen]::AllScreens)
        $screenRows = foreach ($screen in $screens) {
            [pscustomobject]@{
                DeviceName = $screen.DeviceName
                Primary = $screen.Primary
                BitsPerPixel = $screen.BitsPerPixel
                BoundsLeft = $screen.Bounds.Left
                BoundsTop = $screen.Bounds.Top
                BoundsWidth = $screen.Bounds.Width
                BoundsHeight = $screen.Bounds.Height
                WorkingAreaLeft = $screen.WorkingArea.Left
                WorkingAreaTop = $screen.WorkingArea.Top
                WorkingAreaWidth = $screen.WorkingArea.Width
                WorkingAreaHeight = $screen.WorkingArea.Height
            }
        }
        $screenRows | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $displayDir 'Active_Displays.csv') @csvOptions

        # A random key for each run, so a guessed title cannot be checked against the report.
        $titleHasher = New-Object System.Security.Cryptography.HMACSHA256
        try {
            $windowRows = foreach ($handle in [GHACWindowNative]::GetTopLevelWindows()) {
                $processId = [uint32]0
                [void][GHACWindowNative]::GetWindowThreadProcessId($handle, [ref]$processId)
                if ($processId -eq 0) { continue }
                $rect = New-Object -TypeName 'GHACWindowNative+RECT'
                if (-not [GHACWindowNative]::GetWindowRect($handle, [ref]$rect)) { continue }
                $width = $rect.Right - $rect.Left
                $height = $rect.Bottom - $rect.Top
                if ($width -le 0 -or $height -le 0) { continue }

                $processName = $null
                try { $processName = (Get-Process -Id $processId -ErrorAction Stop).ProcessName } catch { }
                $title = [GHACWindowNative]::GetTitle($handle)
                $titleHash = if ($title.Length -gt 0) {
                    ([BitConverter]::ToString($titleHasher.ComputeHash([Text.Encoding]::Unicode.GetBytes($title)))).Replace('-', '')
                } else { $null }

                $displayNames = New-Object System.Collections.Generic.List[string]
                $largestDisplay = $null
                $largestArea = 0
                $fullyInsideDisplay = $null
                foreach ($screen in $screens) {
                    $left = [math]::Max($rect.Left, $screen.Bounds.Left)
                    $top = [math]::Max($rect.Top, $screen.Bounds.Top)
                    $right = [math]::Min($rect.Right, $screen.Bounds.Right)
                    $bottom = [math]::Min($rect.Bottom, $screen.Bounds.Bottom)
                    $overlapArea = if ($right -gt $left -and $bottom -gt $top) { ($right - $left) * ($bottom - $top) } else { 0 }
                    if ($overlapArea -gt 0) { $displayNames.Add($screen.DeviceName) }
                    if ($overlapArea -gt $largestArea) {
                        $largestArea = $overlapArea
                        $largestDisplay = $screen.DeviceName
                    }
                    if ($rect.Left -ge $screen.Bounds.Left -and $rect.Top -ge $screen.Bounds.Top -and
                        $rect.Right -le $screen.Bounds.Right -and $rect.Bottom -le $screen.Bounds.Bottom) {
                        $fullyInsideDisplay = $screen.DeviceName
                    }
                }

                $isMinimized = [GHACWindowNative]::IsIconic($handle)
                $isMaximized = [GHACWindowNative]::IsZoomed($handle)
                [pscustomobject]@{
                    ProcessName = $processName
                    ProcessId = $processId
                    WindowHandle = $handle.ToInt64()
                    WindowClass = [GHACWindowNative]::GetWindowClass($handle)
                    State = if ($isMinimized) { 'Minimized' } elseif ($isMaximized) { 'Maximized' } else { 'Normal' }
                    DwmCloaked = [GHACWindowNative]::IsCloaked($handle)
                    Left = $rect.Left
                    Top = $rect.Top
                    Right = $rect.Right
                    Bottom = $rect.Bottom
                    Width = $width
                    Height = $height
                    DisplaysIntersected = $displayNames -join '; '
                    LargestOverlapDisplay = $largestDisplay
                    FullyInsideDisplay = $fullyInsideDisplay
                    OutsideActiveDisplayArea = (-not $isMinimized -and $largestArea -eq 0)
                    TitleLength = $title.Length
                    TitleHash = $titleHash
                }
            }
        }
        finally {
            $titleHasher.Dispose()
        }

        $windowRows | Sort-Object ProcessName, ProcessId, WindowHandle |
            Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $displayDir 'Top_Level_Windows.csv') @csvOptions

        $virtualLeft = ($screens | ForEach-Object { $_.Bounds.Left } | Measure-Object -Minimum).Minimum
        $virtualTop = ($screens | ForEach-Object { $_.Bounds.Top } | Measure-Object -Minimum).Minimum
        $virtualRight = ($screens | ForEach-Object { $_.Bounds.Right } | Measure-Object -Maximum).Maximum
        $virtualBottom = ($screens | ForEach-Object { $_.Bounds.Bottom } | Measure-Object -Maximum).Maximum
        $displayCounts = foreach ($screen in $screens) {
            $count = @($windowRows | Where-Object { $_.LargestOverlapDisplay -eq $screen.DeviceName }).Count
            "Windows primarily on $($screen.DeviceName) : $count"
        }
        @"
DISPLAY AND WINDOW PLACEMENT SUMMARY
====================================

Active displays                    : $($screens.Count)
Primary display                    : $(($screens | Where-Object { $_.Primary } | Select-Object -First 1).DeviceName)
Virtual desktop                    : $virtualLeft,$virtualTop to $virtualRight,$virtualBottom ($($virtualRight - $virtualLeft) x $($virtualBottom - $virtualTop))
Visible top-level windows          : $(@($windowRows).Count)
Non-minimized windows outside area : $(@($windowRows | Where-Object { $_.OutsideActiveDisplayArea }).Count)
DWM-cloaked windows                : $(@($windowRows | Where-Object { $_.DwmCloaked }).Count)

$($displayCounts -join "`r`n")

Raw window titles were not collected. Title length and a hash with a random
key are included only to distinguish windows. Hashes differ between runs.
"@ | Set-Content -LiteralPath (Join-Path $displayDir 'Display_Window_Placement_Summary.txt') @textOptions
}

# --- Startup and native commands ---

function Export-GhacStartup {
    Get-CimInstance Win32_StartupCommand |
        Select-Object Name, @{n='Command';e={Get-GhacImagePath $_.Command}}, Location, User |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'Startup_Commands.csv') @csvOptions
}

function Export-GhacNativeCommands {
    Invoke-TextCommand 'systeminfo.txt' { & "$systemDir\systeminfo.exe" }
    Invoke-TextCommand 'BCD_Current.txt' { & "$systemDir\bcdedit.exe" /enum '{current}' } -RequiresElevation
    Invoke-TextCommand 'Power_LastWake.txt' { & "$systemDir\powercfg.exe" /lastwake }
    Invoke-TextCommand 'Power_WakeTimers.txt' { & "$systemDir\powercfg.exe" /waketimers } -RequiresElevation
    Invoke-TextCommand 'DISM_CheckHealth.txt' { & "$systemDir\dism.exe" /Online /English /Cleanup-Image /CheckHealth } -RequiresElevation -HealthCheck 'DISM CheckHealth'
}

# --- Extended diagnostics ---

function Export-GhacDismScan {
    Invoke-TextCommand 'DISM_ScanHealth.txt' {
        Show-GhacProgress 'DISM ScanHealth' { & "$systemDir\dism.exe" /Online /English /Cleanup-Image /ScanHealth }
    } -RequiresElevation -HealthCheck 'DISM ScanHealth'
}

function Copy-GhacSfcOutput {
    param([IO.Stream]$Source, [IO.Stream]$Destination, [hashtable]$Progress)
    if ($null -eq $Progress) { $Source.CopyTo($Destination); return }

    # Keep raw bytes for the report. Only the display needs the ASCII digits
    # and percent sign, also present in UTF-16LE with intervening NUL bytes.
    $chunk = New-Object byte[] 4096
    $tail = ''
    while (($count = $Source.Read($chunk, 0, $chunk.Length)) -gt 0) {
        $Destination.Write($chunk, 0, $count)
        $text = $tail + [Text.Encoding]::ASCII.GetString($chunk, 0, $count).Replace([string][char]0, '')
        foreach ($hit in [regex]::Matches($text, '(?<![0-9])([0-9]{1,3})[ \t]*%')) {
            $value = [int]$hit.Groups[1].Value
            if ($value -le 100) { $Progress.Percent = ", $value%" }
        }
        # A pipe read may split a number or end immediately before the sign.
        $tail = [regex]::Match($text, '[0-9]{0,4}[ \t]{0,8}\z').Value
    }
}

function Export-GhacSfcScan {
    if (-not $isElevated) { Write-CollectorLog 'SKIP requires elevation: SFC VerifyOnly'; return }
    $healthResults['SFC'] = 'UNKNOWN'
    # Capture native bytes before PowerShell applies the console code page.
    $process = New-Object System.Diagnostics.Process
    $buffer = New-Object System.IO.MemoryStream
    try {
        $process.StartInfo.FileName = Join-Path $systemDir 'sfc.exe'
        $process.StartInfo.Arguments = '/verifyonly'
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        [void]$process.Start()
        $errorsTask = $process.StandardError.ReadToEndAsync()
        Show-GhacProgress 'SFC VerifyOnly' {
            param($Progress)
            Copy-GhacSfcOutput $process.StandardOutput.BaseStream $buffer $Progress
        }
        $process.WaitForExit()
        $sfcExit = $process.ExitCode
        Write-CollectorLog "EXIT: SFC VerifyOnly = $sfcExit"
        $output = Remove-GhacProgressLines (Convert-GhacSfcOutput -Bytes $buffer.ToArray())
        $errorText = $errorsTask.GetAwaiter().GetResult().Replace([string][char]0, '')
        $noReport = [string]::IsNullOrWhiteSpace($output)
        if ($errorText) { $output += [Environment]::NewLine + $errorText }
        if ([string]::IsNullOrWhiteSpace($output)) { throw "Empty SFC output (exit $($process.ExitCode))" }
        $output | Set-Content -LiteralPath (Join-Path $stateDir 'SFC_VerifyOnly.txt') @textOptions
        if ($noReport) { throw "SFC produced only error output (exit $sfcExit)" }
        if ($sfcExit -ne 0 -or -not [string]::IsNullOrWhiteSpace($errorText)) {
            Write-CollectorLog "WARNING: SFC VerifyOnly exit $sfcExit or stderr present. Review SFC_VerifyOnly.txt."
        }
        Set-GhacHealthResult 'SFC' (Get-GhacHealthResult 'SFC' $output $sfcExit)
    }
    finally {
        $buffer.Dispose()
        $process.Dispose()
    }
}

function Export-GhacDiskScan {
    # Without switches CHKDSK is read-only. /scan repairs online, and adding
    # /forceofflinefix marks the volume dirty, which schedules a repair.
    Invoke-TextCommand 'CHKDSK_Scan.txt' {
        Show-GhacProgress 'CHKDSK Scan' { & "$systemDir\chkdsk.exe" "$env:SystemDrive" }
    } -RequiresElevation -ScanResult -HealthCheck 'CHKDSK'
}

function Export-GhacDismPackages {
    if (-not $isElevated) { Write-CollectorLog 'SKIP DISM Get-Packages requires elevation'; return }
    $output = Invoke-GhacNativeOutput { & "$systemDir\dism.exe" /Online /English /Get-Packages /Format:Table }
    $output | Set-Content -LiteralPath (Join-Path $stateDir 'DISM_Get_Packages.txt') @textOptions
    if ($LASTEXITCODE -ne 0) { throw "DISM Get-Packages exit code $LASTEXITCODE" }
}

function Export-GhacPanther {
    $setupLog = Join-Path $env:SystemRoot 'Panther\setupact.log'
    if (-not (Test-Path -LiteralPath $setupLog -ErrorAction SilentlyContinue)) { Write-CollectorLog 'SKIP Panther setupact.log unavailable'; return }
    try { Export-GhacServicingLog $setupLog (Join-Path $stateDir 'Panther_setupact_filtered.txt') }
    catch [UnauthorizedAccessException] { Write-CollectorLog 'SKIP Panther requires additional access' }
}

function Export-GhacCbs {
    $folder = Join-Path $env:SystemRoot 'Logs\CBS'
    try {
        $logs = @(Get-ChildItem -LiteralPath $folder -File -ErrorAction Stop | Where-Object {
                $_.Name -eq 'CBS.log' -or ($_.Name -match '^CbsPersist[_-][\d_-]+\.(log|cab)$' -and $_.LastWriteTime -ge $started.AddDays(-90))
            } | Sort-Object LastWriteTime -Descending)
    } catch { Write-CollectorLog 'SKIP CBS folder unavailable'; return }
    if (-not $logs.Count) { Write-CollectorLog 'SKIP no matching CBS logs'; return }
    $index = foreach ($file in $logs) {
        $status = 'Filtered'
        $temp = $null
        $created = $false
        try {
            $members = @($file)
            if ($file.Extension -eq '.cab') {
                $temp = Join-Path ([IO.Path]::GetTempPath()) ('GHAC-' + [guid]::NewGuid().ToString('N'))
                $null = New-Item -ItemType Directory -Path $temp -ErrorAction Stop
                $created = $true
                $expander = Join-Path $systemDir 'expand.exe'
                $null = Invoke-GhacNativeOutput { & $expander $file.FullName '-F:*' $temp }
                if ($LASTEXITCODE -ne 0) { throw "CAB expansion failed (exit $LASTEXITCODE)" }
                $members = @(Get-GhacCbsLogs -Directory $temp)
                if ($members.Count -eq 0) {
                    $extractedCount = @(Get-ChildItem -LiteralPath $temp -Recurse -Force -File).Count
                    $status = 'NoRecognizedLog'
                    Write-CollectorLog "WARNING: CBS archive $($file.Name) contained no recognized log ($extractedCount extracted files)"
                }
            }
            $part = 0
            foreach ($member in $members) {
                $part++
                $suffix = '_filtered.txt'
                if ($members.Count -gt 1) { $suffix = '_{0:D3}_filtered.txt' -f $part }
                Export-GhacServicingLog $member.FullName (Join-Path $stateDir ($file.Name + $suffix))
            }
        } catch {
            $status = 'UnavailableOrPartial'
            if ($_.Exception.GetBaseException() -is [UnauthorizedAccessException]) {
                Write-CollectorLog "SKIP CBS access denied: $($file.Name)"
            } else {
                Write-CollectorLog "FAILED: CBS source $($file.Name) :: $($_.Exception.Message)"
            }
        } finally {
            if ($created -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction Stop }
        }
        [pscustomobject]@{Name = $file.Name; Modified = $file.LastWriteTime.ToString('o'); Bytes = $file.Length; Status = $status }
    }
    $index | Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $stateDir 'CBS_Source_Index.csv') @csvOptions
    Export-GhacDamagedFiles $logs
}

# --- Event summaries ---

function Export-GhacEventSummaries {
    $normalized = @($allEvents | Convert-EventRecord)

    $normalized | Group-Object LogName | Sort-Object Count -Descending |
        Select-Object Count, Name |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $summaryDir 'Events_By_Log.csv') @csvOptions

    $normalized | Group-Object Provider | Sort-Object Count -Descending |
        Select-Object -First 100 Count, Name |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $summaryDir 'Top_Providers.csv') @csvOptions

    $normalized | Group-Object Provider, EventId, Level | Sort-Object Count -Descending |
        Select-Object -First 200 Count, @{n='Provider_EventId_Level';e={$_.Name}} |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $summaryDir 'Top_Provider_EventID_Level.csv') @csvOptions

    # One frequent event must not push the others out of the list.
    $perType = @{}
    $normalized | Where-Object { $_.LevelValue -le 2 } | Sort-Object TimeCreated -Descending |
        Where-Object { $type = "$($_.Provider)|$($_.EventId)"; $perType[$type] = 1 + $perType[$type]; $perType[$type] -le 50 } |
        Select-Object -First 500 |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $summaryDir 'Latest_500_Critical_and_Errors.csv') @csvOptions

    $normalized | Group-Object { $_.TimeCreated.Substring(0, 10) } | Sort-Object Name |
        Select-Object @{n='Date';e={$_.Name}}, Count |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $summaryDir 'Events_Timeline_By_Day.csv') @csvOptions

    $normalized | Group-Object Provider, EventId, Level | ForEach-Object {
        $ordered = @($_.Group | Sort-Object TimeCreated)
        [pscustomobject]@{
            Count = $_.Count
            Provider = $ordered[0].Provider
            EventId = $ordered[0].EventId
            Level = $ordered[0].Level
            FirstOccurrence = $ordered[0].TimeCreated
            LastOccurrence = $ordered[-1].TimeCreated
            ExampleMessage = $ordered[-1].Message
        }
    } | Sort-Object Count -Descending |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $summaryDir 'First_Last_Event_Type.csv') @csvOptions

    $normalized | Group-Object Provider, EventId, Level, Message | ForEach-Object {
        $ordered = @($_.Group | Sort-Object TimeCreated)
        [pscustomobject]@{
            Count = $_.Count
            Provider = $ordered[0].Provider
            EventId = $ordered[0].EventId
            Level = $ordered[0].Level
            FirstOccurrence = $ordered[0].TimeCreated
            LastOccurrence = $ordered[-1].TimeCreated
            Message = $ordered[0].Message
        }
    } | Sort-Object Count -Descending |
        Protect-GhacCsv | Export-Csv -LiteralPath (Join-Path $summaryDir 'First_Last_Exact_Message.csv') @csvOptions
}

# --- Collection order and profile gates ---

function Invoke-GhacCollection {
    $allEvents = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $serviceCache = @{}
    try { Export-GhacChannels }
    catch { Write-CollectorLog "FAILED: Event channels :: $($_.Exception.Message)" }
    if ($Profile -eq 'Extended') {
        Invoke-GhacEvidence 'Selected informational event context' { Export-GhacInformationalEvents }
    }
    try { Export-GhacEventViews }
    catch { Write-CollectorLog "FAILED: Event views :: $($_.Exception.Message)" }

    # Current system state.
    Invoke-GhacEvidence 'Computer and OS information' { Export-GhacComputer }
    Invoke-GhacEvidence 'Microsoft Office and Outlook state' { Export-GhacOffice }
    Invoke-GhacEvidence 'Disks and volumes' { Export-GhacVolumes }
    Invoke-GhacEvidence 'Installed software inventory' { Export-GhacSoftware }
    Invoke-GhacEvidence 'Storage reliability and SMART status' { Export-GhacStorage }
    Invoke-GhacEvidence 'Pagefile configuration and usage' { Export-GhacPagefile }
    Invoke-GhacEvidence 'Network configuration' { Export-GhacNetwork }
    Invoke-GhacEvidence 'Problem devices' { Export-GhacDevices }
    Invoke-GhacEvidence 'Automatic services not running' { Export-GhacStoppedServices }
    Invoke-GhacEvidence 'All services' { Export-GhacAllServices }
    Invoke-GhacEvidence 'Signed drivers' { Export-GhacDrivers }
    Invoke-GhacEvidence 'Reliability Monitor records' { Export-GhacReliability }
    Invoke-GhacEvidence 'Microsoft Defender status and threat history' { Export-GhacDefender }

    $ghacTlsNames = @()
    $ghacTlsStatus = 'Unavailable'
    try {
        $availableNames = @(Get-TlsCipherSuite -ErrorAction Stop | ForEach-Object { $_.Name } | Where-Object { $_ })
        $ghacTlsNames = $availableNames
        $ghacTlsStatus = if ($ghacTlsNames.Count) { 'Available' } else { 'Empty' }
    } catch { Write-CollectorLog 'SKIP effective TLS suites unavailable' }
    Invoke-GhacEvidence 'TLS configuration and Schannel events' { Export-GhacTlsConfiguration }
    Invoke-GhacEvidence 'TLS ECC curves' { Export-GhacEccCurves }
    Invoke-GhacEvidence 'Schannel protocol overrides' { Export-GhacSchannelProtocols }
    Invoke-GhacEvidence 'Entra join, WAM and PRT status' { Export-GhacJoinStatus }
    Invoke-GhacEvidence 'Current user AAD broker registration' { Export-GhacBroker }
    Invoke-GhacEvidence 'Windows Update local history' { Export-GhacUpdateHistory }
    Invoke-GhacEvidence 'Windows build history' { Export-GhacBuildHistory }
    Invoke-GhacEvidence 'Boot build history (90 days)' { Export-GhacBootHistory }
    Invoke-GhacEvidence 'Installed updates' { Export-GhacInstalledUpdates }
    Invoke-GhacEvidence 'Scheduled task failures' { Export-GhacTasks }
    Invoke-GhacEvidence 'Crash dump file inventory' { Export-GhacDumps }

    if ($Modules -contains 'CryptoPro') {
        $cryptoDir = Join-Path $workRoot 'modules\cryptopro'
        New-Item -ItemType Directory -Path $cryptoDir -Force | Out-Null
        Invoke-GhacEvidence 'CryptoPro inventory and signatures' { Export-GhacCryptoPro }
    }

    if ($Modules -contains 'SQLServer') {
        $sqlDir = Join-Path $workRoot 'modules\sql-server'
        New-Item -ItemType Directory -Path $sqlDir -Force | Out-Null
        Invoke-GhacEvidence 'SQL Server module' { Export-GhacSqlServer }
    }

    if ($Modules -contains 'RDPWinRM') {
        $rdpDir = Join-Path $workRoot 'modules\rdp-winrm'
        New-Item -ItemType Directory -Path $rdpDir -Force | Out-Null
        Invoke-GhacEvidence 'RDP and WinRM module' { Export-GhacRemoteAccess }
    }

    if ($Modules -contains 'BitLockerRestore') {
        $recoveryDir = Join-Path $workRoot 'modules\bitlocker-restore'
        New-Item -ItemType Directory -Path $recoveryDir -Force | Out-Null
        Invoke-GhacEvidence 'BitLocker and System Restore module' { Export-GhacBitLocker }
    }

    if ($Modules -contains 'EnterpriseSecurity') {
        $securityDir = Join-Path $workRoot 'modules\enterprise-security'
        New-Item -ItemType Directory -Path $securityDir -Force | Out-Null
        Invoke-GhacEvidence 'Enterprise Security module' { Export-GhacEnterpriseSecurity }
    }

    if ($Modules -contains 'Domain') {
        $domainDir = Join-Path $workRoot 'modules\domain'
        New-Item -ItemType Directory -Path $domainDir -Force | Out-Null
        Invoke-GhacEvidence 'Domain Diagnostics module' { Export-GhacDomain }
    }

    $processDir = $stateDir
    Invoke-GhacEvidence 'Process inventory' { Export-GhacProcesses }

    if ($Modules -contains 'DisplayWindows') {
        $displayDir = Join-Path $workRoot 'modules\display-windows'
        New-Item -ItemType Directory -Path $displayDir -Force | Out-Null
        Invoke-GhacEvidence 'Display and Window Placement module' { Export-GhacDisplays }
    }
    Invoke-GhacEvidence 'Startup commands' { Export-GhacStartup }
    Invoke-GhacEvidence 'Native diagnostic commands' { Export-GhacNativeCommands }

    if ($Profile -eq 'Extended') {
        Invoke-GhacEvidence 'DISM ScanHealth' { Export-GhacDismScan }
        Invoke-GhacEvidence 'SFC VerifyOnly' { Export-GhacSfcScan }
        Invoke-GhacEvidence 'CHKDSK Scan' { Export-GhacDiskScan }
        Invoke-GhacEvidence 'DISM package inventory' { Export-GhacDismPackages }
        Invoke-GhacEvidence 'Panther setup evidence' { Export-GhacPanther }
        Invoke-GhacEvidence 'CBS current and archived evidence' { Export-GhacCbs }
    }

    # Summaries for quick triage.
    Invoke-GhacEvidence 'Event summaries' { Export-GhacEventSummaries }
}

# Export-Csv writes nothing but a BOM when there are no rows. Say so in the file.
function Add-GhacEmptyCsvNotes {
    param([string]$Directory)
    Get-ChildItem -LiteralPath $Directory -Recurse -File -Filter '*.csv' | Where-Object { $_.Length -le 3 } | ForEach-Object {
        [pscustomobject]@{Note = 'No records. If this is unexpected, check summary\collector_log.txt for skipped or failed steps.' } |
            Protect-GhacCsv | Export-Csv -LiteralPath $_.FullName @csvOptions
    }
}

function New-GhacPrivateStage {
    param([string]$Directory)
    $path = [IO.Path]::Combine($Directory, ('GHAC-stage-' + [guid]::NewGuid().ToString('N').Substring(0, 12)))
    $null = New-Item -ItemType Directory -Path $path -ErrorAction Stop
    try {
        if ([Environment]::OSVersion.Platform -eq 'Win32NT') {
            $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$sid)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
            Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
            $actual = Get-Acl -LiteralPath $path
            if (-not $actual.AreAccessRulesProtected) { throw 'Private output permissions unavailable.' }
            foreach ($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
                if ($rule.IdentityReference.Value -notin @($sid,'S-1-5-18','S-1-5-32-544')) {
                    throw 'Unexpected permissions on the output folder.'
                }
            }
        }
        return $path
    } catch {
        [IO.Directory]::Delete($path)
        throw
    }
}

function Publish-GhacArchive {
    param([string]$Source, [string]$Destination)
    $tempZip = Join-Path (Split-Path -Parent $Source) ('package-' + [guid]::NewGuid().ToString('N') + '.zip')
    try {
        Compress-Archive -LiteralPath $Source -DestinationPath $tempZip -CompressionLevel Optimal -ErrorAction Stop
        # Same-volume rename preserves the restricted ACL and refuses replacement.
        [IO.File]::Move($tempZip, $Destination)
    } finally {
        if ([IO.File]::Exists($tempZip)) { [IO.File]::Delete($tempZip) }
    }
}

function Resolve-GhacOutputDirectory {
    param([string]$Path)
    if (-not [IO.Path]::IsPathRooted($Path)) { throw 'OutputDirectory must be an absolute path.' }
    $Path = [IO.Path]::GetFullPath($Path)
    if ($Path.TrimEnd('\') -eq [IO.Path]::GetPathRoot($Path).TrimEnd('\')) {
        throw 'The root of a drive cannot be used as OutputDirectory. Select a dedicated folder.'
    }
    # FAT and exFAT have no permissions, so the private folder cannot be protected there.
    if ($Path -match '^[a-z]:\\') {
        $drive = [IO.DriveInfo]::new($Path.Substring(0, 3))
        if ($drive.IsReady -and $drive.DriveFormat -match 'FAT') {
            throw "Drive $($Path.Substring(0, 2)) uses $($drive.DriveFormat), which cannot protect private files. Select a folder on an NTFS drive and copy the ZIP afterwards."
        }
    }
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop | Out-Null }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw 'The path is not a folder.' }
    return $Path
}

# An elevated process may not see a mapped drive chosen before UAC. Ask again
# instead of closing the window together with the error.
function Select-GhacOutputDirectory {
    param([string]$Path, [string]$Default, [bool]$Ask, [bool]$CanAsk)
    while ($true) {
        if ($Ask) {
            Write-Host ''
            Write-Ui 'Select output location:' White
            Write-MenuOption '1' 'Desktop (default)'
            Write-MenuOption '2' 'Current directory'
            Write-MenuOption '3' 'Enter another directory'
            $outputChoice = Read-MenuChoice -Prompt 'Selection' -Allowed @('1','2','3') -Default '1'
            if ($outputChoice -eq '2') { $Path = (Get-Location).Path }
            elseif ($outputChoice -eq '3') { $Path = Read-UiInput 'Enter an absolute output directory' }
            else { $Path = $Default }
        }
        if ([string]::IsNullOrWhiteSpace($Path)) { $Path = $Default }
        try { return Resolve-GhacOutputDirectory $Path }
        catch {
            if (-not $CanAsk) { throw }
            Write-Warning "Output folder unavailable: $Path. $($_.Exception.Message)"
            $Ask = $true
        }
    }
}

function Get-GhacElevationArguments {
    param([string]$ScriptPath, [string]$Folder)
    if ($Folder -match '["\r\n\x00]') { throw 'Invalid output folder.' }
    # The drive root is already excluded. A final backslash would escape the quote.
    return '-NoProfile -ExecutionPolicy Bypass -File "{0}" -OutputDirectory "{1}"' -f $ScriptPath, $Folder.TrimEnd('\')
}

# --- Main: configuration, collection and packaging ---

$systemDir = [Environment]::SystemDirectory
$originalModulePath = $env:PSModulePath
try {
$env:PSModulePath = @(
    "$PSHOME\Modules"
    "$systemDir\WindowsPowerShell\v1.0\Modules"
    ([IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'WindowsPowerShell', 'Modules'))
) -join [IO.Path]::PathSeparator
Write-Banner
$compatibility = Get-CompatibilityInfo
$windowsIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object -TypeName Security.Principal.WindowsPrincipal -ArgumentList $windowsIdentity
$isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$collectionCoverage = if ($isElevated) { 'FULL' } else { 'LIMITED' }
$computer = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'Windows' }

if (-not $Quiet) {
    Write-Ui 'Compatibility check' Cyan
    Write-Ui '-------------------' DarkGray
    Write-UiField 'Computer' $computer White 18
    Write-UiField 'Operating system' $compatibility.OS.Caption White 18
    $windowsDisplay = Get-GhacWindowsDisplay $compatibility.Build
    if ($windowsDisplay.Version) { Write-UiField 'Windows version' $windowsDisplay.Version White 18 }
    Write-UiField 'OS build' $windowsDisplay.Build White 18
    Write-UiField 'Architecture' $(if ([Environment]::Is64BitProcess) { 'x64' } else { 'x86' }) White 18
    Write-UiField 'PowerShell' "$($PSVersionTable.PSVersion)" White 18
    Write-UiField 'PowerShell edition' "$($PSVersionTable.PSEdition)" White 18
    Write-UiField 'Administrator' $(if ($isElevated) { 'Yes' } else { 'No' }) White 18
    Write-Host ''
    $compatColor = if ($compatibility.Overall -eq 'SUPPORTED') { 'Green' } else { 'Red' }
    Write-UiField 'Collector compatibility' $compatibility.Overall $compatColor 23
    $lifecycleColor = if ($compatibility.MicrosoftLifecycle -eq 'SUPPORTED') { 'Green' }
        elseif ($compatibility.MicrosoftLifecycle -match 'OUT OF SUPPORT|NOT SUPPORTED') { 'Red' }
        else { 'Yellow' }
    Write-UiField 'Microsoft OS lifecycle' $compatibility.MicrosoftLifecycle $lifecycleColor 23
    if ($compatibility.SupportEnd) { Write-UiField 'End of support' $compatibility.SupportEnd White 23 }
    $coverageColor = if ($isElevated) { 'Green' } else { 'Yellow' }
    Write-UiField 'Collection coverage' $collectionCoverage $coverageColor 23
    if (-not $compatibility.PowerShellSupported) {
        Write-UiField 'Required PowerShell' '5.1 or later' Red 23
    }
    if (-not $compatibility.OSSupported) {
        Write-UiField 'Required operating system' 'Windows 10 22H2, Windows 11, or Windows Server 2016+' Red 25
    }
    Write-Host ''
}

if (-not $compatibility.PowerShellSupported) {
    Write-Ui ("This collector cannot run in PowerShell $($PSVersionTable.PSVersion).") Red
    Write-Ui 'Windows PowerShell 5.1 or later is required.' Yellow
    Write-Ui ('Then run: powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $collectorScriptName) White
    if (-not $NonInteractive) {
        Write-Host ''
        [void](Read-UiInput 'Press Enter to finish')
    }
    exit 1
}

if (-not $compatibility.ArchitectureSupported) {
    $nativePowerShell = Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    Write-Ui 'This collector requires a 64-bit PowerShell process.' Red
    Write-Ui 'The current process is 32-bit and would produce incomplete registry and product data.' Yellow
    Write-Ui ('Run: "{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}"' -f $nativePowerShell, $PSCommandPath) White
    if (-not $NonInteractive) {
        Write-Host ''
        [void](Read-UiInput 'Press Enter to finish')
    }
    exit 1
}

if (-not $compatibility.OSSupported -and -not $AllowUnsupported) {
    Write-Ui 'This Windows version is not supported.' Red
    Write-Ui 'Use -AllowUnsupported only for a best-effort collection on an unsupported Windows configuration.' Yellow
    if (-not $NonInteractive) {
        Write-Host ''
        [void](Read-UiInput 'Press Enter to finish')
    }
    exit 1
}

$interactive = -not $NonInteractive

if ($interactive -and -not $PSBoundParameters.ContainsKey('Days')) {
    Write-Ui 'Select collection period:' White
    Write-MenuOption '1' '1 day' 15 -NoNewline
    Write-MenuOption '2' '3 days' 15 -NoNewline
    Write-MenuOption '3' '7 days' 15 -NoNewline
    Write-MenuOption '4' '14 days'
    Write-MenuOption '5' '30 days' 15 -NoNewline
    Write-MenuOption '6' '60 days' 15 -NoNewline
    Write-MenuOption '7' '90 days'
    $periodChoice = Read-MenuChoice -Prompt 'Selection' -Allowed @('1','2','3','4','5','6','7') -Default '5'
    $Days = $supportedDays[[int]$periodChoice - 1]
}

if ($interactive -and -not $PSBoundParameters.ContainsKey('Profile')) {
    Write-Host ''
    Write-Ui 'Select diagnostic depth:' White
    Write-MenuOption '1' 'Standard - fast general Windows diagnostics'
    Write-MenuOption '2' 'Extended - deeper checks including read-only CHKDSK, may take 10-30+ minutes'
    $profileChoice = Read-MenuChoice -Prompt 'Selection' -Allowed @('1','2') -Default '1'
    $Profile = if ($profileChoice -eq '2') { 'Extended' } else { 'Standard' }
}

if ($interactive -and -not $PSBoundParameters.ContainsKey('Modules')) {
    Write-Host ''
    Write-Ui 'Select optional modules (comma-separated numbers, or press Enter for none):' White
    Write-MenuOption '1' 'SQL Server' 30 -NoNewline
    Write-MenuOption '2' 'RDP and WinRM'
    Write-MenuOption '3' 'BitLocker and Restore' 30 -NoNewline
    Write-MenuOption '4' 'CryptoPro'
    Write-MenuOption '5' 'Enterprise Security' 30 -NoNewline
    Write-MenuOption '6' 'Domain Diagnostics'
    Write-MenuOption '7' 'Display and Window Placement'
    do {
        $tokens = @((Read-UiInput 'Modules') -split '[,; ]+' | Where-Object { $_ })
        $unknown = @($tokens | Where-Object { $_ -notmatch '^[1-7]$' })
        if ($unknown.Count) { Write-Ui "Unknown selection: $($unknown -join ', '). Use numbers from 1 to 7 separated by commas, for example 1,3." Yellow }
    } while ($unknown.Count)
    $Modules = @($tokens | ForEach-Object { $knownModules[[int]$_ - 1] } | Select-Object -Unique)
}

$periodText = if ($Days -eq 1) { '1 day' } else { "$Days days" }

$defaultOutput = [Environment]::GetFolderPath('Desktop')
if ([string]::IsNullOrWhiteSpace($defaultOutput)) { $defaultOutput = Join-Path $env:USERPROFILE 'Desktop' }
$askOutput = $interactive -and -not $PSBoundParameters.ContainsKey('OutputDirectory')
$OutputDirectory = Select-GhacOutputDirectory $OutputDirectory $defaultOutput $askOutput $interactive

if ($interactive) {
    $estimatedDuration = if ($Profile -eq 'Extended' -and $isElevated) { 'Usually 10-30+ minutes' } else { 'Usually 1-5 minutes' }
    Write-Host ''
    Write-Ui 'Collection plan' Cyan
    Write-Ui '---------------' DarkGray
    Write-UiField 'Collector version' $collectorVersion
    Write-UiField 'Profile' $Profile
    Write-UiField 'Period' $periodText
    Write-UiField 'Modules' $(if ($Modules.Count) { $Modules -join ', ' } else { 'None' })
    Write-UiField 'Output' $OutputDirectory
    Write-Ui 'Use private local storage. Shared folders and OneDrive may expose diagnostics.' Yellow
    Write-UiField 'Estimated duration' $estimatedDuration
    Write-UiField 'Collection coverage' $collectionCoverage $(if ($isElevated) { 'Green' } else { 'Yellow' })
    Write-Host ''
    if ($Profile -eq 'Extended' -and -not $isElevated) {
        Write-Ui 'Without administrator rights DISM, SFC and CHKDSK are skipped. Choose 2 to include them.' Yellow
        Write-Host ''
    }
    elseif ($Profile -eq 'Extended') {
        Write-Ui 'DISM, SFC, and CHKDSK duration depends on disk size and system health.' Yellow
        Write-Host ''
    }

    if ($isElevated) {
        Write-MenuOption '1' 'Start diagnostic collection'
        Write-MenuOption '2' 'Cancel'
        $startChoice = Read-MenuChoice -Prompt 'Selection' -Allowed @('1','2') -Default '1'
        if ($startChoice -eq '2') { Write-Host 'Collection cancelled.'; exit 3 }
    }
    else {
        Write-Ui 'Some event channels and checks require administrative privileges.' Yellow
        Write-MenuOption '1' 'Continue with limited collection'
        Write-MenuOption '2' 'Restart as Administrator (keep output folder, reselect other settings)'
        Write-MenuOption '3' 'Cancel'
        $startChoice = Read-MenuChoice -Prompt 'Selection' -Allowed @('1','2','3') -Default '1'
        if ($startChoice -eq '2') {
            # Keep the original script locked for reading through the UAC handoff.
            $lock = [IO.File]::Open($PSCommandPath, 'Open', 'Read', 'Read')
            try {
                $reader = [IO.StreamReader]::new($lock)
                if ($reader.ReadToEnd() -cne $MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text) {
                    throw 'Script changed since launch. Restart from a trusted copy.'
                }
                $pwshPath = "$systemDir\WindowsPowerShell\v1.0\powershell.exe"
                $arguments = Get-GhacElevationArguments $PSCommandPath $OutputDirectory
                if ($AllowUnsupported) { $arguments += ' -AllowUnsupported' }
                $child = Start-Process -FilePath $pwshPath -Verb RunAs -ArgumentList $arguments -Wait -PassThru -WorkingDirectory $systemDir
                exit $child.ExitCode
            } catch {
                Write-Warning "Elevation failed or cancelled: $($_.Exception.Message)"
                if ((Read-MenuChoice -Prompt '1 Continue limited, 2 Cancel' -Allowed @('1','2') -Default '2') -eq '2') { exit 3 }
            } finally { $lock.Dispose() }
        }
        if ($startChoice -eq '3') { Write-Host 'Collection cancelled.'; exit 3 }
    }
}

$started = Get-Date
$startTime = $started.AddDays(-$Days)
$dateStamp = $started.ToString('yyyy-MM-dd')
$timeStamp = $started.ToString('HHmmss')
$coverageName = if ($isElevated) { 'Full' } else { 'Limited' }
$packageName = "GHAC-Windows-Diagnostic-Logs-${computer}-${dateStamp}-${timeStamp}-${Days}d-${Profile}-${coverageName}-v${collectorVersion}"
$zipPath = Join-Path $OutputDirectory ($packageName + '.zip')
if (Test-Path -LiteralPath $zipPath) { throw 'Output ZIP already exists. Choose another destination or retry later.' }
$stage = New-GhacPrivateStage $OutputDirectory
$keepStage = $false
try {
$workRoot = Join-Path $stage $packageName
$eventsDir = Join-Path $workRoot 'events'
$stateDir = Join-Path $workRoot 'state'
$summaryDir = Join-Path $workRoot 'summary'
$collectorLog = Join-Path $summaryDir 'collector_log.txt'

New-Item -ItemType Directory -Force -Path $eventsDir, $stateDir, $summaryDir | Out-Null
$collectorFailures = New-Object -TypeName 'System.Collections.Generic.List[string]'
$collectorWarnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
$collectorSkips = New-Object -TypeName 'System.Collections.Generic.List[string]'
$healthResults = @{}
$damagedFiles = New-Object -TypeName 'System.Collections.Generic.List[object]'

Write-CollectorLog "Collection period: $($startTime.ToString('yyyy-MM-dd HH:mm:ss')) -- $($started.ToString('yyyy-MM-dd HH:mm:ss'))"
Write-CollectorLog "PowerShell: $($PSVersionTable.PSVersion); elevated: $isElevated"

$quickEdit = Set-GhacQuickEdit $false
try { Invoke-GhacCollection }
finally { if ($quickEdit) { $null = Set-GhacQuickEdit $true } }

$collectionFinished = Get-Date
# From here a failure must not cost the collected evidence.
$keepStage = $true
Add-GhacEmptyCsvNotes $workRoot
$collectionDuration = $collectionFinished - $started
$collectionDurationText = Format-Duration $collectionDuration
Write-CollectorLog "Collection phase completed in $collectionDurationText"

$moduleText = if ($Modules.Count) { $Modules -join ', ' } else { 'None' }
$eventLevelText = if ($Profile -eq 'Extended') { 'Critical, Error, Warning, and selected Information' } else { 'Critical, Error, Warning' }
$failureCount = $collectorFailures.Count
$warningCount = $collectorWarnings.Count
$skipCount = $collectorSkips.Count
$collectionResult = if ($failureCount -gt 0) { 'COMPLETED WITH ISSUES' } else { 'COMPLETED' }
$failedStepsText = if ($failureCount -gt 0) {
    "`r`nFailed collection steps:`r`n  " + ($collectorFailures -join "`r`n  ")
}
else { '' }
$healthLines = foreach ($name in $healthFiles.Keys) { '  {0,-16} : {1}' -f $name, (Get-GhacHealthText $name) }
if ($damagedFiles.Count) { $healthLines = @($healthLines) + "  Damaged files    : $($damagedFiles.Count) - see state\Damaged_System_Files.csv" }
elseif ($healthResults['SFC'] -eq 'DAMAGE FOUND' -or $healthResults['DISM ScanHealth'] -eq 'DAMAGE FOUND') { $healthLines = @($healthLines) + '  Damaged files    : names not found in CBS.log' }
$healthText = @($healthLines) -join "`r`n"
$collectionSummary = @"
GIVE HER ANOTHER CHANCE - COLLECTION SUMMARY
=============================================

Collector version   : $collectorVersion
Computer            : $computer
Operating system    : $($compatibility.OS.Caption)
OS build            : $($compatibility.Build)
PowerShell          : $($PSVersionTable.PSVersion)
PowerShell edition  : $($PSVersionTable.PSEdition)
Process architecture: x64
Administrator       : $isElevated
Collection coverage : $collectionCoverage
Compatibility       : $($compatibility.Overall)
Microsoft lifecycle : $($compatibility.MicrosoftLifecycle)
Profile             : $Profile
Optional modules    : $moduleText
Period              : $periodText
Event levels        : $eventLevelText
Period start        : $($startTime.ToString('yyyy-MM-dd HH:mm:ss K'))
Collected at        : $($started.ToString('yyyy-MM-dd HH:mm:ss K'))
Collection finished : $($collectionFinished.ToString('yyyy-MM-dd HH:mm:ss K'))
Collection duration : $collectionDurationText
Collection result   : $collectionResult
Failed steps        : $failureCount
Warnings            : $warningCount
Skipped sources     : $skipCount
$failedStepsText
Windows health checks:
$healthText

Start analysis with the health checks above, then:
  1. summary\Top_Provider_EventID_Level.csv
  2. summary\Events_Timeline_By_Day.csv
  3. summary\First_Last_Event_Type.csv
  4. summary\First_Last_Exact_Message.csv
  5. summary\Latest_500_Critical_and_Errors.csv
  6. summary\collector_log.txt

This summary reports collected evidence. It does not automatically diagnose
or repair the computer.
"@
$collectionSummary | Set-Content -LiteralPath (Join-Path $summaryDir 'Collection_Summary.txt') @textOptions

$readme = @"
GIVE HER ANOTHER CHANCE
=======================

Windows Diagnostic Collection Script
Deus & Umbra

HOW TO RUN
==========

One-time launch in the built-in Windows PowerShell without changing the
system-wide execution policy:

  powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\$collectorScriptName"

PowerShell 7 remains compatible and can be used when already installed:

  pwsh.exe -NoProfile -ExecutionPolicy Bypass -File ".\$collectorScriptName"

Alternative launch after removing the downloaded-file mark:

  Unblock-File ".\$collectorScriptName"
  & ".\$collectorScriptName"

Run PowerShell as Administrator when FULL collection coverage is required.
The Bypass option above applies only to that PowerShell process and does not
change the configured execution policy for the computer or user.

DESCRIPTION
===========

Give Her Another Chance is a diagnostic collection script for
supported Windows client and server operating systems. It collects Windows
event data, system state information, health-check results, and selected
diagnostic metadata into a human-readable evidence package.

The collector does not automatically repair the system or change its
configuration.

COLLECTION INFORMATION
======================

Collector version         : $collectorVersion
Computer                  : $computer
Operating system          : $($compatibility.OS.Caption)
Operating system build    : $($compatibility.Build)
PowerShell version        : $($PSVersionTable.PSVersion)
PowerShell edition        : $($PSVersionTable.PSEdition)
Process architecture      : x64
Administrative privileges : $isElevated
Collection coverage       : $collectionCoverage
Collector compatibility   : $($compatibility.Overall)
Microsoft OS lifecycle    : $($compatibility.MicrosoftLifecycle)
Profile                   : $Profile
Optional modules          : $moduleText
Collection period         : $periodText
Period start              : $($startTime.ToString('yyyy-MM-dd HH:mm:ss K'))
Collected at              : $($started.ToString('yyyy-MM-dd HH:mm:ss K'))
Collection finished       : $($collectionFinished.ToString('yyyy-MM-dd HH:mm:ss K'))
Collection duration       : $collectionDurationText
Event levels              : $eventLevelText
Collection result         : $collectionResult
Failed steps              : $failureCount
Warnings                  : $warningCount
Skipped sources           : $skipCount
$failedStepsText
WINDOWS HEALTH CHECKS
=====================

$healthText

UNKNOWN means that the result was not recognized, for example on a Windows
version in another language. Open the named file and read the result there.

WHERE TO START
==============

1. Open summary\Collection_Summary.txt. It also lists the health check results.
2. Review summary\Events_Timeline_By_Day.csv.
3. Review summary\Top_Provider_EventID_Level.csv.
4. Review summary\First_Last_Event_Type.csv.
5. Use summary\First_Last_Exact_Message.csv when exact message matching matters.
6. Check summary\collector_log.txt for warnings, skipped sources, or failures.
7. Use events\, state\, and modules\ for detailed investigation.

DIRECTORY STRUCTURE
===================

events\
  Windows events exported as readable UTF-8 CSV. Raw EVTX files are not used.

state\
  Current operating system, hardware, display, disk, network, service, driver,
  storage reliability, SMART prediction, installed software, pagefile, update,
  scheduled task, startup, Microsoft Defender, Office, Outlook, Outlook add-in,
  process inventory, and health-check information.

summary\
  Event counts, timelines, top providers, first/last occurrence information,
  recent critical events, and the collector's own execution log.

modules\
  Data produced by optional diagnostic modules selected at startup. This
  directory is absent when no optional modules were selected.

  Display and Window Placement records active display geometry and top-level
  window placement without retaining raw window titles.

FILE FORMAT GUIDE
=================

CSV, JSON, and TXT files use UTF-8 with BOM for consistent behavior in
Windows PowerShell 5.1, PowerShell 7, and Microsoft Excel. Parsers that expose
the BOM as text should use an encoding mode such as Python's utf-8-sig.

TXT
  Plain UTF-8 text intended for direct reading.

CSV
  Tabular UTF-8 data. Open it in Excel, LibreOffice Calc, PowerShell, or a
  text editor.

  Text that a spreadsheet could run as a formula starts with an added
  apostrophe. Remove it when comparing such a value with the original.

  In Installed_Software.csv, RegistryView identifies the uninstall registry
  view and does not prove application architecture. In
  Storage_Reliability_Counters.csv, raw temperature values are preserved;
  TemperatureC is populated only when TemperatureAvailable is True.

JSON
  Structured UTF-8 data intended mainly for automated processing. It can
  also be opened in any text editor.

ZIP
  Container holding the complete diagnostic package.

INTERACTIVE AND AUTOMATION MODES
================================

By default, the collector prompts only for values that were not supplied as
command-line parameters and asks for final confirmation. Supplying -Quiet
reduces banner and progress output but does not disable required prompts.

Use -NoColor to keep the full console output while disabling colored status
text. This is useful for basic consoles, RMM tools, or copied transcripts.

Use -NonInteractive for automation. In that mode, supplied parameters and
documented defaults are used without prompts or confirmation.

When administrative privileges are unavailable, interactive mode offers a
choice to continue with LIMITED coverage, restart as Administrator, or cancel.

The Extended profile runs DISM ScanHealth, SFC VerifyOnly, and CHKDSK.
None of them repairs anything. CHKDSK runs in read-only mode: it can stop at the
first serious error, and on a volume in use it can report errors that are not
real. Confirm findings before repairing. These checks may take 10-30 minutes or
longer on a slow, large, or unhealthy disk.

ADDITIONAL EVIDENCE IN 2.10
==========================
Standard includes TLS_Configuration.json, optional ECC curve output, Schannel
protocol overrides and matching Schannel events from the selected period.
Missing values can mean OS defaults. Name checks are heuristic. Current TLS
settings do not establish the cause of historical events.
Entra_Status and AAD_Broker describe the running account. WAM results can
differ when elevated. Missing fields are unknown. No raw dsregcmd dump.
Windows Update history covers all retained local entries. Build history uses
available Source OS keys and up to 90 days of retained boot events, independent
of the event window. Logs can roll over and update history can be reset.
Extended includes DISM package inventory when elevated, filtered Panther
setupact and current CBS plus up to 90 days of retained CBS archives. Only
selected fields are included, up to about 8 MiB per source. Columns are line
number, time, category, HRESULT, KB and build. Empty fields mean no match.
Review CBS_Source_Index and collector log for unavailable sources.
Damaged_System_Files.csv names the files that DISM and SFC reported in this run.

EVENT FILE COLUMNS
==================

TimeCreated  Local event creation time including time-zone information.
Level        Critical, Error, Warning, or selected Information level.
LogName      Windows event log or operational channel.
Provider     Component that generated the event.
EventId      Numeric event identifier assigned by the provider.
RecordId     Sequence number inside the original event log.
ProcessId    Process associated with the event, when available.
ThreadId     Thread associated with the event, when available.
UserId       Security identifier recorded by Windows, when available.
MachineName  Computer that generated the event.
Message      Filtered Windows event message. It remains in the language used
             by the operating system.

SUMMARY FILES
=============

Collection_Summary.txt
  Short factual description of this collection.

Events_By_Log.csv
  Number of exported events grouped by event log.

Events_Timeline_By_Day.csv
  Daily event counts for the selected period.

Top_Providers.csv
  Providers producing the largest number of exported events.

Top_Provider_EventID_Level.csv
  Most frequent Provider, Event ID, and Level combinations.

First_Last_Event_Type.csv
  Count, first occurrence, and last occurrence grouped by Provider, Event ID,
  and Level. Dynamic values inside messages do not split the event type.

First_Last_Exact_Message.csv
  Count, first occurrence, and last occurrence for repeated messages after filtering.

Latest_500_Critical_and_Errors.csv
  Most recent critical and error events, limited to 500 records and to 50 for
  each Provider and Event ID. The files in events\ hold all of them.

collector_log.txt
  Collection progress, skipped sources, warnings, and collection failures.

PRIVACY AND LIMITATIONS
=======================

Service and startup commands keep the program path only. An unquoted path
with spaces is kept up to a known extension such as .exe, otherwise it may be
truncated. Event messages, reliability records and SQL ERRORLOG excerpts use
best-effort filtering that replaces recognized secret values. Review all
reports for credentials, serial numbers, MAC addresses and personal data.
The ZIP is not encrypted. Never upload a diagnostic archive to a public issue.

The collector never intentionally collects:

  - passwords or saved credentials;
  - Credential Manager contents;
  - certificate private keys;
  - BitLocker recovery passwords or key packages;
  - Wi-Fi keys;
  - VPN passwords or authentication tokens;
  - browser cookies, browser storage, or browsing history;
  - the Windows Security event log;
  - memory dumps or process dump contents;
  - user documents;
  - registry secrets or DPAPI data;
  - SSH private keys;
  - complete environment variable contents;
  - process command lines, process environment variables, or process memory;
  - raw window titles;
  - packet captures or network traffic contents;
  - database contents, MDF files, or LDF files;
  - Outlook email, mailbox or profile contents, addresses, attachments,
    OST/PST contents, or Office documents.

The package may contain operational identifiers such as computer names,
internal domain names, IP addresses, user names present in Windows event
messages, email addresses present in Windows event messages, service names,
local file paths, and Microsoft Defender detection metadata. Treat the package
as internal diagnostic information and do not publish it publicly.

COLLECTION LIMITATIONS
======================

A missing or disabled Windows event channel is not necessarily a system
problem. No matching events means that no events matched the selected period
and severity. Some Windows editions do not provide every operational channel.
Some checks require administrative privileges. The collector records skipped
or failed steps and continues whenever possible. A step with skipped sources,
warnings or failures ends with END or FAILED. OK describes collection only.
See collector_log.txt for native command results. Health check findings are
listed in summary\Collection_Summary.txt. A scan warning can
also indicate an incomplete check. Elevated checks are skipped in LIMITED.

A CSV without matching records holds a single Note column that says so.

Dump_Files_Inventory_ONLY.csv lists dumps of any age. InSelectedPeriod marks the
ones from the collection period. It contains filenames and metadata only. It never
contains dump file contents.
"@
$readme | Set-Content -LiteralPath (Join-Path $workRoot 'README.txt') @textOptions

Write-CollectorLog 'Creating ZIP archive'
$collectedFileCount = @(Get-ChildItem -LiteralPath $workRoot -File -Recurse).Count
Publish-GhacArchive $workRoot $zipPath
$keepStage = $false
$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
$zipSizeMB = (Get-Item -LiteralPath $zipPath).Length / 1MB
$zipSizeText = $zipSizeMB.ToString('0.00', [Globalization.CultureInfo]::InvariantCulture)
$totalFinished = Get-Date
$totalDurationText = Format-Duration ($totalFinished - $started)

} catch {
    if ($keepStage) { Write-Warning "The ZIP was not created: $($_.Exception.Message)" }
    throw
} finally {
    if ($keepStage) {
        Write-Warning "The collected files are kept unencrypted in: $workRoot"
        # The elevated window would close together with this message.
        if ($interactive) { [void](Read-UiInput 'Press Enter to finish') }
    } elseif (-not $KeepWorkingDirectory) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    } else {
        Write-Host "Retained working folder: $stage"
    }
}

if (-not $Quiet) {
    $completionColor = if ($failureCount -gt 0) { 'Yellow' } else { 'Green' }
    $completionText = if ($failureCount -gt 0) { '          COLLECTION COMPLETED WITH ISSUES          ' } else { '               COLLECTION COMPLETED                 ' }
    Write-Ui
    Write-Ui '+----------------------------------------------------+' DarkGray
    Write-Ui '|' DarkGray -NoNewline
    Write-Ui $completionText $completionColor -NoNewline
    Write-Ui '|' DarkGray
    Write-Ui '+----------------------------------------------------+' DarkGray
    Write-Ui
    Write-UiField 'Package' $zipPath Cyan 15
    Write-UiField 'Files collected' "$collectedFileCount" White 15
    Write-UiField 'Package size' "$zipSizeText MB" White 15
    Write-UiField 'Total duration' $totalDurationText White 15
    Write-UiField 'Failed steps' "$failureCount" $(if ($failureCount -gt 0) { 'Red' } else { 'Green' }) 15
    $warningDisplay = if ($warningCount -gt 0) { "$warningCount - see collector_log.txt" } else { '0' }
    $skipDisplay = if ($skipCount -gt 0) { "$skipCount - see collector_log.txt" } else { '0' }
    Write-UiField 'Warnings' $warningDisplay $(if ($warningCount -gt 0) { 'Yellow' } else { 'Green' }) 15
    Write-UiField 'Skipped sources' $skipDisplay $(if ($skipCount -gt 0) { 'DarkGray' } else { 'Green' }) 15
    Write-UiField 'SHA-256' $zipHash DarkGray 15
    if ($healthResults.Count) { Write-Host ''; Write-Ui 'Windows health checks' Cyan }
    foreach ($name in $healthFiles.Keys) {
        if (-not $healthResults.Contains($name)) { continue }
        $healthColor = switch ($healthResults[$name]) { 'No damage found' { 'Green' } 'DAMAGE FOUND' { 'Red' } default { 'Yellow' } }
        Write-UiField $name (Get-GhacHealthText $name) $healthColor 16
    }
    if ($damagedFiles.Count) { Write-UiField 'Damaged files' "$($damagedFiles.Count) - see state\Damaged_System_Files.csv" Red 16 }
    if ($failureCount -gt 0) {
        Write-Host ''
        Write-Ui 'Failed collection steps:' Red
        foreach ($failure in $collectorFailures) { Write-Ui "  $failure" Red }
    }
    Write-Host ''
    Write-Ui 'You gave her a chance. Now feed the Deep.' Cyan
}

if ($interactive) {
    Write-Host ''
    [void](Read-UiInput 'Press Enter to finish')
}

if ($failureCount -gt 0) { exit 2 }
} finally {
    $env:PSModulePath = $originalModulePath
}
