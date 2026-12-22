# Exercise the native wrapper on both Windows engines.
$before = $collectorFailures.Count
Invoke-TextCommand 'stderr.txt' { & $hostExe -NoProfile -NonInteractive -Command '[Console]::Error.WriteLine(12345); Write-Output 67890; exit 0' }
$captured = Get-Content -LiteralPath (Join-Path $root 'stderr.txt') -Raw
Assert-Check ($collectorFailures.Count -eq $before -and $captured -match '67890' -and $captured -match '12345') 'Mixed stderr and stdout, exit zero'
Assert-Check ($ErrorActionPreference -eq 'Stop') 'Native error policy stays local'
Invoke-TextCommand 'missing.txt' { & (Join-Path $root 'nonexistent.exe') }
Assert-Check ($collectorFailures.Count -eq ($before + 1)) 'Missing native executable'

# Long commands show progress on the console only. Output and exit code stay the same.
$fakeScan = {
    & $hostExe -NoProfile -NonInteractive -Command "'Version: 10.0'; '[=====      20.0%          ]'; Start-Sleep 2; '[==== 84,3% ]'; Start-Sleep 1; 'Done 55%'; exit 7"
}
$plain = @(& $fakeScan)
$console = [Console]::Out
$screen = [IO.StringWriter]::new()
[Console]::SetOut([IO.TextWriter]::Synchronized($screen))
try { $shown = @(Show-GhacProgress 'Test scan' $fakeScan -Visible $true) } finally { [Console]::SetOut($console) }
$progressExit = $LASTEXITCODE
Assert-Check ($progressExit -eq 7 -and ($shown -join '|') -ceq ($plain -join '|')) 'Progress keeps output and exit code'
$frames = $screen.ToString()
Assert-Check ($plain.Count -eq 4 -and $frames -match 'Test scan: running 00:00:0\d, 20\.0%' -and $frames -match ', 84,3%' -and $frames -notmatch '55%') 'Progress shows time and percentage'
Assert-Check ($frames -match '\r +\r$') 'Progress line is cleared'
$hidden = @(Show-GhacProgress 'Test scan' { 'quiet' })
Assert-Check ($hidden.Count -eq 1 -and $hidden[0] -eq 'quiet') 'Quiet mode has no progress'
$wasEnabled = Set-GhacQuickEdit $false
try { Assert-Check ($wasEnabled -is [bool]) 'QuickEdit change is safe without a console' }
finally { if ($wasEnabled) { $null = Set-GhacQuickEdit $true } }

$screen = [IO.StringWriter]::new()
[Console]::SetOut([IO.TextWriter]::Synchronized($screen))
try { $null = Show-GhacProgress 'CHKDSK Scan' { 'Progress: 555044 of 950384 done; Stage: 58%; Total: 61%; ETA:   0:00:11 ...'; Start-Sleep 1 } -Visible $true } finally { [Console]::SetOut($console) }
Assert-Check ($screen.ToString() -match 'CHKDSK Scan: running 00:00:\d\d, 61%') 'CHKDSK shows its total percentage'

# Reuse the real argument block in a child shell without starting collection.
$prefix = $ast.Extent.Text.Split([string[]]@('# --- Console and compatibility ---'),[StringSplitOptions]::None)[0]
$probePath = Join-Path $root 'params.ps1'
($prefix + '$Modules -join ","') | Set-Content -LiteralPath $probePath @textOptions
$chosen = & $hostExe -NoProfile -NonInteractive -File $probePath -Modules 'SQLServer,Domain'
Assert-Check ($LASTEXITCODE -eq 0 -and $chosen -eq 'SQLServer,Domain') 'File argument module list'
$chosen = & $probePath -Modules @('SQLServer','ProcessInventory','Domain')
Assert-Check ($chosen -eq 'SQLServer,Domain') 'Array and legacy module'
$invalid = $false
try { & $probePath -Modules 'Domain,BadName' } catch { $invalid = $_.Exception.Message -like '*Unknown GHAC module*' }
Assert-Check $invalid 'Unknown module rejected'

function Get-WinEvent($ListLog,$FilterHashtable) {
    if ($ListLog -eq 'Restricted') { throw [UnauthorizedAccessException]::new('Acces refuse') }
    if ($ListLog -eq 'Wrapped') {
        # The shape Get-WinEvent really produces: localized text, cause in InnerException.
        $cause = [UnauthorizedAccessException]::new('Operation non autorisee')
        Write-Error -Exception ([Exception]::new('Journal inaccessible', $cause)) -ErrorId LogInfoUnavailable -ErrorAction Stop
    }
    if ($ListLog -eq 'Missing') { Write-Error 'Absent' -ErrorId NoMatchingLogsFound -ErrorAction Stop }
    if ($ListLog -eq 'Broken') { throw 'Unexpected read failure' }
    if ($ListLog) { return [pscustomobject]@{IsEnabled=$true} }
    Write-Error 'Aucun evenement' -ErrorId NoMatchingEventsFound -ErrorAction Stop
}
$prior = $collectorFailures.Count
$skips = $collectorSkips.Count
$null = Export-EventChannel 'Empty' 'e.csv'
Export-GhacInformationalEvents
Assert-Check ($collectorFailures.Count -eq $prior -and $collectorSkips.Count -eq $skips) 'Localized empty channel and informational query'
$null = Export-EventChannel 'Restricted' 'r.csv'
$null = Export-EventChannel 'Missing' 'm.csv'
Assert-Check ($collectorSkips.Count -eq ($skips + 2) -and $collectorSkips[-2] -match 'requires elevation' -and $collectorSkips[-1] -match 'unavailable') 'Localized access and missing log'
$null = Export-EventChannel 'Wrapped' 'w.csv'
Assert-Check ($collectorFailures.Count -eq $prior -and $collectorSkips[-1] -match 'requires elevation: Wrapped') 'Localized access denied inside LogInfoUnavailable'
$null = Export-EventChannel 'Broken' 'b.csv'
Assert-Check ($collectorFailures.Count -eq ($prior + 1)) 'Unknown event errors remain failures'

function Get-CimInstance { }
function Test-Path([Alias("LiteralPath")]$Path) {
    if ($Path -like 'HKLM:*') { return $false }
    Microsoft.PowerShell.Management\Test-Path -LiteralPath $Path
}
$sqlDir = $root
$savedProgramFiles = $env:ProgramFiles
try {
    $env:ProgramFiles = $root
    foreach ($instance in 'SQL A','SQL_A','SQL_B') {
        $dir = Join-Path $root "Microsoft SQL Server/$instance/MSSQL/Log"
        $null = New-Item -ItemType Directory -Path $dir -Force
        Set-Content -LiteralPath (Join-Path $dir 'ERRORLOG') -Value $instance
    }
    Export-GhacSqlServer
    $tails = @(Get-ChildItem -LiteralPath $root -Filter 'SQL_ERRORLOG_*.txt' | Get-Content)
    Assert-Check ($tails.Count -eq 3 -and $tails -contains 'SQL A' -and $tails -contains 'SQL_A' -and $tails -contains 'SQL_B') 'Distinct SQL logs despite sanitized name collisions'
} finally { $env:ProgramFiles = $savedProgramFiles }

# Substitute native output at the boundary. No domain tools are run.
function Invoke-GhacNativeOutput {
    param([scriptblock]$Command)
    if ($Command.ToString() -match 'dsgetdc') { & $hostExe -NoProfile -NonInteractive -Command 'Write-Output unavailable; exit 5' }
    else { & $hostExe -NoProfile -NonInteractive -Command 'Write-Output continued; exit 0' }
}
function Get-CimInstance { [pscustomobject]@{PartOfDomain=$true; Domain='test.invalid'} }
$domainDir = $root
$isElevated = $true
$prior = $collectorFailures.Count
Invoke-GhacEvidence 'Domain fixture' { Export-GhacDomain }
Assert-Check ($collectorFailures.Count -eq ($prior + 1) -and $collectorFailures[-1] -match 'Domain_Controller_Discovery.txt exit 5') 'Failed domain utility counted'
Assert-Check ((Get-Content (Join-Path $root 'Computer_Group_Policy_Result.txt') -Raw).Trim() -eq 'continued') 'Domain utilities continue after failure'

# A percentage split across the 4096-byte read boundary must still be visible.
$payload = [Text.Encoding]::Unicode.GetBytes(('x' * 2047) + "67 %`r101%")
$source = [IO.MemoryStream]::new($payload)
$target = [IO.MemoryStream]::new()
$screen = [IO.StringWriter]::new()
[Console]::SetOut([IO.TextWriter]::Synchronized($screen))
try {
    $emitted = @(Show-GhacProgress 'SFC VerifyOnly' {
        param($Progress)
        Copy-GhacSfcOutput $source $target $Progress
        Start-Sleep -Milliseconds 1200
    } -Visible $true)
} finally { [Console]::SetOut($console) }
Assert-Check ($screen.ToString() -match 'SFC VerifyOnly: running 00:00:\d\d, 67%') 'Live SFC percentage beside timer'
Assert-Check ($emitted.Count -eq 0 -and [Convert]::ToBase64String($payload) -ceq [Convert]::ToBase64String($target.ToArray())) 'SFC bytes unchanged and no pipeline output'
$source.Position = 0
$target.SetLength(0)
Show-GhacProgress 'SFC VerifyOnly' { param($Progress) Copy-GhacSfcOutput $source $target $Progress } -Visible $false
Assert-Check ($target.Length -eq $payload.Length) 'Hidden SFC progress retains report'
$progressState = @{ Percent = '' }
foreach ($sample in 'Waiting', 'Verification 1% complete.', '49% 100%') {
    $src = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($sample))
    Copy-GhacSfcOutput $src ([IO.Stream]::Null) $progressState
    $expected = switch ($sample) { 'Waiting' { '' } '49% 100%' { ', 100%' } default { ', 1%' } }
    Assert-Check ($progressState.Percent -ceq $expected) "SFC display for $sample"
}
