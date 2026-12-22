# Health check verdicts, damaged file names, empty reports and kept evidence.
foreach ($name in 'Get-GhacHealthResult','Set-GhacHealthResult','Get-GhacHealthText','Get-GhacDamagedFiles',
    'Export-GhacDamagedFiles','Export-GhacDumps','Format-GhacDate') {
    . ([scriptblock]::Create(($definitions | Where-Object Name -eq $name).Extent.Text))
}
$cases = @(
    ,@('DISM ScanHealth', 'The component store is repairable. The operation completed successfully.', 0, 'DAMAGE FOUND')
    ,@('DISM ScanHealth', 'The component store cannot be repaired.', 0, 'DAMAGE FOUND')
    ,@('DISM CheckHealth', 'No component store corruption detected.', 0, 'No damage found')
    ,@('DISM ScanHealth', 'No component store corruption detected.', 87, 'UNKNOWN')
    ,@('SFC', "Windows Resource Protection found integrity`r`nviolations.", 0, 'DAMAGE FOUND')
    ,@('SFC', "Windows Resource Protection did not find any integrity`r`nviolations.", 0, 'No damage found')
    ,@('SFC', 'Windows Resource Protection could not perform the requested operation.', 0, 'UNKNOWN')
    ,@('SFC', 'La protection des ressources Windows a termine.', 0, 'UNKNOWN')
    ,@('SFC', '', 0, 'UNKNOWN')
    ,@('CHKDSK', 'Text in any language', 0, 'No damage found')
    ,@('CHKDSK', 'Text in any language', 3, 'ERRORS REPORTED OR CHECK INCOMPLETE')
    ,@('CHKDSK', 'Text in any language', 50, 'UNKNOWN')
    ,@('CHKDSK', '', 0, 'UNKNOWN')
)
foreach ($case in $cases) {
    Assert-Check ((Get-GhacHealthResult $case[0] $case[1] $case[2]) -ceq $case[3]) "$($case[0]) exit $($case[2]) is $($case[3])"
}

$healthResults = @{}
$isElevated = $true
$Profile = 'Extended'
$warningsBefore = $collectorWarnings.Count
Invoke-TextCommand 'DISM_ScanHealth.txt' {
    & $hostExe -NoProfile -NonInteractive -Command "'[===   20.0%   ]'; '[=== 100.0% ===]'; 'The component store is repairable.'; exit 0"
} -RequiresElevation -HealthCheck 'DISM ScanHealth'
Assert-Check ($healthResults['DISM ScanHealth'] -eq 'DAMAGE FOUND' -and $collectorWarnings.Count -eq ($warningsBefore + 1)) 'Damage with exit 0 is a warning'
$saved = Get-Content -LiteralPath (Join-Path $root 'DISM_ScanHealth.txt') -Raw
Assert-Check ($saved -notmatch '%' -and $saved -match 'repairable') 'Saved scan report has the result and no progress lines'
Invoke-TextCommand 'thrown.txt' { throw 'Synthetic' } -HealthCheck 'CHKDSK'
Assert-Check ((Get-GhacHealthText 'CHKDSK') -like 'UNKNOWN - see *') 'A check that could not start is unknown'
Assert-Check ((Get-GhacHealthText 'SFC') -eq 'Not run') 'Missing check'
$isElevated = $false
Assert-Check ((Get-GhacHealthText 'SFC') -like '*administrator*') 'Check needs elevation'
$isElevated = $true
$Profile = 'Standard'
Assert-Check ((Get-GhacHealthText 'SFC') -like '*Extended*') 'Check needs Extended'

# Line shapes recorded on Windows Server 2025 with deliberately damaged files.
$stamp = '2026-12-21 10:00:00, Info                  '
$store = 'amd64_microsoft-windows-winver_31bf3856ad364e35_10.0.26100.1_none_b345269d05057414'
$cbs = Join-Path $root 'CBS.log'
@(
    "2026-12-20 10:00:00, Info                  CBS    (p)`tCSI Payload Corrupt`t(n)`t`t`t$store\old.exe"
    "${stamp}CBS    (p)`tCSI Payload Corrupt`t(n)`t`t`t$store\winver.exe"
    "${stamp}CBS    `tCSI Payload Corruption:`t1"
    "${stamp}CSI    000000a0 [SR] Repairing file \??\C:\Windows\System32\\charmap.exe from store"
    "${stamp}CSI    000001ad [SR] Cannot repair member file [l:10]'winver.exe' of Microsoft-Windows-winver, version 10.0.26100.1, arch amd64, nonSxS, pkt {l:8 b:31bf3856ad364e35} in the store, hash mismatch"
    "${stamp}CSI    000001af [SR] Cannot repair member file [l:10]'winver.exe' of Microsoft-Windows-winver, version 10.0.26100.1, arch amd64, nonSxS, pkt {l:8 b:31bf3856ad364e35} in the store, hash mismatch"
    "${stamp}CSI    000001b0 [SR] This component was referenced by [l:149]'Microsoft-Windows-Server-Features'"
    "${stamp}CSI    000001b5 [SR] Could not reproject corrupted file \??\C:\Windows\System32\\winver.exe; source file in store is also corrupted"
    "${stamp}CSI    000001b6 [SR] Verify complete"
) | Set-Content -LiteralPath $cbs @textOptions
$healthResults = @{ 'SFC' = 'UNKNOWN'; 'DISM ScanHealth' = 'DAMAGE FOUND' }
$damagedFiles = [Collections.Generic.List[object]]::new()
$startedBefore = $started
$started = [datetime]'2026-12-21'
Export-GhacDamagedFiles @(Get-Item -LiteralPath $cbs)
$started = $startedBefore
$rows = @(Import-Csv -LiteralPath (Join-Path $root 'Damaged_System_Files.csv'))
Assert-Check ($rows.Count -eq 4 -and ($rows.File -join '|') -ceq 'winver.exe|C:\Windows\System32\charmap.exe|winver.exe|C:\Windows\System32\winver.exe') 'Damaged files of this run, each once'
Assert-Check ($rows[0].Check -eq 'DISM ScanHealth' -and $rows[0].Component -eq $store -and $rows[2].Component -eq 'Microsoft-Windows-winver') 'Damaged component'
Assert-Check ($healthResults['SFC'] -eq 'DAMAGE FOUND') 'CBS.log settles an unrecognized SFC result'

$note = Join-Path $root 'notes'
$null = New-Item -ItemType Directory -Path $note
@() | Export-Csv -LiteralPath (Join-Path $note 'none.csv') @csvOptions
[pscustomobject]@{A = 1 } | Export-Csv -LiteralPath (Join-Path $note 'some.csv') @csvOptions
Add-GhacEmptyCsvNotes $note
Assert-Check ((Import-Csv -LiteralPath (Join-Path $note 'none.csv')).Note -like 'No records*') 'Empty CSV explains itself'
Assert-Check ((Import-Csv -LiteralPath (Join-Path $note 'some.csv')).A -eq '1') 'CSV with rows is unchanged'

$blank = [pscustomobject]@{TimeCreated=$null; LevelDisplayName=''; Level=3; LogName='L'; ProviderName='P'; Id=1; RecordId=1; ProcessId=1
    ThreadId=1; UserId=$null; MachineName='M'; Message=''; Properties=@([pscustomobject]@{Value='password=hidden'},[pscustomobject]@{Value='text'}) }
$converted = $blank | Convert-EventRecord
Assert-Check ($converted.Level -eq 'Warning' -and $converted.Message -match 'unavailable' -and $converted.Message -match 'text' -and $converted.Message -notmatch 'hidden') 'Event without registered text'

$base = [datetime]'2026-12-21'
$allEvents = @(
    foreach ($i in 1..600) { [pscustomobject]@{TimeCreated=$base.AddMinutes($i); LevelDisplayName='Error'; Level=2; LogName='L'; ProviderName='Noisy'; Id=5858; RecordId=$i; ProcessId=1; ThreadId=1; UserId=$null; MachineName='M'; Message='noise'} }
    [pscustomobject]@{TimeCreated=$base; LevelDisplayName='Error'; Level=2; LogName='L'; ProviderName='Rare'; Id=1; RecordId=1; ProcessId=1; ThreadId=1; UserId=$null; MachineName='M'; Message='rare'}
)
$summaryDir = $root
Export-GhacEventSummaries
$latest = @(Import-Csv -LiteralPath (Join-Path $root 'Latest_500_Critical_and_Errors.csv'))
Assert-Check ($latest.Count -eq 51 -and $latest[-1].Provider -eq 'Rare') 'Frequent event does not hide a rare one'

function Get-ScheduledTask { foreach ($n in 'Never','Running','Broken','Off') { [pscustomobject]@{TaskName=$n; TaskPath='\'; State=$(if ($n -eq 'Off') { 'Disabled' } else { 'Ready' }); Author=''; Description=''} } }
function Get-ScheduledTaskInfo($TaskName, $TaskPath) {
    [pscustomobject]@{LastTaskResult=[uint32]@{Never=267011; Running=267009; Broken=2147942402; Off=267011}[$TaskName]; LastRunTime=$null; NextRunTime=$null; NumberOfMissedRuns=0}
}
Export-GhacTasks
$tasks = @(Import-Csv -LiteralPath (Join-Path $root 'Scheduled_Tasks_Nonzero_or_Disabled.csv'))
Assert-Check ((($tasks.TaskName | Sort-Object) -join ',') -eq 'Broken,Off' -and ($tasks | Where-Object TaskName -eq 'Broken').LastTaskResultHex -eq '0x80070002') 'Only failed and disabled tasks'
Assert-Check ($null -eq (Format-GhacDate $null) -and (Format-GhacDate ([datetime]'2026-01-02')) -like '2026-01-02T00:00:00*') 'Readable JSON dates'

$oldRoot = $env:SystemRoot
$oldLocal = $env:LOCALAPPDATA
try {
    $env:SystemRoot = $env:LOCALAPPDATA = $root
    $watchdog = Join-Path (Join-Path $root 'LiveKernelReports') 'WATCHDOG'
    $null = New-Item -ItemType Directory -Path $watchdog -Force
    $dump = Join-Path $watchdog 'WATCHDOG-1.dmp'
    Set-Content -LiteralPath $dump -Value 'x'
    (Get-Item -LiteralPath $dump).LastWriteTime = [datetime]'2025-03-02'
    if ([Environment]::OSVersion.Platform -eq 'Win32NT') {
        Export-GhacDumps
        $dumps = @(Import-Csv -LiteralPath (Join-Path $root 'Dump_Files_Inventory_ONLY.csv'))
        Assert-Check ($dumps.Count -eq 1 -and $dumps[0].InSelectedPeriod -eq 'False') 'Older live kernel dump is listed and marked'
    }
} finally { $env:SystemRoot = $oldRoot; $env:LOCALAPPDATA = $oldLocal }
