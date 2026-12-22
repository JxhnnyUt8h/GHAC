# Only the final reporting stage runs. Supply isolated paths and synthetic state.
$tail = @($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst]}, $false) | Where-Object {
    $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and
    $_.Left.Extent.Text -eq '$collectionFinished'
})
if ($tail.Count -ne 1) { throw 'Missing reporting entry point' }
$source = $ast.Extent.Text.Substring($tail[0].Extent.StartOffset - $ast.Extent.StartOffset)
if ($refactored) {
    $source = "try {" + $source.Substring(0,$source.IndexOf('if (-not $Quiet)'))
}
$finish = [scriptblock]::Create($source)
$computer = 'TEST'
$collectorScriptName = $file.Name
$compatibility = @{ OS=@{Caption='Windows Test'}; Build=26100; Overall='SUPPORTED'; MicrosoftLifecycle='TEST' }
$periodText = '1 day'
$Modules = @()
$interactive = $false
. ([scriptblock]::Create(($definitions | Where-Object Name -eq 'Get-GhacHealthText').Extent.Text))
$healthResults = @{ 'DISM ScanHealth' = 'DAMAGE FOUND'; 'SFC' = 'UNKNOWN'; 'CHKDSK' = 'No damage found' }
$damagedFiles = @('one','two')
$started = Get-Date
$startTime = $started.AddDays(-1)
Add-Type -AssemblyName System.IO.Compression.FileSystem
foreach ($KeepWorkingDirectory in $false,$true) {
    $isElevated = $KeepWorkingDirectory
    $Profile = if ($isElevated) { 'Extended' } else { 'Standard' }
    $collectionCoverage = if ($isElevated) { 'FULL' } else { 'LIMITED' }
    $workRoot = Join-Path $root "Package-$Profile"
    $zipPath = $workRoot + '.zip'
    if ($refactored) {
        $stage = New-GhacPrivateStage $root
        $workRoot = Join-Path $stage "Package-$Profile"
    }
    $summaryDir = Join-Path $workRoot 'summary'
    $null = New-Item -ItemType Directory -Path $summaryDir -Force
    $collectorLog = Join-Path $summaryDir 'collector_log.txt'
    $collectorSkips.Clear()
    $collectorFailures.Clear()
    $collectorWarnings.Clear()
    $expected = 'COMPLETED'
    if ($KeepWorkingDirectory) {
        Write-CollectorLog 'FAILED: simulated failure'
        Write-CollectorLog 'WARNING: simulated warning'
        Write-CollectorLog 'SKIP simulated skip'
        $expected = 'COMPLETED WITH ISSUES'
    }
    . $finish
    Assert-Check ((Test-Path -LiteralPath $workRoot) -eq $KeepWorkingDirectory) "$Profile cleanup"
    Assert-Check ($zipHash -eq (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash) "$Profile ZIP checksum"
    $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        foreach ($leaf in 'README.txt','Collection_Summary.txt') {
            $entries = @($archive.Entries | Where-Object { $_.FullName -like "*$leaf" })
            Assert-Check ($entries.Count -eq 1) "$Profile archived $leaf"
            $reader = [IO.StreamReader]::new($entries[0].Open())
            try { $body = $reader.ReadToEnd() } finally { $reader.Dispose() }
            Assert-Check ($body.Contains($collectorVersion) -and $body.Contains($collectionCoverage)) "$Profile $leaf metadata"
            Assert-Check ($body -match "(?m)^Collection result +: $expected\s*$") "$Profile $leaf outcome"
            Assert-Check ($body -match 'DISM ScanHealth +: DAMAGE FOUND - see state' -and $body -match 'SFC +: UNKNOWN - see state' -and
                $body -match 'CHKDSK +: No damage found' -and $body -match 'Damaged files +: 2 - see') "$Profile $leaf health checks"
            $count = [int]$KeepWorkingDirectory
            foreach ($field in 'Failed steps','Warnings','Skipped sources') {
                Assert-Check ($body -match "(?m)^$field +: $count\s*$") "$Profile $leaf $field"
            }
        }
    } finally { $archive.Dispose() }
}

# A failed ZIP must leave the collected files in place.
$KeepWorkingDirectory = $false
$stage = New-GhacPrivateStage $root
$workRoot = Join-Path $stage 'Package-Failed'
$zipPath = Join-Path $root 'Package-Failed.zip'
$summaryDir = Join-Path $workRoot 'summary'
$null = New-Item -ItemType Directory -Path $summaryDir -Force
$collectorLog = Join-Path $summaryDir 'collector_log.txt'
function Compress-Archive { throw 'Synthetic: not enough space on the disk' }
$message = ''
try { . $finish 3>$null } catch { $message = $_.Exception.Message }
Assert-Check ($message -match 'not enough space' -and -not (Test-Path -LiteralPath $zipPath)) 'ZIP failure is reported'
Assert-Check (Test-Path -LiteralPath (Join-Path $summaryDir 'Collection_Summary.txt')) 'ZIP failure keeps the collected files'
