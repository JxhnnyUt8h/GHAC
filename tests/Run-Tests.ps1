#Requires -Version 5.1
[CmdletBinding()]
param([string]$Collector)

Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'
if (-not $Collector) {
    $sources = @(Get-ChildItem -LiteralPath (Split-Path $PSScriptRoot) -Filter 'GHAC-Windows-Diagnostic-Collector-v*.ps1' -File)
    if ($sources.Count -ne 1) { throw 'Specify -Collector with the exact PS1 path.' }
    $Collector = $sources[0].FullName
}
$file = Get-Item -LiteralPath $Collector
$tokens = $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors -join [Environment]::NewLine) }
$stats = @{ Passed = 0 }
function Assert-Check([bool]$Condition, [string]$Label) {
    if (-not $Condition) { throw "FAIL $Label" }
    $stats.Passed++
    Write-Host "PASS $Label"
}
function Get-Assignment([string]$Name) {
    $nodes = @($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst]}, $false) | Where-Object {
        $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq ('$' + $Name)
    })
    if ($nodes.Count -ne 1) { throw "Expected one top-level assignment for $Name" }
    [scriptblock]::Create($nodes[0].Extent.Text)
}
function Get-Step([string]$Name) {
    $nodes = @($ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.CommandAst] -and
        $n.GetCommandName() -in 'Invoke-Safe','Invoke-GhacEvidence' -and
        $n.CommandElements[1].Extent.Text -eq ("'" + $Name + "'")
    }, $true))
    if ($nodes.Count -ne 1) { throw "Expected one collector step named $Name" }
    [scriptblock]::Create($nodes[0].Extent.Text)
}
function Test-Bom($Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    return $bytes.Length -ge 3 -and ($bytes[0..2] -join ',') -eq '239,187,191'
}

# Import selected functions only. Never dot-source the collector entry point.
$required = @(
    'Get-PropertyValue','Format-Duration','Get-GhacLifecycle','Write-CollectorLog',
    'Invoke-GhacEvidence','Invoke-TextCommand','Convert-EventRecord',
    'Export-EventChannel','Export-JsonFile','Test-GhacSuiteList','Convert-GhacJoinStatus',
    'Convert-GhacSfcOutput','Test-GhacCbsText','Get-GhacCbsLogs','Export-GhacServicingLog'
)
$definitions = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })
$refactored = $definitions.Name -contains 'Invoke-GhacCollection'
$auditFixes = $refactored
if ($auditFixes) {
    $required += @('Protect-GhacText','Protect-GhacCsv','Get-GhacImagePath','New-GhacPrivateStage','Publish-GhacArchive',
        'Export-GhacBitLocker','Export-GhacDefender','Export-GhacEventSummaries','Export-GhacTasks',
        'Invoke-GhacNativeOutput','Show-GhacProgress','Copy-GhacSfcOutput','Set-GhacQuickEdit','Export-GhacSqlServer','Export-GhacInformationalEvents','Export-GhacDomain','Export-GhacEnterpriseSecurity','Test-GhacServiceStopped','Get-GhacElevationArguments','Resolve-GhacOutputDirectory','Select-GhacOutputDirectory',
        'Remove-GhacProgressLines','Add-GhacEmptyCsvNotes')
}
if ($refactored) {
    $required += @(
        'Invoke-GhacCollection','Get-GhacServiceSnapshot','Export-GhacStoppedServices',
        'Export-GhacAllServices','Export-GhacUpdateHistory','Export-GhacEccCurves',
        'Export-GhacTlsConfiguration','Export-GhacChannels','Export-GhacEventViews'
    )
}
foreach ($name in $required) {
    $match = @($definitions | Where-Object Name -eq $name)
    if ($match.Count -ne 1) { throw "Missing or duplicate function $name" }
    . ([scriptblock]::Create($match[0].Extent.Text))
}
. (Get-Assignment collectorVersion)
if ($collectorVersion -ne '2.9.5' -and -not $refactored) {
    throw 'Expected Invoke-GhacCollection for the refactored build.'
}
. (Get-Assignment textEncoding)
if ($refactored) {
    . (Get-Assignment csvOptions)
    . (Get-Assignment textOptions)
    foreach ($name in 'healthFiles','secretMask','secretLabel','secretQuoted','secretRest','secretRules','csvFormula') { . (Get-Assignment $name) }
}
$Quiet = $true
$collectorFailures = [Collections.Generic.List[string]]::new()
$collectorWarnings = [Collections.Generic.List[string]]::new()
$collectorSkips = [Collections.Generic.List[string]]::new()
$started = [datetime]'2026-12-21'
$startTime = $started.AddDays(-1)
$hostExe = (Get-Process -Id $PID).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('GHAC-tests-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -Path $root -ItemType Directory
try {
    $stateDir = $eventsDir = $root
    $collectorLog = Join-Path $root 'collector.log'
    $suites = @('Contract','Evidence','Status')
    if ($refactored) { $suites += 'Collection' }
    if ($auditFixes) { $suites += @('Audit','Privacy','Health','Optional') }
    $suites += 'Packaging'
    foreach ($suite in $suites) {
        & (Join-Path $PSScriptRoot "$suite.ps1")
    }
    Write-Host "PASS $($stats.Passed) checks on PowerShell $($PSVersionTable.PSVersion)"
} finally {
    Remove-Item -LiteralPath $root -Force -Recurse
}
