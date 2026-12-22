# Preserve the 2.9.5 order, including opt-in modules. Never execute live collectors here.
$baseline = @(
    'Selected informational event context'
    'Computer and OS information'
    'Microsoft Office and Outlook state'
    'Disks and volumes'
    'Installed software inventory'
    'Storage reliability and SMART status'
    'Pagefile configuration and usage'
    'Network configuration'
    'Problem devices'
    'Automatic services not running'
    'All services'
    'Signed drivers'
    'Reliability Monitor records'
    'Microsoft Defender status and threat history'
    'TLS configuration and Schannel events'
    'TLS ECC curves'
    'Schannel protocol overrides'
    'Entra join, WAM and PRT status'
    'Current user AAD broker registration'
    'Windows Update local history'
    'Windows build history'
    'Boot build history (90 days)'
    'Installed updates'
    'Scheduled task failures'
    'Crash dump file inventory'
    'CryptoPro inventory and signatures'
    'SQL Server module'
    'RDP and WinRM module'
    'BitLocker and System Restore module'
    'Enterprise Security module'
    'Domain Diagnostics module'
    'Process inventory'
    'Display and Window Placement module'
    'Startup commands'
    'Native diagnostic commands'
    'DISM ScanHealth'
    'SFC VerifyOnly'
    'CHKDSK Scan'
    'DISM package inventory'
    'Panther setup evidence'
    'CBS current and archived evidence'
    'Event summaries'
)
$optional = $baseline[25,26,27,28,29,30,32]
$extended = $baseline[0,35,36,37,38,39,40]
$workRoot = $root
$observed = [Collections.Generic.List[string]]::new()
$channels = [Collections.Generic.List[string]]::new()
function Export-EventChannel($LogName,$FileName) { $channels.Add($LogName) }
function Get-TlsCipherSuite { [pscustomobject]@{Name='Test'} }
function Invoke-GhacEvidence($Name,$Script) {
    $target = $Script.ToString().Trim()
    if ($target -notin $definitions.Name) { throw "Missing function for $Name" }
    $observed.Add($Name)
}
. (Get-Assignment knownModules)
foreach ($Profile in 'Standard','Extended') {
    foreach ($fullSet in $false,$true) {
        $Modules = @()
        if ($fullSet) { $Modules = $knownModules }
        $channels.Clear()
        $observed.Clear()
        Invoke-GhacCollection
        $expected = @($baseline | Where-Object {
            ($fullSet -or $_ -notin $optional) -and ($Profile -eq 'Extended' -or $_ -notin $extended)
        })
        Assert-Check (($observed -join '|') -ceq ($expected -join '|')) "$Profile order with all modules = $fullSet"
        Assert-Check ($channels.Count -eq 18 -and @($channels | Sort-Object -Unique).Count -eq 18) "$Profile event sources"
    }
}
$Profile = 'Standard'
$moduleNames = @('CryptoPro','SQLServer','RDPWinRM','BitLockerRestore','EnterpriseSecurity','Domain','DisplayWindows')
for ($i=0; $i -lt $moduleNames.Count; $i++) {
    $Modules = @($moduleNames[$i])
    $observed.Clear()
    Invoke-GhacCollection
    $selected = @($observed | Where-Object { $_ -in $optional })
    Assert-Check ($selected.Count -eq 1 -and $selected[0] -ceq $optional[$i]) "Isolated module $($moduleNames[$i])"
}

$serviceCache = @{}
$probe = @{Calls=0; Deny=$false}
function Get-CimInstance($ClassName) {
    if ($ClassName -ne 'Win32_Service') { throw 'Unexpected CIM request' }
    $probe.Calls++
    if ($probe.Deny) { throw 'Synthetic CIM error' }
    foreach ($item in 'AutoStopped','AutoRunning','ManualStopped') {
        $mode = if ($item -like 'Auto*') { 'Auto' } else { 'Manual' }
        $state = if ($item -like '*Running') { 'Running' } else { 'Stopped' }
        [pscustomobject]@{Name=$item; DisplayName=$item; State=$state; StartMode=$mode; ProcessId=123}
    }
}
Export-GhacStoppedServices
Export-GhacAllServices
$stopped = @(Import-Csv -LiteralPath (Join-Path $root 'Automatic_Services_Not_Running.csv'))
$all = @(Import-Csv -LiteralPath (Join-Path $root 'All_Services.csv'))
Assert-Check ($probe.Calls -eq 1) 'Shared service snapshot'
Assert-Check ($stopped.Count -eq 1 -and $stopped[0].Name -eq 'AutoStopped') 'Automatic service selection'
Assert-Check ($all.Count -eq 3 -and $all[0].Name -eq 'AutoRunning') 'All services sorted'
Assert-Check (($all[0].PSObject.Properties.Name -join ',') -ceq 'Name,DisplayName,State,Status,StartMode,StartName,ExitCode,ServiceSpecificExitCode,ProcessId,PathName') 'Service CSV schema'
$serviceCache.Clear()
$probe.Deny = $true
try { $null = Get-GhacServiceSnapshot } catch { if ($_.Exception.Message -ne 'Synthetic CIM error') { throw } }
$probe.Deny = $false
Assert-Check (@(Get-GhacServiceSnapshot).Count -eq 3 -and $probe.Calls -eq 3) 'Retry after a failed service query'
