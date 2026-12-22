$params = $ast.ParamBlock.Parameters
$names = @($params | ForEach-Object { $_.Name.VariablePath.UserPath })
Assert-Check (($names -join ',') -ceq 'Days,Profile,Modules,OutputDirectory,KeepWorkingDirectory,NonInteractive,AllowUnsupported,Quiet,NoColor') 'CLI parameters'
Assert-Check ($params[0].DefaultValue.Value -eq 30 -and $params[1].DefaultValue.Value -eq 'Standard') 'CLI defaults'
. (Get-Assignment supportedDays)
. (Get-Assignment knownModules)
Assert-Check (($supportedDays -join ',') -eq '1,3,7,14,30,60,90') 'Period choices'
Assert-Check (($knownModules -join ',') -eq 'SQLServer,RDPWinRM,BitLockerRestore,CryptoPro,EnterpriseSecurity,Domain,DisplayWindows') 'Optional modules'
Assert-Check ($file.Name -ceq "GHAC-Windows-Diagnostic-Collector-v$collectorVersion.ps1") 'Collector version'
$cmd = Get-Content -LiteralPath (Join-Path $file.DirectoryName "Run-GHAC-v$collectorVersion.cmd") -Raw
Assert-Check ($cmd.Contains('%~dp0' + $file.Name) -and $cmd.Contains('Sysnative') -and $cmd.Contains('%*')) 'Launcher name, x64 fallback and arguments'
$chkdsk = @($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.CommandElements[0].Extent.Text -match 'chkdsk'}, $true))
Assert-Check ($chkdsk.Count -eq 1 -and $chkdsk[0].CommandElements.Count -eq 2 -and $chkdsk[0].CommandElements[1].Extent.Text -eq '"$env:SystemDrive"') 'CHKDSK has no switches and stays read-only'
Assert-Check ($ast.Extent.Text -notmatch 'Repair-Volume') 'No volume repair cmdlet'
$computer = 'TEST'
$dateStamp = '2026-01-01'
$timeStamp = '123456'
$Days = 1
foreach ($Profile in 'Standard','Extended') {
    foreach ($isElevated in $true,$false) {
        . (Get-Assignment coverageName)
        . (Get-Assignment packageName)
        $suffix = if ($isElevated) { 'Full' } else { 'Limited' }
        Assert-Check ($packageName -ceq "GHAC-Windows-Diagnostic-Logs-TEST-2026-01-01-123456-1d-$Profile-$suffix-v$collectorVersion") "$Profile $suffix package"
    }
}
Assert-Check ((Format-Duration ([timespan]::FromMilliseconds(59999))) -eq '00:00:59') 'Duration truncation'
Assert-Check ((Format-Duration ([timespan]::FromHours(25))) -eq '1.01:00:00') 'Long duration'
Assert-Check ($null -eq (Get-PropertyValue ([pscustomobject]@{A=1}) B)) 'Missing property'
Assert-Check ((Get-GhacLifecycle 26100 $true Professional $started) -eq 'OUT OF SUPPORT') 'Pro lifecycle'
Assert-Check ((Get-GhacLifecycle 26100 $true Enterprise $started) -eq 'SUPPORTED') 'Enterprise lifecycle'
Assert-Check ((Get-GhacLifecycle 14393 $false ServerStandard ([datetime]'2027-01-13')) -eq 'OUT OF SUPPORT') 'Server lifecycle'
Assert-Check ((Get-GhacLifecycle 99999 $true Core $started) -like 'RECHECK*') 'Unknown build'
Assert-Check ((Get-GhacLifecycle 26100 $true Enterprise ([datetime]'2027-07-01')) -like '*MATRIX EXPIRED*') 'Lifecycle expiry'
$details = @{}
$status = Get-GhacLifecycle 26100 $true Professional $started -Details $details
Assert-Check ($status -eq 'OUT OF SUPPORT' -and $details.End -eq '2026-10-13') 'Pro support date'
$status = Get-GhacLifecycle 26100 $true Enterprise $started -Details $details
Assert-Check ($status -eq 'SUPPORTED' -and $details.End -eq '2027-10-12') 'Edition-specific support date'
$status = Get-GhacLifecycle 26100 $true Enterprise ([datetime]'2027-07-01') -Details $details
Assert-Check ($status -like '*EXPIRED*' -and $null -eq $details.End) 'No stale support date'
. ([scriptblock]::Create(($definitions | Where-Object Name -eq 'Get-GhacWindowsDisplay').Extent.Text))
function Get-ItemProperty { [pscustomobject]@{DisplayVersion='24H2'; UBR=9711} }
$display = Get-GhacWindowsDisplay 26100
Assert-Check ($display.Version -eq '24H2' -and $display.Build -eq '26100.9711') 'Windows version and revision'
function Get-ItemProperty { [pscustomobject]@{UBR=0} }
$display = Get-GhacWindowsDisplay 26100
Assert-Check (-not $display.Version -and $display.Build -eq '26100.0') 'Missing version and zero revision'
function Get-ItemProperty { throw 'Access denied' }
$display = Get-GhacWindowsDisplay 26100
Assert-Check (-not $display.Version -and $display.Build -eq '26100') 'Unavailable registry retains base build'
