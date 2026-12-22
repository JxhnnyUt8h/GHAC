# Independent fixtures. No system configuration or real elevation required.
function Get-Service { [pscustomobject]@{Status='Stopped'} }
Assert-Check (Test-GhacServiceStopped WinRM) 'Skip stopped WinRM'
function Get-Service { [pscustomobject]@{Status='Running'} }
Assert-Check (-not (Test-GhacServiceStopped WinRM)) 'Probe running WinRM'
function Get-Service { throw 'Denied' }
Assert-Check (-not (Test-GhacServiceStopped WinRM)) 'Unknown WinRM state preserves probes'

$line = Get-GhacElevationArguments 'C:\Tools & Apps\Run.ps1' 'C:\Space & [1]\Reports\'
Assert-Check ($line -ceq '-NoProfile -ExecutionPolicy Bypass -File "C:\Tools & Apps\Run.ps1" -OutputDirectory "C:\Space & [1]\Reports"') 'Quoted output survives UAC argument construction'
$invalid = $false
try { $null = Get-GhacElevationArguments 'C:\Run.ps1' 'C:\bad" -Quiet' } catch { $invalid = $true }
Assert-Check $invalid 'Reject embedded quotes'
Assert-Check ($ast.Extent.Text.Contains('Get-GhacElevationArguments $PSCommandPath $OutputDirectory') -and $ast.Extent.Text.Contains('-WorkingDirectory $systemDir')) 'Preserve output and system working directory separately'

# A folder that elevation cannot see brings the menu back. Unattended runs still fail.
$answers = [Collections.Generic.Queue[string]]::new()
function Read-MenuChoice { $answers.Dequeue() }
function Read-UiInput { $answers.Dequeue() }
function Write-MenuOption { }
function Write-Ui { }
$plainFile = Join-Path $root 'plain-file'
Set-Content -LiteralPath $plainFile -Value 'x'
$missing = Join-Path $plainFile 'reports'
$chosen = Join-Path $root 'chosen'
$answers.Enqueue('3'); $answers.Enqueue($chosen)
$picked = Select-GhacOutputDirectory $missing $root $false $true 3>$null 6>$null
Assert-Check ($picked -eq $chosen -and (Test-Path -LiteralPath $chosen) -and -not $answers.Count) 'Unavailable output folder returns to the menu'
$invalid = $false
try { $null = Select-GhacOutputDirectory $missing $root $false $false } catch { $invalid = $true }
Assert-Check $invalid 'Unavailable output folder fails without prompts'
Assert-Check ((Select-GhacOutputDirectory $chosen $root $false $true) -eq $chosen) 'Usable output folder is kept without a question'

$isElevated = $true
$before = $collectorFailures.Count
$shadow = 'VSS_Shadow_Copies.txt'
Invoke-TextCommand $shadow { & $hostExe -NoProfile -NonInteractive -Command "Write-Output 'vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool'; Write-Output '(C) Copyright 2001-2013 Microsoft Corp.'; Write-Output ''; Write-Output 'No items found that satisfy the query.'; exit 1" }
Assert-Check ($collectorFailures.Count -eq $before -and (Get-Content (Join-Path $stateDir $shadow) -Raw) -match 'No items found') 'Empty VSS output retained'
Invoke-TextCommand $shadow { & $hostExe -NoProfile -NonInteractive -Command "Write-Output 'Access denied'; exit 1" }
Invoke-TextCommand $shadow { & $hostExe -NoProfile -NonInteractive -Command "Write-Output 'No items found that satisfy the query.'; exit 2" }
Invoke-TextCommand 'VSS_Writers.txt' { & $hostExe -NoProfile -NonInteractive -Command "Write-Output 'No items found that satisfy the query.'; exit 1" }
Assert-Check ($collectorFailures.Count -eq ($before + 3)) 'Other VSS errors remain failures'

$domainDir = $root
$calls = [Collections.Generic.List[string]]::new()
function Invoke-TextCommand($FileName,$Command,$Directory) { $calls.Add($FileName) }
function Get-CimInstance { [pscustomobject]@{PartOfDomain=$false;Domain='WORKGROUP'} }
$before = $collectorSkips.Count
Export-GhacDomain
Assert-Check ($collectorSkips.Count -eq ($before + 1) -and ($calls -join ',') -eq 'Windows_Time_Status.txt,Computer_Group_Policy_Result.txt') 'Workgroup retains time and policy queries'
$calls.Clear()
function Get-CimInstance { throw 'Denied' }
function Get-Service { [pscustomobject]@{Status='Stopped'} }
Export-GhacDomain
Assert-Check ($calls.Count -eq 4) 'Unknown membership preserves domain checks'
$calls.Clear()
function Get-CimInstance { [pscustomobject]@{PartOfDomain=$true;Domain='test.invalid'} }
Export-GhacDomain
Assert-Check ($calls -contains 'Windows_Time_Status.txt') 'Stopped time service is still queried on a domain member'
$calls.Clear()
function Get-CimInstance { [pscustomobject]@{PartOfDomain=$false;Domain='WORKGROUP'} }
$before = $collectorSkips.Count
Export-GhacDomain
Assert-Check ($collectorSkips.Count -eq ($before + 2) -and ($calls -join ',') -eq 'Computer_Group_Policy_Result.txt') 'Stopped time service is skipped in a workgroup'

# Real privilege guard, substituted native output.
. ([scriptblock]::Create(($definitions | Where-Object Name -eq 'Invoke-TextCommand').Extent.Text))
$ran = [Collections.Generic.List[string]]::new()
function Invoke-GhacNativeOutput($Command) { $ran.Add($Command.ToString()); $global:LASTEXITCODE = 0; 'ok' }
function Get-CimInstance { [pscustomobject]@{PartOfDomain=$true;Domain='test.invalid'} }
function Get-Command { }
$recoveryDir = $securityDir = $root
$isElevated = $false
$failed = $collectorFailures.Count
Export-GhacDomain
function Get-CimInstance { }
Export-GhacBitLocker
Export-GhacEnterpriseSecurity
Remove-Item Function:Get-Command
Assert-Check ($collectorFailures.Count -eq $failed -and $ran.Count -eq 3 -and ($ran -join ' ') -match 'dsgetdc.*sc_query.*w32tm') 'LIMITED modules skip commands that need elevation'
