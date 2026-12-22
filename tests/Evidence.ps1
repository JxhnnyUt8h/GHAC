$entry = [pscustomobject]@{Status='Present';Kind='String';Raw=''}
$suiteName = 'TLS_AES_128_GCM_SHA256'
Assert-Check ((Test-GhacSuiteList $entry MDM @()) -eq 'EmptyValue') 'Empty policy'
$entry.Raw = "$suiteName,"
Assert-Check (@(Test-GhacSuiteList $entry GPO @()).Count -eq 0) 'Policy trailing comma'
$entry.Kind = 'MultiString'
$entry.Raw = @($suiteName,$suiteName,'TLS_AES_128_GCM_SHA25')
$notes = @(Test-GhacSuiteList $entry Local @($suiteName))
Assert-Check ($notes -contains "Duplicate=$suiteName") 'Duplicate suite'
Assert-Check ($notes -contains 'PossibleTruncation=TLS_AES_128_GCM_SHA25') 'Truncated suite'
$entry.Raw = @($suiteName + $suiteName)
Assert-Check (@(Test-GhacSuiteList $entry Local @()) -contains ('JoinedNames=' + $entry.Raw[0])) 'Joined suite names'
$entry.Status = 'MissingValue'
Assert-Check (@(Test-GhacSuiteList $entry Local @()).Count -eq 0) 'Absent policy'
$join = Convert-GhacJoinStatus @('AzureAdJoined : YES','WamDefaultSet : NO','Token : forbidden','UserEmail : forbidden')
Assert-Check ($join.Count -eq 2 -and $join.AzureAdJoined -eq 'YES' -and $join.WamDefaultSet -eq 'NO') 'Join status allowlist'

function Read-GhacValue($Path,$Name) { [pscustomobject]@{Status='Present';Kind='String';Raw=''} }
function Get-TlsEccCurve { ,@('curve25519 NistP256','NistP384') }
$ghacTlsNames = @($suiteName)
$ghacTlsStatus = 'Available'
$allEvents = @()
$tls = Get-Step 'TLS configuration and Schannel events'
& $tls
$jsonPath = Join-Path $root 'TLS_Configuration.json'
$config = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
Assert-Check (Test-Bom $jsonPath) 'JSON BOM'
Assert-Check ($config.EffectiveCount -eq 1 -and $config.Configuration.MDM.Observations -contains 'EmptyValue') 'TLS JSON structure'
Assert-Check ($config.SchannelEventCount -eq 0 -and $null -eq $config.FirstEvent -and $null -eq $config.LastEvent) 'No Schannel events'
$allEvents = @(2,1,3 | ForEach-Object {
    $provider = if ($_ -eq 3) { 'Other' } else { 'Schannel' }
    [pscustomobject]@{
        TimeCreated=$started.AddMinutes($_); ProviderName=$provider; Id=1; RecordId=$_
        LevelDisplayName='Error'; Level=2; LogName='System'; UserId=$null; MachineName='TEST'
        ProcessId=1; ThreadId=2; Message=('First' + [char]0 + [char]10 + 'Second')
    }
})
& $tls
$config = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
Assert-Check ($config.SchannelEventCount -eq 2 -and [datetime]$config.FirstEvent -eq $started.AddMinutes(1) -and [datetime]$config.LastEvent -eq $started.AddMinutes(2)) 'Schannel ordering and selection'
$csv = Join-Path $root 'Schannel.csv'
$events = @(Import-Csv -LiteralPath $csv)
Assert-Check (Test-Bom $csv) 'CSV BOM'
Assert-Check ($events.Count -eq 2 -and $events[0].RecordId -eq '1' -and $events[0].Message -eq 'First | Second') 'Event normalization'
Assert-Check (($events[0].PSObject.Properties.Name -join ',') -ceq 'TimeCreated,Level,LevelValue,LogName,Provider,EventId,RecordId,ProcessId,ThreadId,UserId,MachineName,Message') 'Event CSV schema'
& (Get-Step 'TLS ECC curves')
$ecc = Get-Content -LiteralPath (Join-Path $root 'TLS_ECC_Curves.json') -Raw | ConvertFrom-Json
Assert-Check (($ecc.Curves -join ',') -ceq 'curve25519,NistP256,NistP384') 'ECC array'

# Exercise the actual WUA paging loop using a local fake COM object.
& {
    function New-Object([string]$ComObject) {
        if ($ComObject -ne 'Microsoft.Update.Session') { throw 'Unexpected COM request' }
        $fake = [pscustomobject]@{}
        $fake | Add-Member ScriptMethod CreateUpdateSearcher { return $this }
        $fake | Add-Member ScriptMethod GetTotalHistoryCount { 101 }
        $fake | Add-Member ScriptMethod QueryHistory {
            param($offset,$count)
            if ($offset -notin 0,100 -or $count -ne (100,1)[$offset / 100]) { throw 'Incorrect page' }
            $page = foreach ($i in ($offset+1)..($offset+$count)) {
                [pscustomobject]@{ Date=$started; Title="Update $i"; Operation=($i % 3); ResultCode=($i % 7)
                    HResult=-1; UpdateIdentity=@{UpdateID="id-$i";RevisionNumber=1} }
            }
            return ,@($page)
        }
        $fake
    }
    & (Get-Step 'Windows Update local history')
}
$rows = @(Import-Csv -LiteralPath (Join-Path $root 'Windows_Update_History.csv'))
Assert-Check ($rows.Count -eq 101 -and $rows[100].UpdateId -eq 'id-101') 'WUA paging and append'
Assert-Check (($rows[0..2].Operation -join ',') -eq 'Install,Uninstall,Other') 'Update operations'
Assert-Check (($rows[0..5].Result -join ',') -eq 'InProgress,Succeeded,SucceededWithErrors,Failed,Aborted,Unknown') 'Update results'
Assert-Check ($rows[0].HResult -eq '0xFFFFFFFF') 'Signed HRESULT'

$sample = ([string][char]0x0416) + ' Windows 100%'
$utf16 = [Text.Encoding]::Unicode
Assert-Check ((Convert-GhacSfcOutput ($utf16.GetBytes($sample))) -ceq $sample) 'UTF-16 without BOM'
Assert-Check ((Convert-GhacSfcOutput ($utf16.GetPreamble()+$utf16.GetBytes($sample))) -ceq $sample) 'UTF-16 BOM'
Assert-Check ((Convert-GhacSfcOutput ([Text.Encoding]::UTF8.GetPreamble()+[Text.Encoding]::UTF8.GetBytes($sample+[char]0))) -ceq $sample) 'SFC NUL cleanup'
$dir = Join-Path $root 'cab'
$nested = Join-Path $dir 'nested'
$null = New-Item -Path $nested -ItemType Directory -Force
Assert-Check (@(Get-GhacCbsLogs $dir).Count -eq 0) 'Empty extraction'
$line = '2026-01-03 04:05:06, Info    CBS    '
$inputPath = Join-Path $nested 'CbsPersist_123.cab'
$report = Join-Path $root 'filtered.txt'
@(
    ($line + 'Cannot repair file hidden.txt')
    ($line + 'Repair complete')
    ($line + 'Signaling IdleScavenge and/or repair complete.')
    ($line + 'Error password=secret')
    ($line + 'Failed 0x800f081f KB1234567 10.0.26100.1234')
) | Set-Content -LiteralPath $inputPath -Encoding $textEncoding
[IO.File]::WriteAllText((Join-Path $dir 'archive.cab'),"MSCF" + [char]10 + $line)
[IO.File]::WriteAllText((Join-Path $dir 'noise.cab'),'Unrelated text')
[IO.File]::WriteAllText((Join-Path $dir 'binary.cab'),[string][char]0 + [char]10 + $line)
$hits = @(Get-GhacCbsLogs $dir)
Assert-Check ($hits.Count -eq 1 -and $hits[0].FullName -eq $inputPath) 'Retained CAB name and false positives'
[IO.File]::WriteAllText((Join-Path $dir 'CBS.log'),$line)
Assert-Check (@(Get-GhacCbsLogs $dir).Count -eq 2) 'Multiple extracted logs'
Export-GhacServicingLog $inputPath $report
$out = @(Get-Content -LiteralPath $report)
Assert-Check (Test-Bom $report) 'Text BOM'
Assert-Check ($out.Count -eq 3 -and $out[0] -match 'RepairFailed' -and $out[1] -match 'RepairComplete') 'Standalone repair markers and idle signal'
Assert-Check ($out[2] -eq '5 | 2026-01-03 04:05:06 | ErrorReference | 0x800f081f | KB1234567 | 10.0.26100.1234') 'Servicing fields'
Assert-Check (-not ($out -match 'hidden|secret|password')) 'Servicing privacy'
Assert-Check ($collectorFailures.Count + $collectorWarnings.Count + $collectorSkips.Count -eq 0) 'Clean evidence collection'
