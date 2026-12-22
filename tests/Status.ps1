function Get-WinEvent($ListLog,$FilterHashtable) {
    if ($ListLog -eq 'Restricted') { throw 'Access is denied' }
    if ($ListLog -eq 'Missing') { throw 'Log does not exist' }
    if ($ListLog) { return [pscustomobject]@{IsEnabled=($ListLog -ne 'Disabled')} }
    throw 'No events were found'
}
foreach ($channel in 'Disabled','Restricted','Missing','Empty') {
    $null = Export-EventChannel $channel "$channel.csv"
}
Assert-Check ($collectorSkips.Count -eq 3 -and $collectorFailures.Count -eq 0 -and $collectorWarnings.Count -eq 0) 'Unavailable and empty channels'
Assert-Check ($collectorSkips[1] -match 'requires elevation') 'Access denied'
$isElevated = $false
Invoke-GhacEvidence 'Restricted step' {
    Invoke-TextCommand 'admin.txt' { throw 'Should never run' } -RequiresElevation
}
Assert-Check ($collectorSkips.Count -eq 4 -and -not (Test-Path (Join-Path $root 'admin.txt'))) 'LIMITED elevation guard'
Invoke-GhacEvidence 'Storage' { Write-CollectorLog 'SKIP SMART unsupported' }
Invoke-GhacEvidence 'Interrupted' { throw 'Synthetic failure' }
Invoke-GhacEvidence 'Grouped' {
    Invoke-TextCommand 'failed.txt' { throw 'Synthetic exception' }
    Invoke-TextCommand 'nonzero.txt' { & $hostExe -NoProfile -NonInteractive -Command 'Write-Output sample; exit 9' }
    Invoke-TextCommand 'next.txt' { & $hostExe -NoProfile -NonInteractive -Command 'Write-Output next' }
}
Assert-Check ($collectorFailures.Count -eq 3) 'Single count per failure'
Assert-Check ((Get-Content (Join-Path $root 'failed.txt') -Raw) -match 'Synthetic exception') 'Launch error preserved'
Assert-Check ((Get-Content (Join-Path $root 'nonzero.txt') -Raw).Trim() -eq 'sample') 'Failed command output retained'
Assert-Check ((Get-Content (Join-Path $root 'next.txt') -Raw).Trim() -eq 'next') 'Group continues'
Invoke-GhacEvidence 'Blank' { Invoke-TextCommand 'empty.txt' { & $hostExe -NoProfile -NonInteractive -Command 'exit 0' } }
Assert-Check ($collectorFailures.Count -eq 4) 'Empty report'
Invoke-GhacEvidence 'Scan' {
    foreach ($code in 1,2,3) {
        Invoke-TextCommand "scan$code.txt" { & $hostExe -NoProfile -NonInteractive -Command "Write-Output scan; exit $code" } -ScanResult
    }
}
Assert-Check ($collectorWarnings.Count -eq 3 -and $collectorFailures.Count -eq 4) 'Scan warning codes'
Invoke-GhacEvidence 'Clean' { }
$log = Get-Content -LiteralPath $collectorLog -Raw
Assert-Check ($log -match 'END: Storage \(one or more sources skipped' -and $log -match 'END: Restricted step') 'Skip summary'
Assert-Check ($log -match 'END: Grouped \(partial failure' -and $log -match 'FAILED: Interrupted') 'Failure summary'
Assert-Check ($log -match 'END: Scan \(warning') 'Warning summary'
Assert-Check ($log -notmatch 'OK: (Storage|Restricted step|Interrupted|Grouped|Blank|Scan)' -and $log -match 'OK: Clean') 'No false success'
Assert-Check ($log -match 'EXIT: next.txt = 0' -and $log -match 'nonzero.txt exit 9') 'Native exit codes'
Assert-Check (Test-Bom $collectorLog) 'Log BOM'
