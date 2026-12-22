$collectorSkips.Clear()
$collectorFailures.Clear()
$collectorWarnings.Clear()
# Every sample carries a synthetic secret named hidden. None may survive.
$parol = -join [char[]](0x43F,0x430,0x440,0x43E,0x43B,0x44C)
$samples = @(
    'password="hidden value"', 'password="hidden""hidden"; next', 'password = "hidden', 'pwd=hidden;hidden', 'pwd=hidden, hidden'
    'api_key=hidden', '{"access_token":"hidden"}', 'Bearer hidden', 'https://u:hidden@example.test', '--client-secret hidden'
    'db_password=hidden', 'sa_password: hidden', 'UserPassword=hidden', 'AWS_SECRET_ACCESS_KEY=hidden', 'SecretKey=hidden', 'private_key=hidden'
    'tool.exe -p hidden', 'tool.exe -p "hidden value" -v', 'tool.exe /p:hidden', '-Password hidden', '/password hidden'
    'Authorization: Basic hidden', 'X-Api-Key: hidden', 'https://h.test/x?sv=1&sig=hidden', ($parol + ': hidden')
    'Password: | hidden', "password 'hidden'", 'password is hidden1', "-----BEGIN RSA PRIVATE KEY-----`nhidden"
)
foreach ($sample in $samples) {
    $result = Protect-GhacText $sample
    Assert-Check ($result -notmatch 'hidden' -and $result.Contains($secretMask)) "Secret masked: $sample"
    Assert-Check ((Protect-GhacText $result) -ceq $result) 'Masking twice changes nothing'
}
# Assemble recognizable tokens at run time so secret scanners ignore this file.
foreach ($token in ('gh' + 'p_' + 'a1' * 18), ('AK' + 'IA' + 'A1' * 8), ('ey' + 'J' + 'a1' * 6 + '.' + 'b2' * 6 + '.' + 'c3' * 6), ('Basic ' + 'dXNlcjpwYXNz')) {
    Assert-Check ((Protect-GhacText "value $token end") -notmatch [regex]::Escape($token.Split(' ')[-1])) 'Unlabelled token masked'
}
$ordinary = @(
    'Device error 0x1234'
    "Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 10.0.0.1]"
    'The password for the account has expired'
    'The access token could not be acquired. Error 0xCAA2000C'
    'Authorization policy failed to load'
    'Bearer token was rejected'
    'Basic authentication is disabled'
    'System.Xml, Version=4.0.0.0, PublicKeyToken=b77a5c561934e089, processorArchitecture=MSIL'
    'C:\Windows\system32\svchost.exe -k netsvcs -p -s Themes'
    'Token Elevation Type: %%1936'
)
foreach ($sample in $ordinary) { Assert-Check ((Protect-GhacText $sample) -ceq $sample) "Kept: $sample" }
Assert-Check ((Protect-GhacText 'Open failed: pwd=hidden | Error 0x80070005') -ceq "Open failed: pwd=$secretMask | Error 0x80070005") 'Text around a secret kept'
Write-CollectorLog 'FAILED: Entra step (after 1s) :: token=hidden'
Assert-Check ($collectorFailures[-1] -ceq "FAILED: Entra step (after 1s) :: token=$secretMask") 'Step name kept in the log'
$collectorFailures.Clear()

$images = [ordered]@{
    '"C:\Program Files\tool.exe" -a hidden' = 'C:\Program Files\tool.exe'
    'tool.exe /x hidden' = 'tool.exe'
    'C:\Program Files\Vendor\svc.exe -k hidden' = 'C:\Program Files\Vendor\svc.exe'
    'C:\Program Files (x86)\A - B\My App.exe' = 'C:\Program Files (x86)\A - B\My App.exe'
    '%ProgramFiles%\Vendor App\svc.exe /x hidden' = '%ProgramFiles%\Vendor App\svc.exe'
    '\??\C:\Program Files\Vendor\drv.sys' = '\??\C:\Program Files\Vendor\drv.sys'
    'C:\Windows\system32\rundll32.exe C:\x\y.dll,Run hidden' = 'C:\Windows\system32\rundll32.exe'
    'C:\tools\run -Password hidden C:\x.exe' = 'C:\tools\run'
    'C:\tools\run hidden C:\x.exe' = 'C:\tools\run'
    'powershell -Password hidden x.exe' = 'powershell'
}
foreach ($command in $images.Keys) { Assert-Check ((Get-GhacImagePath $command) -ceq $images[$command]) "Image path: $command" }
# CSV cells must not run as formulas in Excel, with either list separator.
$cells = [ordered]@{
    '=1+1' = "'=1+1"
    '+cmd|x' = "'+cmd|x"
    '-cmd|x' = "'-cmd|x"
    '@SUM(1)' = "'@SUM(1)"
    'text;=1+1;text' = "text;'=1+1;text"
    "line`n=1+1" = "line`n'=1+1"
    "`t=1+1" = "`t'=1+1"
    ' =1+1' = "' =1+1"
    'text;  =1+1;text' = "text;'  =1+1;text"
    '  -1920' = '  -1920'
    '-1920' = '-1920'
    '+3.5' = '+3.5'
    '-2147024891' = '-2147024891'
    '-' = '-'
    '-5+cmd' = "'-5+cmd"
    'a = b' = 'a = b'
    'user@example.test' = 'user@example.test'
    'D:P(A;OICI;FA;;;SY)' = 'D:P(A;OICI;FA;;;SY)'
}
$csvProbe = Join-Path $root 'formula.csv'
foreach ($cell in $cells.Keys) {
    $row = [pscustomobject]@{First='x'; Text=$cell; Number=-5; Empty=$null}
    $row | Protect-GhacCsv | Export-Csv -LiteralPath $csvProbe @csvOptions
    $read = Import-Csv -LiteralPath $csvProbe
    Assert-Check ($read.Text -ceq $cells[$cell] -and $read.Number -eq '-5' -and $row.Text -ceq $cell) "CSV cell: $($cell -replace '\s', ' ')"
    Assert-Check ((@($read.PSObject.Properties.Name) -join ',') -ceq 'First,Text,Number,Empty') 'CSV columns kept'
}
Assert-Check (@(@() | Protect-GhacCsv).Count -eq 0) 'Empty CSV input'
$exports = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Export-Csv' }, $true))
$bare = @($exports | Where-Object {
    $stages = $_.Parent.PipelineElements
    $at = $stages.IndexOf($_)
    $at -lt 1 -or $stages[$at - 1].Extent.Text -ne 'Protect-GhacCsv'
})
Assert-Check ($exports.Count -gt 0 -and $bare.Count -eq 0) 'Every CSV report is protected'
$summaryDir = $root
$allEvents = @([pscustomobject]@{
    TimeCreated=$started; ProviderName='Test'; Id=1; RecordId=1
    LevelDisplayName='Error'; Level=2; LogName='System'; UserId=$null; MachineName='TEST'
    ProcessId=1; ThreadId=2; Message='pwd=hidden'
})
Export-GhacEventSummaries
$reports = @(Get-ChildItem -LiteralPath $root -Filter 'First_Last_*.csv')
Assert-Check ($reports.Count -eq 2 -and -not ($reports | Get-Content | Select-String 'hidden')) 'Event summary privacy'
$inputFile = Join-Path $root 'counts.txt'
$outputFile = Join-Path $root 'counts-out.txt'
Set-Content -LiteralPath $inputFile -Value @('Total Detected Corruption: 0','Total Detected Corruption: 7')
Export-GhacServicingLog $inputFile $outputFile
$counts = Get-Content -LiteralPath $outputFile
Assert-Check ($counts[0] -match 'TotalDetectedCorruption=0' -and $counts[1] -match 'TotalDetectedCorruption=7') 'CBS corruption counts'
function Get-BitLockerVolume { throw 'Unavailable' }
function Get-CimInstance { throw 'Access denied' }
function Get-MpComputerStatus { throw 'Status unavailable' }
$nativeCalls = [Collections.Generic.List[string]]::new()
function Invoke-TextCommand($FileName,$Command,$Directory) { $nativeCalls.Add($FileName) }
$recoveryDir = $root
Export-GhacBitLocker
Assert-Check ($collectorSkips.Count -eq 2 -and $nativeCalls.Count -eq 2) 'VSS runs after BitLocker and restore errors'
$isElevated = $false
Export-GhacDefender
Assert-Check ($collectorSkips.Count -eq 4) 'Defender failure isolated from history'
function Get-ScheduledTask { [pscustomobject]@{TaskName='Probe';TaskPath='Test'} }
function Get-ScheduledTaskInfo { throw 'Unavailable' }
Export-GhacTasks
Assert-Check ($collectorSkips[-1] -match 'SKIP task information') 'Task read failure visible'
$stage = New-GhacPrivateStage $root
$package = Join-Path $stage 'sample'
$null = New-Item -ItemType Directory -Path $package
Set-Content -LiteralPath (Join-Path $package 'sample.txt') -Value 'test'
$dest = Join-Path $root 'existing.zip'
Set-Content -LiteralPath $dest -Value 'original'
$blocked = $false
try { Publish-GhacArchive $package $dest } catch { $blocked = $true }
Assert-Check ($blocked -and (Get-Content -LiteralPath $dest) -eq 'original') 'Never overwrite an existing ZIP'
Assert-Check (@(Get-ChildItem -LiteralPath $stage -Filter '*.zip').Count -eq 0) 'No abandoned partial ZIP'
if ([Environment]::OSVersion.Platform -eq 'Win32NT') {
    $newZip = Join-Path $root 'restricted.zip'
    Publish-GhacArchive $package $newZip
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rules = (Get-Acl -LiteralPath $newZip).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    Assert-Check ($rules.Count -gt 0 -and @($rules | Where-Object { $_.IdentityReference.Value -notin @($sid,'S-1-5-18','S-1-5-32-544') }).Count -eq 0) 'ZIP access limited after move'
}

# Exercise the full launcher and collector once on an ephemeral hosted Windows runner.
# Keep machine data out of the CI log and never upload the archive.
if ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and
    $PSVersionTable.PSEdition -eq 'Desktop' -and [Environment]::OSVersion.Platform -eq 'Win32NT') {
    $live = Join-Path $root 'Standard smoke'
    $null = New-Item -ItemType Directory -Path $live
    $launcher = Join-Path $file.DirectoryName "Run-GHAC-v$collectorVersion.cmd"
    $console = & $launcher -NonInteractive -Quiet -Days 1 -Profile Standard -OutputDirectory $live 2>&1
    $exitCode = $LASTEXITCODE
    Write-Host "Windows Standard smoke exit $exitCode"
    Assert-Check ($exitCode -in 0,2) 'CMD completed'
    $packages = @(Get-ChildItem -LiteralPath $live -Filter '*.zip')
    Assert-Check ($packages.Count -eq 1 -and @(Get-ChildItem -LiteralPath $live -Directory).Count -eq 0) 'Single live ZIP and clean staging'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($packages[0].FullName)
    try {
        $names = @($archive.Entries | ForEach-Object { ($_.FullName -split '[/\\]')[-1] })
        foreach ($leaf in 'Collection_Summary.txt','collector_log.txt','All_Services.csv','Computer_OS_Hardware.json','README.txt') {
            Assert-Check ($names -contains $leaf) "Standard smoke $leaf"
        }
        $entry = $archive.Entries | Where-Object { $_.FullName -like '*Collection_Summary.txt' }
        $reader = [IO.StreamReader]::new($entry.Open())
        try { $body = $reader.ReadToEnd() } finally { $reader.Dispose() }
        $found = [regex]::Match($body,'(?m)^Failed steps +: (\d+)')
        Assert-Check ($found.Success -and (([int]$found.Groups[1].Value -gt 0) -eq ($exitCode -eq 2))) 'Launcher and summary agree'
        Write-Host "Windows Standard smoke failures $($found.Groups[1].Value)"
        if ($exitCode -eq 2) {
            $entry = $archive.Entries | Where-Object { $_.FullName -like '*collector_log.txt' }
            $reader = [IO.StreamReader]::new($entry.Open())
            try { $messages = $reader.ReadToEnd() } finally { $reader.Dispose() }
            foreach ($label in [regex]::Matches($ast.Extent.Text,"Invoke-GhacEvidence '([^']+)'")) {
                $step = $label.Groups[1].Value
                if ($messages.Contains("FAILED: $step (") -or $messages.Contains("END: $step (partial failure")) {
                    Write-Host "Hosted machine issue in $step"
                }
            }
        }
    } finally { $archive.Dispose() }
}

Assert-Check ($null -eq (Get-PropertyValue $null 'Absent')) 'Absent RDP registry key'
$unsafe = @($ast.FindAll({
    param($node)
    if ($node -is [Management.Automation.Language.HashtableAst]) {
        foreach ($pair in $node.KeyValuePairs) {
            if ($pair.Item2 -is [Management.Automation.Language.IfStatementAst] -and $null -eq $pair.Item2.ElseClause) { return $true }
        }
    }
    return $false
},$true))
Assert-Check ($unsafe.Count -eq 0) 'Desktop-safe conditional expressions in hashtables'
