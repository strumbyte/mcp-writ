# Trial 1 of docs/windows-destinations.ja.md. See main.rs.
#
#   ./run.ps1                         any user; asks for nothing
#   ./run.ps1 -Record                 as an administrator: also makes a file
#                                     share and records what leaves the machine
#   ./run.ps1 -Record -OtherUser      also runs it as a new user who is no
#                                     administrator, and removes that user
#
# Needs Windows and rustc. Everything that it makes is removed at the end.
[CmdletBinding()]
param([switch]$Record, [switch]$OtherUser)

$ErrorActionPreference = 'Stop'
$id = [Guid]::NewGuid().ToString('N').Substring(0, 8)
# A folder that another user can use as well.
$folder = Join-Path $env:PUBLIC "mcp-writ-trial-$id"
$share = "mcpwtrial$id"
$user = "mcpwt$id"
$shared = $false
$recording = $false
$failed = $false

function Invoke-Checked([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE) { throw "$What failed ($LASTEXITCODE)" }
}

New-Item -ItemType Directory $folder | Out-Null
try {
    Write-Output "Windows $([Environment]::OSVersion.Version)"
    try {
        $defender = Get-MpComputerStatus
        Write-Output "Defender: real time $($defender.RealTimeProtectionEnabled), behavior $($defender.BehaviorMonitorEnabled)"
    } catch { Write-Output 'Defender: unknown' }
    Write-Output "WebClient service: $((Get-Service WebClient -ErrorAction SilentlyContinue).Status)"

    Push-Location $folder
    try {
        Invoke-Checked 'rustc main.rs' {
            rustc -O --edition=2024 (Join-Path $PSScriptRoot 'main.rs') -o trial.exe
        }
        Invoke-Checked 'rustc library.rs' {
            rustc -O --edition=2024 --crate-type=cdylib -Cpanic=abort (Join-Path $PSScriptRoot 'library.rs') -o library.dll
        }
    } finally { Pop-Location }

    $arguments = @('run')
    if ($Record) {
        $inside = Join-Path $folder 'share'
        New-Item -ItemType Directory $inside | Out-Null
        Set-Content (Join-Path $inside 'trial.txt') 'trial'
        # Everyone, and every process in an AppContainer. So that only the
        # network can be what stops a read.
        Invoke-Checked 'icacls' {
            icacls $inside /grant '*S-1-1-0:(OI)(CI)R' '*S-1-15-2-1:(OI)(CI)R' | Out-Null
        }
        $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0').Translate([Security.Principal.NTAccount]).Value
        New-SmbShare -Name $share -Path $inside -ReadAccess $everyone | Out-Null
        $shared = $true
        $arguments += $share

        pktmon filter remove | Out-Null
        pktmon filter add names -p 53 | Out-Null
        pktmon filter add control -i 192.0.2.1 | Out-Null
        pktmon filter add contained -i 192.0.2.2 | Out-Null
        Invoke-Checked 'pktmon start' {
            pktmon start --capture --pkt-size 0 --file-name (Join-Path $folder 'record.etl') | Out-Null
        }
        $recording = $true
    }

    $output = @(& (Join-Path $folder 'trial.exe') @arguments)
    if ($LASTEXITCODE) { $failed = $true }
    $output | ForEach-Object { Write-Output $_ }

    if ($Record) {
        Start-Sleep -Seconds 2
        pktmon stop | Out-Null
        $recording = $false
        $etl = Join-Path $folder 'record.etl'
        Invoke-Checked 'pktmon etl2txt' { pktmon etl2txt $etl --out (Join-Path $folder 'record.txt') | Out-Null }
        Invoke-Checked 'pktmon etl2pcap' { pktmon etl2pcap $etl --out (Join-Path $folder 'record.pcapng') | Out-Null }
        $text = [IO.File]::ReadAllText((Join-Path $folder 'record.txt'))
        # The first part of a name stands in a question as it is.
        $bytes = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes((Join-Path $folder 'record.pcapng')))
        $left = @{}
        $order = @()
        foreach ($line in $output) {
            if ($line -notmatch '^SENT (\d+) (\w+) (\w+) (.+)$') { continue }
            $question, $who, $name, $what = $Matches[1], $Matches[2], $Matches[3], $Matches[4]
            $seen = if ($question -eq '4') { $bytes.Contains($what) } else { $text.Contains("> $what") }
            $left["$who $name"] = $seen
            if ($who -eq 'contained') { $order += , @($question, $name) }
        }
        foreach ($entry in $order) {
            $question, $name = $entry
            $contained, $control = $left["contained $name"], $left["control $name"]
            $verdict = if ($contained) { 'FAIL' } elseif ($control) { 'PASS' } else { 'UNKNOWN' }
            if ($contained) { $failed = $true }
            Write-Output ("[{0}] {1,-7} {2} left the machine: {3} (without AppContainer: {4})" -f $question, $verdict, $name, $contained, $control)
        }
        Write-Output 'From the record:'
        $text -split "`r?`n" | Where-Object { $_ -match '(> |>)192\.0\.2\.|mcpw-' } |
            Select-Object -First 30 | ForEach-Object { Write-Output "  $($_.Trim())" }
    }

    if ($OtherUser) {
        Write-Output ''
        Write-Output '===== as a user who is no administrator ====='
        # A failure to start it says nothing about the question.
        try {
            $random = [byte[]]::new(24)
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
            $word = ConvertTo-SecureString ('aA1!' + [Convert]::ToBase64String($random)) -AsPlainText -Force
            New-LocalUser -Name $user -Password $word | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
            $theirs = Join-Path $folder 'theirs'
            New-Item -ItemType Directory $theirs | Out-Null
            Copy-Item (Join-Path $folder 'trial.exe'), (Join-Path $folder 'library.dll') $theirs
            Invoke-Checked 'icacls' { icacls $theirs /grant "${user}:(OI)(CI)F" /T | Out-Null }
            $out = Join-Path $folder 'theirs.txt'
            $err = Join-Path $folder 'theirs-errors.txt'
            $process = Start-Process (Join-Path $theirs 'trial.exe') -ArgumentList $arguments `
                -Credential ([PSCredential]::new($user, $word)) -LoadUserProfile `
                -WorkingDirectory $theirs -PassThru `
                -RedirectStandardOutput $out -RedirectStandardError $err
            $null = $process.Handle
            if (-not $process.WaitForExit(180000)) {
                $process.Kill()
                Write-Output 'It did not end in time.'
            } else {
                $process.WaitForExit()
                Write-Output "It ended with $($process.ExitCode)."
                if ($process.ExitCode -eq 1) { $failed = $true }
            }
            Get-Content $out, $err -ErrorAction SilentlyContinue | ForEach-Object { Write-Output $_ }
        } catch { Write-Output "UNKNOWN: it could not be run as another user: $_" }
    }
} finally {
    if ($recording) { pktmon stop | Out-Null }
    if ($Record) { pktmon filter remove | Out-Null }
    if ($shared) { Remove-SmbShare -Name $share -Force }
    if ($OtherUser -and (Get-LocalUser $user -ErrorAction SilentlyContinue)) {
        $sid = (Get-LocalUser $user).SID.Value
        Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue |
            Remove-CimInstance -ErrorAction SilentlyContinue
        Remove-LocalUser $user
    }
    Remove-Item $folder -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $folder) { Write-Warning "Left behind: $folder" }
}
if ($failed) { throw 'Something got through that must not, or a way is missing. See FAIL above.' }
