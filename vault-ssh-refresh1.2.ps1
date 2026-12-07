# Vault SSH setup v1.0 - Windows PowerShell 5.1
# Run interactively as the target Windows user, NOT as SYSTEM.
# No existing key is overwritten. No passphrase is passed on the command line.
[CmdletBinding()]
param([string]$WinSCPPath, [string]$PuTTYgenPath)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $HOME '.ssh'
$key = Join-Path $dir 'vault_ed25519'
$pub = "$key.pub"
$ppk = "$key.ppk"
$mutex = $null
$locked = $false
$result = 1

function Find-Program {
    param([string]$Explicit, [string]$Name, [string[]]$Candidates)
    if ($Explicit) {
        if (-not (Test-Path -LiteralPath $Explicit -PathType Leaf)) {
            throw "Executable not found: $Explicit"
        }
        return (Get-Item -LiteralPath $Explicit).FullName
    }
    foreach ($candidate in $Candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return $candidate
        }
    }
    $cmd = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return $null
}

function Test-PpkPublicKey {
    param([string]$Path, [string]$ExpectedBlob)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $lines = [IO.File]::ReadAllLines($Path)
    if ($lines.Count -lt 5 -or $lines[0] -cnotmatch '^PuTTY-User-Key-File-[23]: ssh-ed25519$') { return $false }
    for ($i=1; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -cmatch '^Public-Lines: ([0-9]+)$') {
            $n = [int]$Matches[1]
            if ($n -lt 1 -or $n -gt ($lines.Count-$i-1)) { return $false }
            $blob = ($lines[($i+1)..($i+$n)] -join '')
            return ($blob -ceq $ExpectedBlob)
        }
    }
    return $false
}

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($identity.IsSystem) { throw 'Run this setup as the actual administrator user, not SYSTEM.' }
    $sid = $identity.User.Value
    $mutex = New-Object System.Threading.Mutex($false, "Local\VaultSshRefresh-$sid")
    try { $locked = $mutex.WaitOne([TimeSpan]::FromMinutes(5)) }
    catch [System.Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another Vault SSH operation is running.' }

    $sshKeygen = (Get-Command ssh-keygen.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir | Out-Null
    }
    $hasKey = Test-Path -LiteralPath $key -PathType Leaf
    $hasPub = Test-Path -LiteralPath $pub -PathType Leaf
    $hasPpk = Test-Path -LiteralPath $ppk -PathType Leaf
    if (-not $hasKey -and -not $hasPub -and -not $hasPpk) {
        Write-Host '[Setup] Generating personal Ed25519 key. Choose a strong passphrase.'
        & $sshKeygen -t ed25519 -a 64 -f $key -C "Vault SSH $env:USERNAME@$env:COMPUTERNAME"
        if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen failed.' }
    } elseif (-not $hasKey -or -not $hasPub) {
        throw 'Incomplete existing key set. Stop and recover the original key pair; nothing was overwritten.'
    } else {
        Write-Host '[Setup] Existing OpenSSH keys retained.'
    }
    if (-not (Test-Path -LiteralPath $key -PathType Leaf) -or -not (Test-Path -LiteralPath $pub -PathType Leaf)) {
        throw 'OpenSSH key pair missing after setup.'
    }
    $pubLine = [IO.File]::ReadAllText($pub).Trim()
    if ($pubLine -cnotmatch '^ssh-ed25519 ([A-Za-z0-9+/=]+)(?:\s+.*)?$') {
        throw 'Unexpected public key format; expected an Ed25519 key.'
    }
    $blob = $Matches[1]
    if (-not (Test-Path -LiteralPath $ppk -PathType Leaf)) {
        $winCandidates = @()
        $puttyCandidates = @()
        foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
            if ($base) {
                $winCandidates += (Join-Path $base 'WinSCP\WinSCP.com')
                $puttyCandidates += (Join-Path $base 'PuTTY\puttygen.exe')
            }
        }
        $winscp = Find-Program -Explicit $WinSCPPath -Name 'WinSCP.com' -Candidates $winCandidates
        if ($winscp) {
            Write-Host '[Setup] Converting key locally with WinSCP. Enter the key passphrase if prompted.'
            & $winscp /keygen $key "/output=$ppk"
            if ($LASTEXITCODE -ne 0) { throw 'WinSCP conversion failed. Inspect any output file before retrying.' }
        } else {
            $puttygen = Find-Program -Explicit $PuTTYgenPath -Name 'puttygen.exe' -Candidates $puttyCandidates
            if (-not $puttygen) { throw 'PuTTYgen not found. Install the approved PuTTY package or specify -PuTTYgenPath.' }
            Write-Host '[Setup] WinSCP is not installed. Opening PuTTYgen for one-time conversion.'
            Write-Host 'Keep the passphrase. Click Save private key and save to:'
            Write-Host $ppk
            Write-Host 'Close PuTTYgen when finished.'
            Start-Process -FilePath $puttygen -ArgumentList ('"' + $key + '"') -Wait
        }
    } else {
        Write-Host '[Setup] Existing PPK retained.'
    }
    if (-not (Test-PpkPublicKey -Path $ppk -ExpectedBlob $blob)) {
        throw 'PPK missing or its public key does not match the OpenSSH public key. No existing key was overwritten.'
    }
    $ppkHeader = Get-Content -LiteralPath $ppk -TotalCount 2
    if ($ppkHeader.Count -ge 2 -and $ppkHeader[1] -eq 'Encryption: none') {
        Write-Warning 'PPK is not passphrase-protected. Protect it according to your security policy before production use.'
    }
    Write-Host '[Setup] OpenSSH and PPK public key data match.' -ForegroundColor Green
    Write-Host '[Setup] Ready. Run the signed vault-ssh-refresh.ps1 to obtain a certificate.'
    $result = 0
} catch {
    [Console]::Error.WriteLine('[Setup] ERROR: ' + $_.Exception.Message)
} finally {
    if ($locked -and $mutex) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
}
exit $result
