# Vault SSH certificate refresh - v1.1 (Windows PowerShell 5.1)
# Run as the normal administrator user, not with a privileged Vault token.
[CmdletBinding()]
param([switch]$Force)

$ErrorActionPreference = 'Stop'
$env:VAULT_ADDR = 'https://vault.sts.ro'
$oidcRole = 'linux-admin'
$signPath = 'ssh/sign/linux-admin'
$key = Join-Path $HOME '.ssh\vault_ed25519'
$pub = "$key.pub"
$cert = "$key-cert.pub"
$marginMinutes = 2
$mutex = $null
$locked = $false
$temp = $null
$result = 1

function Test-Certificate {
    param([string]$Path, [string]$Fingerprint)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $ErrorActionPreference = 'Continue'
    $info = & $sshKeygen -L -f $Path 2>$null
    if ($LASTEXITCODE -ne 0) { return $false }
    $text = $info -join "`n"
    if ($text -notmatch '(?m)^\s*Public key:.*?\s+(SHA256:\S+)') { return $false }
    if ($Matches[1] -cne $Fingerprint) { return $false }
    if ($text -notmatch '(?m)^\s*linux-admin\s*$') { return $false }
    if ($text -notmatch 'Valid:\s+from\s+(\S+)\s+to\s+(\S+)') { return $false }
    try {
        $culture = [Globalization.CultureInfo]::InvariantCulture
        $start = [datetime]::ParseExact($Matches[1], 'yyyy-MM-ddTHH:mm:ss', $culture)
        $end = [datetime]::ParseExact($Matches[2], 'yyyy-MM-ddTHH:mm:ss', $culture)
        $now = Get-Date
        return ($now -ge $start -and $end -gt $now.AddMinutes($marginMinutes))
    } catch { return $false }
}

function Test-SigningPermission {
    $ErrorActionPreference = 'Continue'
    $caps = & $vault token capabilities $signPath 2>$null
    return ($LASTEXITCODE -eq 0 -and (($caps -join ',') -match '\bupdate\b'))
}

function Publish-Certificate {
    param([string]$Source, [string]$Destination)
    # The source has already passed certificate validation. Do not delete or
    # rename the destination: some managed Windows systems prohibit that.
    # Hold an exclusive file handle during the short in-place update.
    $bytes = [IO.File]::ReadAllBytes($Source)
    $stream = $null
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            $stream = [IO.File]::Open($Destination, [IO.FileMode]::OpenOrCreate,
                [IO.FileAccess]::Write, [IO.FileShare]::None)
            break
        } catch [IO.IOException] {
            if ($attempt -eq 5) { throw }
            Start-Sleep -Milliseconds 400
        }
    }
    try {
        $stream.Position = 0
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.SetLength($bytes.Length)
        $stream.Flush()
    } finally {
        $stream.Dispose()
    }
    if (-not (Test-Certificate -Path $Destination -Fingerprint $fingerprint)) {
        throw 'Published certificate failed validation.'
    }
}

try {
    $sshKeygen = (Get-Command ssh-keygen.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    if (-not (Test-Path -LiteralPath $key -PathType Leaf) -or
        -not (Test-Path -LiteralPath $pub -PathType Leaf)) {
        throw 'Missing OpenSSH key pair vault_ed25519 / vault_ed25519.pub.'
    }
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $mutex = New-Object System.Threading.Mutex($false, "Local\VaultSshRefresh-$sid")
    try {
        $locked = $mutex.WaitOne([TimeSpan]::FromMinutes(5))
    } catch [System.Threading.AbandonedMutexException] {
        $locked = $true
    }
    if (-not $locked) { throw 'Another certificate refresh is still running.' }

    $fp = & $sshKeygen -E sha256 -lf $pub
    if ($LASTEXITCODE -ne 0 -or ($fp -join ' ') -notmatch '(SHA256:\S+)') {
        throw 'Cannot read public key fingerprint.'
    }
    $fingerprint = $Matches[1]
    $temp = "$cert.$PID.$([Guid]::NewGuid().ToString('N')).tmp"

    if (-not $Force -and (Test-Certificate -Path $cert -Fingerprint $fingerprint)) {
        # Also repair CRLF/BOM if a different client wrote the existing certificate.
        $line = [IO.File]::ReadAllText($cert).Trim() + "`n"
        $bytes = [Text.Encoding]::ASCII.GetBytes($line)
        if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($cert)) -cne
            [Convert]::ToBase64String($bytes)) {
            [IO.File]::WriteAllBytes($temp, $bytes)
            if (-not (Test-Certificate -Path $temp -Fingerprint $fingerprint)) {
                throw 'Normalized certificate failed validation.'
            }
            Publish-Certificate -Source $temp -Destination $cert
        }
        Write-Output '[Vault] Certificat valid.'
    } else {
        Write-Output '[Vault] Certificat expirat, lipsa sau regenerare solicitata.'
        if ($env:VAULT_TOKEN) {
            throw 'VAULT_TOKEN is set. Use the normal OIDC token helper instead.'
        }
        $vault = (Get-Command vault.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        if (-not (Test-SigningPermission)) {
            Write-Output '[Vault] Autentificare Keycloak...'
            # Suppress the OIDC URL and login details from the PuTTY Event Log.
            # The normal browser-based OIDC login does not require console input.
            $ErrorActionPreference = 'Continue'
            & $vault login -method=oidc -no-print "role=$oidcRole" 2>&1 | Out-Null
            $loginCode = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            if ($loginCode -ne 0) { throw 'OIDC login failed. Test vault login manually.' }
            if (-not (Test-SigningPermission)) { throw 'Token has no SSH signing permission.' }
        }
        Write-Output '[Vault] Generez certificat SSH...'
        $signed = & $vault write -field=signed_key $signPath "public_key=@$pub"
        if ($LASTEXITCODE -ne 0 -or -not $signed) { throw 'Vault signing failed.' }
        $line = ($signed -join "`n").Trim()
        if ($line -notmatch '^ssh-ed25519-cert-v01@openssh\.com [A-Za-z0-9+/=]+(?: [^\r\n]*)?$') {
            throw 'Unexpected certificate format returned by Vault.'
        }
        [IO.File]::WriteAllText($temp, ($line + "`n"), [Text.Encoding]::ASCII)
        if (-not (Test-Certificate -Path $temp -Fingerprint $fingerprint)) {
            throw 'New certificate is invalid or does not match the public key.'
        }
        Publish-Certificate -Source $temp -Destination $cert
        Write-Output '[Vault] Certificat nou salvat.'
    }
    $result = 0
} catch {
    [Console]::Error.WriteLine('[Vault] ERROR: ' + $_.Exception.Message)
} finally {
    if ($temp -and [IO.File]::Exists($temp)) {
        try { [IO.File]::Delete($temp) } catch { }
    }
    if ($locked -and $mutex) { $mutex.ReleaseMutex() }
    if ($mutex) { $mutex.Dispose() }
}
exit $result
