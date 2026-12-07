
# ============================================================
# Vault SSH - PowerShell Profile
# Version: 2.0
# Compatible: Windows PowerShell 5.1
# ============================================================

$env:VAULT_ADDR = "https://vault.sts.ro"

# ------------------------------------------------------------
# Vault SSH connection
# Usage: vssh username@server
# ------------------------------------------------------------

function vssh {

    if ($args.Count -eq 0) {
        Write-Host "Usage: vssh username@server" -ForegroundColor Yellow
        return
    }

    $sshArgs = $args

    $key     = "$HOME\.ssh\vault_ed25519"
    $cert    = "$key-cert.pub"
    $refresh = "$HOME\.ssh\vault-ssh-refresh.ps1"

    if (!(Test-Path $refresh)) {
        Write-Host "[Vault] Refresh script not found." -ForegroundColor Red
        return
    }

    if (!(Test-Path $key)) {
        Write-Host "[Vault] SSH private key not found." -ForegroundColor Red
        Write-Host "[Vault] Run vault-ssh-setup.ps1 first."
        return
    }

    & powershell.exe -NoProfile -File $refresh

    if ($LASTEXITCODE -ne 0) {
        Write-Host "[Vault] Connection cancelled." -ForegroundColor Red
        return
    }

    & ssh.exe `
        -o IdentitiesOnly=yes `
        -o PreferredAuthentications=publickey `
        -o "CertificateFile=$cert" `
        -i $key `
        @sshArgs
}

# ------------------------------------------------------------
# Force certificate renewal
# ------------------------------------------------------------

function vssh-renew {

    & powershell.exe -NoProfile `
        -File "$HOME\.ssh\vault-ssh-refresh.ps1" -Force
}

# ------------------------------------------------------------
# Display SSH certificate information
# ------------------------------------------------------------

function vssh-status {

    $cert = "$HOME\.ssh\vault_ed25519-cert.pub"

    if (Test-Path $cert) {
        & ssh-keygen.exe -L -f $cert
    }
    else {
        Write-Host "[Vault] No SSH certificate found." -ForegroundColor Yellow
    }
}

# ------------------------------------------------------------
# Manual Vault OIDC login
# ------------------------------------------------------------

function vssh-login {

    & vault.exe login -method=oidc -no-print role=linux-admin
}

# ------------------------------------------------------------
# Display available commands
# ------------------------------------------------------------

function vssh-help {

    Write-Host ""
    Write-Host "Vault SSH - Available commands" -ForegroundColor Cyan
    Write-Host "----------------------------------------------"
    Write-Host "vssh user@server   Connect to Linux server"
    Write-Host "vssh-renew         Force certificate renewal"
    Write-Host "vssh-status        Display certificate details"
    Write-Host "vssh-login         Authenticate via Keycloak"
    Write-Host "vssh-help          Display this help"
    Write-Host "----------------------------------------------"
    Write-Host ""
}

# ============================================================
# End of Vault SSH PowerShell Profile
# ============================================================
