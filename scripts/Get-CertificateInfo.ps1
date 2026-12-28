<#
.SYNOPSIS
Retrieves SSL certificate information from a website.

.DESCRIPTION
This script connects to a specified website using HTTPS and displays detailed information
about its SSL certificate, including subject, issuer, validity dates, serial number,
thumbprint, and signature algorithm.

.PARAMETER Domain
The base domain to check (without www). The script will check both the base domain and www.domain. Default is google.com.
.PARAMETER Port
The port to connect to. Default is 443 (HTTPS).
.PARAMETER LogFilePath
The full path to the log file. If not specified, a default log file is created in the script directory.

.EXAMPLE
.\Get-CertificateInfo.ps1
Retrieves certificate information from google.com

.EXAMPLE
.\Get-CertificateInfo.ps1 -Hostname microsoft.com
Retrieves certificate information from microsoft.com
#>

[CmdletBinding()]
param(
    [string]$Domain = "christopherwhull.com",
    [int]$Port = 443,
    [string]$LogFilePath = "",
    [bool]$HideSNI = $false
)

# Initialize log file
if ([string]::IsNullOrEmpty($LogFilePath)) {
    $LogDate = Get-Date -Format "yyyy-MM-dd"
    $ScriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
    $LogFile = Join-Path -Path $ScriptPath -ChildPath "CertificateInfo_$LogDate.txt"
} else {
    $LogFile = $LogFilePath
}

function Write-Log {
    param (
        [Parameter(Mandatory=$true, ValueFromPipeline=$true)]
        [string]$Message,
        [System.ConsoleColor]$ForegroundColor = [System.ConsoleColor]::White
    )
    
    # Write to console with specified color
    Write-Host $Message -ForegroundColor $ForegroundColor
    
    # Ensure the parent directory exists
    try {
        $LogDir = Split-Path -Parent $LogFile
        if (-not (Test-Path -Path $LogDir)) {
            New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
            Write-Host "Created log directory: $LogDir" -ForegroundColor Yellow
        }
        
        # Write to log file (without color information)
        Add-Content -Path $LogFile -Value $Message -ErrorAction Stop
    }
    catch {
        Write-Host "WARNING: Failed to write to log file: $($_.Exception.Message)" -ForegroundColor Yellow
        # Continue execution despite logging error
    }
}
function Get-SslCertificate {
    param (
        [string]$Hostname,
        [int]$Port
    )
    
    try {
        # Create TCP client and connect to the server
        $TcpClient = New-Object System.Net.Sockets.TcpClient
        $TcpClient.Connect($Hostname, $Port)
        
        # Create SSL stream
        $SslStream = New-Object System.Net.Security.SslStream(
            $TcpClient.GetStream(),
            $false,
            { param($sender, $certificate, $chain, $sslPolicyErrors) return $true }
        )
        
        try {
            # Authenticate as client - using hostname as the SNI value
            $SslStream.AuthenticateAsClient($Hostname)  # Hostname is used as the SNI value
            
            # Get certificate
            $Certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($SslStream.RemoteCertificate)
            
            # Return certificate
            return $Certificate
        }
        finally {
            # Close SSL stream
            $SslStream.Close()
        }
    }
    catch {
        Write-Error "Failed to retrieve certificate: $_"
        Write-Log "Failed to retrieve certificate: $_" -ForegroundColor Red
        if ($_.Exception.InnerException) {
            Write-Error "Inner Exception: $($_.Exception.InnerException.Message)"
            Write-Log "Inner Exception: $($_.Exception.InnerException.Message)" -ForegroundColor Red
        }
        return $null
    }
    finally {
        # Close TCP client if it exists
        if ($TcpClient -ne $null) {
            $TcpClient.Close()
        }
    }
}

function Display-CertificateInfo {
    param (
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [string]$Hostname,
        [bool]$HideSNI = $false
    )
    
    if ($Certificate -ne $null) {
        Write-Log "`n====================== Certificate Information ======================`n" -ForegroundColor Green
        Write-Log "Server:               $Hostname" -ForegroundColor Cyan
        Write-Log "Subject:              $($Certificate.Subject)" -ForegroundColor White
        Write-Log "Issuer:               $($Certificate.Issuer)" -ForegroundColor White
        Write-Log "Valid From:           $($Certificate.NotBefore)" -ForegroundColor White
        Write-Log "Valid To:             $($Certificate.NotAfter)" -ForegroundColor White
        Write-Log "Serial Number:        $($Certificate.SerialNumber)" -ForegroundColor White
        Write-Log "Thumbprint:           $($Certificate.Thumbprint)" -ForegroundColor White
        Write-Log "Signature Algorithm:  $($Certificate.SignatureAlgorithm.FriendlyName)" -ForegroundColor White
        if (-not $HideSNI) {
            Write-Log "SNI Used:             $Hostname" -ForegroundColor White
        }

        # Extract and display Subject Alternative Names (SANs)
        $SanExtension = $Certificate.Extensions | Where-Object {$_.Oid.Value -eq "2.5.29.17"}
        if ($SanExtension) {
            Write-Log "Subject Alternative Names:" -ForegroundColor White
            $AlternativeNames = $SanExtension.Format(1).Split("`n") | Where-Object { $_.Trim() -ne "" }
            foreach ($name in $AlternativeNames) {
                Write-Log "                       $($name.Trim())" -ForegroundColor White
            }
        }
    
        # Show certificate expiration status
        $DaysToExpiration = ($Certificate.NotAfter - (Get-Date)).Days
        $ExpiryColor = if ($DaysToExpiration -lt 30) { "Red" } elseif ($DaysToExpiration -lt 90) { "Yellow" } else { "Green" }
        Write-Log "Expires In:           $DaysToExpiration days" -ForegroundColor $ExpiryColor
    
        Write-Log "==================================================================`n" -ForegroundColor Green
        
        return @{
            Subject = $Certificate.Subject
            Issuer = $Certificate.Issuer
            ValidFrom = $Certificate.NotBefore
            ValidTo = $Certificate.NotAfter
            SerialNumber = $Certificate.SerialNumber
            Thumbprint = $Certificate.Thumbprint
            SignatureAlgorithm = $Certificate.SignatureAlgorithm.FriendlyName
            DaysToExpiration = $DaysToExpiration
        }
    }
    else {
        Write-Log "Failed to retrieve certificate information for $Hostname." -ForegroundColor Red
        return $null
    }
}

# Get certificate information for base domain
$BaseDomainHostname = $Domain
$BaseDomainCert = Get-SslCertificate -Hostname $BaseDomainHostname -Port $Port

# Get certificate information for www domain
$WwwDomainHostname = "www.$Domain"
$WwwDomainCert = Get-SslCertificate -Hostname $WwwDomainHostname -Port $Port

# Display certificate information for both domains
Write-Log "Analyzing certificates for: $Domain" -ForegroundColor Yellow
Write-Log "=========================================" -ForegroundColor Yellow

$BaseDomainInfo = Display-CertificateInfo -Certificate $BaseDomainCert -Hostname $BaseDomainHostname -HideSNI $HideSNI
$WwwDomainInfo = Display-CertificateInfo -Certificate $WwwDomainCert -Hostname $WwwDomainHostname -HideSNI $HideSNI

# Compare certificates
if ($BaseDomainCert -ne $null -and $WwwDomainCert -ne $null) {
    Write-Log "Certificate Comparison" -ForegroundColor Magenta
    Write-Log "======================" -ForegroundColor Magenta
    
    $SameCertificate = $BaseDomainCert.Thumbprint -eq $WwwDomainCert.Thumbprint
    $CertColor = if ($SameCertificate) { "Green" } else { "Yellow" }
    Write-Log "Same Certificate:     $SameCertificate" -ForegroundColor $CertColor
    
    if (-not $SameCertificate) {
        # Compare issuer
        $SameIssuer = $BaseDomainCert.Issuer -eq $WwwDomainCert.Issuer
        $IssuerColor = if ($SameIssuer) { "Green" } else { "Yellow" }
        Write-Log "Same Issuer:          $SameIssuer" -ForegroundColor $IssuerColor
        
        # Compare expiration dates
        $ExpirationDiff = [Math]::Abs(($BaseDomainInfo.DaysToExpiration - $WwwDomainInfo.DaysToExpiration))
        Write-Log "Expiration Difference: $ExpirationDiff days" -ForegroundColor "White"
        
        # Compare signature algorithms
        $SameSignatureAlgorithm = $BaseDomainCert.SignatureAlgorithm.FriendlyName -eq $WwwDomainCert.SignatureAlgorithm.FriendlyName
        $SigAlgColor = if ($SameSignatureAlgorithm) { "Green" } else { "Yellow" }
        Write-Log "Same Signature Alg:   $SameSignatureAlgorithm" -ForegroundColor $SigAlgColor
    }
    
    Write-Log "`nRecommendation:" -ForegroundColor Cyan
    if ($SameCertificate) {
        Write-Log "Both domains use the same certificate, which is the recommended configuration." -ForegroundColor Green
    }
    else {
        Write-Log "The base domain and www subdomain use different certificates." -ForegroundColor Yellow
        Write-Log "For simplicity in certificate management, consider using a single certificate for both." -ForegroundColor Yellow
    }
}
elseif ($BaseDomainCert -eq $null -and $WwwDomainCert -eq $null) {
    Write-Log "Failed to retrieve certificates for both domains." -ForegroundColor Red
}
elseif ($BaseDomainCert -eq $null) {
    Write-Log "Failed to retrieve certificate for $BaseDomainHostname, but succeeded for $WwwDomainHostname." -ForegroundColor Yellow
}
else {
    Write-Log "Failed to retrieve certificate for $WwwDomainHostname, but succeeded for $BaseDomainHostname." -ForegroundColor Yellow
}

