<#
.SYNOPSIS
Processes DNS results from a JSON file and retrieves certificate information for each domain.

.DESCRIPTION
This script reads the most recent JSON file containing DNS results, extracts website domains,
and passes each domain to the Get-CertificateInfo.ps1 script for certificate analysis.

.PARAMETER JsonFile
The path to the JSON file containing DNS results. If not specified, uses https_server_info_2025-03-01_16-21-16.json.

.EXAMPLE
.\Process-DnsToCertificateInfo.ps1

.EXAMPLE
.\Process-DnsToCertificateInfo.ps1 -JsonFile "custom_dns_results.json"
#>

[CmdletBinding()]
param (
    [Parameter()]
    [string]$JsonFile = ".\https_server_info_2025-03-01_16-21-16.json"
)

# Check if the JSON file exists
if (-not (Test-Path -Path $JsonFile)) {
    Write-Error "JSON file not found: $JsonFile"
    exit 1
}

# Check if Get-CertificateInfo.ps1 exists
$certInfoScript = ".\Get-CertificateInfo.ps1"
if (-not (Test-Path -Path $certInfoScript)) {
    Write-Error "Certificate info script not found: $certInfoScript"
    exit 1
}

try {
    # Read and parse the JSON file
    Write-Host "Reading DNS results from $JsonFile..." -ForegroundColor Cyan
    $dnsResults = Get-Content -Path $JsonFile -Raw | ConvertFrom-Json
    
    # Extract domains from the DNS results
    $domains = $dnsResults | Select-Object -ExpandProperty Website
    
    if ($null -eq $domains -or $domains.Count -eq 0) {
        Write-Warning "No domains found in the JSON file."
        exit 0
    }
    
    Write-Host "Found $($domains.Count) domains in the DNS results." -ForegroundColor Green
    
    # Process each domain through Get-CertificateInfo.ps1
    foreach ($domain in $domains) {
        Write-Host "`nProcessing domain: $domain" -ForegroundColor Yellow
        & $certInfoScript -Domain $domain
    }
    
    Write-Host "`nCertificate information processing complete." -ForegroundColor Green
}
catch {
    Write-Error "An error occurred during processing: $_"
    exit 1
}

