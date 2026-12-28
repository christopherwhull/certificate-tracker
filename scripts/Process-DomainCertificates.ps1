<#
.SYNOPSIS
    Processes certificate information for top domains in parallel.

.DESCRIPTION
    This script reads the top 500 domains from the majestic_million.csv file and runs each domain
    through the Get-CertificateInfo.ps1 script. It collects certificate information for each domain,
    tracks progress, handles errors, and outputs results to a JSON file with a timestamp.
    This implementation processes domains in parallel with a maximum of 32 concurrent jobs.

.NOTES
    File Name      : Process-DomainCertificates.ps1
    Prerequisite   : PowerShell 7.0+, Get-CertificateInfo.ps1 in the same directory
    
.EXAMPLE
    .\Process-DomainCertificates.ps1
#>

[CmdletBinding()]
param()

# Script constants
$MaxConcurrentJobs = 32
$MaxDomainsToProcess = 500
$CsvFilePath = "majestic_million.csv"
$OutputFileName = "certificate_info_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
$GetCertScriptPath = Join-Path -Path $PSScriptRoot -ChildPath "Get-CertificateInfo.ps1"

# Ensure the script is running on PowerShell 7 or higher for proper parallel processing
if ($PSVersionTable.PSVersion.Major -lt 7) {
    Write-Error "This script requires PowerShell 7 or higher. Please upgrade your PowerShell version."
    exit 1
}

# Function to check if required files exist
function Test-RequiredFiles {
    # Check if the CSV file exists
    if (-not (Test-Path -Path $CsvFilePath)) {
        Write-Error "CSV file not found: $CsvFilePath"
        return $false
    }

    # Check if the Get-CertificateInfo.ps1 script exists
    if (-not (Test-Path -Path $GetCertScriptPath)) {
        Write-Error "Get-CertificateInfo.ps1 script not found at: $GetCertScriptPath"
        return $false
    }

    return $true
}

# Function to process a single domain
function Get-DomainCertInfo {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Domain
    )

    try {
        # Call the Get-CertificateInfo.ps1 script and capture its output
        $certInfo = & "$GetCertScriptPath" -Domain $Domain
        
        # Create a result object
        $result = [PSCustomObject]@{
            Domain       = $Domain
            Success      = $true
            CertInfo     = $certInfo
            ErrorMessage = $null
            ProcessedAt  = Get-Date
        }
        
        return $result
    }
    catch {
        # Handle and log any errors
        $errorMessage = $_.Exception.Message
        Write-Warning "Error processing domain '$Domain': $errorMessage"
        
        # Create a result object with error information
        $result = [PSCustomObject]@{
            Domain       = $Domain
            Success      = $false
            CertInfo     = $null
            ErrorMessage = $errorMessage
            ProcessedAt  = Get-Date
        }
        
        return $result
    }
}

# Main execution block
function Start-Processing {
    # Verify required files exist
    if (-not (Test-RequiredFiles)) {
        exit 1
    }

    Write-Host "Starting to process the top $MaxDomainsToProcess domains..." -ForegroundColor Cyan
    
    try {
        # Read domains from CSV file
        $domains = Import-Csv -Path $CsvFilePath | Select-Object -First $MaxDomainsToProcess
        
        if ($domains.Count -eq 0) {
            Write-Error "No domains found in the CSV file."
            exit 1
        }
        
        # Extract domain names from the CSV (assuming the column is named "Domain")
        # Adjust this column name if it's different in your CSV
        $domainColumnName = if ($domains[0].PSObject.Properties.Name -contains "Domain") { "Domain" } 
                         elseif ($domains[0].PSObject.Properties.Name -contains "domain") { "domain" }
                         else { $domains[0].PSObject.Properties.Name[0] }  # Fallback to first column
        
        $domainList = $domains | ForEach-Object { $_.$domainColumnName }
        
        Write-Host "Processing $($domainList.Count) domains with up to $MaxConcurrentJobs concurrent jobs..." -ForegroundColor Green
        
        # Create a progress bar
        $progressParams = @{
            Activity         = "Processing domains"
            Status           = "0% Complete"
            PercentComplete  = 0
            Id               = 1
        }
        Write-Progress @progressParams
        
        # Store the function definition in a script block variable
        $GetDomainCertInfoScriptBlock = ${function:Get-DomainCertInfo}
        
        # Process domains in parallel with throttling
        $results = $domainList | ForEach-Object -ThrottleLimit $MaxConcurrentJobs -Parallel {
            # Get the current domain
            $domain = $_
            
            # Get access to the parent scope variables
            $GetCertScriptPath = $using:GetCertScriptPath
            
            # Define the function in the parallel scope using the script block from parent scope
            function Get-DomainCertInfo {
                param (
                    [Parameter(Mandatory = $true)]
                    [string]$Domain
                )
                
                try {
                    # Call the Get-CertificateInfo.ps1 script and capture its output
                    $certInfo = & "$GetCertScriptPath" -Domain $Domain
                    
                    # Create a result object
                    $result = [PSCustomObject]@{
                        Domain       = $Domain
                        Success      = $true
                        CertInfo     = $certInfo
                        ErrorMessage = $null
                        ProcessedAt  = Get-Date
                    }
                    
                    return $result
                }
                catch {
                    # Handle and log any errors
                    $errorMessage = $_.Exception.Message
                    Write-Warning "Error processing domain '$Domain': $errorMessage"
                    
                    # Create a result object with error information
                    $result = [PSCustomObject]@{
                        Domain       = $Domain
                        Success      = $false
                        CertInfo     = $null
                        ErrorMessage = $errorMessage
                        ProcessedAt  = Get-Date
                    }
                    
                    return $result
                }
            }
            
            # Process the domain
            Get-DomainCertInfo -Domain $domain
            
        } -AsJob | Receive-Job -Wait -AutoRemoveJob
        
        # Update progress to 100%
        $progressParams.Status = "100% Complete"
        $progressParams.PercentComplete = 100
        Write-Progress @progressParams
        
        # Count successful and failed domains
        $successCount = ($results | Where-Object { $_.Success -eq $true }).Count
        $failureCount = ($results | Where-Object { $_.Success -eq $false }).Count
        
        # Output summary
        Write-Host "`nProcessing complete:" -ForegroundColor Cyan
        Write-Host "  Total domains processed: $($results.Count)" -ForegroundColor White
        Write-Host "  Successful: $successCount" -ForegroundColor Green
        Write-Host "  Failed: $failureCount" -ForegroundColor $(if ($failureCount -gt 0) { "Yellow" } else { "Green" })
        
        # Export results to JSON file
        $results | ConvertTo-Json -Depth 10 | Out-File -FilePath $OutputFileName
        Write-Host "`nResults saved to: $OutputFileName" -ForegroundColor Cyan
    }
    catch {
        Write-Error "An error occurred during processing: $_"
        exit 1
    }
    finally {
        # Ensure progress bar is cleared
        Write-Progress -Id 1 -Completed
    }
}

# Start the script
Start-Processing

