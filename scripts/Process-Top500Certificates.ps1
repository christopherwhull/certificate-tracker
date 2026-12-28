<#
MEMORY USAGE NOTE: MaxConcurrentJobs reduced from 100 to 8 to decrease memory consumption.
When processing large numbers of domains, each PowerShell job consumes significant memory.

.SYNOPSIS
    Processes SSL/TLS certificate information for the top 500 domains from the Majestic Million list.

.DESCRIPTION
    This script reads the top 500 domains from the majestic_million.csv file and runs each domain
    through the Get-CertificateInfo.ps1 script. It collects certificate information for each domain,
    tracks progress, handles errors, and outputs results to a JSON file with a timestamp.
    This implementation processes domains in parallel with a maximum of 32 concurrent jobs.

.PARAMETER DomainCount
    The number of top domains to process. Default is 50.

.PARAMETER InputCsvFile
    The path to the CSV file containing the domain list. Default is majestic_million.csv in the current directory.

.PARAMETER OutputDirectory
    Directory to save the output files. Default is the current directory.

.PARAMETER SaveInterval
    How often to save interim results (number of domains processed). Default is 50.

.PARAMETER HideSNI
    Controls the display of Server Name Indication (SNI) information in the terminal output.
    When set to $false (default), SNI information will be displayed in the terminal output.
    When set to $true, SNI information will be suppressed from the terminal output.

.PARAMETER MaxConcurrentJobs
    Controls the maximum number of domains processed concurrently. Default is 8.
    Increasing this value may improve throughput but will consume more system resources.
    Decreasing this value will reduce resource usage but may increase total processing time.

.EXAMPLE
    .\Process-Top500Certificates.ps1
    Processes the top 50 domains using the default parameters.

.EXAMPLE
    .\Process-Top500Certificates.ps1 -DomainCount 100 -OutputDirectory "C:\Results"
    Processes the top 100 domains and saves results to C:\Results.
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false)]
    [int]$DomainCount = 5000,
    
    [Parameter(Mandatory = $false)]
    [string]$InputCsvFile = "majestic_million.csv",
    
    [Parameter(Mandatory = $false)]
    [string]$OutputDirectory = (Get-Location).Path,
    
    [Parameter(Mandatory = $false)]
    [int]$SaveInterval = 50,
    
    [Parameter(Mandatory = $false)]
    [int]$MaxConcurrentJobs = 8,
    
    [Parameter(Mandatory = $false,
        HelpMessage = "Controls the display of SNI information. When false (default), SNI information is displayed in terminal output. When true, SNI information is suppressed.")]
    [bool]$HideSNI = $false
)

# Initialize script
$ErrorActionPreference = "Stop"
$startTime = Get-Date
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outputFileName = Join-Path -Path $OutputDirectory -ChildPath "certificate_results_$timestamp.json"
$tempOutputFileName = Join-Path -Path $OutputDirectory -ChildPath "certificate_results_${timestamp}_temp.json"
# Create a logs directory for individual domain logs
$logsDirectory = Join-Path -Path $OutputDirectory -ChildPath "logs_$timestamp"
if (-not (Test-Path -Path $logsDirectory)) {
    New-Item -Path $logsDirectory -ItemType Directory -Force | Out-Null
}

# Define the full path to the Get-CertificateInfo.ps1 script
$certificateScriptPath = Join-Path -Path $PSScriptRoot -ChildPath "Get-CertificateInfo.ps1"
Write-Host "Certificate script path: $certificateScriptPath"

# Verify that the certificate script exists
if (-not (Test-Path -Path $certificateScriptPath)) {
    Write-Error "Certificate script not found: $certificateScriptPath"
    exit 1
}

# Create thread-safe collections
$results = [System.Collections.Concurrent.ConcurrentBag[PSObject]]::new()
$processedCount = [System.Collections.Concurrent.ConcurrentDictionary[string,bool]]::new()
$errorDomains = [System.Collections.Concurrent.ConcurrentBag[PSObject]]::new()
$syncObj = [System.Object]::new()

# Ensure output directory exists
if (-not (Test-Path -Path $OutputDirectory)) {
    Write-Host "Creating output directory: $OutputDirectory"
    New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
}

# Check for input file
if (-not (Test-Path -Path $InputCsvFile)) {
    Write-Error "Input CSV file not found: $InputCsvFile"
    exit 1
}

# Import domains
try {
    Write-Host "Importing domains from $InputCsvFile..."
    $domains = Import-Csv -Path $InputCsvFile | Select-Object -First $DomainCount
    $totalDomains = $domains.Count
    Write-Host "Loaded $totalDomains domains for processing."
}
catch {
    Write-Error "Failed to import domains: $_"
    exit 1
}

# Function to extract the base domain from a URL
function Get-BaseDomain {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Domain
    )
    
    # Clean input (remove protocol if exists)
    $cleanDomain = $Domain -replace "^https?://", ""
    
    # Split by dots
    $parts = $cleanDomain -split "\."
    
    # If we have 2 parts or fewer, it's already a base domain
    if ($parts.Count -le 2) {
        return $cleanDomain
    }
    
    # Handle special cases for known multi-part TLDs
    $knownTLDs = @("co.uk", "com.au", "org.uk", "net.au", "co.jp", "or.jp", "gov.au")
    
    # Store the original domain for comparison
    $originalDomain = $cleanDomain
    $resultDomain = ""
    
    foreach ($tld in $knownTLDs) {
        if ($cleanDomain -match "([^.]+)\.$tld$") {
            $resultDomain = $Matches[1] + "." + $tld
            if ($originalDomain -ne $resultDomain) {
                Write-Warning "Domain shortening: '$originalDomain' shortened to base domain '$resultDomain'"
            }
            return $resultDomain
        }
    }
    
    # Default case: return last two parts (domain.tld)
    $secondLevelDomain = $parts[$parts.Count - 2]
    $topLevelDomain = $parts[$parts.Count - 1]
    
    $resultDomain = "$secondLevelDomain.$topLevelDomain"
    
    # Check if domain shortening occurred and issue a warning
    if ($originalDomain -ne $resultDomain) {
        Write-Warning "Domain shortening: '$originalDomain' shortened to base domain '$resultDomain'"
    }
    
    return $resultDomain
}

# Function to save results
function Save-Results {
    param(
        [string]$OutputFile,
        [array]$Data,
        [bool]$Final = $false
    )
    
    Write-Host "Saving $(if ($Final) {'final'} else {'interim'}) results to $OutputFile..."
    
    try {
        $Data | ConvertTo-Json -Depth 10 | Out-File -FilePath $OutputFile -Encoding utf8
        Write-Host "Results saved successfully."
    }
    catch {
        Write-Warning "Failed to save results to $OutputFile`: $_"
    }
}

# Function to process domain and get certificate info
function Process-Domain {
    param(
        [string]$Domain,
        [int]$Index,
        [int]$Total,
        [string]$certificateScriptPath,
        [string]$logFilePath
    )
    
    $domainResult = [PSCustomObject]@{
        Domain = $Domain
        Index = $Index
        Processed = (Get-Date)
        CertificateInfo = $null
        Error = $null
        Success = $false
    }
    
    try {
        # Call Get-CertificateInfo.ps1 with a timeout
        $job = Start-Job -ScriptBlock {
            param($domain, $scriptPath, $logFilePath, $hideSNI)
            # Call the script with the full path provided
            & $scriptPath -Domain $domain -LogFilePath $logFilePath -HideSNI $hideSNI
        } -ArgumentList $Domain, $certificateScriptPath, $logFilePath, $HideSNI
        
        # Wait for job with timeout (30 seconds)
        $completed = Wait-Job -Job $job -Timeout 30
        
        if ($completed -and $completed.State -eq "Completed") {
            $result = Receive-Job -Job $job
            $domainResult.CertificateInfo = $result
            $domainResult.Success = $true
        }
        else {
            if ($job.State -eq "Running") {
                Stop-Job -Job $job
                $domainResult.Error = "Operation timed out after 30 seconds"
            }
            else {
                $domainResult.Error = "Job failed with state: $($job.State)"
            }
        }
    }
    catch {
        $domainResult.Error = "Error processing domain: $_"
    }
    finally {
        if ($job) {
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
    
    return $domainResult
}

# Main processing logic with parallel execution
Write-Host "Starting parallel processing of $totalDomains domains with max $MaxConcurrentJobs concurrent jobs..."
$jobs = @()
$processedDomains = 0
$totalProcessed = 0

# Process domains in batches to limit concurrent jobs
for ($i = 0; $i -lt $totalDomains; $i += $MaxConcurrentJobs) {
    $currentBatch = $domains | Select-Object -Skip $i -First $MaxConcurrentJobs
    
    # Start jobs for current batch
    $batchJobs = @()
    foreach ($domain in $currentBatch) {
        $domainName = $domain.Domain
        # Extract base domain in the main script
        $baseDomain = Get-BaseDomain -Domain $domainName
        Write-Host "Original domain: $domainName, Base domain: $baseDomain"
        $index = $i + $currentBatch.IndexOf($domain) + 1
        
        Write-Host "Starting job $index/$totalDomains for domain: $baseDomain"
        
        # Create a sanitized log file name based on the base domain
        $logFileName = "$($baseDomain -replace '[\\\/\:\*\?\"\<\>\|]', '_')_$timestamp.log"
        $logFilePath = Join-Path -Path $logsDirectory -ChildPath $logFileName
        Write-Host ('Log file for domain {0}: {1}' -f $baseDomain, $logFilePath)

        # Start a job to process this domain
        # Start a job to process this domain
        $job = Start-Job -ScriptBlock {
            param($domain, $index, $total, $certScriptPath, $logFilePath, $hideSNI)
            # Define the result object structure
            $domainResult = [PSCustomObject]@{
                Domain = $domain
                Index = $index
                Processed = (Get-Date)
                CertificateInfo = $null
                Error = $null
                Success = $false
            }
            
            try {
                # Call Get-CertificateInfo.ps1 with a timeout
                $certJob = Start-Job -ScriptBlock {
                    param($domain, $scriptPath, $logFilePath, $hideSNI)
                    # Call the script with the full path provided and unique log file
                    & $scriptPath -Domain $domain -LogFilePath $logFilePath -HideSNI $hideSNI
                } -ArgumentList $domain, $certScriptPath, $logFilePath, $HideSNI
                
                # Wait for job with timeout (30 seconds)
                $completed = Wait-Job -Job $certJob -Timeout 30
                
                if ($completed -and $completed.State -eq "Completed") {
                    $result = Receive-Job -Job $certJob
                    $domainResult.CertificateInfo = $result
                    $domainResult.Success = $true
                }
                else {
                    if ($certJob.State -eq "Running") {
                        Stop-Job -Job $certJob
                        $domainResult.Error = "Operation timed out after 30 seconds"
                    }
                    else {
                        $domainResult.Error = "Job failed with state: $($certJob.State)"
                    }
                }
            }
            catch {
                $domainResult.Error = "Error processing domain: $_"
            }
            finally {
                if ($certJob) {
                    Remove-Job -Job $certJob -Force -ErrorAction SilentlyContinue
                }
            }
            
            return $domainResult
        } -ArgumentList $baseDomain, $index, $totalDomains, $certificateScriptPath, $logFilePath, $HideSNI
        
        $batchJobs += $job
    }
    
    # Wait for all batch jobs to complete
    $null = Wait-Job -Job $batchJobs
    
    # Process results
    foreach ($job in $batchJobs) {
        try {
            $result = Receive-Job -Job $job -ErrorAction Stop
            $results.Add($result)
            
            # Track processed domains and errors
            $null = $processedCount.TryAdd($result.Domain, $true)
            
            if (-not $result.Success) {
                $errorDomains.Add($result)
            }
            
            $totalProcessed++
            
            # Update progress
            Write-Progress -Activity "Processing Domains" -Status "Processed: $totalProcessed of $totalDomains" `
                -PercentComplete (($totalProcessed / $totalDomains) * 100)
        }
        catch {
            Write-Warning "Error receiving job result: $_"
        }
        finally {
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
    
    # Save interim results at intervals
    if ($totalProcessed % $SaveInterval -eq 0 -or $totalProcessed -eq $totalDomains) {
        $currentResults = $results.ToArray()
        Save-Results -OutputFile $tempOutputFileName -Data $currentResults
    }
    
    Write-Host "Completed batch. Total processed: $totalProcessed/$totalDomains"
}

# Complete processing
$endTime = Get-Date
$duration = $endTime - $startTime

# Prepare final results
$finalResults = $results.ToArray() | Sort-Object -Property Index

# Save final results
Save-Results -OutputFile $outputFileName -Data $finalResults -Final $true

# Report summary
Write-Host "----------------------------------------"
Write-Host "Processing complete!"
Write-Host "----------------------------------------"
Write-Host "Total domains processed: $($processedCount.Count) of $totalDomains"
Write-Host "Successful: $($finalResults.Where{$_.Success}.Count)"
Write-Host "Failed: $($errorDomains.Count)"
Write-Host "Total time: $($duration.ToString())"
Write-Host "Results saved to: $outputFileName"
Write-Host "----------------------------------------"
