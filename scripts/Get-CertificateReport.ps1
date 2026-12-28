<#
.SYNOPSIS
Retrieves and analyzes TLS certificate information for domains, with efficient memory usage.

.DESCRIPTION
This script combines the functionality of Process-Top500Certificates.ps1 and Get-CertificateInfo.ps1
into a single, memory-efficient script using runspaces instead of nested PowerShell jobs.

It processes a list of domains from a CSV file, retrieves TLS certificate information,
compares certificates between base domains and www subdomains, and provides analysis and recommendations.

.PARAMETER CsvPath
Path to the CSV file containing domains (default: ".\majestic_million.csv").

.PARAMETER DomainColumn
Name of the column in the CSV file that contains domain names (default: "Domain").

.PARAMETER MaxConcurrentOperations
Maximum number of concurrent operations to run (default: 8).

.PARAMETER OutputPath
Path to save the results JSON file (default: auto-generated with timestamp).

.PARAMETER MaxDomains
Maximum number of domains to process (default: 1).

.PARAMETER ForceIPv4
Use IPv4 addresses only (default: $false).

.PARAMETER HideSNI
Disable SNI during certificate retrieval to test non-SNI behavior (default: $false).

.PARAMETER Timeout
Timeout in milliseconds for certificate retrieval operations (default: 5000).

.EXAMPLE
.\Get-CertificateReport.ps1 -MaxDomains 100 -MaxConcurrentOperations 10

.NOTES
This script uses runspaces for parallelism, which are significantly more memory-efficient 
than PowerShell jobs because they don't create separate PowerShell processes.
#>

[CmdletBinding()]
param(
    [string]$CsvPath = ".\majestic_million.csv",
    [string]$DomainColumn = "Domain",
    [int]$MaxConcurrentOperations = 8,
    [string]$OutputPath = $null,
    [int]$MaxDomains = 50,
    [switch]$ForceIPv4,
    [switch]$HideSNI,
    [int]$Timeout = 5000
    )

# Initialize timestamp for unique filenames
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"

# Set default output path if not provided
if (-not $OutputPath) {
    $OutputPath = "$($env:USERPROFILE)\certificate_results_$timestamp.json"
}

# Create logs directory
$logsPath = "$($env:USERPROFILE)\logs_$timestamp"
New-Item -Path $logsPath -ItemType Directory -Force | Out-Null

# Function to write log messages
function Write-Log {
    param(
        [string]$Message,
        [string]$LogFilePath = $null,
        [ValidateSet("INFO", "WARNING", "ERROR")]
        [string]$Level = "INFO"
    )
    
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "[$timestamp] [$Level] $Message"
    
    # Always write to console
    Write-Output $logMessage
    
    # Write to log file if provided
    if ($LogFilePath) {
        try {
            # Ensure the directory exists
            $logDirectory = Split-Path -Parent $LogFilePath
            if (-not (Test-Path -Path $logDirectory -PathType Container)) {
                New-Item -Path $logDirectory -ItemType Directory -Force | Out-Null
            }
            
            Add-Content -Path $LogFilePath -Value $logMessage -ErrorAction Stop
        }
        catch {
            Write-Output "[$timestamp] [ERROR] Failed to write to log file: $LogFilePath. Error: $($_.Exception.Message)"
        }
    }
}

# Function to write to log file
function Write-LogToFile {
    param(
        [string]$Message, 
        [string]$Level = "INFO",
        [string]$LogFilePath = $null
    )
    if ($LogFilePath) {
        Write-Log -Message $Message -LogFilePath $LogFilePath -Level $Level
    }
}

# Function to shorten domain to base domain (e.g., sub.example.com -> example.com)
function Get-BaseDomain {
    param([string]$Domain)
    
    $segments = $Domain.Split('.')
    if ($segments.Count -gt 2) {
        return $segments[-2] + '.' + $segments[-1]
    }
    return $Domain
}

# Function to get certificate information for a domain
function Get-CertificateDetails {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Domain,
        [string]$LogFilePath = $null,
        [bool]$HideSNI = $false,
        [bool]$ForceIPv4 = $false,
        [int]$Timeout = 5000
    )
    
    # Function to get a certificate from a domain
    function Get-Certificate {
        param(
            [string]$Domain,
            [bool]$HideSNI,
            [bool]$ForceIPv4,
            [int]$Timeout
        )
        
        $port = 443
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        $tcpClient.ReceiveTimeout = $Timeout
        $tcpClient.SendTimeout = $Timeout
        
        try {
            # Force IPv4 if specified
            if ($ForceIPv4) {
                $ipAddresses = [System.Net.Dns]::GetHostAddresses($Domain) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork }
                if ($ipAddresses.Count -eq 0) {
                    Write-LogToFile -Message "No IPv4 addresses found for $Domain" -Level "ERROR" -LogFilePath $LogFilePath
                    return $null
                }
                $ipAddress = $ipAddresses[0].ToString()
                $result = $tcpClient.BeginConnect($ipAddress, $port, $null, $null)
            }
            else {
                $result = $tcpClient.BeginConnect($Domain, $port, $null, $null)
            }
            
            # Wait for connection with timeout
            $success = $result.AsyncWaitHandle.WaitOne($Timeout, $true)
            if (-not $success) {
                $tcpClient.Close()
                Write-LogToFile -Message "Connection timeout to $Domain" -Level "ERROR" -LogFilePath $LogFilePath
                return $null
            }
            
            try {
                $tcpClient.EndConnect($result)
            }
            catch {
                Write-LogToFile -Message "Failed to connect to $Domain`: $($_.Exception.Message)" -Level "ERROR" -LogFilePath $LogFilePath
                return $null
            }
            
            # Create SSL stream
            $sslStream = New-Object System.Net.Security.SslStream($tcpClient.GetStream(), $false, {
                param($sender, $certificate, $chain, $sslPolicyErrors)
                return $true  # Accept all certificates for analysis
            })
            
            # Set SNI options based on parameters
            $targetHost = if ($HideSNI) { "" } else { $Domain }
            
            try {
                # AuthenticateAsClient parameters:
                # targetHost: The SNI hostname (empty to disable SNI)
                # certificates: Client certificates (null for none)
                # protocol: SSL/TLS protocol version
                # checkCertificateRevocation: Whether to check revocation
                $sslStream.AuthenticateAsClient($targetHost, $null, [System.Security.Authentication.SslProtocols]::None, $false)
                $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($sslStream.RemoteCertificate)
                
                # Close connections
                $sslStream.Close()
                $tcpClient.Close()
                
                return $certificate
            }
            catch {
                Write-LogToFile -Message "SSL/TLS error with $Domain`: $($_.Exception.Message)" -Level "ERROR" -LogFilePath $LogFilePath
                
                if ($sslStream) { $sslStream.Close() }
                if ($tcpClient) { $tcpClient.Close() }
                
                return $null
            }
        }
        catch {
            Write-LogToFile -Message "Error connecting to $Domain`: $($_.Exception.Message)" -Level "ERROR" -LogFilePath $LogFilePath
            
            if ($tcpClient) { $tcpClient.Close() }
            
            return $null
        }
    }
    
    # Get certificate details
    $certificate = Get-Certificate -Domain $Domain -HideSNI $HideSNI -ForceIPv4 $ForceIPv4 -Timeout $Timeout
    
    if (-not $certificate) {
        Write-LogToFile -Message "Could not retrieve certificate for $Domain" -Level "ERROR" -LogFilePath $LogFilePath
        return @{
            Domain = $Domain
            Success = $false
            Error = "Failed to retrieve certificate"
        }
    }
    
    # Get certificate information
    $certInfo = [ordered]@{
        Domain = $Domain
        Success = $true
        Issuer = $certificate.Issuer
        Subject = $certificate.Subject
        SerialNumber = $certificate.SerialNumber
        Thumbprint = $certificate.Thumbprint
        ValidFrom = $certificate.NotBefore
        ValidTo = $certificate.NotAfter
        DaysRemaining = [math]::Floor(($certificate.NotAfter - (Get-Date)).TotalDays)
        SubjectAlternativeNames = @()
        PublicKeyAlgorithm = $certificate.PublicKey.Oid.FriendlyName
        SignatureAlgorithm = $certificate.SignatureAlgorithm.FriendlyName
        HideSNI = $HideSNI
    }
    
    # Get Subject Alternative Names
    foreach ($extension in $certificate.Extensions) {
        if ($extension.Oid.Value -eq "2.5.29.17") {  # SAN extension OID
            $sanData = $extension.Format($true).Split("`n") | ForEach-Object { $_.Trim() }
            $certInfo.SubjectAlternativeNames = $sanData | Where-Object { $_ -and $_ -notmatch "^Subject Alternative Name:" }
            break
        }
    }
    
    # Check for www subdomain
    $baseDomain = Get-BaseDomain -Domain $Domain
    $wwwDomain = "www.$baseDomain"
    
    # Only check www if the current domain is not already www
    if ($Domain -ne $wwwDomain) {
        $wwwCertificate = Get-Certificate -Domain $wwwDomain -HideSNI $HideSNI -ForceIPv4 $ForceIPv4 -Timeout $Timeout
        
        if ($wwwCertificate) {
            $certInfo.WWWDomain = @{
                Domain = $wwwDomain
                Success = $true
                Thumbprint = $wwwCertificate.Thumbprint
                Issuer = $wwwCertificate.Issuer
                Subject = $wwwCertificate.Subject
                SameAsPrimaryDomain = ($wwwCertificate.Thumbprint -eq $certificate.Thumbprint)
            }
            
            # Add recommendation if certificates are different
            if ($wwwCertificate.Thumbprint -ne $certificate.Thumbprint) {
                $certInfo.Recommendation = "Consider using the same certificate for both $Domain and $wwwDomain for simplified management."
            }
            else {
                $certInfo.Recommendation = "Good practice: Same certificate used for both $Domain and $wwwDomain."
            }
        }
        else {
            $certInfo.WWWDomain = @{
                Domain = $wwwDomain
                Success = $false
                Error = "Failed to retrieve certificate"
            }
            $certInfo.Recommendation = "Unable to verify certificate for $wwwDomain."
        }
    }
    else {
        $certInfo.Recommendation = "This is already a www subdomain."
    }
    
    Write-LogToFile -Message "Successfully retrieved certificate for $Domain (Issuer: $($certInfo.Issuer), Valid until: $($certInfo.ValidTo))" -Level "INFO" -LogFilePath $LogFilePath
    
    return $certInfo
}


# Import domains from CSV
Write-Log -Message "Importing domains from $CsvPath..."
try {
    $domains = Import-Csv -Path $CsvPath -ErrorAction Stop |
            Select-Object -ExpandProperty $DomainColumn -First $MaxDomains
    
    Write-Log -Message "Loaded $($domains.Count) domains for processing"
}
catch {
    Write-Log -Message "Failed to import domains from CSV: $($_.Exception.Message)" -Level "ERROR"
    exit 1
}

# Prepare results array
$results = @()
$interimResults = @()

# Store start time
$startTime = Get-Date

# Set up counters for statistics
$processedCount = 0
$successCount = 0
$failedCount = 0

# Create a runspace pool
$sessionState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
$runspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxConcurrentOperations, $sessionState, $Host)
$runspacePool.Open()

# Create a collection to store runspace objects
$runspaces = New-Object System.Collections.ArrayList

# Process each domain
Write-Log -Message "Beginning certificate analysis for $($domains.Count) domains..."

foreach ($domain in $domains) {
    # Shorten domain to base domain if needed
    $baseDomain = Get-BaseDomain -Domain $domain
    
    # Create log file path for this domain
    $logFilePath = Join-Path -Path $logsPath -ChildPath "$($baseDomain -replace '[^\w\-\.]', '_').log"
    
    # Create PowerShell instance and add script to run
    # Create PowerShell instance and add script to run
    $powershell = [powershell]::Create().AddScript({
        param(
            [string]$Domain,
            [string]$LogFilePath,
            [bool]$HideSNI,
            [bool]$ForceIPv4,
            [int]$Timeout,
            [scriptblock]$GetCertificateDetailsScript)
            
        # Invoke the GetCertificateDetailsScript with the provided parameters
        & $GetCertificateDetailsScript -Domain $Domain -LogFilePath $LogFilePath -HideSNI $HideSNI -ForceIPv4 $ForceIPv4 -Timeout $Timeout
    })

    # Add parameters to the PowerShell instance
    $powershell.AddParameter('Domain', $domain) | Out-Null
    $powershell.AddParameter('LogFilePath', $logFilePath) | Out-Null
    $powershell.AddParameter('HideSNI', $HideSNI.IsPresent) | Out-Null
    $powershell.AddParameter('ForceIPv4', $ForceIPv4.IsPresent) | Out-Null
    $powershell.AddParameter('Timeout', $Timeout) | Out-Null
    $powershell.AddParameter('GetCertificateDetailsScript', ${function:Get-CertificateDetails}) | Out-Null

    # Set up the runspace from the pool
    $powershell.RunspacePool = $runspacePool

    # Begin the asynchronous execution of the PowerShell instance
    $handle = $powershell.BeginInvoke()

    # Create an object to track the PowerShell instance and its runspace handle
    $runspaceInfo = [PSCustomObject]@{
        PowerShell = $powershell
        Handle = $handle
        Domain = $domain
        StartTime = Get-Date
    }
        
    # Add the runspace info to the collection
    [void]$runspaces.Add($runspaceInfo)
}

# Process completed runspaces and remove them from the runspaces collection
Write-Log -Message "Waiting for all runspaces to complete..."
do {
    # Get runspaces that have completed
    $completedRunspaces = $runspaces | Where-Object { $_.Handle.IsCompleted }
    
    # Process results from completed runspaces
    foreach ($runspace in $completedRunspaces) {
        $result = $null
        try {
            # Get the result from the runspace
            $result = $runspace.PowerShell.EndInvoke($runspace.Handle)
            $successCount++
        }
        catch {
            Write-Log -Message "Error processing domain $($runspace.Domain): $($_.Exception.Message)" -Level "ERROR"
            $failedCount++
        }
        finally {
            # Clean up regardless of success or failure
            $runspace.PowerShell.Dispose()
            $processedCount++
            
            # Add result to the results array if it exists
            if ($result) {
                $interimResults += $result
            }
            
            # Remove the runspace from the collection
            [void]$runspaces.Remove($runspace)
        }
    }
    
    # Show progress
    if ($runspaces.Count -gt 0) {
        $percentComplete = [math]::Round(($processedCount / $domains.Count) * 100)
        Write-Progress -Activity "Processing Certificates" -Status "$processedCount of $($domains.Count) domains processed" -PercentComplete $percentComplete
        Start-Sleep -Milliseconds 500
    }
} while ($runspaces.Count -gt 0)

# Close the runspace pool
$runspacePool.Close()
$runspacePool.Dispose()

# Process interim results
$results = $interimResults | Sort-Object -Property Domain

# Calculate statistics
$endTime = Get-Date
$totalTime = ($endTime - $startTime).TotalSeconds
$avgTimePerDomain = $totalTime / $domains.Count

# Create summary
$summary = @{
    TotalDomains = $domains.Count
    SuccessfulRetrievals = $successCount
    FailedRetrievals = $failedCount
    TotalProcessingTime = [math]::Round($totalTime, 2)
    AverageTimePerDomain = [math]::Round($avgTimePerDomain, 2)
    StartTime = $startTime
    EndTime = $endTime
}

# Add summary to results
$finalOutput = @{
    Summary = $summary
    Results = $results
}

# Save results to JSON file
Write-Log -Message "Saving results to $OutputPath..."
$finalOutput | ConvertTo-Json -Depth 10 | Set-Content -Path $OutputPath

Write-Log -Message "Certificate analysis complete. Results saved to $OutputPath"
Write-Log -Message "Summary: $($summary.SuccessfulRetrievals) successful, $($summary.FailedRetrievals) failed, $($summary.TotalProcessingTime) seconds total time"

return $finalOutput
