<#
.SYNOPSIS
    Tests domain connectivity and certificates for domains in the Majestic Million CSV file.

.DESCRIPTION
    This script reads domains from a CSV file, tests ping connectivity, 
    checks HTTPS connections, retrieves SSL/TLS certificate information,
    and logs the results to a file.

.PARAMETER CsvPath
    Path to the Majestic Million CSV file. Defaults to .\majestic_million.csv.

.PARAMETER MaxDomains
    Maximum number of domains to process. Defaults to 100.

.PARAMETER LogPath
    Path to the log file where results will be written. Defaults to .\domain_certificates_log.txt.

.PARAMETER Timeout
    Timeout in seconds for connection attempts. Defaults to 5 seconds.

.PARAMETER ThrottleLimit
    Number of parallel jobs to run simultaneously. Defaults to 8. Valid range is 1-50.

.EXAMPLE
    .\Test-DomainCertificates.ps1 -MaxDomains 50 -Timeout 3

.NOTES
    Requires PowerShell 5.1 or higher.
#>

[CmdletBinding()]
param (
    [Parameter(Position = 0)]
    [string]$CsvPath = ".\majestic_million.csv",
    
    [Parameter(Position = 1)]
    [int]$MaxDomains = 100,
    
    [Parameter(Position = 2)]
    [string]$LogPath = ".\domain_certificates_log.txt",
    
    [Parameter(Position = 3)]
    [int]$Timeout = 5,
    
    [Parameter(Position = 4)]
    [ValidateRange(1, 50)]
    [int]$ThrottleLimit = 8
)

# Function to get SSL/TLS certificate information
function Get-SslCertificate {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Hostname,
        
        [Parameter(Mandatory = $false)]
        [int]$Port = 443,
        
        [Parameter(Mandatory = $false)]
        [int]$Timeout = 5000
    )
    
    try {
        # Create a TCP client
        $TcpClient = New-Object System.Net.Sockets.TcpClient
        
        # Establish connection with timeout
        $Connection = $TcpClient.BeginConnect($Hostname, $Port, $null, $null)
        $Success = $Connection.AsyncWaitHandle.WaitOne($Timeout, $false)
        
        if (!$Success) {
            $TcpClient.Close()
            throw "Connection timed out after $($Timeout/1000) seconds"
        }
        
        # Complete the connection
        $TcpClient.EndConnect($Connection)
        
        # Upgrade to SSL/TLS connection
        $SslStream = New-Object System.Net.Security.SslStream($TcpClient.GetStream(), $false, {
            param($sender, $certificate, $chain, $sslPolicyErrors)
            return $true # Accept all certificates for the purpose of gathering info
        })
        
        # Authenticate as client using the server name
        $SslStream.AuthenticateAsClient($Hostname)
        
        # Get the server certificate
        $Certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($SslStream.RemoteCertificate)
        
        # Close streams and client
        $SslStream.Close()
        $TcpClient.Close()
        
        # Return the certificate
        return $Certificate
    }
    catch {
        throw "Failed to retrieve certificate: $_"
    }
}
# Function to extract CA name from issuer string
function Extract-CANameFromIssuer {
    param (
        [Parameter(Mandatory = $true)]
        [string]$IssuerString
    )
    
    # Try to extract the Organization (O) first
    if ($IssuerString -match 'O=([^,]+)') {
        return $matches[1].Trim()
    }
    # If no O field, try to extract the Common Name (CN)
    elseif ($IssuerString -match 'CN=([^,]+)') {
        return $matches[1].Trim()
    }
    # If neither is found, return the full issuer string
    else {
        return $IssuerString
    }
}

# Function to test a domain and get certificate information
function Test-DomainCertInfo {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Domain,
        
        [Parameter(Mandatory = $false)]
        [int]$Timeout = 5
    )
    
    $result = [PSCustomObject]@{
        Domain = $Domain
        PingSuccessful = $false
        PingTimeMs = $null
        HttpsConnectionSuccessful = $false
        HttpsResponseTimeMs = $null
        Certificate = $null
        Subject = $null
        Issuer = $null
        ValidFrom = $null
        ValidTo = $null
        SerialNumber = $null
        Thumbprint = $null
        SignatureAlgorithm = $null
        SNIUsed = $null
        SubjectAlternativeNames = $null
        ExpiresIn = $null
        CAName = $null
        Error = $null
        # Add WWW variant information
        WwwDomain = $null
        WwwHttpsConnectionSuccessful = $false
        WwwHttpsResponseTimeMs = $null
        WwwCertificate = $null
        WwwSubject = $null
        WwwIssuer = $null
        WwwValidFrom = $null
        WwwValidTo = $null
        WwwSerialNumber = $null
        WwwThumbprint = $null
        WwwSignatureAlgorithm = $null
        WwwSNIUsed = $null
        WwwSubjectAlternativeNames = $null
        WwwExpiresIn = $null
        WwwCAName = $null
        WwwError = $null
        # Comparison results
        CertificatesMatch = $null
        CertificateDifferences = @()
    }
    
    # Test domain with www prefix if needed
    if ($Domain -notlike "www.*") {
        $DomainHostname = $Domain
        $WwwDomainHostname = "www.$Domain"
    } else {
        $DomainHostname = $Domain
        # If domain already starts with www, create a non-www version
        $WwwDomainHostname = $Domain
    }
    
    # Set WWW domain for comparison
    $result.WwwDomain = $WwwDomainHostname
    
    # Test ping
    try {
        $ping = Test-Connection -ComputerName $DomainHostname -Count 1 -ErrorAction Stop
        $result.PingSuccessful = $true
        $result.PingTimeMs = $ping.ResponseTime
    }
    catch {
        $result.Error = "Ping failed: $($_.Exception.Message)"
    }
    
    # Test HTTPS connection and get certificate for base domain
    try {
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $domainCert = Get-SslCertificate -Hostname $DomainHostname -Port 443 -Timeout ($Timeout * 1000)
        $stopwatch.Stop()
        $result.HttpsConnectionSuccessful = $true
        $result.HttpsResponseTimeMs = $stopwatch.ElapsedMilliseconds
        $result.Certificate = $domainCert
        $result.Subject = $domainCert.Subject
        $result.Issuer = $domainCert.Issuer
        $result.ValidFrom = $domainCert.NotBefore
        $result.ValidTo = $domainCert.NotAfter
        $result.SerialNumber = $domainCert.SerialNumber
        $result.Thumbprint = $domainCert.Thumbprint
        $result.SignatureAlgorithm = $domainCert.SignatureAlgorithm.FriendlyName
        $result.SNIUsed = $DomainHostname
        
        # Get subject alternative names
        $sanExtension = $domainCert.Extensions | Where-Object { $_.Oid.FriendlyName -eq "Subject Alternative Name" }
        if ($sanExtension) {
            $result.SubjectAlternativeNames = $sanExtension.Format($true)
        }
        
        # Calculate days until expiration
        $result.ExpiresIn = [Math]::Ceiling(($domainCert.NotAfter - [DateTime]::Now).TotalDays)
        
        # Extract CA name from issuer field for statistics
        $result.CAName = Extract-CANameFromIssuer $domainCert.Issuer
    }
    catch {
        $result.Error = "Failed to retrieve certificate: $($_.Exception.Message)"
        if ($_.Exception.InnerException) {
            $result.Error += "`nInner Exception: $($_.Exception.InnerException.Message)"
        }
    }
    
    # Always test HTTPS connection and get certificate for www domain (regardless of whether base domain succeeded)
    if ($DomainHostname -ne $WwwDomainHostname) {
        try {
            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            $wwwDomainCert = Get-SslCertificate -Hostname $WwwDomainHostname -Port 443 -Timeout ($Timeout * 1000)
            $stopwatch.Stop()
            $result.WwwHttpsConnectionSuccessful = $true
            $result.WwwHttpsResponseTimeMs = $stopwatch.ElapsedMilliseconds
            $result.WwwCertificate = $wwwDomainCert
            $result.WwwSubject = $wwwDomainCert.Subject
            $result.WwwIssuer = $wwwDomainCert.Issuer
            $result.WwwValidFrom = $wwwDomainCert.NotBefore
            $result.WwwValidTo = $wwwDomainCert.NotAfter
            $result.WwwSerialNumber = $wwwDomainCert.SerialNumber
            $result.WwwThumbprint = $wwwDomainCert.Thumbprint
            $result.WwwSignatureAlgorithm = $wwwDomainCert.SignatureAlgorithm.FriendlyName
            $result.WwwSNIUsed = $WwwDomainHostname
            
            # Get subject alternative names
            $sanExtension = $wwwDomainCert.Extensions | Where-Object { $_.Oid.FriendlyName -eq "Subject Alternative Name" }
            if ($sanExtension) {
                $result.WwwSubjectAlternativeNames = $sanExtension.Format($true)
            }
            
            # Calculate days until expiration
            $result.WwwExpiresIn = [Math]::Ceiling(($wwwDomainCert.NotAfter - [DateTime]::Now).TotalDays)
            
            # Extract CA name from issuer field for statistics
            $result.WwwCAName = Extract-CANameFromIssuer $wwwDomainCert.Issuer
        }
        catch {
            $result.WwwError = "Failed to retrieve certificate: $($_.Exception.Message)"
            if ($_.Exception.InnerException) {
                $result.WwwError += "`nInner Exception: $($_.Exception.InnerException.Message)"
            }
        }
    }
    
    # Compare certificates if both were retrieved successfully
    if ($result.HttpsConnectionSuccessful -and $result.WwwHttpsConnectionSuccessful) {
        $differences = @()
        
        # Compare thumbprints
        if ($result.Thumbprint -ne $result.WwwThumbprint) {
            $differences += "Thumbprint (Base: $($result.Thumbprint) | www: $($result.WwwThumbprint))"
        }
        
        # Compare expiration dates
        if ($result.ValidTo -ne $result.WwwValidTo) {
            $differences += "Valid To (Base: $($result.ValidTo) | www: $($result.WwwValidTo))"
        }
        
        # Compare valid from dates
        if ($result.ValidFrom -ne $result.WwwValidFrom) {
            $differences += "Valid From (Base: $($result.ValidFrom) | www: $($result.WwwValidFrom))"
        }
        
        # Compare Certificate Authority names
        if ($result.CAName -ne $result.WwwCAName) {
            $differences += "CA Name (Base: $($result.CAName) | www: $($result.WwwCAName))"
        }
        
        # Compare Serial Numbers
        if ($result.SerialNumber -ne $result.WwwSerialNumber) {
            $differences += "Serial Number (Base: $($result.SerialNumber) | www: $($result.WwwSerialNumber))"
        }
        
        # Set CertificatesMatch based on whether any differences were found
        $result.CertificatesMatch = ($differences.Count -eq 0)
        $result.CertificateDifferences = $differences
    }
    
    return $result
}

# Function to format certificate information for output
function Format-CertificateOutput {
    param (
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$CertInfo
    )
    
    $output = @"

====================== Certificate Information ======================

"@
    
    if ($CertInfo.HttpsConnectionSuccessful) {
        $output += @"
Server:               $($CertInfo.Domain)
Subject:              $($CertInfo.Subject)
Issuer:               $($CertInfo.Issuer)
Valid From:           $($CertInfo.ValidFrom)
Valid To:             $($CertInfo.ValidTo)
Serial Number:        $($CertInfo.SerialNumber)
Thumbprint:           $($CertInfo.Thumbprint)
Signature Algorithm:  $($CertInfo.SignatureAlgorithm)
SNI Used:             $($CertInfo.SNIUsed)
Subject Alternative Names:
$(
    if ($CertInfo.SubjectAlternativeNames) {
        # Split SAN content into an array of lines and process each line
        $sanLines = $CertInfo.SubjectAlternativeNames -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }
        $formattedSans = ""
        foreach ($line in $sanLines) {
            # Extract DNS names, IP addresses, etc. from the content
            if ($line -match "DNS Name=(.*)" -or 
                $line -match "IP Address=(.*)" -or 
                $line -match "URL=(.*)" -or 
                $line -match "Directory Name=(.*)" -or
                $line -match "RFC822 Name=(.*)" -or
                $line -match "Other Name=(.*)") {
                $sanValue = $matches[1].Trim()
                $formattedSans += "                       $sanValue`n"
            }
            elseif ($line -notmatch "Subject Alternative Name|Alternative Name:|{|}") {
                $formattedSans += "                       $line`n"
            }
        }
        $formattedSans
    } else {
        "                       None"
    }
)
Expires In:           $($CertInfo.ExpiresIn) days
Certificate Authority: $($CertInfo.CAName)
"@

        # Add WWW certificate information if available
        if ($CertInfo.WwwHttpsConnectionSuccessful) {
            $output += @"

====================== WWW Certificate Information ======================

Server:               $($CertInfo.WwwDomain)
Subject:              $($CertInfo.WwwSubject)
Issuer:               $($CertInfo.WwwIssuer)
Valid From:           $($CertInfo.WwwValidFrom)
Valid To:             $($CertInfo.WwwValidTo)
Serial Number:        $($CertInfo.WwwSerialNumber)
Thumbprint:           $($CertInfo.WwwThumbprint)
Signature Algorithm:  $($CertInfo.WwwSignatureAlgorithm)
SNI Used:             $($CertInfo.WwwSNIUsed)
Subject Alternative Names:
$(
    if ($CertInfo.WwwSubjectAlternativeNames) {
        # Split SAN content into an array of lines and process each line
        $sanLines = $CertInfo.WwwSubjectAlternativeNames -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }
        $formattedSans = ""
        foreach ($line in $sanLines) {
            # Extract DNS names, IP addresses, etc. from the content
            if ($line -match "DNS Name=(.*)" -or 
                $line -match "IP Address=(.*)" -or 
                $line -match "URL=(.*)" -or 
                $line -match "Directory Name=(.*)" -or
                $line -match "RFC822 Name=(.*)" -or
                $line -match "Other Name=(.*)") {
                $sanValue = $matches[1].Trim()
                $formattedSans += "                       $sanValue`n"
            }
            elseif ($line -notmatch "Subject Alternative Name|Alternative Name:|{|}") {
                $formattedSans += "                       $line`n"
            }
        }
        $formattedSans
    } else {
        "                       None"
    }
)
Expires In:           $($CertInfo.WwwExpiresIn) days
Certificate Authority: $($CertInfo.WwwCAName)
"@

            # Add certificate comparison results if both certificates are available
            $output += @"

====================== Certificate Comparison ======================

"@
            if ($null -ne $CertInfo.CertificatesMatch) {
                if ($CertInfo.CertificatesMatch) {
                    $output += "The certificates for $($CertInfo.Domain) and $($CertInfo.WwwDomain) are identical.`n"
                } else {
                    $output += "The certificates for $($CertInfo.Domain) and $($CertInfo.WwwDomain) differ in the following ways:`n"
                    foreach ($difference in $CertInfo.CertificateDifferences) {
                        $output += "- $difference`n"
                    }
                }
            }
        }

        $output += "==================================================================`n`n"
    }
    else {
        $output += "Failed to establish HTTPS connection to $($CertInfo.Domain)`n"
        if ($CertInfo.Error) {
            $output += "$($CertInfo.Error)`n"
        }
        $output += "==================================================================`n`n"
    }
    
    return $output
}

# Import ThreadJob module if not already loaded
if (-not (Get-Module -Name ThreadJob -ListAvailable)) {
    Write-Output "Installing ThreadJob module..."
    Install-Module -Name ThreadJob -Force -Scope CurrentUser
}
Import-Module -Name ThreadJob

# Setup logging
$logFile = $LogPath
if (Test-Path $logFile) {
    # Clear file if it exists
    Clear-Content $logFile
}

# Create hashtable to track Certificate Authorities
$CACounts = @{}
$TotalSuccessfulConnections = 0

# Function to write to log file and console
function Write-Log {
    param (
        [string]$Message
    )
    
    Add-Content -Path $logFile -Value $Message
    Write-Output $Message
}

# Create a synchronized hashtable for thread-safe access
$script:syncHash = [hashtable]::Synchronized(@{
    ProcessedCount = 0
    CACounts = @{}
    TotalSuccessfulConnections = 0
    LogFile = $logFile
})

# Function to write to log file and console in a thread-safe manner
function Write-ThreadSafeLog {
    param (
        [string]$Message
    )
    
    # Use a lock statement for thread safety
    [System.Threading.Monitor]::Enter($script:syncHash)
    try {
        Add-Content -Path $script:syncHash.LogFile -Value $Message
        Write-Host $Message
    }
    finally {
        [System.Threading.Monitor]::Exit($script:syncHash)
    }
}

# Check if CSV file exists
if (-not (Test-Path $CsvPath)) {
    Write-Log "Error: CSV file not found at path: $CsvPath"
    exit 1
}

# Read domains from CSV
try {
    $domains = Import-Csv -Path $CsvPath | Select-Object -First $MaxDomains
    if ($null -eq $domains) {
        Write-Log "Error: Failed to read domains from CSV file or file is empty."
        exit 1
    }
}
catch {
    Write-Log "Error loading CSV file: $($_.Exception.Message)"
    exit 1
}

# Get the column name that contains the domain
$domainColumn = $domains | Get-Member -MemberType NoteProperty | Where-Object { $_.Name -like "*Domain*" } | Select-Object -First 1 -ExpandProperty Name
if (-not $domainColumn) {
    # Try to auto-detect the domain column
    $possibleColumns = $domains | Get-Member -MemberType NoteProperty
    foreach ($col in $possibleColumns) {
        $sampleValue = $domains | Select-Object -First 1 -ExpandProperty $col.Name
        if ($sampleValue -match '^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$') {
            $domainColumn = $col.Name
            break
        }
    }
    
    if (-not $domainColumn) {
        Write-Log "Error: Could not find a column containing domain names in the CSV file."
        exit 1
    }
}

# Begin processing
$domainCount = $domains.Count
Write-Log "Starting to process the top $domainCount domains..."

# Process domains in parallel
# Use the synchronized hashtable already defined above
$script:syncHash.ProcessedCount = 0
$script:syncHash.CACounts = @{}
$script:syncHash.TotalSuccessfulConnections = 0

# Initialize variables for job processing
[System.Collections.ArrayList]$jobs = New-Object System.Collections.ArrayList
[System.Collections.ArrayList]$jobResults = @()
$processedCount = 0
$domainIndex = 0
$domainsToProcess = @($domains)  # Convert to array to ensure indexing works

# Define job script block just once to avoid duplication
$jobScriptBlock = {
    param (
        [string]$DomainName,
        [int]$Index,
        [int]$Timeout,
        [string]$LogFilePath,
        [hashtable]$SyncHash,
        [string]$MutexName
    )
    
    # Handle empty domain names gracefully
    if ([string]::IsNullOrWhiteSpace($DomainName)) {
        return @{
            Index = $Index
            DomainName = "Empty domain name at index $Index"
            CertInfo = $null
            FormattedOutput = "ERROR: Empty domain name at index $Index"
            Error = $true
        }
    }
    
    try {
        # Define functions needed within the job scope
        function Get-SslCertificate {
            param (
                [Parameter(Mandatory = $true)]
                [string]$Hostname,
                
                [Parameter(Mandatory = $false)]
                [int]$Port = 443,
                
                [Parameter(Mandatory = $false)]
                [int]$Timeout = 5000
            )
            
            try {
                # Create a TCP client
                $TcpClient = New-Object System.Net.Sockets.TcpClient
                
                # Establish connection with timeout
                $Connection = $TcpClient.BeginConnect($Hostname, $Port, $null, $null)
                $Success = $Connection.AsyncWaitHandle.WaitOne($Timeout, $false)
                
                if (!$Success) {
                    $TcpClient.Close()
                    throw "Connection timed out after $($Timeout/1000) seconds"
                }
                
                # Complete the connection
                $TcpClient.EndConnect($Connection)
                
                # Upgrade to SSL/TLS connection
                $SslStream = New-Object System.Net.Security.SslStream($TcpClient.GetStream(), $false, {
                    param($sender, $certificate, $chain, $sslPolicyErrors)
                    return $true # Accept all certificates for the purpose of gathering info
                })
                
                # Authenticate as client using the server name
                $SslStream.AuthenticateAsClient($Hostname)
                
                # Get the server certificate
                $Certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($SslStream.RemoteCertificate)
                
                # Close streams and client
                $SslStream.Close()
                $TcpClient.Close()
                
                # Return the certificate
                return $Certificate
            }
            catch {
                throw "Failed to retrieve certificate: $_"
            }
        }

        # Function to extract CA name from issuer string
        function Extract-CANameFromIssuer {
            param (
                [Parameter(Mandatory = $true)]
                [string]$IssuerString
            )
            
            # Try to extract the Organization (O) first
            if ($IssuerString -match 'O=([^,]+)') {
                return $matches[1].Trim()
            }
            # If no O field, try to extract the Common Name (CN)
            elseif ($IssuerString -match 'CN=([^,]+)') {
                return $matches[1].Trim()
            }
            # If neither is found, return the full issuer string
            else {
                return $IssuerString
            }
        }

        # Function to test a domain and get certificate information
        function Test-DomainCertInfo {
            param (
                [Parameter(Mandatory = $true)]
                [string]$Domain,
                
                [Parameter(Mandatory = $false)]
                [int]$Timeout = 5
            )
            
            $result = [PSCustomObject]@{
                Domain = $Domain
                PingSuccessful = $false
                PingTimeMs = $null
                HttpsConnectionSuccessful = $false
                HttpsResponseTimeMs = $null
                Certificate = $null
                Subject = $null
                Issuer = $null
                ValidFrom = $null
                ValidTo = $null
                SerialNumber = $null
                Thumbprint = $null
                SignatureAlgorithm = $null
                SNIUsed = $null
                SubjectAlternativeNames = $null
                ExpiresIn = $null
                CAName = $null
                Error = $null
                # Add WWW variant information
                WwwDomain = $null
                WwwHttpsConnectionSuccessful = $false
                WwwHttpsResponseTimeMs = $null
                WwwCertificate = $null
                WwwSubject = $null
                WwwIssuer = $null
                WwwValidFrom = $null
                WwwValidTo = $null
                WwwSerialNumber = $null
                WwwThumbprint = $null
                WwwSignatureAlgorithm = $null
                WwwSNIUsed = $null
                WwwSubjectAlternativeNames = $null
                WwwExpiresIn = $null
                WwwCAName = $null
                WwwError = $null
                # Comparison results
                CertificatesMatch = $null
                CertificateDifferences = @()
            }
            
            # Test domain with www prefix if needed
            if ($Domain -notlike "www.*") {
                $DomainHostname = $Domain
                $WwwDomainHostname = "www.$Domain"
            } else {
                $DomainHostname = $Domain
                # If domain already starts with www, create a non-www version
                $WwwDomainHostname = $Domain
            }
            
            # Set WWW domain for comparison
            $result.WwwDomain = $WwwDomainHostname
            
            # Test ping
            try {
                $ping = Test-Connection -ComputerName $DomainHostname -Count 1 -ErrorAction Stop
                $result.PingSuccessful = $true
                $result.PingTimeMs = $ping.ResponseTime
            }
            catch {
                $result.Error = "Ping failed: $($_.Exception.Message)"
            }
            
            # Test HTTPS connection and get certificate
            try {
                $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                $domainCert = Get-SslCertificate -Hostname $DomainHostname -Port 443 -Timeout ($Timeout * 1000)
                $stopwatch.Stop()
                $result.HttpsConnectionSuccessful = $true
                $result.HttpsResponseTimeMs = $stopwatch.ElapsedMilliseconds
                $result.Certificate = $domainCert
                $result.Subject = $domainCert.Subject
                $result.Issuer = $domainCert.Issuer
                $result.ValidFrom = $domainCert.NotBefore
                $result.ValidTo = $domainCert.NotAfter
                $result.SerialNumber = $domainCert.SerialNumber
                $result.Thumbprint = $domainCert.Thumbprint
                $result.SignatureAlgorithm = $domainCert.SignatureAlgorithm.FriendlyName
                $result.SNIUsed = $DomainHostname
                
                # Get subject alternative names
                $sanExtension = $domainCert.Extensions | Where-Object { $_.Oid.FriendlyName -eq "Subject Alternative Name" }
                if ($sanExtension) {
                    $result.SubjectAlternativeNames = $sanExtension.Format($true)
                }
                
                # Calculate days until expiration
                $result.ExpiresIn = [Math]::Ceiling(($domainCert.NotAfter - [DateTime]::Now).TotalDays)
                
                # Extract CA name from issuer field for statistics
                $result.CAName = Extract-CANameFromIssuer $domainCert.Issuer
            }
            catch {
                $result.Error = "Failed to retrieve certificate: $($_.Exception.Message)"
                if ($_.Exception.InnerException) {
                    $result.Error += "`nInner Exception: $($_.Exception.InnerException.Message)"
                }
            }
            
            # Always test HTTPS connection and get certificate for www domain (regardless of whether base domain succeeded)
            if ($DomainHostname -ne $WwwDomainHostname) {
                try {
                    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                    $wwwDomainCert = Get-SslCertificate -Hostname $WwwDomainHostname -Port 443 -Timeout ($Timeout * 1000)
                    $stopwatch.Stop()
                    $result.WwwHttpsConnectionSuccessful = $true
                    $result.WwwHttpsResponseTimeMs = $stopwatch.ElapsedMilliseconds
                    $result.WwwCertificate = $wwwDomainCert
                    $result.WwwSubject = $wwwDomainCert.Subject
                    $result.WwwIssuer = $wwwDomainCert.Issuer
                    $result.WwwValidFrom = $wwwDomainCert.NotBefore
                    $result.WwwValidTo = $wwwDomainCert.NotAfter
                    $result.WwwSerialNumber = $wwwDomainCert.SerialNumber
                    $result.WwwThumbprint = $wwwDomainCert.Thumbprint
                    $result.WwwSignatureAlgorithm = $wwwDomainCert.SignatureAlgorithm.FriendlyName
                    $result.WwwSNIUsed = $WwwDomainHostname
                    
                    # Get subject alternative names
                    $sanExtension = $wwwDomainCert.Extensions | Where-Object { $_.Oid.FriendlyName -eq "Subject Alternative Name" }
                    if ($sanExtension) {
                        $result.WwwSubjectAlternativeNames = $sanExtension.Format($true)
                    }
                    
                    # Calculate days until expiration
                    $result.WwwExpiresIn = [Math]::Ceiling(($wwwDomainCert.NotAfter - [DateTime]::Now).TotalDays)
                    
                    # Extract CA name from issuer field for statistics
                    $result.WwwCAName = Extract-CANameFromIssuer $wwwDomainCert.Issuer
                }
                catch {
                    $result.WwwError = "Failed to retrieve certificate: $($_.Exception.Message)"
                    if ($_.Exception.InnerException) {
                        $result.WwwError += "`nInner Exception: $($_.Exception.InnerException.Message)"
                    }
                }
            }
            
            # Compare certificates if both were retrieved successfully
            if ($result.HttpsConnectionSuccessful -and $result.WwwHttpsConnectionSuccessful) {
                $differences = @()
                
                # Compare thumbprints
                if ($result.Thumbprint -ne $result.WwwThumbprint) {
                    $differences += "Thumbprint (Base: $($result.Thumbprint) | www: $($result.WwwThumbprint))"
                }
                
                # Compare expiration dates
                if ($result.ValidTo -ne $result.WwwValidTo) {
                    $differences += "Valid To (Base: $($result.ValidTo) | www: $($result.WwwValidTo))"
                }
                
                # Compare valid from dates
                if ($result.ValidFrom -ne $result.WwwValidFrom) {
                    $differences += "Valid From (Base: $($result.ValidFrom) | www: $($result.WwwValidFrom))"
                }
                
                # Compare Certificate Authority names
                if ($result.CAName -ne $result.WwwCAName) {
                    $differences += "CA Name (Base: $($result.CAName) | www: $($result.WwwCAName))"
                }
                
                # Compare Serial Numbers
                if ($result.SerialNumber -ne $result.WwwSerialNumber) {
                    $differences += "Serial Number (Base: $($result.SerialNumber) | www: $($result.WwwSerialNumber))"
                }
                
                # Set CertificatesMatch based on whether any differences were found
                $result.CertificatesMatch = ($differences.Count -eq 0)
                $result.CertificateDifferences = $differences
            }
            
            return $result
        }

        # Function to format certificate information for output
        function Format-CertificateOutput {
            param (
                [Parameter(Mandatory = $true)]
                [PSCustomObject]$CertInfo
            )
            
            $output = @"

====================== Certificate Information ======================

"@
            
            if ($CertInfo.HttpsConnectionSuccessful) {
                $output += @"
Server:               $($CertInfo.Domain)
Subject:              $($CertInfo.Subject)
Issuer:               $($CertInfo.Issuer)
Valid From:           $($CertInfo.ValidFrom)
Valid To:             $($CertInfo.ValidTo)
Serial Number:        $($CertInfo.SerialNumber)
Thumbprint:           $($CertInfo.Thumbprint)
Signature Algorithm:  $($CertInfo.SignatureAlgorithm)
SNI Used:             $($CertInfo.SNIUsed)
Subject Alternative Names:
$(
    if ($CertInfo.SubjectAlternativeNames) {
        # Split SAN content into an array of lines and process each line
        $sanLines = $CertInfo.SubjectAlternativeNames -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }
        $formattedSans = ""
        foreach ($line in $sanLines) {
            # Extract DNS names, IP addresses, etc. from the content
            if ($line -match "DNS Name=(.*)" -or 
                $line -match "IP Address=(.*)" -or 
                $line -match "URL=(.*)" -or 
                $line -match "Directory Name=(.*)" -or
                $line -match "RFC822 Name=(.*)" -or
                $line -match "Other Name=(.*)") {
                $sanValue = $matches[1].Trim()
                $formattedSans += "                       $sanValue`n"
            }
            elseif ($line -notmatch "Subject Alternative Name|Alternative Name:|{|}") {
                $formattedSans += "                       $line`n"
            }
        }
        $formattedSans
    } else {
        "                       None"
    }
)
Expires In:           $($CertInfo.ExpiresIn) days
Certificate Authority: $($CertInfo.CAName)
"@

                # Add WWW certificate information if available
                if ($CertInfo.WwwHttpsConnectionSuccessful) {
                    $output += @"

====================== WWW Certificate Information ======================

Server:               $($CertInfo.WwwDomain)
Subject:              $($CertInfo.WwwSubject)
Issuer:               $($CertInfo.WwwIssuer)
Valid From:           $($CertInfo.WwwValidFrom)
Valid To:             $($CertInfo.WwwValidTo)
Serial Number:        $($CertInfo.WwwSerialNumber)
Thumbprint:           $($CertInfo.WwwThumbprint)
Signature Algorithm:  $($CertInfo.WwwSignatureAlgorithm)
SNI Used:             $($CertInfo.WwwSNIUsed)
Subject Alternative Names:
$(
    if ($CertInfo.WwwSubjectAlternativeNames) {
        # Split SAN content into an array of lines and process each line
        $sanLines = $CertInfo.WwwSubjectAlternativeNames -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }
        $formattedSans = ""
        foreach ($line in $sanLines) {
            # Extract DNS names, IP addresses, etc. from the content
            if ($line -match "DNS Name=(.*)" -or 
                $line -match "IP Address=(.*)" -or 
                $line -match "URL=(.*)" -or 
                $line -match "Directory Name=(.*)" -or
                $line -match "RFC822 Name=(.*)" -or
                $line -match "Other Name=(.*)") {
                $sanValue = $matches[1].Trim()
                $formattedSans += "                       $sanValue`n"
            }
            elseif ($line -notmatch "Subject Alternative Name|Alternative Name:|{|}") {
                $formattedSans += "                       $line`n"
            }
        }
        $formattedSans
    } else {
        "                       None"
    }
)
Expires In:           $($CertInfo.WwwExpiresIn) days
Certificate Authority: $($CertInfo.WwwCAName)
"@

                    # Add certificate comparison results if both certificates are available
                    $output += @"

====================== Certificate Comparison ======================

"@
                    if ($null -ne $CertInfo.CertificatesMatch) {
                        if ($CertInfo.CertificatesMatch) {
                            $output += "The certificates for $($CertInfo.Domain) and $($CertInfo.WwwDomain) are identical.`n"
                        } else {
                            $output += "The certificates for $($CertInfo.Domain) and $($CertInfo.WwwDomain) differ in the following ways:`n"
                            foreach ($difference in $CertInfo.CertificateDifferences) {
                                $output += "- $difference`n"
                            }
                        }
                    }
                }

                $output += "==================================================================`n`n"
            }
            else {
                $output += "Failed to establish HTTPS connection to $($CertInfo.Domain)`n"
                if ($CertInfo.Error) {
                    $output += "$($CertInfo.Error)`n"
                }
                $output += "==================================================================`n`n"
            }
            
            return $output
        }

        # Process the domain
        $certInfo = Test-DomainCertInfo -Domain $DomainName -Timeout $Timeout
        $formattedOutput = Format-CertificateOutput -CertInfo $certInfo

        # Update statistics in the synchronized hashtable
        if ($certInfo.HttpsConnectionSuccessful) {
            # Use a mutex for thread safety when updating shared state
            $mutex = [System.Threading.Mutex]::OpenExisting($MutexName)
            $mutex.WaitOne() | Out-Null
            try {
                $SyncHash.TotalSuccessfulConnections++
                if ($certInfo.CAName) {
                    if ($SyncHash.CACounts.ContainsKey($certInfo.CAName)) {
                        $SyncHash.CACounts[$certInfo.CAName]++
                    } else {
                        $SyncHash.CACounts[$certInfo.CAName] = 1
                    }
                }
            } finally {
                $mutex.ReleaseMutex()
            }
        }

        # Return results
        return @{
            Index = $Index
            DomainName = $DomainName
            CertInfo = $certInfo
            FormattedOutput = $formattedOutput
            Error = $false
        }
    } catch {
        return @{
            Index = $Index
            DomainName = $DomainName
            CertInfo = $null
            FormattedOutput = "ERROR: $($_.Exception.Message)"
            Error = $true
        }
    }
}

# Create a mutex for thread-safe operations
$mutexName = "DomainCertMutex_$([Guid]::NewGuid().ToString())"
$mutex = New-Object System.Threading.Mutex($false, $mutexName)

# Create initial batch of jobs
$initialBatchSize = [Math]::Min($ThrottleLimit, $domainCount)
for ($i = 0; $i -lt $initialBatchSize; $i++) {
    $domain = $domainsToProcess[$i]
    $domainName = $domain.$domainColumn
    Write-Verbose "Starting job for domain: $domainName (Index: $i)"
    
    $job = Start-ThreadJob -ScriptBlock $jobScriptBlock -ArgumentList @(
        $domainName,
        $i,
        $Timeout,
        $logFile,
        $script:syncHash,
        $mutexName
    ) -ThrottleLimit $ThrottleLimit
    
    $null = $jobs.Add($job)
}
$domainIndex = $initialBatchSize

# Process jobs as they complete
while ($jobs.Count -gt 0) {
    # Get completed jobs
    $completedJobs = $jobs | Where-Object { $_.State -ne "Running" }
    
    foreach ($job in $completedJobs) {
        $jobData = Receive-Job -Job $job -AutoRemoveJob -Wait
        
        # Process job results
        if ($jobData) {
            Write-ThreadSafeLog $jobData.FormattedOutput
            
            # Update processed count
            $script:syncHash.ProcessedCount++
            $processedCount++
            
            # Display progress
            $percentComplete = [Math]::Min(100, [Math]::Round(($processedCount / $domainCount) * 100))
            Write-Progress -Activity "Processing Domain Certificates" -Status "$percentComplete% Complete" -PercentComplete $percentComplete
        }
        
        # Remove job from active list
        $null = $jobs.Remove($job)
        
        # Start next job if there are more domains to process
        if ($domainIndex -lt $domainCount) {
            $domain = $domainsToProcess[$domainIndex]
            $domainName = $domain.$domainColumn
            Write-Verbose "Starting job for domain: $domainName (Index: $domainIndex)"
            
            $job = Start-ThreadJob -ScriptBlock $jobScriptBlock -ArgumentList @(
                $domainName,
                $domainIndex,
                $Timeout,
                $logFile,
                $script:syncHash,
                $mutexName
            ) -ThrottleLimit $ThrottleLimit
            
            $null = $jobs.Add($job)
            $domainIndex++
        }
    }
    
    # Wait a short time before checking for more completed jobs
    Start-Sleep -Milliseconds 200
}

# Close and dispose the mutex
$mutex.Close()
$mutex.Dispose()

# Display summary information
Write-Log "`nSummary:"
Write-Log "Total domains processed: $processedCount"
Write-Log "Successful HTTPS connections: $($script:syncHash.TotalSuccessfulConnections)"

# Display CA statistics
Write-Log "`nCertificate Authority Statistics:"
$sortedCAs = $script:syncHash.CACounts.GetEnumerator() | Sort-Object -Property Value -Descending
foreach ($ca in $sortedCAs) {
    $percentage = [Math]::Round(($ca.Value / $script:syncHash.TotalSuccessfulConnections) * 100, 2)
    Write-Log "$($ca.Key): $($ca.Value) ($percentage%)"
}

Write-Log "`nDomain certificate testing completed."
