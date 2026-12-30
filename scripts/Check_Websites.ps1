# Import Majestic Million list
$sitesPath = Join-Path $HOME "majestic_million.csv"
$outputFile = Join-Path $HOME "down-sites.txt"
$maxParallelJobs = 50
$timeoutSeconds = 10

# Read and prepare the sites list
$sites = Import-Csv $sitesPath | 
    Select-Object -First 10 |
    ForEach-Object { "https://$($_.Domain)" }

Write-Host "Loaded $($sites.Count) sites from Majestic Million list"

# Create a script block for checking websites
$scriptBlock = {
    param($url, $timeout)
    try {
        $request = [System.Net.WebRequest]::Create($url)
        $request.Timeout = $timeout * 1000
        $response = $request.GetResponse()
        $status = [int]$response.StatusCode
        $response.Close()
        
        @{
            Url = $url
            Status = $status
            IsDown = $false
        }
    }
    catch {
        @{
            Url = $url
            Status = 0
            IsDown = $true
            Error = $_.Exception.Message
        }
    }
}

# Initialize progress counter
$totalSites = $sites.Count
$processed = 0

# Process sites in parallel
$results = @()
$jobs = @()

Write-Host "Starting website availability check..."

foreach ($site in $sites) {
    # Manage number of parallel jobs
    while ((Get-Job -State Running).Count -ge $maxParallelJobs) {
        Start-Sleep -Milliseconds 500
        Get-Job -State Completed | ForEach-Object {
            $results += Receive-Job -Job $_
            Remove-Job -Job $_
            $processed++
            Write-Progress -Activity "Checking websites" -Status "$processed of $totalSites completed" -PercentComplete (($processed/$totalSites) * 100)
        }
    }
    
    $jobs += Start-Job -ScriptBlock $scriptBlock -ArgumentList $site, $timeoutSeconds
}

# Wait for remaining jobs and collect results
Wait-Job -Job $jobs
foreach ($job in $jobs) {
    $results += Receive-Job -Job $job
    Remove-Job -Job $job
}

# Process and save results
$downSites = $results | Where-Object { $_.IsDown }
$downSites | ForEach-Object {
    "$($_.Url) - Error: $($_.Error)"
} | Out-File $outputFile

Write-Host "Check complete. Found $($downSites.Count) down sites."
Write-Host "Results saved to $outputFile"