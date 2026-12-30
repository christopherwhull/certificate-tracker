# certificate-tracker

Documentation: [christopherwhull.github.io/certificate-tracker/](https://christopherwhull.github.io/certificate-tracker/)

PowerShell utilities for inspecting SSL/TLS certificates, running batch certificate expiration/health reports, checking domain connectivity, and verifying HTTPS website availability. Gathered from `C:\Users\chris\` on `2026-12-28`.

## Directory Layout

- `scripts/` — 7 active PowerShell scripts
- `archive/` — 4 historical iterations of `Test-DomainCertificates.ps1`
- `logs/` — 7 historical run logs/outputs from March–April 2025
- `data/` — `sample-domains.csv` (10 public test domains in `GlobalRank,Domain` format)
- `project.json` — Structured project manifest, script catalog, hints, and gotchas
- `config.example.json` — Default configuration template
- `logger.json` — Append-only project activity log (`date` + `time` + `action` + `detail`)

## Scripts

| Script | Purpose | Runtime |
| :--- | :--- | :--- |
| `scripts/Get-CertificateInfo.ps1` | Inspect and log SSL/TLS cert details for one domain (base + `www`) | PS 5.1+ / 7+ |
| `scripts/Get-CertificateReport.ps1` | Runspace-based batch TLS analyzer (base vs. `www`, low memory) | PS 5.1+ / 7+ |
| `scripts/Test-DomainCertificates.ps1` | Parallel ping, HTTPS, and TLS cert tester with thread-safe logging | PS 5.1+ / 7+ |
| `scripts/Process-Top500Certificates.ps1` | Legacy job-based batch runner with periodic interim saves | PS 5.1+ / 7+ |
| `scripts/Process-DomainCertificates.ps1` | Parallel job runner (up to 32 jobs) for top 500 Majestic Million domains | PS 7.0+ |
| `scripts/Process-DnsToCertificateInfo.ps1` | Runs `Get-CertificateInfo.ps1` for each `Website` in a DNS JSON file | PS 5.1+ / 7+ |
| `scripts/Check_Websites.ps1` | Quick parallel HTTPS availability check logging down/error URLs | PS 5.1+ / 7+ |

## Quick Usage

```powershell
# Single domain check
pwsh -File scripts\Get-CertificateInfo.ps1 -Domain example.com -LogFilePath logs\example.txt

# Memory-efficient batch report (sample domains)
pwsh -File scripts\Get-CertificateReport.ps1 -CsvPath data\sample-domains.csv -MaxDomains 10 -MaxConcurrentOperations 4 -OutputPath output\report.json

# Parallel ping + HTTPS + TLS check
pwsh -File scripts\Test-DomainCertificates.ps1 -CsvPath data\sample-domains.csv -MaxDomains 10 -LogPath logs\test-run.txt -Timeout 5 -ThrottleLimit 4
```

To scan the full Majestic Million list, pass `-CsvPath C:\Users\chris\majestic_million.csv` (kept in `C:\Users\chris\` because other scripts share it).

## Notes & Gotchas

- `archive/Test-DomainCertificates-working.ps1` and `archive/Test-DomainCertificates_20250320_082620.ps1` are byte-for-byte identical (same SHA-256 hash).
- `scripts/Process-DomainCertificates.ps1` requires PowerShell 7.0+.
- `scripts/Check_Websites.ps1` uses hard-coded paths `C:\users\chris\majestic_million.csv` and `C:\users\chris\down-sites.txt`.
- `scripts/Get-CertificateInfo.ps1` defaults `-Domain` to `christopherwhull.com`.
- `scripts/Process-DnsToCertificateInfo.ps1` defaults to `https_server_info_2025-03-01_16-21-16.json`, which is not present.
