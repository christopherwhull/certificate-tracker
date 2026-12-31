# certificate-tracker

A Python utility for checking domain connectivity and SSL/TLS certificates, including certificate lifetime, peer IPs, optional IP geolocation, and grouped multi-host reports.

Documentation and benchmark results: [certificate-tracker GitHub Pages](https://christopherwhull.github.io/certificate-tracker/).

## Directory Layout

- `scripts/` — Python certificate checker
- `logs/` — historical run logs and outputs
- `data/` — public-domain CSV samples, including the four-host Google, YouTube, Amazon, and AWS sample
- `project.json` — project manifest, command examples, and usage notes
- `requirements.txt` — Python dependencies

## Install

```console
python -m pip install -r requirements.txt
```

## Usage

```console
# Check the general 10-domain sample
python scripts\test_domain_certificates.py --csv-path data\sample-domains.csv --max-domains 10 --no-www

# Check multiple hostnames and group matching certificates by serial number
python scripts\test_domain_certificates.py --csv-path data\sample-multi-hosts.csv --max-domains 4 --dns-source domainee --no-www --geolocate-ip --summary-table --log-path logs\multi-host-summary.txt

# Supply hostnames directly
python scripts\test_domain_certificates.py --domains google.com youtube.com --dns-source domainee --no-www --geolocate-ip --summary-table --log-path logs\multi-domain-summary.txt
```

Install dependencies with `python -m pip install -r requirements.txt`. Add `--no-www` to skip `www` probes, `--dns-source` to choose a resolver, `--geolocate-ip` to request public-IP geolocation, and `--summary-table` to group results by certificate serial number. Use `--csv-path` and `--max-domains` to select CSV input and its row limit.

Every run includes a top-five certificate summary with serial number, subject common name, and observation count. Counts include successful base and `www` certificate probes.

System DNS resolution runs concurrently up to `--throttle-limit` workers; remote DNS providers remain sequential to respect provider limits.

## First 10,000-domain benchmark

On 2026-12-30, the first 10,000 Majestic Million domains were checked with system DNS, `www` probes enabled, and 8 workers. The run took 57 minutes 52 seconds.

| Measure | Result |
| :--- | ---: |
| Domains | 10,000 |
| Domain/IP records | 28,135 |
| TLS address checks | 27,626 |
| Successful base HTTPS checks | 27,160 |
| Certificate observations, including `www` | 53,231 |
| Unique certificate serial numbers | 10,827 |

Top five serial numbers by certificate observation count:

| Serial number | Subject common name | Observations |
| :--- | :--- | ---: |
| `1EDB479D2310FB57391A1D13226FFCD` | `*.bazaar.com` | 200 |
| `E2201C38C0FF99F510EDE27DD0585F03` | `*.google.com` | 133 |
| `355CE5A3E96F52210BA79BFA` | `*.lazada.com` | 116 |
| `58C5217A9B88E473E01F9AA29F88F1828C7` | `*.wikipedia.org` | 104 |
| `F386134F0210D6613786BCD7100DA11` | `*.pinterest.com` | 98 |

The checker supports system DNS, nslookup.io, Google DNS-over-HTTPS, Cloudflare DNS-over-HTTPS, and Domainee. Remote resolver failures fall back to system DNS. Geolocation is opt-in and public peer IPs are sent to ipwho.is. ICMP results depend on the system `ping` command and network policy.
