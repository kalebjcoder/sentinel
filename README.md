# Sentinel

Sentinel is a small, dependency-free Python tool for authorized security reconnaissance. It resolves a target, checks a short list of common ports, reads public HTTP response headers, and writes a plain-language Markdown report.

Sentinel is built for beginners, independent builders, and small teams that need a clear first map of systems they own or have explicit permission to test.

## Safety boundary

Sentinel requires `--authorized` on every run. That flag means you own the target or have explicit permission to test it. Without it, Sentinel refuses to run.

Sentinel does **not** exploit vulnerabilities, attempt logins, guess passwords, brute-force directories, send payloads, or perform denial-of-service activity.

## Requirements

- Python 3.9 or newer
- No third-party packages

## Usage

```bash
python3 sentinel.py --target example.com --authorized
```

Use only targets you own or are explicitly authorized to test. Nmap's `scanme.nmap.org` is a public practice host provided for scanning practice:

```bash
python3 sentinel.py --target scanme.nmap.org --authorized
```

By default, Sentinel writes a report to `reports/<host>-<date>.md`. Use `--out` to choose another path and `--ports` to check a comma-separated list of ports.

## What the report includes

- Resolved IP addresses
- Open ports from the checked list
- Selected HTTP response headers
- Basic technology hints from public headers
- Plain-language next checks for the authorized owner

## Development

Run the test suite with:

```bash
python3 -m unittest discover -s tests
```

## Roadmap

- TLS certificate issuer and expiry checks
- Service banner collection on authorized targets
- Safer report redaction controls
- Optional agent-assisted review of authorized findings, with a human approval gate

## License

MIT. See [LICENSE](LICENSE).
