# 🕷 JSCrawl

**Web Application JavaScript File Crawler & Analyzer**

Crawls web applications, downloads all `.js` files (external + inline), and scans them for potential vulnerabilities and sensitive data leaks. Supports cookie-based authentication for accessing protected resources.

## Features

- **Deep Crawling** — BFS crawl with configurable depth to discover all pages
- **JS Extraction** — Finds `<script src>` tags, inline scripts, dynamically loaded JS, preloaded modules
- **Cookie Support** — Load cookies from JSON file, Netscape format, or raw cookie string
- **Security Scanner** — 90+ regex patterns detecting:
  - API keys, tokens & secrets (AWS, Google, GitHub, GitLab, Slack, OpenAI, Anthropic, Vault, Stripe, Square, Shopify, Twilio, SendGrid, JWT, etc.)
  - Hardcoded passwords & credentials
  - XSS sinks (`eval`, `innerHTML`, `document.write`, `insertAdjacentHTML`, `v-html`, `dangerouslySetInnerHTML`) with **taint-aware confidence** (static string → downgraded, user-controlled input → upgraded)
  - Internal URLs, IPs & endpoints
  - Cloud storage URLs (S3, Firebase)
  - CORS misconfigurations & `postMessage` issues
  - Insecure `localStorage`/`sessionStorage` usage, weak crypto (MD5/SHA1, weak PBKDF2), ReDoS, prototype pollution
  - **Smart confidence scoring**: entropy analysis, in-comment / test-file downgrades, and Node.js detection to dampen browser-only false positives in server bundles
- **Rich CLI** — Progress bars, color-coded severity, summary tables
- **JSON Reports** — Exportable scan results for further analysis

## Installation

```bash
cd jscrawl
pip install -r requirements.txt
```

## Usage

### Basic Crawl
```bash
python jscrawl.py -u https://target.com
```

### Crawl + Scan
```bash
python jscrawl.py -u https://target.com --scan
```

### With Cookies (Authenticated Crawling)
```bash
# From a JSON cookie file
python jscrawl.py -u https://target.com -c cookies.json --scan

# From a raw cookie string
python jscrawl.py -u https://target.com -C "session=abc123; token=xyz789" --scan
```

### Custom Depth & Output
```bash
python jscrawl.py -u https://target.com -d 4 -o ./my_output --scan
```

### Scan Existing JS Files
```bash
python jscrawl.py --scan-only ./path/to/js/files
```

### With Custom Headers
```bash
python jscrawl.py -u https://target.com -H '{"Authorization": "Bearer tok123"}' --scan
```

## Cookie File Formats

### JSON (Browser Export)
```json
[
  {"name": "session", "value": "abc123", "domain": ".example.com"},
  {"name": "token", "value": "xyz789", "domain": ".example.com"}
]
```

### JSON (Simple Key-Value)
```json
{
  "session": "abc123",
  "token": "xyz789"
}
```

### Netscape Format
```
.example.com	TRUE	/	FALSE	0	session	abc123
.example.com	TRUE	/	FALSE	0	token	xyz789
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-u, --url` | Target URL to crawl | *required* |
| `-d, --depth` | Crawl depth | `2` |
| `-o, --output` | Output directory | `./js_output/<domain>` |
| `-c, --cookies` | Cookie file path (JSON/Netscape) | — |
| `-C, --cookie-string` | Raw cookie string | — |
| `-H, --headers` | Custom headers (JSON) | — |
| `--scan` | Run scanner after crawl | `false` |
| `--scan-only DIR` | Scan existing JS directory | — |
| `--report FILE` | Export report to file | auto |
| `--delay` | Request delay (seconds) | `0.5` |
| `--no-inline` | Skip inline scripts | `false` |
| `--ignore-robots` | Ignore robots.txt | `false` |
| `-v, --verbose` | Verbose output | `false` |

## ⚠️ Disclaimer

This tool is intended for **authorized security testing only**. Always obtain proper authorization before scanning any web application. Unauthorized testing may violate laws and terms of service.
