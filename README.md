# 🕷 JSCrawl

**JavaScript File Crawler and Security Analyzer with Local LLM-Assisted Triage**

JSCrawl crawls an authorised web application, collects every JavaScript file it loads (external, inline,
preloaded, dynamically imported and source maps), and scans them for exposed secrets and risky client-side
code. Every finding gets a context-aware confidence score, and an optional language model running **on your
own machine** can review the findings without any secret leaving it.

## Features

- **Breadth-first crawling** with a depth limit, same-domain scope, politeness delay and **robots.txt
  compliance** (override with `--ignore-robots` for targets you are authorised to test)
- **Authenticated crawling** with cookies (JSON, Netscape or raw string) and custom headers
- **Script discovery** from `<script src>`, inline `<script>` blocks, `preload`/`modulepreload` links,
  quoted `.js` paths, ES `import`, dynamic `import()`, `require()` and `sourceMappingURL` comments
- **Parallel downloads** with a configurable thread pool
- **105 detection rules in 27 categories**
  - Secrets: AWS, Google, Azure, Firebase, GitHub, GitLab, Slack, Stripe, Square, Shopify, Twilio, SendGrid,
    OpenAI, Anthropic, Vault, npm, PyPI, JWTs, private keys, hard-coded passwords and more
  - Information disclosure: internal IPs and endpoints, cloud storage URLs, debug paths
  - Vulnerabilities: DOM XSS sinks (`eval`, `innerHTML`, `document.write`, `insertAdjacentHTML`, `v-html`,
    `dangerouslySetInnerHTML`), `postMessage` issues, open redirects, weak crypto, prototype pollution, ReDoS
  - Modern browser APIs: tokens in `localStorage`/`sessionStorage`, insecure cookies, unsafe CSP, supply-chain risks
- **Confidence scoring (0–5)** adjusted for Shannon entropy, comments, test files, Node.js code and
  **taint-aware sinks** (string literal → downgraded, user-controlled input → upgraded)
- **Local LLM triage** (optional) through Ollama, with secret redaction, a validation state machine and
  approval-gated lab verification checklists
- **Reports** in JSON, CSV and a self-contained interactive HTML page
- **CI-friendly exit code**: `1` when any finding scores 4 or more

## Installation

Requires Python 3.9 or later.

```bash
git clone https://github.com/Frostbite404/JScrawl.git
cd JScrawl
pip install -r requirements.txt
```

## Usage

```bash
# crawl to depth 2 and scan
python jscrawl.py -u https://target.example --scan

# deeper crawl, more threads, authenticated
python jscrawl.py -u https://target.example -d 3 --threads 10 -C "session=abc123" --scan

# custom headers
python jscrawl.py -u https://target.example -H '{"Authorization": "Bearer <token>"}' --scan

# scan a folder collected earlier, only findings scored 3 or more
python jscrawl.py --scan-only js_output/target.example --min-confidence 3

# credentials only, exported to CSV and JSON
python jscrawl.py --scan-only ./dist --only-creds --csv creds.csv --report creds.json

# review findings with a local model
python jscrawl.py --scan-only js_output/target.example --llm
```

### Confidence scale

| Score | Label | Meaning |
|-------|-------|---------|
| 5 | CONFIRMED | Precise format (e.g. `AKIA…`, `ghp_…`), real-looking value |
| 4 | HIGH | Very likely real |
| 3 | MEDIUM | Worth reviewing; recommended triage threshold |
| 2 | LOW | Weak signal, e.g. sink fed by a string literal |
| 1 | VERY LOW | Probably benign (comment, test file, low entropy) |
| 0 | INFORMATIONAL | Context only |

Adjustments: entropy below the rule minimum −2, entropy above 4.5 +1, inside a comment −2, test/mock file −1,
sink fed by a literal −2, sink fed by user input +1, browser-only rule in a Node.js file −1.

## Local LLM Triage

```bash
# one-time setup (https://ollama.com)
ollama pull qwen2.5-coder:7b

python jscrawl.py --scan-only js_output/target.example --llm
python jscrawl.py --scan-only js_output/target.example --llm --llm-plans   # also ask for lab checklists
```

- Only local endpoints (`127.0.0.1`, `localhost`, `::1`) are accepted.
- Secrets are masked before anything is put in a prompt (e.g. `AKIA[REDACTED:20]`); PEM keys, JWTs,
  URL credentials, known key prefixes, assigned secrets and high-entropy tokens are all redacted.
- The model can mark a finding `likely_valid`, `false_positive` or `needs_review`. Only an analyst can
  `confirm` or `dismiss` it. Answers with model confidence below 0.7, and `false_positive` verdicts on
  findings scored 4–5, go to `needs_review`.
- Scanner scores are never changed by the model. If the model is missing, slow or returns invalid JSON,
  the scan still completes with the deterministic results.
- Verification checklists are non-destructive, lab-only and approval-gated; any checklist containing
  payloads, shell download commands, credential use or production targets is blocked.
- Each assessment stores the model name and digest, prompt/redaction policy versions, redaction count
  and latency, so verdicts can be audited.

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-u, --url` | Start URL (required unless `--scan-only`) | — |
| `-d, --depth` | Crawl depth | `2` |
| `-o, --output` | Output directory | `./js_output/<domain>` |
| `--delay` | Delay between page requests (s) | `0.5` |
| `--threads` | Parallel download threads | `5` |
| `--ignore-robots` | Ignore robots.txt | `false` |
| `--no-inline` | Skip inline scripts | `false` |
| `-c, --cookies` | Cookie file (JSON/Netscape) | — |
| `-C, --cookie-string` | Raw cookie string | — |
| `-H, --headers` | Custom headers (JSON) | — |
| `--no-verify` | Disable TLS verification (test servers only) | `false` |
| `--scan` | Scan after crawling | `false` |
| `--scan-only DIR` | Scan an existing folder | — |
| `--min-confidence` | Hide findings below this score | `0` |
| `--only-creds` / `--only-vulns` | Filter by finding type | `false` |
| `--report FILE` | JSON report path | auto |
| `--csv FILE` | CSV report path | — |
| `--html-report FILE` | HTML report path | auto |
| `--no-html` | Disable the HTML report | `false` |
| `--llm` | Local model review (or `JSCRAWL_LLM_ENABLED=1`) | `false` |
| `--llm-url` | Model endpoint (`JSCRAWL_LLM_URL`) | `http://127.0.0.1:11434` |
| `--llm-model` | Model name (`JSCRAWL_LLM_MODEL`) | `qwen2.5-coder:7b` |
| `--llm-timeout` | Timeout per model call (s) | `60` |
| `--llm-min-confidence` | Only send findings at or above this score | `1` |
| `--llm-max` | Maximum findings sent to the model | `200` |
| `--llm-plans` | Ask for lab verification checklists | `false` |
| `-v, --verbose` | Verbose output | `false` |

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

## Output

| Output | Location |
|--------|----------|
| Downloaded scripts | `js_output/<domain>/` (inline scripts in `_inline/`) |
| JSON report | `jscrawl_report_<domain>_<time>.json` (findings, crawl summary, `llm_review` stats) |
| CSV report | path given with `--csv` (includes `finding_id`, `validation_status`, LLM verdict) |
| HTML report | `jscrawl_report_<domain>_<time>.html` (search, filters, code context) |
| Exit code | `0` no finding ≥ 4, `1` high-confidence findings or invalid arguments |

CI example:

```bash
python jscrawl.py --scan-only dist/ --no-html || echo "High-confidence secrets found"
```

## Project Structure

```
jscrawl.py     # entry point: options, orchestration, LLM review, exit code
crawler.py     # BFS crawl, robots.txt, script discovery, parallel downloads
scanner.py     # 105 rules, confidence scoring, JSON/CSV export
local_llm.py   # redaction, local model client, validation state machine, correlation
reporter.py    # self-contained HTML report
utils.py       # URLs, cookies, entropy, comment/test/Node.js checks
```

## Team

Major Project, B.Tech CSE, JECRC University, Jaipur (2026–27)

- Ayush Jha
- Sujay Isarani
- Priyanshi Rajawat (QA testing)

Guide: Dr. Archita Bhatnagar

## ⚠️ Disclaimer

This tool is intended for **authorized security testing only**. Use it only on applications you own or
have written permission to test, and never use discovered credentials. Unauthorized testing may violate
laws and terms of service.
