"""
jscrawl — Utility functions
URL normalization, cookie parsing, domain scoping, display helpers,
entropy analysis, and confidence scoring.
"""

import json
import math
import os
import re
from collections import Counter
from urllib.parse import urlparse, urljoin, urldefrag

from rich.console import Console
from rich.text import Text

console = Console()

BANNER = r"""
     ╦╔═╗┌─┐┬─┐┌─┐┬ ┬┬  
     ║╚═╗│  ├┬┘├─┤││││  
    ╚╝╚═╝└─┘┴└─┴ ┴└┴┘┴─┘
    ─────────────────────────────────
    JS Crawler · Vuln Scanner · Secrets Hunter
    ─────────────────────────────────
"""

# ──────────────────────────────────────────────────────────────
# Confidence helpers  (scale: 0–5)
# ──────────────────────────────────────────────────────────────

CONFIDENCE_LABELS = {
    5: ("CONFIRMED",   "bold red",    "🔴"),
    4: ("HIGH",        "red",         "🟠"),
    3: ("MEDIUM",      "yellow",      "🟡"),
    2: ("LOW",         "cyan",        "🔵"),
    1: ("VERY LOW",    "dim cyan",    "⚪"),
    0: ("INFORMATIONAL", "dim",       "⚫"),
}


def confidence_label(score: int) -> tuple:
    """Return (label, rich_color, icon) for a confidence score 0-5."""
    score = max(0, min(5, score))
    return CONFIDENCE_LABELS[score]


def compute_entropy(s: str) -> float:
    """
    Compute the Shannon entropy (bits per character) of a string.
    High entropy (>3.5) suggests a random secret/token.
    """
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    entropy = -sum(
        (c / length) * math.log2(c / length) for c in counts.values() if c > 0
    )
    return round(entropy, 3)


def is_in_comment(content: str, match_start: int) -> bool:
    """
    Heuristic: check if a match position falls inside a JS comment.
    Checks for // single-line and /* block */ comments.
    Not 100% accurate but reduces false positives.
    """
    # Get the text on the same line before the match
    line_start = content.rfind("\n", 0, match_start) + 1
    line_before = content[line_start:match_start]

    # Single-line comment — but NOT a protocol (http://, https://, or
    # protocol-relative //host), which would otherwise cause false positives
    # (e.g. a real AWS key sitting after a URL on the same line).
    if re.search(r"(?<!:)//", line_before):
        return True

    # Block comment — find the last /* and */ before the match
    last_open = content.rfind("/*", 0, match_start)
    last_close = content.rfind("*/", 0, match_start)
    if last_open != -1 and last_open > last_close:
        return True

    return False


def is_test_file(filepath: str) -> bool:
    """
    Heuristic: return True if the file appears to be a test/mock/fixture file.
    """
    lower = filepath.lower()
    markers = [
        ".test.", ".spec.", ".mock.", ".fixture.",
        "/test/", "/tests/", "/spec/", "/mocks/",
        "/fixtures/", "/__tests__/", "/jest/",
    ]
    return any(m in lower for m in markers)


def is_node_js(content: str, filepath: str = "") -> bool:
    """
    Heuristic: is this JS a Node.js (server/CLI) file rather than browser code?

    Used to dampen browser-only findings (DOM sinks, postMessage, localStorage)
    that are irrelevant in a Node bundle and cause false positives.
    """
    lower = filepath.lower()
    if "node_modules" in lower:
        return True

    browser_hits = sum(
        1 for sig in ("document.", "window.", "navigator.",
                      "XMLHttpRequest", "addEventListener")
        if sig in content
    )
    node_hits = sum(
        1 for sig in ("require(", "module.exports", "process.env",
                      "process.argv", "__dirname", "Buffer.from")
        if sig in content
    )
    if node_hits >= 2 and browser_hits == 0:
        return True
    if "process.env" in content and browser_hits == 0:
        return True
    return False


def print_banner():
    """Display the tool banner."""
    console.print(Text(BANNER, style="bold cyan"))
    console.print(
        "  [dim]Crawl web apps • Download JS files • Hunt secrets & vulnerabilities[/dim]\n"
    )


def normalize_url(url, base_url=None):
    """
    Normalize a URL:
    - Resolve relative URLs against base_url
    - Remove fragments (#...)
    - Ensure scheme is present
    """
    if base_url:
        url = urljoin(base_url, url)

    url, _ = urldefrag(url)

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    # Remove trailing slash for consistency (except root)
    parsed = urlparse(url)
    if parsed.path and parsed.path != "/" and parsed.path.endswith("/"):
        url = url.rstrip("/")

    return url


def is_same_domain(url, target_domain):
    """Check if a URL belongs to the same domain (or subdomain) as the target."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        return host == target_domain or host.endswith("." + target_domain)
    except Exception:
        return False


def get_domain(url):
    """Extract the hostname from a URL."""
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def sanitize_filename(url, max_length=200):
    """
    Convert a URL into a safe filesystem path for saving.
    Preserves directory structure from the URL path.
    """
    parsed = urlparse(url)
    path = parsed.path.strip("/")

    if not path:
        path = "index"

    # Include query string in filename if present
    if parsed.query:
        query_safe = re.sub(r'[^\w\-.]', '_', parsed.query)
        path = f"{path}__{query_safe}"

    # Replace unsafe characters
    path = re.sub(r'[<>:"|?*]', '_', path)

    # Drop "." / ".." segments and backslashes so a hostile URL such as
    # /../../x.js cannot make the crawler write outside its output folder.
    parts = [p for p in re.split(r"[/\\]+", path) if p not in ("", ".", "..")]
    path = "/".join(parts) or "index"

    # Truncate if too long
    if len(path) > max_length:
        name, ext = os.path.splitext(path)
        path = name[: max_length - len(ext)] + ext

    return path


def parse_cookie_file(cookie_path):
    """
    Parse a cookie file. Supports:
    1. JSON format (list of cookie dicts with name/value/domain fields)
    2. JSON format (dict of {name: value} pairs)
    3. Netscape/Mozilla cookie file format
    
    Returns a dict of {name: value} pairs for use with requests.
    """
    if not os.path.exists(cookie_path):
        raise FileNotFoundError(f"Cookie file not found: {cookie_path}")

    with open(cookie_path, "r") as f:
        content = f.read().strip()

    cookies = {}

    # Try JSON first
    try:
        data = json.loads(content)

        if isinstance(data, list):
            # List of cookie objects: [{"name": "x", "value": "y", ...}, ...]
            for item in data:
                if isinstance(item, dict) and "name" in item and "value" in item:
                    cookies[item["name"]] = item["value"]
            return cookies

        if isinstance(data, dict):
            # Simple key-value pairs: {"name": "value", ...}
            return {str(k): str(v) for k, v in data.items()}

    except (json.JSONDecodeError, ValueError):
        pass

    # Try Netscape cookie format
    # Format: domain\tflag\tpath\tsecure\texpiry\tname\tvalue
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 7:
            name = parts[5]
            value = parts[6]
            cookies[name] = value

    if not cookies:
        raise ValueError(
            f"Could not parse cookie file: {cookie_path}\n"
            "Supported formats: JSON (list/dict), Netscape cookie format"
        )

    return cookies


def parse_cookie_string(cookie_string):
    """
    Parse a raw cookie string like 'session=abc123; token=xyz789'.
    Returns a dict of {name: value} pairs.
    """
    cookies = {}
    # Remove 'Cookie: ' prefix if present
    cookie_string = re.sub(r'^Cookie:\s*', '', cookie_string, flags=re.IGNORECASE)

    for pair in cookie_string.split(";"):
        pair = pair.strip()
        if "=" in pair:
            name, value = pair.split("=", 1)
            cookies[name.strip()] = value.strip()

    return cookies


def is_js_url(url):
    """Check if a URL likely points to a JavaScript file."""
    parsed = urlparse(url)
    path = parsed.path.lower()

    # Direct .js extension
    if path.endswith(".js"):
        return True

    # Common JS CDN patterns
    js_patterns = [
        r'\.js\?',       # .js with query params
        r'\.mjs$',       # ES modules
        r'\.mjs\?',
        r'/js/',         # JS directory path
        r'\.min\.js',    # Minified JS
        r'\.bundle\.js', # Bundled JS
        r'\.chunk\.js',  # Chunk JS
    ]

    full_url = parsed.path + ("?" + parsed.query if parsed.query else "")
    return any(re.search(p, full_url, re.IGNORECASE) for p in js_patterns)


def format_size(size_bytes):
    """Format bytes into a human-readable string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    else:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
