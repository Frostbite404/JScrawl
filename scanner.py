"""
jscrawl — JavaScript Security Scanner
Scans downloaded JS files for vulnerabilities and sensitive data leaks.

Confidence scale (0-5):
  5 — CONFIRMED   : definitive format match (known prefix/structure, high entropy)
  4 — HIGH        : strong pattern, high entropy or known format
  3 — MEDIUM      : heuristic match, likely real
  2 — LOW         : possible match, moderate entropy
  1 — VERY LOW    : weak signal, could be false positive
  0 — INFORMATIONAL: low-value indicator, comment match, or test file
"""

import json
import os
import re
from bisect import bisect_right
from dataclasses import dataclass, field, asdict
from typing import List, Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from utils import (
    compute_entropy,
    is_in_comment,
    is_test_file,
    is_node_js,
    confidence_label,
)

console = Console()


# ──────────────────────────────────────────────────────────────
# Pattern definition
# ──────────────────────────────────────────────────────────────

@dataclass
class ScanPattern:
    """A pattern to search for in JS files."""
    name: str
    pattern: str
    base_confidence: int   # 0-5 before context adjustments
    category: str
    description: str
    remediation: str = ""
    flags: int = re.IGNORECASE
    # If True, run entropy analysis on the first capture group (or full match)
    check_entropy: bool = False
    # Minimum entropy to keep at base_confidence (otherwise -1)
    min_entropy: float = 3.0
    # If True, adjust confidence by taint context (static string -> downgrade,
    # user-controlled source -> upgrade). Used for generic XSS sinks.
    taint_aware: bool = False


# ──────────────────────────────────────────────────────────────
# SECRETS & HARDCODED CREDENTIALS  (30 patterns)
# ──────────────────────────────────────────────────────────────

CREDENTIAL_PATTERNS: List[ScanPattern] = [

    # ── Cloud provider keys ───────────────────────────────────
    ScanPattern(
        name="AWS Access Key ID",
        pattern=r'(?<![A-Z0-9])(AKIA|ABIA|ACCA|AGPA|AIDA|AIPA|AKIA|ANPA|ANVA|AROA|ASCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])',
        base_confidence=5,
        category="Cloud Credentials",
        description="AWS Access Key ID — valid IAM key format detected",
        remediation="Rotate the key immediately and audit CloudTrail logs.",
        flags=0,
        check_entropy=True, min_entropy=3.0,
    ),
    ScanPattern(
        name="AWS Secret Access Key",
        pattern=r'(?:aws[_\-]?secret[_\-]?(?:access[_\-]?)?key|aws[_\-]?access[_\-]?secret)\s*[=:]\s*["\']([A-Za-z0-9/+=]{40})["\']',
        base_confidence=5,
        category="Cloud Credentials",
        description="AWS Secret Access Key hardcoded in source",
        remediation="Use IAM roles or environment variables; rotate key.",
        check_entropy=True, min_entropy=4.0,
    ),
    ScanPattern(
        name="Google API Key",
        pattern=r'AIza[0-9A-Za-z\-_]{35}',
        base_confidence=5,
        category="Cloud Credentials",
        description="Google / Firebase API key (AIza prefix)",
        remediation="Restrict key in GCP console and regenerate if exposed.",
        flags=0,
    ),
    ScanPattern(
        name="GCP Service Account JSON",
        pattern=r'"type"\s*:\s*"service_account"',
        base_confidence=5,
        category="Cloud Credentials",
        description="GCP service account JSON embedded in source",
        remediation="Move to a secrets manager; revoke the service account key.",
    ),
    ScanPattern(
        name="Azure Storage Connection String",
        pattern=r'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{44,}',
        base_confidence=5,
        category="Cloud Credentials",
        description="Azure Storage connection string with account key",
        remediation="Use managed identity or Azure Key Vault.",
        flags=0,
    ),
    ScanPattern(
        name="Azure SAS Token",
        pattern=r'(?:sig=)[A-Za-z0-9%]{20,}(?:&|$)',
        base_confidence=4,
        category="Cloud Credentials",
        description="Azure Shared Access Signature token in URL",
        remediation="Regenerate SAS tokens and restrict their permissions.",
        flags=0,
    ),

    # ── Auth tokens / API keys ────────────────────────────────
    ScanPattern(
        name="JWT Token",
        pattern=r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
        base_confidence=5,
        category="Auth Token",
        description="JSON Web Token (JWT) hardcoded in source",
        remediation="Never hardcode JWTs; use short-lived tokens issued at runtime.",
        flags=0,
    ),
    ScanPattern(
        name="Bearer Token",
        pattern=r'["\']Bearer\s+[A-Za-z0-9\-._~+/]+=*["\']',
        base_confidence=4,
        category="Auth Token",
        description="Hardcoded Bearer token in source",
        remediation="Load tokens from environment variables or a secrets manager.",
    ),
    ScanPattern(
        name="Basic Auth Header",
        pattern=r'["\']Basic\s+[A-Za-z0-9+/=]{8,}["\']',
        base_confidence=4,
        category="Auth Token",
        description="Hardcoded HTTP Basic Auth credentials (Base64 encoded)",
        remediation="Use environment variables and avoid client-side auth headers.",
        check_entropy=True, min_entropy=3.5,
    ),
    ScanPattern(
        name="GitHub Personal Access Token",
        pattern=r'gh[pousr]_[A-Za-z0-9_]{36,}',
        base_confidence=5,
        category="Auth Token",
        description="GitHub Personal Access Token (classic or fine-grained)",
        remediation="Revoke the token on GitHub and rotate immediately.",
        flags=0,
    ),
    ScanPattern(
        name="GitHub OAuth Token",
        pattern=r'gho_[A-Za-z0-9_]{36,}',
        base_confidence=5,
        category="Auth Token",
        description="GitHub OAuth access token",
        remediation="Revoke the token immediately.",
        flags=0,
    ),
    ScanPattern(
        name="Slack Token",
        pattern=r'xox[bpors]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,34}',
        base_confidence=5,
        category="Auth Token",
        description="Slack API token (bot/user/workspace)",
        remediation="Revoke on api.slack.com and audit Slack audit logs.",
        flags=0,
    ),
    ScanPattern(
        name="Slack Webhook URL",
        pattern=r'https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}',
        base_confidence=5,
        category="Auth Token",
        description="Slack incoming webhook URL exposed",
        remediation="Revoke and regenerate the webhook in Slack App settings.",
        flags=0,
    ),
    ScanPattern(
        name="Stripe Live Secret Key",
        pattern=r'sk_live_[A-Za-z0-9]{24,}',
        base_confidence=5,
        category="Payment Credentials",
        description="Stripe live secret key — can charge customers!",
        remediation="Roll the key immediately in Stripe Dashboard.",
        flags=0,
    ),
    ScanPattern(
        name="Stripe Test Secret Key",
        pattern=r'sk_test_[A-Za-z0-9]{24,}',
        base_confidence=4,
        category="Payment Credentials",
        description="Stripe test secret key in source",
        remediation="Keep test keys private; use environment variables.",
        flags=0,
    ),
    ScanPattern(
        name="Stripe Publishable Key (Live)",
        pattern=r'pk_live_[A-Za-z0-9]{24,}',
        base_confidence=3,
        category="Payment Credentials",
        description="Stripe live publishable key (lower risk but confirms live environment)",
        remediation="Scope key to specific domains in Stripe settings.",
        flags=0,
    ),
    ScanPattern(
        name="Twilio Account SID",
        pattern=r'AC[a-f0-9]{32}',
        base_confidence=4,
        category="Communication API",
        description="Twilio Account SID",
        remediation="Rotate Twilio credentials and check usage logs.",
        flags=0,
    ),
    ScanPattern(
        name="Twilio Auth Token",
        pattern=r'(?:twilio[_\-]?auth[_\-]?token|authToken)\s*[=:]\s*["\']([a-f0-9]{32})["\']',
        base_confidence=5,
        category="Communication API",
        description="Twilio Auth Token hardcoded",
        remediation="Rotate immediately in Twilio Console.",
        check_entropy=True, min_entropy=3.5,
    ),
    ScanPattern(
        name="SendGrid API Key",
        pattern=r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}',
        base_confidence=5,
        category="Communication API",
        description="SendGrid API key detected",
        remediation="Revoke on SendGrid and restrict with IP allowlists.",
        flags=0,
    ),
    ScanPattern(
        name="Mailgun API Key",
        pattern=r'key-[a-z0-9]{32}',
        base_confidence=4,
        category="Communication API",
        description="Mailgun API key in source",
        remediation="Rotate key in Mailgun Control Panel.",
        flags=0,
    ),
    ScanPattern(
        name="Telegram Bot Token",
        pattern=r'[0-9]{8,10}:[A-Za-z0-9_-]{35}',
        base_confidence=4,
        category="Auth Token",
        description="Telegram Bot API token",
        remediation="Revoke via @BotFather and regenerate.",
        flags=0,
    ),
    ScanPattern(
        name="Discord Bot Token",
        pattern=r'(?:discord[_\-]?(?:bot[_\-]?)?token|DISCORD_TOKEN)\s*[=:]\s*["\']([A-Za-z0-9_\-\.]{59,})["\']',
        base_confidence=5,
        category="Auth Token",
        description="Discord bot token hardcoded",
        remediation="Revoke in Discord Developer Portal immediately.",
    ),
    ScanPattern(
        name="NPM Auth Token",
        pattern=r'(?://registry\.npmjs\.org/:_authToken|npm_token)\s*[=:]\s*["\']([A-Za-z0-9\-_]{36,})["\']',
        base_confidence=5,
        category="Package Registry",
        description="NPM authentication token exposed",
        remediation="Revoke on npmjs.com and rotate; use CI secret storage.",
    ),
    ScanPattern(
        name="PyPI API Token",
        pattern=r'pypi-[A-Za-z0-9_\-]{50,}',
        base_confidence=5,
        category="Package Registry",
        description="PyPI API token in source",
        remediation="Revoke on pypi.org and use environment variables.",
        flags=0,
    ),
    ScanPattern(
        name="Database Connection String",
        pattern=r'(?:mysql|postgresql|postgres|mongodb(?:\+srv)?|redis|mssql|oracle|sqlite)\s*://[^\s"\'<>]{10,}',
        base_confidence=4,
        category="Database Credentials",
        description="Database connection string with potential credentials",
        remediation="Use environment variables and connection poolers; remove from source.",
        check_entropy=True, min_entropy=2.5,
    ),
    ScanPattern(
        name="Hardcoded Password",
        pattern=r'(?:password|passwd|pwd|pass)\s*[=:]\s*["\'](?!\s*["\'${}%<>])([^\"\'\s]{4,})["\']',
        base_confidence=3,
        category="Hardcoded Credentials",
        description="Hardcoded password value found in source",
        remediation="Use environment variables or a secrets manager; never commit credentials.",
        check_entropy=True, min_entropy=2.0,
    ),
    ScanPattern(
        name="Hardcoded Username + Password Object",
        pattern=r'(?:username|user|login)\s*[=:]\s*["\'][^"\']{2,}["\'][\s\S]{0,60}(?:password|passwd|pwd)\s*[=:]\s*["\'][^"\']{3,}["\']',
        base_confidence=4,
        category="Hardcoded Credentials",
        description="Username and password pair hardcoded together",
        remediation="Move credentials to environment variables.",
    ),
    ScanPattern(
        name="Generic API Key (High Entropy)",
        pattern=r'(?:api[_\-]?key|apikey|api[_\-]?secret|client[_\-]?secret|app[_\-]?secret)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
        base_confidence=3,
        category="Hardcoded Credentials",
        description="Generic API key or secret assignment",
        remediation="Load from environment variables or secrets manager.",
        check_entropy=True, min_entropy=3.5,
    ),
    ScanPattern(
        name="Private Key Block",
        pattern=r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        base_confidence=5,
        category="Cryptographic Material",
        description="Private key PEM block embedded in source",
        remediation="Remove immediately; rotate any certificate signed with this key.",
        flags=0,
    ),
    ScanPattern(
        name="URL with Embedded Credentials",
        pattern=r"https?://[^@\s\x22\x27]{2,}:[^@\s\x22\x27]{2,}@[^\s\x22\x27<>]+",
        base_confidence=5,
        category="Hardcoded Credentials",
        description="URL containing username:password@ credentials",
        remediation="Remove credentials from URL; use auth headers or env vars.",
        flags=0,
    ),
    # ── Newly added provider secrets ────────────────────────
    ScanPattern(
        name="OpenAI API Key",
        pattern=r'sk-(?:proj-)?[A-Za-z0-9_\-]{20,}',
        base_confidence=5,
        category="Auth Token",
        description="OpenAI API key (sk- prefix)",
        remediation="Revoke in OpenAI platform and load from a secrets manager.",
        flags=0,
    ),
    ScanPattern(
        name="Anthropic API Key",
        pattern=r'sk-ant-(?:api|oat)\d*-[A-Za-z0-9_\-]{20,}',
        base_confidence=5,
        category="Auth Token",
        description="Anthropic / Claude API key",
        remediation="Revoke in Anthropic console and rotate immediately.",
        flags=0,
    ),
    ScanPattern(
        name="GitLab Personal Access Token",
        pattern=r'glpat-[A-Za-z0-9_\-]{20,}',
        base_confidence=5,
        category="Auth Token",
        description="GitLab personal access token (glpat- prefix)",
        remediation="Revoke in GitLab and use scoped, short-lived tokens.",
        flags=0,
    ),
    ScanPattern(
        name="GitLab Pipeline / Deploy Token",
        pattern=r'gldt-[A-Za-z0-9_\-]{20,}',
        base_confidence=5,
        category="Auth Token",
        description="GitLab deploy/pipeline token (gldt- prefix)",
        remediation="Revoke in GitLab and rotate.",
        flags=0,
    ),
    ScanPattern(
        name="GitHub Fine-Grained PAT",
        pattern=r'github_pat_[A-Za-z0-9_]{20,}',
        base_confidence=5,
        category="Auth Token",
        description="GitHub fine-grained personal access token",
        remediation="Revoke on GitHub and rotate immediately.",
        flags=0,
    ),
    ScanPattern(
        name="HashiCorp Vault Token",
        pattern=r'hvs\.[A-Za-z0-9_\-]{20,}',
        base_confidence=5,
        category="Auth Token",
        description="HashiCorp Vault token (hvs. prefix)",
        remediation="Revoke the lease in Vault and rotate.",
        flags=0,
    ),
    ScanPattern(
        name="Shopify Access Token",
        pattern=r'shpat-[A-Za-z0-9]{20,}',
        base_confidence=4,
        category="Auth Token",
        description="Shopify access token (shpat- prefix)",
        remediation="Revoke in Shopify Partners Dashboard.",
        flags=0,
    ),
    ScanPattern(
        name="Shopify Custom App Token",
        pattern=r'shops\.[A-Za-z0-9]{20,}',
        base_confidence=4,
        category="Auth Token",
        description="Shopify custom app access token (shops. prefix)",
        remediation="Revoke in Shopify Partners Dashboard.",
        flags=0,
    ),
    ScanPattern(
        name="Square Access Token",
        pattern=r'sq0atp-[A-Za-z0-9_\-]{22,}',
        base_confidence=5,
        category="Payment Credentials",
        description="Square access token (sq0atp- prefix)",
        remediation="Revoke in Square Developer Dashboard.",
        flags=0,
    ),
    ScanPattern(
        name="Square OAuth Secret",
        pattern=r'sq0csp-[A-Za-z0-9_\-]{43}',
        base_confidence=5,
        category="Payment Credentials",
        description="Square OAuth application secret (sq0csp- prefix)",
        remediation="Rotate the OAuth secret in Square Developer Dashboard.",
        flags=0,
    ),
    ScanPattern(
        name="Facebook Access Token",
        pattern=r'[A-Za-z0-9]{18,}\|(?:EAAC|EAA)[A-Za-z0-9]{10,}',
        base_confidence=4,
        category="Auth Token",
        description="Facebook / Meta Graph API access token",
        remediation="Invalidate the token in Meta for Developers.",
        flags=0,
    ),
    ScanPattern(
        name="Datadog API Key",
        pattern=r'\b[0-9a-f]{32}\b',
        base_confidence=2,
        category="Auth Token",
        description="Possible Datadog API key (32 hex) — low specificity, verify context",
        remediation="If a Datadog key, revoke in Datadog org settings.",
        flags=0,
    ),
    ScanPattern(
        name="Cloudflare Global API Key",
        pattern=r'(?:cloudflare|cf)[_\-]?api[_\-]?key\s*[=:]\s*["\']([A-Za-z0-9~_\-]{37})["\']',
        base_confidence=4,
        category="Cloud Credentials",
        description="Cloudflare global API key assignment",
        remediation="Rotate in Cloudflare and use scoped API tokens instead.",
        check_entropy=True, min_entropy=3.5,
    ),
    ScanPattern(
        name="Cloudflare API Token",
        pattern=r'\b[A-Za-z0-9_-]{40}\b',
        base_confidence=1,
        category="Cloud Credentials",
        description="Possible Cloudflare API token (40 char) — low specificity, verify context",
        remediation="If a Cloudflare token, rotate and scope it to least privilege.",
        flags=0,
    ),
]


# ──────────────────────────────────────────────────────────────
# DATA EXPOSURE & INFORMATION DISCLOSURE  (10 patterns)
# ──────────────────────────────────────────────────────────────

DISCLOSURE_PATTERNS: List[ScanPattern] = [
    ScanPattern(
        name="Internal IP Address",
        pattern=r'(?<!\d)(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?!\d)',
        base_confidence=3,
        category="Information Disclosure",
        description="RFC-1918 private/internal IP address found",
        remediation="Ensure internal IPs are not exposed in client-side code.",
        flags=0,
    ),
    ScanPattern(
        name="Internal / Dev URL",
        pattern=r'["\'](?:https?://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|::1|internal|staging|dev\.|uat\.|preprod\.|test\.)[^\s"\'<>]{3,}["\']',
        base_confidence=2,
        category="Information Disclosure",
        description="Internal, development, or staging URL found in source",
        remediation="Use dynamic config; avoid hardcoding internal endpoints.",
    ),
    ScanPattern(
        name="Email Address",
        pattern=r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
        base_confidence=1,
        category="Information Disclosure",
        description="Email address embedded in source",
        remediation="Remove or obfuscate email addresses to reduce spam exposure.",
        flags=0,
    ),
    ScanPattern(
        name="AWS S3 Bucket URL",
        pattern=r'https?://[a-z0-9\-\.]+\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com[^\s"\'<>]*',
        base_confidence=3,
        category="Cloud",
        description="AWS S3 bucket URL — verify bucket is not publicly writable",
        remediation="Audit S3 bucket ACL/policy and block public access.",
    ),
    ScanPattern(
        name="Firebase / Firestore URL",
        pattern=r'https?://[a-z0-9\-]+(?:-default-rtdb)?\.(?:firebaseio|firebaseapp|firebase)\.com[^\s"\'<>]*',
        base_confidence=3,
        category="Cloud",
        description="Firebase Realtime DB / Firestore URL — verify security rules",
        remediation="Enable Firebase security rules to restrict read/write access.",
    ),
    ScanPattern(
        name="Firebase Config Block",
        pattern=r'(?:firebaseConfig|initializeApp)\s*[=({][\s\S]{0,200}?(?:apiKey|databaseURL|storageBucket)',
        base_confidence=3,
        category="Cloud",
        description="Firebase client config block found",
        remediation="Restrict Firebase API key to specific domains in GCP console.",
    ),
    ScanPattern(
        name="Source Map Reference",
        pattern=r'//[#@]\s*sourceMappingURL\s*=\s*(\S+\.map)',
        base_confidence=2,
        category="Information Disclosure",
        description="Source map URL exposes original source code structure",
        remediation="Remove source maps from production builds or restrict access.",
    ),
    ScanPattern(
        name="Sensitive Data in Console.log",
        pattern=r'console\.(?:log|warn|error|info|debug)\s*\([^)]*(?:password|secret|token|auth|key|credential|apikey)[^)]*\)',
        base_confidence=3,
        category="Information Disclosure",
        description="Sensitive-sounding variable passed to console — may log secrets",
        remediation="Remove debug logging that may print credentials.",
    ),
    ScanPattern(
        name="Commented-Out Credential",
        pattern=r'//\s*(?:password|api[_\-]?key|secret|token|credential)\s*[=:]\s*["\']?[A-Za-z0-9_\-+/]{6,}',
        base_confidence=2,
        category="Information Disclosure",
        description="Looks like a credential commented out in source — still visible in source",
        remediation="Remove credential comments from source files.",
    ),
    ScanPattern(
        name="Version / Tech Stack Disclosure",
        pattern=r'(?:version|build|release|commit)[_\-]?(?:hash|sha|id|number)?\s*[=:]\s*["\'][A-Za-z0-9.\-+]{3,}["\']',
        base_confidence=1,
        category="Information Disclosure",
        description="Version or build info exposed — aids reconnaissance",
        remediation="Strip build metadata from production bundles.",
    ),
]


# ──────────────────────────────────────────────────────────────
# VULNERABILITY PATTERNS  (30 patterns)
# ──────────────────────────────────────────────────────────────

VULNERABILITY_PATTERNS: List[ScanPattern] = [

    # ── XSS Sinks ────────────────────────────────────────────
    ScanPattern(
        name="eval() Usage",
        pattern=r'\beval\s*\(',
        base_confidence=4,
        category="XSS / Code Injection",
        description="eval() executes arbitrary code — critical XSS or RCE risk",
        remediation="Refactor to avoid eval(); use JSON.parse() for data.",
        flags=0,
    ),
    ScanPattern(
        name="innerHTML Assignment",
        pattern=r'\.innerHTML\s*[+]?=(?!=)',
        base_confidence=4,
        category="XSS / Code Injection",
        description="innerHTML assignment — potential DOM-based XSS sink",
        remediation="Use textContent or DOMPurify.sanitize() before setting innerHTML.",
        flags=0,
        taint_aware=True,
    ),
    ScanPattern(
        name="outerHTML Assignment",
        pattern=r'\.outerHTML\s*[+]?=(?!=)',
        base_confidence=4,
        category="XSS / Code Injection",
        description="outerHTML assignment — DOM-based XSS sink",
        remediation="Avoid outerHTML; use DOM APIs with sanitized content.",
        flags=0,
        taint_aware=True,
    ),
    ScanPattern(
        name="document.write()",
        pattern=r'document\.write(?:ln)?\s*\(',
        base_confidence=3,
        category="XSS / Code Injection",
        description="document.write() — can introduce DOM-based XSS",
        remediation="Replace with safe DOM manipulation methods.",
        flags=0,
        taint_aware=True,
    ),
    ScanPattern(
        name="insertAdjacentHTML",
        pattern=r'insertAdjacentHTML\s*\(\s*[\'"]?(?:beforeend|afterbegin|beforebegin|afterend)[\'"]?\s*,',
        base_confidence=4,
        category="XSS / Code Injection",
        description="insertAdjacentHTML — DOM-based XSS sink unless content is sanitized",
        remediation="Sanitize with DOMPurify before passing markup to insertAdjacentHTML.",
        flags=0,
        taint_aware=True,
    ),
    ScanPattern(
        name="dangerouslySetInnerHTML (React)",
        pattern=r'dangerouslySetInnerHTML\s*=\s*\{\s*\{',
        base_confidence=4,
        category="XSS / Code Injection",
        description="React dangerouslySetInnerHTML — XSS if content is user-controlled",
        remediation="Sanitize with DOMPurify before passing to dangerouslySetInnerHTML.",
        flags=0,
    ),
    ScanPattern(
        name="v-html Directive (Vue)",
        pattern=r'v-html\s*=\s*["\'][^"\']+["\']',
        base_confidence=3,
        category="XSS / Code Injection",
        description="Vue v-html binding — XSS if bound to untrusted content",
        remediation="Sanitize with DOMPurify before binding.",
        flags=0,
    ),
    ScanPattern(
        name="[innerHTML] Angular Binding",
        pattern=r'\[innerHTML\]\s*=',
        base_confidence=3,
        category="XSS / Code Injection",
        description="Angular [innerHTML] property binding — potential XSS",
        remediation="Use Angular's DomSanitizer.bypassSecurityTrustHtml() with caution.",
        flags=0,
    ),
    ScanPattern(
        name="Dynamic Function Constructor",
        pattern=r'\bnew\s+Function\s*\(',
        base_confidence=4,
        category="XSS / Code Injection",
        description="new Function() executes arbitrary code strings — XSS / code injection risk",
        remediation="Refactor to eliminate dynamic code execution.",
        flags=0,
    ),
    ScanPattern(
        name="setTimeout/setInterval with String",
        pattern=r'(?:setTimeout|setInterval)\s*\(\s*["\']',
        base_confidence=3,
        category="XSS / Code Injection",
        description="setTimeout/setInterval passed a string — equivalent to eval()",
        remediation="Pass a function reference instead of a string.",
        flags=0,
    ),
    ScanPattern(
        name="location.href from User Input",
        pattern=r'(?:location\.href|location\.replace|location\.assign)\s*=\s*(?:req|request|params|query|search|hash|document\.URL)',
        base_confidence=4,
        category="Open Redirect",
        description="Redirect to user-controlled URL — open redirect vulnerability",
        remediation="Validate redirect URLs against an allowlist.",
        flags=0,
    ),
    ScanPattern(
        name="window.open with User Input",
        pattern=r'window\.open\s*\(\s*(?:req|request|params|query|search|location|url|href)',
        base_confidence=4,
        category="Open Redirect",
        description="window.open() with user-controlled URL — open redirect / phishing risk",
        remediation="Validate and allowlist target URLs.",
        flags=0,
    ),
    ScanPattern(
        name="localStorage Sensitive Data",
        pattern=r'localStorage\.setItem\s*\(\s*["\'][\w.\-]*(?:token|auth|session|password|passwd|secret|apikey|api_key|jwt|credential)[\w.\-]*["\']',
        base_confidence=4,
        category="Insecure Storage",
        description="Sensitive data stored in localStorage — accessible to any JS on the page",
        remediation="Use HttpOnly cookies for tokens; never store secrets in localStorage.",
    ),
    ScanPattern(
        name="sessionStorage Sensitive Data",
        pattern=r'sessionStorage\.setItem\s*\(\s*["\'][\w.\-]*(?:token|auth|session|password|passwd|secret|apikey|api_key|jwt|credential)[\w.\-]*["\']',
        base_confidence=3,
        category="Insecure Storage",
        description="Sensitive data stored in sessionStorage",
        remediation="Use HttpOnly cookies for auth tokens.",
    ),
    ScanPattern(
        name="Reflected URL Parameter in DOM",
        pattern=r'window\.location\.(?:search|href|hash)[\s\S]{0,60}\.innerHTML',
        base_confidence=4,
        category="XSS / Code Injection",
        description="URL parameter reflected into DOM — likely reflected/DOM XSS",
        remediation="Sanitize URL parameters before inserting into DOM.",
        flags=0,
    ),

    # ── postMessage ───────────────────────────────────────────
    ScanPattern(
        name="postMessage Wildcard Origin",
        pattern=r'\.postMessage\s*\([^)]*,\s*["\']?\*["\']?\s*\)',
        base_confidence=4,
        category="Cross-Origin Issues",
        description="postMessage with wildcard (*) target origin — sends to any domain",
        remediation="Specify the exact target origin instead of '*'.",
        flags=0,
    ),
    ScanPattern(
        name="postMessage Listener Without Origin Check",
        pattern=r"addEventListener\s*\(\s*['\"]message['\"][\s\S]{0,300}?function[^}]{0,600}?(?<!\.origin)(?<!e\.origin)(?<!event\.origin)(?<!msg\.origin)\)",
        base_confidence=3,
        category="Cross-Origin Issues",
        description="postMessage listener — verify event.origin is validated",
        remediation="Always check event.origin before processing postMessage data.",
        flags=re.DOTALL,
    ),
    ScanPattern(
        name="CORS Wildcard Response",
        pattern=r'["\']Access-Control-Allow-Origin["\'][\s\S]{0,20}["\']?\*["\']?',
        base_confidence=3,
        category="Cross-Origin Issues",
        description="CORS wildcard allows any origin — may expose sensitive data",
        remediation="Restrict Access-Control-Allow-Origin to specific trusted domains.",
    ),

    # ── Prototype pollution ───────────────────────────────────
    ScanPattern(
        name="Prototype Pollution via __proto__",
        pattern=r'__proto__\s*\[',
        base_confidence=4,
        category="Prototype Pollution",
        description="__proto__ used as a property key — potential prototype pollution",
        remediation="Use Object.create(null) and freeze prototype chains.",
        flags=0,
    ),
    ScanPattern(
        name="Prototype Pollution via constructor.prototype",
        pattern=r'(?:constructor|prototype)\s*\[',
        base_confidence=3,
        category="Prototype Pollution",
        description="Dynamic access to constructor/prototype — potential prototype pollution",
        remediation="Validate keys against an allowlist before dynamic property access.",
        flags=0,
    ),
    ScanPattern(
        name="Object.assign from User Input",
        pattern=r'Object\.assign\s*\(\s*(?:\{\}|[\w]+),\s*(?:req\.|request\.|params\.|query\.|body\.|input)',
        base_confidence=3,
        category="Prototype Pollution",
        description="Object.assign() with user input — may pollute Object prototype",
        remediation="Deep-clone and sanitize user-supplied objects before merging.",
        flags=0,
    ),

    # ── Insecure crypto ───────────────────────────────────────
    ScanPattern(
        name="Weak Hash Algorithm (MD5/SHA1)",
        pattern=r'(?:createHash|hash)\s*\(\s*["\'](?:md5|sha1|sha-1)["\']',
        base_confidence=4,
        category="Weak Cryptography",
        description="Weak hashing algorithm (MD5 or SHA-1) used — not collision-resistant",
        remediation="Use SHA-256 or stronger; use bcrypt/argon2 for passwords.",
    ),
    ScanPattern(
        name="Insecure Random for Security",
        pattern=r'Math\.random\s*\(\s*\)[\s\S]{0,80}(?:token|secret|key|nonce|salt|id|csrf|session)',
        base_confidence=4,
        category="Weak Cryptography",
        description="Math.random() used near security-sensitive variable — not cryptographically secure",
        remediation="Use crypto.getRandomValues() or crypto.randomBytes().",
        flags=re.IGNORECASE | re.DOTALL,
    ),
    ScanPattern(
        name="Hardcoded Encryption Key/IV",
        pattern=r'(?:key|iv|secret|cipher)\s*[=:]\s*["\']([A-Za-z0-9+/=]{16,})["\']',
        base_confidence=3,
        category="Weak Cryptography",
        description="Hardcoded encryption key or initialization vector",
        remediation="Generate keys securely at runtime; store in a key management service.",
        check_entropy=True, min_entropy=3.0,
    ),
    ScanPattern(
        name="Disabled TLS Verification",
        pattern=r'rejectUnauthorized\s*:\s*false',
        base_confidence=5,
        category="TLS / Network",
        description="TLS certificate verification disabled — susceptible to MITM attacks",
        remediation="Remove rejectUnauthorized: false; fix certificate chain issues properly.",
        flags=0,
    ),

    # ── Server-side / injection (node.js patterns) ────────────
    ScanPattern(
        name="Command Injection (child_process.exec)",
        pattern=r'(?:exec|execSync|spawn|spawnSync)\s*\([^)]*(?:\+|template|req\.|request\.|params\.|query\.|body\.)',
        base_confidence=4,
        category="Command Injection",
        description="Shell command execution with possible user input — command injection risk",
        remediation="Use parameterized APIs; never concatenate user input into shell commands.",
        flags=0,
    ),
    ScanPattern(
        name="Path Traversal (fs.readFile)",
        pattern=r'(?:readFile|readFileSync|createReadStream)\s*\([^)]*(?:\+|req\.|request\.|params\.|query\.|body\.)',
        base_confidence=4,
        category="Path Traversal",
        description="File read operation with possible user-controlled path",
        remediation="Resolve and validate paths against a safe base directory.",
        flags=0,
    ),
    ScanPattern(
        name="SQL Injection Risk",
        pattern=r'(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC)\s+[\s\S]{0,100}(?:\+|`|\$\{)[\s\S]{0,50}(?:req\.|request\.|params\.|query\.|body\.|\binput\b)',
        base_confidence=4,
        category="SQL Injection",
        description="SQL query built with string concatenation and possible user input",
        remediation="Use parameterized queries or an ORM; never concatenate user input into SQL.",
    ),
    ScanPattern(
        name="SSRF Risk (fetch/XMLHttpRequest with user input)",
        pattern=r'(?:fetch|axios(?:\.\w+)?|XMLHttpRequest|\.get|\.post)\s*\([^)]{0,60}(?:req\.|request\.|params\.|query\.|body\.|url\s*\+|href\s*\+)',
        base_confidence=3,
        category="SSRF",
        description="HTTP request with user-controlled URL — Server-Side Request Forgery risk",
        remediation="Validate and allowlist target URLs; block internal ranges.",
        flags=re.IGNORECASE,
    ),

    # ── Misc ──────────────────────────────────────────────────
    ScanPattern(
        name="Debugger Statement in Production",
        pattern=r'^\s*debugger\s*;?\s*$',
        base_confidence=2,
        category="Code Quality",
        description="debugger statement left in code — pauses execution in dev tools",
        remediation="Remove debugger statements before production deployment.",
        flags=re.MULTILINE,
    ),
    ScanPattern(
        name="TODO / FIXME Security Note",
        pattern=r'(?://|/\*)\s*(?:TODO|FIXME|HACK|XXX)\s*[:\-]?\s*.{0,80}(?:auth|security|vulnerable|injection|xss|csrf|secret|credential)',
        base_confidence=2,
        category="Code Quality",
        description="Security-related TODO/FIXME comment — unresolved security concern",
        remediation="Address the noted security issue before deployment.",
    ),
    ScanPattern(
        name="Hardcoded 'admin' Credential",
        pattern=r'(?:user(?:name)?|login|role)\s*[=:]\s*["\']admin["\']',
        base_confidence=3,
        category="Hardcoded Credentials",
        description="Default 'admin' username hardcoded in source",
        remediation="Use dynamic credential management; remove default credentials.",
    ),
    ScanPattern(
        name="document.cookie Direct Access",
        pattern=r'document\.cookie\s*[+]?=',
        base_confidence=2,
        category="Cookie Security",
        description="Direct cookie manipulation — ensure HttpOnly and Secure flags are set server-side",
        remediation="Set cookies server-side with HttpOnly and Secure attributes.",
        flags=0,
    ),
    # ── Newly added vulnerability sinks ─────────────────────
    ScanPattern(
        name="document.domain Assignment",
        pattern=r'document\.domain\s*=(?!=)',
        base_confidence=4,
        category="Cross-Origin Issues",
        description="document.domain assignment — weakens same-origin policy, enables cross-origin attacks",
        remediation="Avoid setting document.domain; use postMessage with origin checks instead.",
        flags=0,
    ),
    ScanPattern(
        name="Deprecated escape() Usage",
        pattern=r'(?<![.\w])escape\s*\(',
        base_confidence=2,
        category="Code Quality",
        description="Deprecated escape() used — use encodeURIComponent/encodeURI instead",
        remediation="Replace escape() with encodeURIComponent()/encodeURI().",
        flags=0,
    ),
    ScanPattern(
        name="ReDoS Prone Regex (user input)",
        pattern=r'(?:new\s+RegExp|RegExp\()\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.|input|location\.)',
        base_confidence=3,
        category="Regex / DoS",
        description="Regular expression constructed from user input — ReDoS / catastrophic backtracking risk",
        remediation="Validate/sanitize input before constructing RegExp; prefer fixed patterns.",
    ),
    ScanPattern(
        name="Unsafe target=_blank (reverse tabnabbing)",
        pattern=r'(?:\.target\s*=\s*[\'"]_blank[\'"]|target\s*=\s*[\'"]_blank[\'"]|rel\s*=\s*[\'"]?\w*[\'"]?\s+target)',
        base_confidence=2,
        category="Cross-Origin Issues",
        description="_blank target without rel=noopener — reverse tabnabbing risk",
        remediation="Add rel=\"noopener noreferrer\" to all target=_blank links.",
        flags=0,
    ),
    ScanPattern(
        name="Weak PBKDF2 Iterations",
        pattern=r'(?:pbkdf2|PBKDF2|deriveKey)\b[\s\S]{0,120}?iterations\s*[=:]\s*([0-9]{1,4})\b',
        base_confidence=3,
        category="Weak Cryptography",
        description="PBKDF2 with low iteration count (<10000) — weak key stretching",
        remediation="Use >=100000 iterations (or argon2/bcrypt).",
    ),
    ScanPattern(
        name="XMLHttpRequest sync (blocking)",
        pattern=r'XMLHttpRequest\(\)[\s\S]{0,80}\.open\([^)]*,\s*[^,)]*,\s*false',
        base_confidence=2,
        category="Code Quality",
        description="Synchronous XMLHttpRequest (third arg false) — blocks the main thread, deprecated",
        remediation="Use asynchronous requests or fetch() with async/await.",
    ),
]


# ──────────────────────────────────────────────────────────────
# MODERN WEB APP / FRAMEWORK PATTERNS  (added for current JS stacks)
# ──────────────────────────────────────────────────────────────

MODERN_PATTERNS: List[ScanPattern] = [

    # ── Exposed frontend / build-time secrets ───────────────
    ScanPattern(
        name="Exposed Framework Secret (NEXT_PUBLIC_/VITE_/REACT_)",
        pattern=r'(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]*(?:API|SECRET|TOKEN|KEY)[A-Z0-9_]*\s*[=:]\s*["\']([A-Za-z0-9_\-]{12,})["\']',
        base_confidence=3,
        category="Hardcoded Credentials",
        description="Build-time env var that ships to the browser (NEXT_PUBLIC_/VITE_/REACT_APP_) holding a secret-looking value",
        remediation="These vars are embedded in the client bundle — never put real secrets here; use server-side env vars.",
        check_entropy=True, min_entropy=3.0,
    ),
    ScanPattern(
        name="Exposed .env / config secret",
        pattern=r'(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|DB_PASSWORD|DATABASE_URL|PRIVATE_KEY)\s*[=:]\s*["\']([A-Za-z0-9_\-./+=]{8,})["\']',
        base_confidence=3,
        category="Hardcoded Credentials",
        description="Likely secrets file (.env/config) content — verify it is not shipped to the client",
        remediation="Keep .env out of client bundles; load server-side only.",
        check_entropy=True, min_entropy=2.5,
    ),

    # ── JWT / auth weaknesses ───────────────────────────────
    ScanPattern(
        name="JWT Algorithm Confusion (alg: none)",
        pattern=r'["\']alg["\']\s*:\s*["\']none["\']',
        base_confidence=5,
        category="Auth Weakness",
        description="JWT with alg:'none' — signature verification can be bypassed",
        remediation="Reject alg:'none' server-side; pin the expected algorithm (RS256).",
        flags=0,
    ),
    ScanPattern(
        name="JWT Weak Algorithm (HS256 with public key)",
        pattern=r'["\']alg["\']\s*:\s*["\'](?:HS256|HS384|HS512)["\']',
        base_confidence=2,
        category="Auth Weakness",
        description="Symmetric JWT algorithm (HS256) — risky if the 'secret' is a public/guessable key (RS/ES key confusion)",
        remediation="Use asymmetric alg (RS256/ES256) for public-key flows; never reuse the signing key as a public value.",
    ),

    # ── Transport / content security ────────────────────────
    ScanPattern(
        name="Subresource Integrity Missing",
        pattern=r'<script[^>]+src\s*=\s*["\'][^"\']+["\'][^>]*>(?!<\/script>)',
        base_confidence=2,
        category="Supply Chain",
        description="<script src=...> without integrity= attribute — CDN compromise can inject malicious code",
        remediation="Add integrity=\"sha384-...\" crossorigin=\"anonymous\" to all third-party scripts.",
        flags=re.IGNORECASE,
    ),
    ScanPattern(
        name="CSP unsafe-inline / weak directive",
        pattern=r'(?:Content-Security-Policy|script-src|default-src|http-equiv\s*=\s*["\']?Content-Security-Policy)[^"\n]*?(?:unsafe-inline|unsafe-eval)',
        base_confidence=3,
        category="Content Security",
        description="CSP allows unsafe-inline or unsafe-eval — defeats XSS protection",
        remediation="Remove unsafe-inline/unsafe-eval; use nonces/hashes for trusted scripts.",
        flags=re.IGNORECASE,
    ),
    ScanPattern(
        name="Clickjacking (X-Frame-Options / frame-ancestors missing)",
        pattern=r'(?:X-Frame-Options|x-frame-options)\s*[:=]\s*["\']?(?:ALLOWALL|allowall)',
        base_confidence=4,
        category="Content Security",
        description="X-Frame-Options set to ALLOWALL — page can be framed (clickjacking)",
        remediation="Use DENY/SAMEORIGIN or CSP frame-ancestors 'self'.",
        flags=re.IGNORECASE,
    ),
    ScanPattern(
        name="Cookie without Secure/HttpOnly flags",
        pattern=r'(?:document\.cookie\s*[+]?=|setCookie\(|res\.cookie\()[^)]*?(?!Secure|HttpOnly)',
        base_confidence=2,
        category="Cookie Security",
        description="Cookie set/accessed without explicit Secure + HttpOnly flags — susceptible to MITM and XSS theft",
        remediation="Set cookies with Secure; HttpOnly (server-side); SameSite=Lax/Strict.",
    ),

    # ── API / GraphQL ───────────────────────────────────────
    ScanPattern(
        name="GraphQL Introspection Enabled (client-side hint)",
        pattern=r'(?:__schema|__typename|introspectionQuery|graphql\s*\(\s*\{[^}]*__schema)',
        base_confidence=2,
        category="Information Disclosure",
        description="GraphQL introspection references in client code — if enabled server-side, exposes full schema",
        remediation="Disable introspection in production GraphQL endpoints.",
    ),
    ScanPattern(
        name="Permissive CORS with credentials",
        pattern=r'Access-Control-Allow-Origin\s*[:=]\s*["\']?https?://[^"\'\s]+["\']?(?:\s*;\s*[^;\n]*)?\s*Access-Control-Allow-Credentials\s*[:=]\s*["\']?true',
        base_confidence=4,
        category="Cross-Origin Issues",
        description="CORS allows a specific origin together with credentials — if origin is attacker-controlled, credential theft",
        remediation="Avoid reflecting arbitrary origins; never pair wildcard with credentials.",
        flags=re.IGNORECASE,
    ),

    # ── WebAssembly / native ────────────────────────────────
    ScanPattern(
        name="WebAssembly instantiate of remote/untrusted bytes",
        pattern=r'WebAssembly\.(?:instantiate|instantiateStreaming)\s*\(\s*(?:fetch|await fetch|http|url|req\.|input)',
        base_confidence=2,
        category="Supply Chain",
        description="Instantiating WASM from a remote/user-supplied source — untrusted native code execution",
        remediation="Only instantiate WASM from a trusted, integrity-checked build artifact.",
    ),
    ScanPattern(
        name="Dangerous Function from remote code",
        pattern=r'(?:new\s+Function|eval|setTimeout|setInterval)\s*\([^)]*(?:fetch|XMLHttpRequest|http|url|req\.)',
        base_confidence=4,
        category="XSS / Code Injection",
        description="Dynamic code execution fed by a remote/network source — RCE-style risk in the client",
        remediation="Never pass network-sourced data to eval/Function; validate and sandbox.",
    ),
]


ALL_PATTERNS: List[ScanPattern] = (
    CREDENTIAL_PATTERNS + DISCLOSURE_PATTERNS + VULNERABILITY_PATTERNS + MODERN_PATTERNS
)


# ──────────────────────────────────────────────────────────────
# Taint analysis helpers (lightweight, regex-based)
# ──────────────────────────────────────────────────────────────

# Sources of user-controlled data relevant in JS.
_USER_SOURCES = (
    "location.", "location[", "window.location", "document.URL", "document.url",
    "document.referrer", "document.cookie", "localStorage", "sessionStorage",
    "getParameter", "getQuery", "URLSearchParams", "searchParams",
    "params.", "query.", "req.", "request.", "body.", "input",
    "event.", "e.data", "msg.data", "postMessage", "XMLHttpRequest",
    ".responseText", "fetch(", "addEventListener", "getElementById",
    "prompt(", "atob(", "new Function", "eval(", "Function(",
)

_STATIC_MARKERS = (
    "/*", "//", "\"", "'", "`", "/*",
)


def _sink_rhs(window: str, matched: str) -> str:
    """The part of the statement after the sink, i.e. the value flowing into it."""
    return window[window.find(matched) + len(matched):] if matched in window else window


def _looks_static(window: str, matched: str) -> bool:
    """True if the sink appears to be fed by a string literal / constant."""
    rhs = _sink_rhs(window, matched)
    lhs = window[:window.find(matched)] if matched in window else window
    # Only the value written into the sink matters. Element lookups on the
    # left-hand side (e.g. getElementById('x').innerHTML = ...) are not taint.
    if any(src in rhs for src in _USER_SOURCES):
        return False
    # Strip the leading assignment operator(s) and whitespace, then check for a
    # string-literal opening quote (", ', `) on the RHS.
    rhs_trim = rhs.lstrip("=: \t")
    if rhs_trim[:1] in ('"', "'", "`"):
        return True
    # Allow-list constant identifiers (e.g. CONST_HTML, SOME_TEMPLATE)
    import re as _re
    if _re.search(r"[=:]\s*([A-Z_][A-Z0-9_]{3,}|[a-z_]+_CONST)\s*$", lhs[-60:]):
        return True
    return False


def _looks_user_controlled(window: str, matched: str = "") -> bool:
    """True if a user-controlled source feeds the sink (right-hand side only)."""
    rhs = _sink_rhs(window, matched) if matched else window
    return any(src in rhs for src in _USER_SOURCES)


# ──────────────────────────────────────────────────────────────
# Data classes
# ──────────────────────────────────────────────────────────────

@dataclass
class Finding:
    """A single scanner finding."""
    file: str
    line: int
    column: int
    pattern_name: str
    category: str
    severity: str           # alias for confidence_label (e.g. "HIGH")
    confidence: int         # 0-5
    confidence_label: str   # e.g. "CONFIRMED"
    description: str
    remediation: str
    matched_text: str
    context: str            # The full line containing the match
    entropy: Optional[float] = None
    in_comment: bool = False
    in_test_file: bool = False
    # Filled by the local LLM analysis layer (local_llm.py) when --llm is used
    finding_id: str = ""
    validation_status: str = "candidate"
    llm: Optional[dict] = None


@dataclass
class ScanResults:
    """Aggregated scan results."""
    total_files: int = 0
    total_findings: int = 0
    findings: List[Finding] = field(default_factory=list)
    confidence_counts: dict = field(
        default_factory=lambda: {5: 0, 4: 0, 3: 0, 2: 0, 1: 0, 0: 0}
    )
    category_counts: dict = field(default_factory=dict)
    credential_count: int = 0
    vuln_count: int = 0

    def add_finding(self, finding: Finding):
        self.findings.append(finding)
        self.total_findings += 1
        self.confidence_counts[finding.confidence] = (
            self.confidence_counts.get(finding.confidence, 0) + 1
        )
        self.category_counts[finding.category] = (
            self.category_counts.get(finding.category, 0) + 1
        )
        cred_cats = {"Cloud Credentials", "Auth Token", "Payment Credentials",
                     "Communication API", "Database Credentials", "Hardcoded Credentials",
                     "Cryptographic Material", "Package Registry"}
        if finding.category in cred_cats:
            self.credential_count += 1
        else:
            self.vuln_count += 1

    @property
    def severity_counts(self):
        """Backward-compat alias: map confidence scores to severity labels."""
        mapping = {5: "HIGH", 4: "HIGH", 3: "MEDIUM", 2: "LOW", 1: "LOW", 0: "INFO"}
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for score, cnt in self.confidence_counts.items():
            counts[mapping[score]] += cnt
        return counts

    def to_dict(self):
        return {
            "total_files": self.total_files,
            "total_findings": self.total_findings,
            "credential_count": self.credential_count,
            "vuln_count": self.vuln_count,
            "confidence_counts": self.confidence_counts,
            "category_counts": self.category_counts,
            "findings": [asdict(f) for f in self.findings],
        }


# ──────────────────────────────────────────────────────────────
# Scanner
# ──────────────────────────────────────────────────────────────

class JSScanner:
    """Scans JavaScript files for vulnerabilities and sensitive data."""

    CREDENTIAL_CATEGORIES = {
        "Cloud Credentials", "Auth Token", "Payment Credentials",
        "Communication API", "Database Credentials", "Hardcoded Credentials",
        "Cryptographic Material", "Package Registry",
    }

    def __init__(self, verbose=False, min_confidence=0, only_creds=False, only_vulns=False):
        self.verbose = verbose
        self.min_confidence = min_confidence
        self.only_creds = only_creds
        self.only_vulns = only_vulns

        # Filter pattern list based on mode
        self.patterns = ALL_PATTERNS
        if only_creds:
            self.patterns = [p for p in ALL_PATTERNS if p.category in self.CREDENTIAL_CATEGORIES]
        elif only_vulns:
            self.patterns = [p for p in ALL_PATTERNS if p.category not in self.CREDENTIAL_CATEGORIES]

        self.results = ScanResults()

    def _compute_confidence(
        self,
        pattern_def: ScanPattern,
        matched_text: str,
        content: str,
        match_start: int,
        filepath: str,
    ) -> tuple:
        """
        Compute a final confidence score (0-5) and entropy for a match.
        Applies bonuses/penalties based on context.
        """
        score = pattern_def.base_confidence
        entropy = None

        # Entropy analysis on the matched text or first capture group
        if pattern_def.check_entropy:
            candidate = matched_text
            # Try to get just the value part (after = or :)
            val_match = re.search(r'[=:]\s*["\']?([A-Za-z0-9+/=_\-]{8,})["\']?\s*$', matched_text)
            if val_match:
                candidate = val_match.group(1)
            entropy = compute_entropy(candidate)

            if entropy < pattern_def.min_entropy:
                score = max(0, score - 2)  # Low entropy → significant downgrade
            elif entropy > 4.5:
                score = min(5, score + 1)  # Very high entropy → boost

        # Penalty: match is inside a JS comment
        in_comment = is_in_comment(content, match_start)
        if in_comment:
            score = max(0, score - 2)

        # Penalty: test/mock/fixture file
        in_test = is_test_file(filepath)
        if in_test:
            score = max(0, score - 1)

        # Taint awareness for generic XSS sinks: inspect ONLY the current line
        # (the statement containing the sink). Looking backwards/forwards across
        # lines leaks unrelated taint from sibling functions into the window.
        if pattern_def.taint_aware:
            line_start = content.rfind("\n", 0, match_start) + 1
            line_end = content.find("\n", match_start)
            if line_end == -1:
                line_end = len(content)
            window = content[line_start:line_end]
            if _looks_static(window, matched_text):
                # Built from string literals / known-safe data -> likely not exploitable
                score = max(0, score - 2)
            elif _looks_user_controlled(window, matched_text):
                # Fed by user input (params, query, location, event, etc.) -> real risk
                score = min(5, score + 1)

        return score, entropy, in_comment, in_test

    def scan_file(self, filepath):
        """Scan a single JS file for all patterns."""
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except (IOError, OSError) as e:
            if self.verbose:
                console.print(f"  [red]Cannot read {filepath}: {e}[/red]")
            return

        lines = content.split("\n")
        # Offsets where each line starts, so a match position maps to its
        # line number by binary search instead of re-counting from the top.
        line_starts = [0]
        for ln in lines[:-1]:
            line_starts.append(line_starts[-1] + len(ln) + 1)
        seen_keys = set()  # Deduplicate within a file

        # Node.js detection for browser-only finding dampening
        self._is_node = is_node_js(content, filepath)

        for pattern_def in self.patterns:
            try:
                regex = re.compile(pattern_def.pattern, pattern_def.flags)
            except re.error as e:
                if self.verbose:
                    console.print(f"  [yellow]Bad regex '{pattern_def.name}': {e}[/yellow]")
                continue

            for match in regex.finditer(content):
                # Calculate line/column
                line_num = bisect_right(line_starts, match.start())
                col = match.start() - line_starts[line_num - 1]

                # Get context line
                context_line = lines[line_num - 1].strip() if 0 < line_num <= len(lines) else ""

                # Truncate matched text
                matched = match.group(0)
                if len(matched) > 120:
                    matched = matched[:120] + "..."

                # Deduplicate
                dedup_key = (filepath, pattern_def.name, line_num)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                # Compute confidence
                score, entropy, in_comment, in_test = self._compute_confidence(
                    pattern_def, matched, content, match.start(), filepath
                )

                # Node.js bundle: dampen browser-only findings that are
                # irrelevant server-side (cut false positives in Node bundles).
                if getattr(self, "_is_node", False) and pattern_def.category in (
                    "XSS / Code Injection",
                    "Cross-Origin Issues",
                    "Insecure Storage",
                    "Open Redirect",
                    "Cookie Security",
                ):
                    score = max(0, score - 1)

                # Skip if below threshold
                if score < self.min_confidence:
                    continue

                label, color, icon = confidence_label(score)

                finding = Finding(
                    file=filepath,
                    line=line_num,
                    column=col,
                    pattern_name=pattern_def.name,
                    category=pattern_def.category,
                    severity=label,
                    confidence=score,
                    confidence_label=label,
                    description=pattern_def.description,
                    remediation=pattern_def.remediation,
                    matched_text=matched,
                    context=context_line[:200] if context_line else "",
                    entropy=entropy,
                    in_comment=in_comment,
                    in_test_file=in_test,
                )

                self.results.add_finding(finding)

    def scan_directory(self, directory):
        """Scan all JS files in a directory."""
        js_files = []
        for root, _, files in os.walk(directory):
            for fname in files:
                if fname.endswith((".js", ".mjs", ".map", ".ts", ".jsx", ".tsx")):
                    js_files.append(os.path.join(root, fname))

        self.results.total_files = len(js_files)

        console.print(
            f"\n[bold magenta]🔍 Scanning {len(js_files)} files with {len(self.patterns)} patterns...[/bold magenta]\n"
        )

        from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=30),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            scan_task = progress.add_task("[magenta]Scanning...", total=len(js_files))
            for js_file in js_files:
                short_name = os.path.basename(js_file)
                progress.update(
                    scan_task,
                    description=f"[magenta]Scanning: [white]{short_name}",
                )
                self.scan_file(js_file)
                progress.advance(scan_task)

            progress.update(scan_task, description="[green]✓ Scan complete")

        self.print_results()
        return self.results

    def print_results(self):
        """Print scan results: executive summary first, then detailed findings."""
        console.print()

        if not self.results.findings:
            console.print(
                Panel(
                    "[green]No findings detected! ✨[/green]",
                    title="[bold]Scan Results[/bold]",
                    border_style="green",
                )
            )
            return

        self._print_exec_summary()
        console.print()

        # ── Summary panel ──────────────────────────────────────
        summary_lines = [
            f"[bold]Files Scanned:[/bold]    {self.results.total_files}",
            f"[bold]Total Findings:[/bold]   {self.results.total_findings}",
            f"[bold]Credentials Found:[/bold] {self.results.credential_count}",
            f"[bold]Vulnerabilities:[/bold]  {self.results.vuln_count}",
            "",
            "[bold]By Confidence:[/bold]",
        ]
        for score in [5, 4, 3, 2, 1, 0]:
            count = self.results.confidence_counts.get(score, 0)
            if count > 0:
                label, color, icon = confidence_label(score)
                summary_lines.append(
                    f"  {icon} [{color}]{score}/5 {label}[/{color}]: {count}"
                )

        console.print(
            Panel(
                "\n".join(summary_lines),
                title="[bold]🛡  JSCrawl Scan Results[/bold]",
                border_style="magenta",
            )
        )

        # ── Category breakdown table ───────────────────────────
        if self.results.category_counts:
            cat_table = Table(
                title="[bold]Findings by Category[/bold]",
                border_style="dim",
                show_lines=False,
            )
            cat_table.add_column("Category", style="bold")
            cat_table.add_column("Count", justify="right")
            cat_table.add_column("Type", style="dim")

            cred_cats = self.CREDENTIAL_CATEGORIES
            for cat, count in sorted(self.results.category_counts.items(), key=lambda x: -x[1]):
                cat_type = "🔑 Credential" if cat in cred_cats else "⚠️  Vuln"
                cat_table.add_row(cat, str(count), cat_type)
            console.print(cat_table)

        # ── Detailed findings by confidence level ──────────────
        console.print("\n[bold]Detailed Findings:[/bold]\n")

        for score in [5, 4, 3, 2, 1, 0]:
            score_findings = [f for f in self.results.findings if f.confidence == score]
            if not score_findings:
                continue

            label, color, icon = confidence_label(score)
            console.print(
                f"\n{icon} [{color}]{score}/5 — {label} ({len(score_findings)} findings)[/{color}]"
            )
            console.print("─" * 72)

            seen = set()
            for finding in score_findings:
                key = (finding.file, finding.pattern_name, finding.line)
                if key in seen:
                    continue
                seen.add(key)

                rel_file = os.path.relpath(finding.file)
                flags = []
                if finding.in_comment:
                    flags.append("[dim](in comment)[/dim]")
                if finding.in_test_file:
                    flags.append("[dim](test file)[/dim]")
                flag_str = " ".join(flags)

                console.print(
                    f"  [{color}]■[/{color}] [bold]{finding.pattern_name}[/bold]  "
                    f"[dim]{finding.category}[/dim]  {flag_str}"
                )
                console.print(f"    [dim]📄 {rel_file}:{finding.line}:{finding.column}[/dim]")
                console.print(f"    [dim italic]{finding.description}[/dim italic]")
                if finding.entropy is not None:
                    ent_color = "red" if finding.entropy > 4.0 else "yellow" if finding.entropy > 3.0 else "dim"
                    console.print(f"    [dim]Entropy:[/dim] [{ent_color}]{finding.entropy:.2f} bits/char[/{ent_color}]")
                if finding.context:
                    ctx = finding.context[:160]
                    console.print(f"    [dim]→ {ctx}[/dim]")
                if finding.remediation:
                    console.print(f"    [green]↳ Fix: {finding.remediation}[/green]")
                console.print()

    def _print_exec_summary(self):
        """Print a scannable executive summary: headline stats + tidy tables."""
        r = self.results
        conf = r.confidence_counts
        high = conf.get(5, 0) + conf.get(4, 0)

        sev = r.severity_counts
        sline = (
            f"[bold red]HIGH {sev['HIGH']}[/bold red]   "
            f"[yellow]MED {sev['MEDIUM']}[/yellow]   "
            f"[cyan]LOW {sev['LOW']}[/cyan]   "
            f"[dim]INFO {sev['INFO']}[/dim]"
        )
        console.print(
            Panel(
                f"[bold]Files scanned:[/bold] {r.total_files}      "
                f"[bold]Total findings:[/bold] {r.total_findings}\n"
                f"[bold]Credentials:[/bold] {r.credential_count}   "
                f"[bold]Vulnerabilities:[/bold] {r.vuln_count}\n"
                f"Severity: {sline}",
                title="[bold cyan]🛡  JSCrawl — Executive Summary[/bold cyan]",
                border_style="cyan",
            )
        )

        # ── Findings by category (count + max severity) ──
        cat_count = {}
        cat_max = {}
        for f in r.findings:
            cat_count[f.category] = cat_count.get(f.category, 0) + 1
            cat_max[f.category] = max(cat_max.get(f.category, 0), f.confidence)

        cat_table = Table(
            title="[bold]Findings by Category[/bold]",
            border_style="dim", show_lines=False,
            show_header=True, header_style="bold",
        )
        cat_table.add_column("Category", style="bold", no_wrap=False)
        cat_table.add_column("Count", justify="right")
        cat_table.add_column("Max", justify="right")
        cat_table.add_column("Type", style="dim")
        cred_cats = self.CREDENTIAL_CATEGORIES
        for cat, count in sorted(cat_count.items(), key=lambda x: (-x[1], x[0])):
            label, color, _ = confidence_label(cat_max[cat])
            ctype = "🔑 Cred" if cat in cred_cats else "⚠️  Vuln"
            cat_table.add_row(
                cat, str(count), f"[{color}]{cat_max[cat]}/5[/{color}]", ctype
            )
        console.print(cat_table)

        # ── Findings by file (compact) ──
        by_file = {}
        for f in r.findings:
            by_file.setdefault(os.path.basename(f.file), []).append(f)
        file_table = Table(
            title="[bold]Findings by File[/bold]",
            border_style="dim", show_lines=False,
            show_header=True, header_style="bold",
        )
        file_table.add_column("File", style="bold", no_wrap=False)
        file_table.add_column("Findings", justify="right")
        file_table.add_column("Top", justify="right")
        for fname, flist in sorted(by_file.items(), key=lambda x: -len(x[1])):
            top = max(flist, key=lambda f: f.confidence)
            label, color, _ = confidence_label(top.confidence)
            file_table.add_row(
                fname, str(len(flist)), f"[{color}]{label}[/{color}]"
            )
        console.print(file_table)

    def export_json(self, output_path):
        """Export scan results to a JSON file."""
        with open(output_path, "w") as f:
            json.dump(self.results.to_dict(), f, indent=2, default=str)
        console.print(f"\n[bold green]📋 Report saved to:[/bold green] {output_path}")

    def export_csv(self, output_path):
        """Export scan results to a CSV file (flat, spreadsheet-friendly)."""
        import csv
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([
                "severity", "confidence", "category", "finding",
                "file", "line", "column", "matched_text", "entropy",
                "in_comment", "in_test_file", "description", "remediation",
                "finding_id", "validation_status", "llm_verdict", "llm_confidence",
            ])
            for fnd in sorted(
                self.results.findings,
                key=lambda x: (-x.confidence, x.category, os.path.basename(x.file)),
            ):
                w.writerow([
                    fnd.severity, fnd.confidence, fnd.category, fnd.pattern_name,
                    os.path.basename(fnd.file), fnd.line, fnd.column,
                    fnd.matched_text,
                    f"{fnd.entropy:.2f}" if fnd.entropy is not None else "",
                    fnd.in_comment, fnd.in_test_file,
                    fnd.description, fnd.remediation,
                    fnd.finding_id, fnd.validation_status,
                    (fnd.llm or {}).get("verdict", ""),
                    (fnd.llm or {}).get("model_confidence", ""),
                ])
        console.print(f"[bold green]📊 CSV report saved to:[/bold green] {output_path}")
