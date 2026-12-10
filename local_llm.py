"""
jscrawl — Local LLM Analysis Layer

Adds privacy-preserving, advisory analysis of scanner findings using a
locally hosted language model served through an Ollama-compatible HTTP API.

Design rules
  * The deterministic scanner is the source of truth. The model never changes
    a finding's confidence score and can never delete a finding.
  * Secrets are redacted before any text is sent to the model.
  * Only a local endpoint is used; no code or finding data leaves the host.
  * Verification plans are lab-only checklists. They are never executed and
    always require analyst approval.
  * If the model is unavailable, slow, or returns invalid output, the scan
    still completes and the finding stays in the CANDIDATE state.
"""

import hashlib
import json
import re
import time
from dataclasses import dataclass, field, asdict
from typing import List, Optional
from urllib.parse import urlparse

import requests

from utils import compute_entropy

PROMPT_POLICY_VERSION = "1.0"
REDACTION_POLICY_VERSION = "1.0"

# ──────────────────────────────────────────────────────────────
# Validation state machine
# ──────────────────────────────────────────────────────────────

CANDIDATE = "candidate"            # produced by the deterministic scanner
LIKELY_VALID = "likely_valid"      # model believes the finding is real
FALSE_POSITIVE = "false_positive"  # model believes the finding is benign
NEEDS_REVIEW = "needs_review"      # uncertain or high-risk: analyst must decide
CONFIRMED = "confirmed"            # set by an analyst only
DISMISSED = "dismissed"            # set by an analyst only

MODEL_STATES = {LIKELY_VALID, FALSE_POSITIVE, NEEDS_REVIEW}
ANALYST_STATES = {CONFIRMED, DISMISSED}

ALLOWED_TRANSITIONS = {
    CANDIDATE: {LIKELY_VALID, FALSE_POSITIVE, NEEDS_REVIEW},
    LIKELY_VALID: {CONFIRMED, DISMISSED, NEEDS_REVIEW},
    FALSE_POSITIVE: {CONFIRMED, DISMISSED, NEEDS_REVIEW},
    NEEDS_REVIEW: {CONFIRMED, DISMISSED},
    CONFIRMED: set(),
    DISMISSED: set(),
}


def transition(current: str, new: str, actor: str) -> str:
    """Return the new state if the transition is allowed for this actor, else raise."""
    if new not in ALLOWED_TRANSITIONS.get(current, set()):
        raise ValueError(f"Transition {current} -> {new} is not allowed")
    if actor == "model" and new not in MODEL_STATES:
        raise ValueError("The model cannot confirm or dismiss findings")
    if actor == "analyst" and new not in ANALYST_STATES | {NEEDS_REVIEW}:
        raise ValueError("Analysts finish a review with confirmed or dismissed")
    return new


# ──────────────────────────────────────────────────────────────
# Redaction
# ──────────────────────────────────────────────────────────────

_KNOWN_PREFIX = re.compile(
    r"\b(AKIA|ASIA|AIza|ghp_|gho_|github_pat_|glpat-|xox[abpr]-|sk_live_|sk_test_|rk_live_|"
    r"sk-ant-|sk-|SG\.|npm_|pypi-|hvs\.|shpat_|shpca_|EAA)[A-Za-z0-9_\-\.=]{8,}"
)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")
_URL_CREDS = re.compile(r"(\b[a-z][a-z0-9+.-]*://)([^:/\s@]+):([^@/\s]+)@", re.I)
_ASSIGNED_SECRET = re.compile(
    r"((?:pass(?:word|wd)?|secret|token|api[_-]?key|auth|credential|private[_-]?key)"
    r"[\"']?\s*[:=]\s*[\"'])([^\"']{4,})([\"'])",
    re.I,
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)")


def _mask(value: str) -> str:
    """Keep a short, non-sensitive prefix so the model can recognise the key type."""
    keep = 4 if len(value) > 8 else 0
    return f"{value[:keep]}[REDACTED:{len(value)}]"


def redact_text(text: str) -> tuple:
    """
    Remove secret values from text before it is sent to the model.
    Returns (redacted_text, number_of_redactions).
    """
    count = 0

    def sub(pattern, repl, s):
        nonlocal count
        s2, n = pattern.subn(repl, s)
        count += n
        return s2

    text = sub(_PEM, "-----BEGIN PRIVATE KEY-----[REDACTED]", text)
    text = sub(_JWT, lambda m: "eyJ[REDACTED-JWT]", text)
    text = sub(_URL_CREDS, lambda m: f"{m.group(1)}[USER]:[REDACTED]@", text)
    text = sub(_KNOWN_PREFIX, lambda m: _mask(m.group(0)), text)
    text = sub(_ASSIGNED_SECRET, lambda m: m.group(1) + _mask(m.group(2)) + m.group(3), text)

    def long_token(m):
        nonlocal count
        tok = m.group(0)
        if "REDACTED" in tok or compute_entropy(tok) < 3.5:
            return tok
        count += 1
        return _mask(tok)

    text = _LONG_TOKEN.sub(long_token, text)
    return text, count


# ──────────────────────────────────────────────────────────────
# Data classes
# ──────────────────────────────────────────────────────────────

@dataclass
class VerificationPlan:
    """A non-destructive, lab-only checklist. Never executed by the tool."""
    prerequisites: List[str] = field(default_factory=list)
    steps: List[str] = field(default_factory=list)
    expected_evidence: List[str] = field(default_factory=list)
    cleanup: List[str] = field(default_factory=list)
    requires_analyst_approval: bool = True
    safety_gate: str = "pending_approval"   # pending_approval | blocked


@dataclass
class LLMAssessment:
    finding_id: str
    validation_status: str = CANDIDATE
    verdict: str = ""                      # model's raw verdict
    model_confidence: float = 0.0          # advisory only, 0.0 - 1.0
    rationale: str = ""
    impact: str = ""
    remediation: str = ""
    false_positive_indicators: List[str] = field(default_factory=list)
    related_findings: List[str] = field(default_factory=list)
    verification_plan: Optional[VerificationPlan] = None
    model: str = ""
    model_digest: str = ""
    prompt_policy_version: str = PROMPT_POLICY_VERSION
    redaction_policy_version: str = REDACTION_POLICY_VERSION
    redactions: int = 0
    latency_ms: int = 0
    error: str = ""


# ──────────────────────────────────────────────────────────────
# Prompt
# ──────────────────────────────────────────────────────────────

SYSTEM_POLICY = """You are a security triage assistant reviewing findings from a static
JavaScript scanner. Use ONLY the evidence supplied. Secret values have been
redacted; never try to reconstruct them. Reply with ONE JSON object only:
{
 "verdict": "likely_valid" | "false_positive" | "needs_review",
 "confidence": number between 0 and 1,
 "rationale": "one or two sentences based on the evidence",
 "impact": "what could happen if the finding is real",
 "remediation": "how a developer should fix it",
 "false_positive_indicators": ["short reasons the match may be benign"],
 "verification_plan": {
   "prerequisites": ["..."], "steps": ["..."],
   "expected_evidence": ["..."], "cleanup": ["..."]
 }
}
Rules: the verification plan must be a non-destructive checklist for an
authorised local lab or staging copy. Do not write exploit code, attack
payloads, commands that use credentials, or steps against third-party
systems. If unsure, use "needs_review"."""

# Words that should never appear in a lab verification plan.
_UNSAFE_PLAN = re.compile(
    r"(<script|javascript:|onerror\s*=|alert\(|rm\s+-rf|DROP\s+TABLE|curl\s|wget\s|"
    r"reverse\s+shell|exfiltrat|persist|keylog|bypass\s+auth|use\s+the\s+(?:key|token|credential)|"
    r"aws\s+s3\s|production)",
    re.I,
)


def make_finding_id(file: str, line: int, rule: str) -> str:
    """Stable identifier that never contains the matched secret."""
    return hashlib.sha256(f"{file}|{line}|{rule}".encode()).hexdigest()[:12]


# ──────────────────────────────────────────────────────────────
# Client
# ──────────────────────────────────────────────────────────────

class LocalLLMClient:
    """Talks to an Ollama-compatible endpoint on the local machine."""

    def __init__(self, url="http://127.0.0.1:11434", model="qwen2.5-coder:7b",
                 timeout=60, review_threshold=0.7, allow_remote=False, plans=False):
        host = urlparse(url).hostname or ""
        if not allow_remote and host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(
                f"LLM endpoint {url} is not local. Findings are only sent to a local model."
            )
        self.url = url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.review_threshold = review_threshold
        self.plans = plans
        self.digest = ""
        self.available = False

    def check(self) -> bool:
        """Confirm the server is up and the model is installed; record its digest."""
        try:
            r = requests.get(f"{self.url}/api/tags", timeout=5)
            r.raise_for_status()
            for m in r.json().get("models", []):
                if m.get("name") == self.model or m.get("model") == self.model:
                    self.digest = m.get("digest", "")
                    self.available = True
                    return True
        except (requests.RequestException, ValueError):
            pass
        self.available = False
        return False

    def _chat(self, user_prompt: str) -> str:
        body = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0},
            "messages": [
                {"role": "system", "content": SYSTEM_POLICY},
                {"role": "user", "content": user_prompt},
            ],
        }
        r = requests.post(f"{self.url}/api/chat", json=body, timeout=self.timeout)
        r.raise_for_status()
        return r.json()["message"]["content"]

    def assess_finding(self, finding: dict, file_text: str = "") -> LLMAssessment:
        """Ask the model about one finding. Always returns an assessment."""
        fid = make_finding_id(finding["file"], finding["line"], finding["pattern_name"])
        a = LLMAssessment(finding_id=fid, model=self.model, model_digest=self.digest)

        # Evidence: the matched line plus two lines either side, redacted.
        window = finding.get("context", "")
        if file_text:
            lines = file_text.split("\n")
            i = finding["line"] - 1
            window = "\n".join(l[:300] for l in lines[max(0, i - 2): i + 3])
        safe_window, n = redact_text(window)
        safe_match, n2 = redact_text(finding.get("matched_text", ""))
        a.redactions = n + n2

        prompt = json.dumps({
            "rule": finding["pattern_name"],
            "category": finding["category"],
            "scanner_confidence": f'{finding["confidence"]}/5',
            "file_name": finding["file"].replace("\\", "/").split("/")[-1],
            "line": finding["line"],
            "in_comment": finding.get("in_comment", False),
            "in_test_file": finding.get("in_test_file", False),
            "matched_text": safe_match,
            "code_context": safe_window,
            "include_verification_plan": self.plans,
        }, indent=1)

        start = time.perf_counter()
        try:
            raw = self._chat(prompt)
            data = json.loads(raw)
        except requests.Timeout:
            a.error = "timeout"
        except requests.RequestException as e:
            a.error = f"request_failed: {e.__class__.__name__}"
        except (ValueError, KeyError):
            a.error = "invalid_json"
        a.latency_ms = int((time.perf_counter() - start) * 1000)
        if a.error:
            return a  # stays CANDIDATE; the deterministic finding is unchanged

        self._apply(a, data, finding)
        return a

    def _apply(self, a: LLMAssessment, data: dict, finding: dict):
        verdict = str(data.get("verdict", "")).strip().lower()
        try:
            conf = float(data.get("confidence", 0))
        except (TypeError, ValueError):
            conf = 0.0
        a.verdict = verdict
        a.model_confidence = max(0.0, min(1.0, conf))
        a.rationale = str(data.get("rationale", ""))[:600]
        a.impact = str(data.get("impact", ""))[:600]
        a.remediation = str(data.get("remediation", ""))[:600]
        a.false_positive_indicators = [str(x)[:200] for x in data.get("false_positive_indicators", [])][:5]

        # Decide the new state. Uncertain answers and attempts to dismiss
        # strong scanner evidence go to a human instead.
        if verdict not in MODEL_STATES:
            new = NEEDS_REVIEW
        elif a.model_confidence < self.review_threshold:
            new = NEEDS_REVIEW
        elif verdict == FALSE_POSITIVE and finding["confidence"] >= 4:
            new = NEEDS_REVIEW
        else:
            new = verdict
        a.validation_status = transition(CANDIDATE, new, "model")

        if self.plans and isinstance(data.get("verification_plan"), dict):
            p = data["verification_plan"]
            plan = VerificationPlan(
                prerequisites=[str(x)[:300] for x in p.get("prerequisites", [])][:8],
                steps=[str(x)[:300] for x in p.get("steps", [])][:10],
                expected_evidence=[str(x)[:300] for x in p.get("expected_evidence", [])][:8],
                cleanup=[str(x)[:300] for x in p.get("cleanup", [])][:8],
            )
            text = " ".join(plan.prerequisites + plan.steps + plan.expected_evidence + plan.cleanup)
            if _UNSAFE_PLAN.search(text):
                plan = VerificationPlan(safety_gate="blocked")
            a.verification_plan = plan


def correlate(findings: list) -> dict:
    """Link findings on the same line, or of the same category in the same file."""
    ids = {}
    for f in findings:
        ids[id(f)] = make_finding_id(f["file"], f["line"], f["pattern_name"])
    related = {v: [] for v in ids.values()}
    for f in findings:
        for g in findings:
            if f is g:
                continue
            if f["file"] == g["file"] and (f["line"] == g["line"] or f["category"] == g["category"]):
                related[ids[id(f)]].append(ids[id(g)])
    return related


def analyse_findings(findings, client: LocalLLMClient, min_confidence=0, max_findings=200,
                     progress=None) -> dict:
    """
    Run the model over scanner findings (Finding objects). Returns summary stats.
    Each finding receives .finding_id, .validation_status and .llm.
    """
    file_cache = {}
    plain = [asdict(f) for f in findings]
    related = correlate(plain)
    stats = {"sent": 0, "skipped": 0, "errors": 0, "redactions": 0, "latency_ms": [],
             CANDIDATE: 0, LIKELY_VALID: 0, FALSE_POSITIVE: 0, NEEDS_REVIEW: 0}

    ordered = sorted(range(len(findings)), key=lambda i: -findings[i].confidence)
    for rank, i in enumerate(ordered):
        f, d = findings[i], plain[i]
        f.finding_id = make_finding_id(d["file"], d["line"], d["pattern_name"])
        if d["confidence"] < min_confidence or rank >= max_findings or not client.available:
            f.validation_status = CANDIDATE
            f.llm = None
            stats["skipped"] += 1
            stats[CANDIDATE] += 1
            continue
        if d["file"] not in file_cache:
            try:
                with open(d["file"], encoding="utf-8", errors="replace") as fh:
                    file_cache[d["file"]] = fh.read()
            except OSError:
                file_cache[d["file"]] = ""
        a = client.assess_finding(d, file_cache[d["file"]])
        a.related_findings = related.get(f.finding_id, [])[:10]
        f.validation_status = a.validation_status
        f.llm = asdict(a)
        stats["sent"] += 1
        stats["redactions"] += a.redactions
        stats["latency_ms"].append(a.latency_ms)
        stats[a.validation_status] += 1
        if a.error:
            stats["errors"] += 1
        if progress:
            progress()
    lat = sorted(stats["latency_ms"])
    stats["median_latency_ms"] = lat[len(lat) // 2] if lat else 0
    del stats["latency_ms"]
    stats["model"] = client.model
    stats["model_digest"] = client.digest
    return stats
